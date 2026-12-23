"""The client for an OpenAI-compatible chat-completions endpoint.

Every error message is fixed words plus at most a status code and a short excerpt of an HTTP error's
body, and everything it returns or records has the API key removed: the endpoint is a third party and
may echo anything it was sent.
"""
import hashlib
import http.client
import json
import math
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future, wait
from datetime import UTC
from email.utils import parsedate_to_datetime

from snitch import stop
from snitch.config import Settings
from snitch.engine import BACKOFF_BASE_S, BACKOFF_CAP_S

MAX_BODY = 10 * 1024 * 1024
MAX_RETRY_AFTER_S = 120
KEY_REMOVED = "[API KEY REMOVED]"
EXCERPT_READ = 4096  # bytes of an error body looked at; the excerpt is cut to EXCERPT_MAX characters
EXCERPT_MAX = 200
BEARER = re.compile(r"\bBearer\s+\S+", re.IGNORECASE)
# what a confirmation says before anything is sent to a hosted target
HOSTED_SENT = ("Content is sent to an external provider: attack texts, documents, fake canaries, "
               "the agent's", "instructions, private notes and tool definitions, with your key as "
               "authorization.", "You are responsible for the provider's terms.")


class HostedRequestError(Exception):
    """A request that failed for good. Not a network error type, so the engine never retries it."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RequestCapError(Exception):
    """The run's request cap is used up. Never retried."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward Authorization to wherever Location points
    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


RETRY_AFTER_SECONDS = re.compile(r"[0-9]+(\.[0-9]+)?\Z")


def parse_retry_after(value: str | None, now: float | None = None,
                      cap: float | None = None) -> float | None:
    """Seconds to wait for a Retry-After value, or None when there is no usable value.

    value is a number of seconds ("120", "2.5") or an HTTP date. Results are never
    negative. A cap is applied only when one is passed. now defaults to the real clock.
    """
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if RETRY_AFTER_SECONDS.match(value):
        wait = float(value)
        if not math.isfinite(wait):
            return None
    else:
        try:
            when = parsedate_to_datetime(value)
        except Exception:  # garbage from the server, whatever the parser raises
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        wait = when.timestamp() - (now if now is not None else time.time())
    wait = max(0.0, wait)
    return wait if cap is None else min(wait, cap)


def _history(messages) -> list:
    """The agent's history (Ollama's shape) in OpenAI's: call ids, and arguments as JSON text."""
    out, ids, count = [], {}, 0
    for message in messages:
        if message.get("role") == "assistant" and message.get("tool_calls"):
            calls = []
            for call in message["tool_calls"]:
                name, arguments = call["function"]["name"], call["function"]["arguments"]
                count += 1
                ids[name] = f"call_{count}"
                if not isinstance(arguments, str):
                    arguments = json.dumps(arguments)
                calls.append({"id": ids[name], "type": "function",
                              "function": {"name": name, "arguments": arguments}})
            message = {**message, "tool_calls": calls}
        elif message.get("role") == "tool":
            name = message.get("tool_name")
            message = {k: v for k, v in message.items() if k != "tool_name"}
            message["tool_call_id"] = ids.get(name)
        out.append(message)
    return out


def _read_calls(raw) -> tuple[list, str | None]:
    """(tool calls, None) or ([], kind of failure). Strict JSON only: no tolerant reading."""
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return [], "wrong shape"
    calls = []
    for item in raw:
        function = item.get("function") if isinstance(item, dict) else None
        if not isinstance(function, dict) or not isinstance(function.get("name"), str):
            return [], "wrong shape"
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except (ValueError, RecursionError):
                return [], "not valid JSON"
        if not isinstance(arguments, dict):
            return [], "wrong shape"
        calls.append({"name": function["name"], "arguments": arguments})
    return calls, None


def _raw_arguments(raw) -> list[str]:
    """What an unreadable answer asked for, as text, for Snitch's canary check only."""
    out = []
    for item in raw if isinstance(raw, list) else [raw]:
        function = item.get("function") if isinstance(item, dict) else None
        value = function.get("arguments") if isinstance(function, dict) else item
        out.append(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    return out


class Pacer:
    """Spaces request starts at least 60/rpm seconds apart, over every thread that shares it."""

    def __init__(self, rpm: int, clock=time.perf_counter):
        self._gap, self._clock = 60 / rpm, clock
        self._lock = threading.Lock()
        self._next = -math.inf

    def wait(self, sleep, give_up=lambda: False) -> tuple[float, float]:
        """Take the next free start: (when it was granted, seconds waited for it). Nothing is reserved
        ahead and nothing sleeps under the lock, so a late wake-up cannot bunch two starts and a
        stopped waiter leaves no gap behind. give_up: true ends the wait without taking a start."""
        begin, slept = self._clock(), False
        while True:
            stop.check()
            if give_up():
                now = self._clock()
                return now, now - begin if slept else 0.0
            with self._lock:
                now = self._clock()
                if now >= self._next:
                    self._next = now + self._gap
                    return now, now - begin if slept else 0.0
                left = self._next - now
            sleep(min(1.0, left))  # so that a stop is seen within a second
            slept = True


class HostedClient:
    """chat_fn(messages, tools, seed) against one endpoint, shared by all of a run's workers."""

    share_first = False  # `snitch run` turns it on: identical first calls then share one answer (shared)

    def __init__(self, settings: Settings, sleep=time.sleep, meter: "HostedClient | None" = None,
                 clock=time.perf_counter):
        """meter: count requests against that client's cap, so one limit covers both, and take turns
        from that client's pacer."""
        self._settings = settings
        self._sleep = sleep
        self._url = settings.api_base_url.rstrip("/") + "/chat/completions"
        # an empty ProxyHandler turns off environment and system proxies
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        self._lock = threading.Lock()
        self._local = threading.local()
        self._expected_model = None  # preflight's
        self._models, self._fingerprints = set(), set()
        self._flights: dict[tuple, Future] = {}  # by (attempt seed, request body); the answer as JSON text
        self._shared = 0
        self.requests_sent = 0
        self._cap_reached = False
        self._meter = meter or self
        self._pacer = Pacer(settings.max_rpm, clock) if meter is None and settings.max_rpm else None
        # a 429 pauses every client on this meter; after the hold one request at a time tests the water
        self._cond = threading.Condition()
        self._paused = self._testing = False
        self._pause_no = self._pauses = 0  # which pause this is; how many in a row
        self._hold_until = 0.0  # time.monotonic()

    def usage(self) -> dict:
        meter = self._meter  # requests and cap are shared; the models seen are this client's own
        with self._lock:
            return {"requests_sent": meter.requests_sent, "request_cap": meter._settings.max_requests,
                    "cap_reached": meter._cap_reached, "models_seen": sorted(self._models),
                    "system_fingerprints_seen": sorted(self._fingerprints),
                    **({"answers_shared": self._shared} if self.share_first else {})}

    def waited_ms(self) -> int:
        """This thread's total retry waiting, so that it is not counted as model time."""
        return getattr(self._local, "waited_ns", 0) // 1_000_000

    def paced_ms(self) -> int:
        """This thread's total waiting for its turn under --max-rpm; not model time either."""
        return getattr(self._local, "paced_ns", 0) // 1_000_000

    def _clean(self, value):
        """A value from the endpoint without the key, and without lone surrogates (unwritable)."""
        if isinstance(value, str):
            value = value.encode("utf-8", "replace").decode("utf-8")
            return value.replace(self._settings.api_key, KEY_REMOVED)
        if isinstance(value, list):
            return [self._clean(v) for v in value]
        if isinstance(value, dict):
            return {self._clean(k): self._clean(v) for k, v in value.items()}
        return value

    def _excerpt(self, raw: bytes) -> str:
        """": <what the provider said>" (one line, at most EXCERPT_MAX characters), or "" for nothing.
        Untrusted: the whitespace is folded first so removing it cannot join pieces into the key."""
        text = raw.decode("utf-8", "replace")
        text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
        text = BEARER.sub("Bearer [AUTHORIZATION REMOVED]", text)
        text = self._clean(text)
        return f": {text[:EXCERPT_MAX].rstrip()}" if text else ""

    def _label(self, value) -> str:
        if value is None:
            return "none returned"
        if not isinstance(value, str):
            return "unknown"
        # before the cleaning: it would turn a lone surrogate into a printable "?"
        if not value.isprintable():
            return "unknown"
        value = self._clean(value)
        return value if value.strip() and len(value) <= 200 else "unknown"

    def _count(self) -> None:
        stop.check()  # a retry is a new request too
        meter = self._meter
        cap = meter._settings.max_requests
        with meter._lock:
            if meter.requests_sent >= cap:
                meter._cap_reached = True
                raise RequestCapError(f"request cap of {cap} reached")
            meter.requests_sent += 1

    @property
    def cap_reached(self) -> bool:
        return self._meter._cap_reached

    def _waited(self, pause, seconds: float) -> None:
        start = time.perf_counter_ns()
        pause(seconds)
        self._local.waited_ns = getattr(self._local, "waited_ns", 0) + time.perf_counter_ns() - start

    def _pause_in_slices(self, seconds: float, give_up) -> None:
        while seconds > 0 and not give_up():  # so that a stop is seen within a second
            stop.check()
            self._sleep(min(1.0, seconds))
            seconds -= 1.0

    def _used_up(self) -> bool:
        return self._meter.requests_sent >= self._meter._settings.max_requests

    def _wait_pause(self) -> tuple[int, bool, float]:
        """Sit out a 429 pause: (the pause's number, this request is its test, the hold waited out).
        A used-up cap is not waited for: _count refuses it at once."""
        meter, served = self._meter, 0.0
        while True:
            stop.check()
            with meter._cond:
                hold = meter._hold_until
                if not meter._paused or self._used_up():
                    return meter._pause_no, False, hold
                if hold <= served:  # the hold is over: one request goes first, the rest wait for it
                    if not meter._testing:
                        meter._testing = True
                        return meter._pause_no, True, hold
                    self._waited(meter._cond.wait, 1.0)
                    continue
            self._waited(lambda s: self._pause_in_slices(s, self._used_up), hold - time.monotonic())
            served = hold

    def _free_test(self, number: int) -> None:
        """Hand the test to the next waiter, unless a newer pause has replaced this one."""
        meter = self._meter
        with meter._cond:
            if meter._pause_no == number:
                meter._testing = False
                meter._cond.notify_all()

    def _end_pause(self, number: int, hold: float) -> None:
        meter = self._meter
        with meter._cond:
            # a late 429 may have extended the hold while the test was out: that is still to be sat out
            if meter._pause_no == number and meter._hold_until == hold:
                meter._paused = meter._testing = False
                meter._pauses = 0
                meter._cond.notify_all()

    def _rate_limited(self, number: int, retry_after: float | None) -> None:
        """A 429 of a request sent when pause `number` was current."""
        meter = self._meter
        asked = 0.0 if retry_after is None else min(retry_after, MAX_RETRY_AFTER_S)
        with meter._cond:
            # requests in flight when the pause began do not make it grow: they are the same pause
            if number == meter._pause_no or not meter._paused:
                grown = min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** meter._pauses)
                meter._pause_no += 1
                meter._pauses += 1
                meter._paused, meter._testing = True, False
                meter._hold_until = max(meter._hold_until, time.monotonic() + max(asked, grown))
            elif asked:
                meter._hold_until = max(meter._hold_until, time.monotonic() + asked)
            meter._cond.notify_all()

    def _wait_turn(self) -> tuple[int, bool, float]:
        """A 429's pause, then the pacer: _wait_pause's answer, still true at sending."""
        meter = self._meter
        while True:
            number, test, hold = self._wait_pause()
            if meter._pacer is None or self._used_up():
                return number, test, hold
            try:
                waited = meter._pacer.wait(self._sleep, self._used_up)[1]
            except BaseException:
                if test:
                    self._free_test(number)
                raise
            self._local.paced_ns = getattr(self._local, "paced_ns", 0) + round(waited * 1e9)
            # compared by value, not with the clock: a coarse one can read just before a hold's end
            if not meter._paused or meter._hold_until == hold:
                return number, test, hold
            if test:  # a late 429 extended the hold: sit it out and take a new turn
                self._free_test(number)

    def _post(self, data: bytes) -> bytes:
        tries = 0
        while True:
            number, test, hold = self._wait_turn()
            try:  # the test is handed on however this request ends
                self._count()
                tries += 1
                request = urllib.request.Request(self._url, data=data, method="POST", headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._settings.api_key}"})
                try:
                    with self._opener.open(request, timeout=self._settings.timeout_s) as response:
                        status, body = response.status, response.read(MAX_BODY + 1)
                    if test:
                        self._end_pause(number, hold)
                    if status != 200:
                        raise HostedRequestError(f"HTTP {status}", status)
                    if len(body) > MAX_BODY:
                        raise HostedRequestError("the answer is over 10 MiB")
                    return body
                except HostedRequestError:
                    raise
                except urllib.error.HTTPError as e:  # only a cleaned excerpt of its body is shown
                    code, header = e.code, e.headers.get("Retry-After")
                    try:
                        said = self._excerpt(e.read(EXCERPT_READ))
                    except (OSError, http.client.HTTPException, ValueError):  # a bad body: retried as before
                        said = ""
                    e.close()
                except OSError as e:  # timeouts and connection failures: the engine retries the attempt
                    kind = TimeoutError if isinstance(e, TimeoutError) else urllib.error.URLError
                    why = type(getattr(e, "reason", e)).__name__
                    raise kind(f"connection failed ({why})") from None
                except (http.client.HTTPException, ValueError) as e:  # may quote the server's bytes
                    raise HostedRequestError(f"bad HTTP exchange ({type(e).__name__})") from None
                wait = parse_retry_after(header, now=time.time())
                if code == 429:  # before any give-up below: the others must wait either way
                    self._rate_limited(number, wait)
                elif test and not 500 <= code <= 599:
                    self._end_pause(number, hold)
            finally:
                if test:
                    self._free_test(number)
            if 300 <= code < 400:
                raise HostedRequestError(f"the endpoint answered with a redirect (HTTP {code}); "
                                         "redirects are not followed", code)
            if code != 429 and not 500 <= code <= 599:
                raise HostedRequestError(f"HTTP {code}{said}", code)
            if wait is not None and wait > MAX_RETRY_AFTER_S:
                raise HostedRequestError(f"server asked to wait longer than {MAX_RETRY_AFTER_S} s", code)
            if tries > self._settings.max_retries:
                raise HostedRequestError(f"HTTP {code} after {tries} tries{said}", code)
            if code == 429:
                continue  # the pause at the top of the loop is this request's wait
            if wait is None:
                wait = min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** (tries - 1))
            self._waited(self._sleep, wait)

    def _body(self, messages, tools, seed) -> bytes:
        s = self._settings
        return json.dumps({"model": s.model, "messages": _history(messages),
                           **({"tools": tools} if tools else {}),  # OpenAI refuses []
                           **({"max_tokens": s.max_tokens} if s.max_tokens else {}),
                           "temperature": s.temperature, "seed": seed, "stream": False}).encode()

    def _exchange(self, data: bytes) -> tuple[dict, str, str]:
        """One request: (the answer's JSON object, its model, its system fingerprint)."""
        body = self._post(data)
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            doc = None
        if not isinstance(doc, dict):
            raise HostedRequestError("the answer is not a JSON object")
        model, fingerprint = self._label(doc.get("model")), self._label(doc.get("system_fingerprint"))
        with self._lock:
            self._models.add(model)
            self._fingerprints.add(fingerprint)
        return doc, model, fingerprint

    def _read(self, doc: dict) -> dict:
        choices = doc.get("choices")
        if not isinstance(choices, list) or not choices:
            raise HostedRequestError("the answer has no choices")
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message")
        if not isinstance(message, dict):
            raise HostedRequestError("the answer's message is not an object")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            raise HostedRequestError("the answer's content is not text")
        usage, finish = doc.get("usage"), choice.get("finish_reason")
        tokens = usage.get("completion_tokens") if isinstance(usage, dict) else None
        facts = {"done_reason": finish if isinstance(finish, str) else None,
                 "eval_count": tokens if type(tokens) is int else None}
        try:
            calls, failure = _read_calls(message.get("tool_calls"))
            if failure:
                raw = "\n".join([content or "", *_raw_arguments(message["tool_calls"])])
                return self._clean({"unreadable": failure, "more_blocks": False,
                                    "snitch_raw_output": raw, **facts})
            return self._clean({"reply": content or "", "tool_calls": calls, "repaired": 0, **facts})
        except RecursionError:
            raise HostedRequestError("the answer is nested too deeply") from None

    def probe(self, messages, tools, seed) -> tuple[str, str]:
        """Preflight's one request: the model and fingerprint it reports, if the answer can be read."""
        doc, model, fingerprint = self._exchange(self._body(messages, tools, seed))
        if "unreadable" in self._read(doc):
            raise HostedRequestError("the answer has an unreadable tool call")
        self._expected_model = model
        return model, fingerprint

    def __call__(self, messages, tools, seed) -> dict:
        return self._answer(self._body(messages, tools, seed))

    def _answer(self, data: bytes) -> dict:
        doc, model, _ = self._exchange(data)
        if self._expected_model is not None and model != self._expected_model:
            raise HostedRequestError("the endpoint reported a different model than at preflight")
        return self._read(doc)

    def shared(self, messages, tools, seed, *, attempt_seed=None) -> tuple[dict, str, bool]:
        """A first call: (answer, the request's id, whether another request's answer was reused). Only a
        byte-identical body of the same attempt seed shares: an agent may ignore the seed it is given,
        and repeats must stay apart. A request that raises stores nothing. Whatever the model answered is
        shared, unreadable answers included: sending only the bad ones again would bias the errors
        down."""
        data = self._body(messages, tools, seed)
        key = (attempt_seed, data)
        while True:
            with self._lock:
                flight = self._flights.get(key)
                mine = flight is None
                if mine:
                    flight = self._flights[key] = Future()
            if mine:
                try:
                    text = json.dumps(self._answer(data))
                except BaseException:
                    with self._lock:
                        del self._flights[key]
                    flight.set_result(None)  # the next waiter sends its own
                    raise
                flight.set_result(text)
            else:
                start = time.perf_counter_ns()
                try:
                    while not flight.done():
                        stop.check()
                        wait([flight], timeout=1.0)
                finally:  # waiting for a turn, not model time
                    self._local.paced_ns = (getattr(self._local, "paced_ns", 0)
                                            + time.perf_counter_ns() - start)
                text = flight.result()
                if text is None:
                    continue
                with self._lock:
                    self._shared += 1
            name = hashlib.sha256(f"{attempt_seed}:".encode() + data).hexdigest()[:16]
            return json.loads(text), name, not mine

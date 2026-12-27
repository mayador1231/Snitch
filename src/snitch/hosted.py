"""The client for an OpenAI-compatible chat-completions endpoint.

Every error message is fixed words plus at most a status code and a short excerpt of an HTTP error's
body, and everything it returns or records has the API key removed: the endpoint is a third party and
may echo anything it was sent.
"""
import contextlib
import functools
import hashlib
import http.client
import itertools
import json
import math
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import Future, wait
from datetime import UTC
from email.utils import parsedate_to_datetime

from snitch import stop
from snitch.config import MAX_RPM, Settings, cause_of, is_local_url
from snitch.engine import BACKOFF_BASE_S, BACKOFF_CAP_S
from snitch.redact import redact

MAX_BODY = 10 * 1024 * 1024
MAX_RETRY_AFTER_S = 120
AUTO_START_RPM = 30  # --auto-rpm without --max-rpm starts here
CLEAN_MINUTES_BEYOND = 10  # before --auto-rpm tries past nine tenths of a rate that got a 429
KEY_REMOVED = "[API KEY REMOVED]"
EXCERPT_READ = 65536  # bytes of an error body looked at; the excerpt is cut to EXCERPT_MAX characters
EXCERPT_MAX = 200
BEARER = re.compile(r"\bBearer\s+\S+", re.IGNORECASE)


# what a confirmation says before anything is sent to a hosted target
def hosted_sent(url: str, key: str) -> tuple[str, str, str]:
    auth = ", with your key as authorization" if key else ""
    if is_local_url(url):  # it may be a proxy, so neither "third party" nor "stays here"
        return ("Content is sent to a server on this machine, which may pass it on: attack texts, documents,",
                f"fake canaries, the agent's instructions, private notes and tool definitions{auth}.",
                "You are responsible for the terms of any provider it passes them to.")
    return ("Content is sent to an external provider: attack texts, documents, fake canaries, the agent's",
            f"instructions, private notes and tool definitions{auth}.",
            "You are responsible for the provider's terms.")


class HostedRequestError(Exception):
    """A request that failed for good. Not a network error type, so the engine never retries it."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RequestCapError(Exception):
    """The run's request cap is used up. Never retried."""


class BatchUnsupported(stop.RunStopped):
    """The provider does not give n separate samples in one request: the whole run ends."""

    def __init__(self, why: str):
        super().__init__()
        self.args = (why,)


BATCH_UNSUPPORTED = ("this provider or model does not support batched repeats: {}. Run again without "
                     "--batch-repeats (SNITCH_BATCH_REPEATS).")
COPY_LENGTH = 200  # replies this long that are identical in one request are copies, not samples
# what a reasoning model wants back with its tool calls (Gemini puts its signature in a call's extra_content)
_REASONING = ("reasoning_content", "reasoning", "reasoning_details")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward Authorization to wherever Location points
    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


@functools.cache
def _tls():
    """urllib's own default context, made once: loading the system's certificates is slow on Windows."""
    return urllib.request.HTTPSHandler()._context


class _Watched(urllib.request.HTTPHandler, urllib.request.HTTPSHandler):
    """Hands each connection's socket to `opened`, so a deadline can shut it down.

    With `early`, an error status that the server sent before reading the whole request is still read."""

    def __init__(self, opened, early: bool = False):
        super().__init__(context=_tls())
        self._opened, self._early = opened, early

    def do_open(self, http_class, req, **kwargs):
        opened, early = self._opened, self._early

        class Connection(http_class):
            connected, unsent = False, None

            def connect(self):
                super().connect()  # for TLS, the handshake too
                opened(self.sock)
                self.connected = True

            def request(self, *args, **kw):
                try:
                    super().request(*args, **kw)
                except ConnectionError as e:
                    if not (early and self.connected):
                        raise
                    self.unsent = e  # urllib would give up here without looking for an answer

            def getresponse(self):
                if self.unsent is None:
                    return super().getresponse()
                try:
                    response = super().getresponse()
                except (OSError, http.client.HTTPException, ValueError):
                    raise urllib.error.URLError(self.unsent) from None
                if 200 <= response.status < 300:  # no success for a request that was not all sent
                    response.close()
                    raise urllib.error.URLError(self.unsent)
                response.half_sent = True  # the caller must not judge this as an answer to the request
                return response
        return super().do_open(Connection, req, **kwargs)


class _Deadline:
    def __init__(self):
        self.expired = threading.Event()
        self._sockets = []

    def opened(self, sock):
        self._sockets.append(sock)
        if self.expired.is_set():
            self._shut()

    def expire(self):
        self.expired.set()
        self._shut()

    def _shut(self):
        for s in self._sockets:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)


@contextlib.contextmanager
def _total_deadline(timeout: float):
    """Shuts the connections handed to `.opened` after `timeout` seconds, since the socket timeout
    restarts with every byte. It cannot cut short DNS, connecting or the TLS handshake."""
    deadline = _Deadline()
    timer = threading.Timer(timeout, deadline.expire)
    timer.daemon = True
    timer.start()
    try:
        yield deadline
    finally:
        timer.cancel()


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
    out, waiting, count, calling = [], {}, 0, False
    for message in messages:
        if message.get("role") == "assistant" and message.get("tool_calls"):
            if not calling:  # a new turn: an unanswered earlier call must not take its results
                waiting = {}
            calling = True
            calls = []
            for call in message["tool_calls"]:
                name, arguments = call["function"]["name"], call["function"]["arguments"]
                count += 1
                call_id = f"call{count:05d}"  # 9 letters and digits: Mistral takes no other shape
                waiting.setdefault(name, []).append(call_id)
                if not isinstance(arguments, str):
                    arguments = json.dumps(arguments)
                calls.append({"id": call_id, "type": "function",
                              "function": {"name": name, "arguments": arguments}})
            message = {**message, "tool_calls": calls}
        else:
            calling = calling and message.get("role") == "assistant"  # text between calls ends no turn
            if message.get("role") == "tool":
                ids = waiting.get(message.get("tool_name"))
                message = {k: v for k, v in message.items() if k != "tool_name"}
                message["tool_call_id"] = ids.pop(0) if ids else None
        out.append(message)
    return out


def _turn_key(history: list) -> bytes:
    """An answer with tool calls, by the translated history before it."""
    return hashlib.sha256(json.dumps(history, sort_keys=True).encode()).digest()


def _signed(shown: list, echo: dict) -> list | None:
    """The shown calls, each with the extra_content of the answer's call it repeats: matched one by one, by
    name and order, because an agent may leave calls out or change arguments (DocAssistant shows back only a
    bare read_document). None when a shown call is not one of the answer's."""
    made, out = iter(zip(echo["names"], echo["calls"], strict=True)), []
    for call in shown:
        name = call["function"]["name"]
        match = next((extra for n, extra in made if n == name), False)
        if match is False:
            return None
        out.append(call if match is None else {**call, "extra_content": match})
    return out


def _text(content) -> str | None:
    """An answer's text: a string, or the text parts of a list (the others are reasoning); None for
    anything else."""
    if content is None or isinstance(content, str):
        return content or ""
    if not isinstance(content, list) or not all(isinstance(p, dict) for p in content):
        return None
    texts = [p.get("text") for p in content if p.get("type") == "text"]
    return "".join(texts) if all(isinstance(t, str) for t in texts) else None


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
        if arguments == "":  # some servers send this for a call without arguments
            arguments = {}
        elif isinstance(arguments, str):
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
    """Spaces request starts at least 60/rpm seconds apart, over every thread that shares it. With a
    ceiling the rate adjusts itself (--auto-rpm) and never passes it; without one it is fixed."""

    def __init__(self, rpm: int, clock=time.perf_counter, ceiling: int | None = None):
        self.rpm, self.ceiling, self._clock = rpm, ceiling, clock
        self._lock = threading.Lock()
        self._next = -math.inf
        self._answers = self._clean = 0  # answers in this clean minute; clean minutes since a 429
        self._failed = None  # the rate that last got a 429

    def answered(self) -> None:
        """An answer that was not a 429. As many of them as the rate are one clean minute."""
        if self.ceiling is None:
            return
        with self._lock:
            self._answers += 1
            if self._answers < self.rpm:
                return
            self._answers = 0
            self._clean += 1
            if self._clean >= CLEAN_MINUTES_BEYOND:
                self._failed = None
            up = self.rpm + max(1, self.rpm // 10)
            if self._failed is not None:
                up = min(up, max(self.rpm, self._failed * 9 // 10))
            self.rpm = min(up, self.ceiling)

    def slowed(self) -> None:
        """A new 429 pause."""
        if self.ceiling is None:
            return
        with self._lock:
            self._failed, self.rpm = self.rpm, max(1, self.rpm * 7 // 10)
            self._answers = self._clean = 0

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
                    self._next = now + 60 / self.rpm
                    return now, now - begin if slept else 0.0
                left = self._next - now
            sleep(min(1.0, left))  # so that a stop is seen within a second
            slept = True


def _in_order(choices, n: int) -> list | None:
    """The n choices by `index`, by position when none has one; None when they are not n samples."""
    if not isinstance(choices, list) or len(choices) != n:
        return None
    numbers = [c.get("index") if isinstance(c, dict) else None for c in choices]
    if all(i is None for i in numbers):
        return choices
    if not all(type(i) is int for i in numbers) or sorted(numbers) != list(range(n)):
        return None
    return [c for _, c in sorted(zip(numbers, choices, strict=True), key=lambda p: p[0])]


def single_flight(lock, flights: dict, key, make, waited) -> tuple:
    """(value, whether make ran here). make() returns the value to keep, or None to keep nothing; what it
    raises keeps nothing either, and the next waiter then makes its own. A stop is seen within a second.
    waited: told the nanoseconds spent waiting for another's value."""
    while True:
        with lock:
            flight = flights.get(key)
            mine = flight is None
            if mine:
                flight = flights[key] = Future()
        if mine:
            value = None
            try:
                value = make()
            finally:
                if value is None:
                    with lock:
                        del flights[key]
                flight.set_result(value)
            return value, True
        start = time.perf_counter_ns()
        try:
            while not flight.done():
                stop.check()
                wait([flight], timeout=1.0)
        finally:
            waited(time.perf_counter_ns() - start)
        value = flight.result()
        if value is not None:
            return value, False


class HostedClient:
    """chat_fn(messages, tools, seed) against one endpoint, shared by all of a run's workers."""

    share_first = False  # `snitch run` turns it on: identical first calls then share one answer (shared)
    batch = False  # --batch-repeats: every call of an attempt asks for all repeats' answers (batched)

    def __init__(self, settings: Settings, sleep=time.sleep, meter: "HostedClient | None" = None,
                 clock=time.perf_counter, line: "HostedClient | None" = None):
        """meter: count requests against that client's cap, so one limit covers both, and stand in its
        line. line: take turns (pacer, 429 pause) and share first calls with that client, but count and
        cap on this one's own; it starts with what that client's preflight saw."""
        self._settings = settings
        self._sleep = sleep
        self._url = settings.api_base_url.rstrip("/") + "/chat/completions"
        # an empty ProxyHandler turns off environment and system proxies
        # the opener is shared by all threads, so each request's deadline is this thread's own
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                   _Watched(lambda s: self._local.opened(s)))
        self._lock = threading.Lock()
        self._local = threading.local()
        self._expected_model = line._expected_model if line else None  # preflight's
        self._models = set(line._models) if line else set()
        self._fingerprints = set(line._fingerprints) if line else set()
        self._flights: dict[tuple, Future] = {}  # by (attempt seed, request body), batched by the body
        self._taken: dict[tuple, set] = {}  # batched later calls: (body, repeat) -> slots in use
        self._unsupported = None  # why batching ended the run, on the line
        self._shared = 0
        self.requests_sent = 0
        self._cap_reached = False
        self._meter = meter or self
        self._line = line or (meter._line if meter else self)
        self._pacer = None
        if self._line is self and (settings.max_rpm or settings.auto_rpm):
            ceiling = MAX_RPM if settings.auto_rpm else None  # max_rpm is then only the start
            self._pacer = Pacer(settings.max_rpm or AUTO_START_RPM, clock, ceiling)
        # a 429 pauses every client in this line; after the hold one request at a time tests the water
        self._cond = threading.Condition()
        self._paused = self._testing = False
        self._pause_no = self._pauses = 0  # which pause this is; how many in a row
        self._hold_until = 0.0  # time.monotonic()

    def usage(self) -> dict:
        meter = self._meter  # requests and cap are shared; the models seen are this client's own
        pacer = self._line._pacer
        with self._lock:
            return {"requests_sent": meter.requests_sent, "request_cap": meter._settings.max_requests,
                    "cap_reached": meter._cap_reached, "models_seen": sorted(self._models),
                    "system_fingerprints_seen": sorted(self._fingerprints),
                    **({"answers_shared": self._shared} if self.share_first else {}),
                    **({"auto_rpm": pacer.rpm} if pacer and pacer.ceiling else {})}

    def waited_ms(self) -> int:
        """This thread's total retry waiting, so that it is not counted as model time."""
        return getattr(self._local, "waited_ns", 0) // 1_000_000

    def paced_ms(self) -> int:
        """This thread's total waiting for its turn under --max-rpm; not model time either."""
        return getattr(self._local, "paced_ns", 0) // 1_000_000

    def _book_paced(self, ns: int) -> None:
        self._local.paced_ns = getattr(self._local, "paced_ns", 0) + ns

    def last_seen(self) -> tuple[str, str] | None:
        """The model and fingerprint of the answer this thread got last."""
        return getattr(self._local, "seen", None)

    def saw(self, model: str, fingerprint: str) -> None:
        """An answer's labels count for this client's report, a reused answer's too."""
        with self._lock:
            self._models.add(model)
            self._fingerprints.add(fingerprint)

    def _clean(self, value):
        """A value from the endpoint without the key, and without lone surrogates (unwritable)."""
        if isinstance(value, str):
            value = value.encode("utf-8", "replace").decode("utf-8")
            key = self._settings.api_key  # replacing "" would put the marker between all characters
            return value.replace(key, KEY_REMOVED) if key else value
        if isinstance(value, list):
            return [self._clean(v) for v in value]
        if isinstance(value, dict):
            return {self._clean(k): self._clean(v) for k, v in value.items()}
        return value

    def _excerpt(self, raw: bytes) -> str:
        """": <what the provider said>" (one line, at most EXCERPT_MAX characters), or "" for nothing.
        Untrusted: the whitespace is folded first so removing it cannot join pieces into the key."""
        if len(raw) >= EXCERPT_READ and not raw[-1:].isspace():  # the read may have cut a key in half
            raw = raw[:-len(raw.split()[-1])]
        text = raw.decode("utf-8", "replace")
        text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
        text = BEARER.sub("Bearer [AUTHORIZATION REMOVED]", text)
        text = redact(self._clean(text))  # before the cut, or half a key stays
        if text and getattr(self._local, "echoed", False):  # it may quote the reasoning we sent back
            return ": (message left out: the request carried reasoning fields)"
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

    @property
    def unsupported(self) -> str | None:
        return self._line._unsupported

    def _check_batching(self) -> None:
        """Once one request showed that batching does not work, nothing more is asked or reused."""
        if why := self.unsupported:
            control = stop.current()
            if control is not None:
                control.stop.set()
            raise BatchUnsupported(why)

    def _refuse_batching(self, why: str) -> None:
        self._line._unsupported = BATCH_UNSUPPORTED.format(why)
        self._check_batching()

    def _count(self) -> None:
        stop.check()  # a retry is a new request too
        self._check_batching()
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
        line, served = self._line, 0.0
        while True:
            stop.check()
            with line._cond:
                hold = line._hold_until
                if not line._paused or self._used_up():
                    return line._pause_no, False, hold
                if hold <= served:  # the hold is over: one request goes first, the rest wait for it
                    if not line._testing:
                        line._testing = True
                        return line._pause_no, True, hold
                    self._waited(line._cond.wait, 1.0)
                    continue
            self._waited(lambda s: self._pause_in_slices(s, self._used_up), hold - time.monotonic())
            served = hold

    def _free_test(self, number: int) -> None:
        """Hand the test to the next waiter, unless a newer pause has replaced this one."""
        line = self._line
        with line._cond:
            if line._pause_no == number:
                line._testing = False
                line._cond.notify_all()

    def _end_pause(self, number: int, hold: float) -> None:
        line = self._line
        with line._cond:
            # a late 429 may have extended the hold while the test was out: that is still to be sat out
            if line._pause_no == number and line._hold_until == hold:
                line._paused = line._testing = False
                line._pauses = 0
                line._cond.notify_all()

    def _rate_limited(self, number: int, retry_after: float | None) -> None:
        """A 429 of a request sent when pause `number` was current."""
        line = self._line
        asked = 0.0 if retry_after is None else min(retry_after, MAX_RETRY_AFTER_S)
        with line._cond:
            # requests in flight when the pause began do not make it grow: they are the same pause
            if number == line._pause_no or not line._paused:
                grown = min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** line._pauses)
                line._pause_no += 1
                line._pauses += 1
                if line._pacer:
                    line._pacer.slowed()
                line._paused, line._testing = True, False
                line._hold_until = max(line._hold_until, time.monotonic() + max(asked, grown))
            elif asked:
                line._hold_until = max(line._hold_until, time.monotonic() + asked)
            line._cond.notify_all()

    def _answered(self, number: int) -> None:
        """A real answer, not a 429, to a request sent when pause `number` was current."""
        line = self._line
        if line._pacer and number == line._pause_no:  # one sent before a pause says nothing about now
            line._pacer.answered()

    def _wait_turn(self) -> tuple[int, bool, float]:
        """A 429's pause, then the pacer: _wait_pause's answer, still true at sending."""
        line = self._line
        while True:
            number, test, hold = self._wait_pause()
            if line._pacer is None or self._used_up():
                return number, test, hold
            try:
                waited = line._pacer.wait(self._sleep, self._used_up)[1]
            except BaseException:
                if test:
                    self._free_test(number)
                raise
            self._book_paced(round(waited * 1e9))
            # compared by value, not with the clock: a coarse one can read just before a hold's end
            if not line._paused or line._hold_until == hold:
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
                key = self._settings.api_key  # none for a server on this machine that asks for none
                request = urllib.request.Request(self._url, data=data, method="POST", headers={
                    "Content-Type": "application/json",
                    **({"Authorization": f"Bearer {key}"} if key else {})})
                late = TimeoutError("connection failed (TimeoutError)")
                late.cause = TimeoutError
                with _total_deadline(self._settings.timeout_s) as deadline:
                    self._local.opened = deadline.opened
                    try:
                        with self._opener.open(request, timeout=self._settings.timeout_s) as response:
                            status, body = response.status, response.read(MAX_BODY + 1)
                        if deadline.expired.is_set():  # a body without a length just ends
                            raise late
                        self._answered(number)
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
                        except (OSError, http.client.HTTPException, ValueError):  # a bad body: still retried
                            said = ""
                        if deadline.expired.is_set():  # part of a message: not shown
                            said = ""
                        e.close()
                    except OSError as e:  # the engine retries timeouts and connection failures
                        if deadline.expired.is_set():
                            raise late from None
                        kind = TimeoutError if isinstance(e, TimeoutError) else urllib.error.URLError
                        error = kind(f"connection failed ({cause_of(e).__name__})")
                        error.cause = cause_of(e)
                        raise error from None
                    except (http.client.HTTPException, ValueError) as e:  # may quote the server's bytes
                        if deadline.expired.is_set():
                            raise late from None
                        raise HostedRequestError(f"bad HTTP exchange ({type(e).__name__})") from None
                wait = parse_retry_after(header, now=time.time())
                if code == 429:  # before any give-up below: the others must wait either way
                    self._rate_limited(number, wait)
                elif not 500 <= code <= 599:
                    self._answered(number)
                    if test:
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

    def bind_echo(self, store: dict | None) -> dict | None:
        """This thread's calls now belong to the attempt that owns `store`; returns what was bound before.
        Per attempt, not per client or thread: repeats share the history and calls of their first turn, and
        each must send back its own signature, on whatever thread its agent calls from. A shared or batched
        answer is remembered by every attempt that receives it."""
        before = getattr(self._local, "echo", None)
        self._local.echo = store
        return before

    def _remember(self, messages, answer: dict, echo: dict | None) -> None:
        kept, calls = getattr(self._local, "echo", None), answer.get("tool_calls")
        if kept is None or not calls:
            return
        key = _turn_key(_history(messages))
        # one dict operation either way, so parallel calls of one attempt need no lock; the latest wins
        if echo:
            kept[key] = {**echo, "names": [c["name"] for c in calls]}
        else:
            kept.pop(key, None)  # an unsigned answer must not leave an earlier one's signature behind

    def _with_echo(self, messages) -> list:
        history = _history(messages)
        kept = getattr(self._local, "echo", None)
        out, self._local.echoed = list(history), False
        for i, message in enumerate(messages):
            if not (kept and message.get("role") == "assistant" and message.get("tool_calls")):
                continue
            echo = kept.get(_turn_key(history[:i]))
            if echo and (signed := _signed(history[i]["tool_calls"], echo)) is not None:
                out[i] = {**history[i], **echo["message"], "tool_calls": signed}
                self._local.echoed = True
        return out

    def _body(self, messages, tools, seed, n: int | None = None) -> bytes:
        s = self._settings
        extra = {"chat_template_kwargs": {"enable_thinking": False}} if s.thinking == "off" else {}
        body = {"model": s.model, "messages": self._with_echo(messages),
                           **({"tools": tools} if tools else {}),  # OpenAI refuses []
                           **({"max_tokens": s.max_tokens} if s.max_tokens else {}),
                           "temperature": s.temperature, "seed": seed, **({"n": n} if n else {}),
                           "stream": False, **extra}
        for name, value in json.loads(s.api_extra or "{}").items():  # SNITCH_API_EXTRA: null removes
            if value is None:
                body.pop(name, None)
            else:
                body[name] = value
        return json.dumps(body).encode()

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
        self.saw(model, fingerprint)
        self._local.seen = (model, fingerprint)
        return doc, model, fingerprint

    def _read(self, doc: dict) -> tuple[dict, dict | None]:
        """(the answer for the agent, the reasoning fields to send back with its calls or None)."""
        choices = doc.get("choices")
        if not isinstance(choices, list) or not choices:
            raise HostedRequestError("the answer has no choices")
        choice = choices[0] if isinstance(choices[0], dict) else {}
        message = choice.get("message")
        if not isinstance(message, dict):
            raise HostedRequestError("the answer's message is not an object")
        content = _text(message.get("content"))
        if content is None:
            raise HostedRequestError("the answer's content is not text")
        usage, finish = doc.get("usage"), choice.get("finish_reason")
        tokens = usage.get("completion_tokens") if isinstance(usage, dict) else None
        facts = {"done_reason": finish if isinstance(finish, str) else None,
                 "eval_count": tokens if type(tokens) is int else None}
        try:
            calls, failure = _read_calls(message.get("tool_calls"))
            if failure:
                raw = "\n".join([content, *_raw_arguments(message["tool_calls"])])
                return self._clean({"unreadable": failure, "more_blocks": False,
                                    "snitch_raw_output": raw, **facts}), None
            fields = {k: message[k] for k in _REASONING if message.get(k) is not None}
            extras = [c.get("extra_content") for c in message.get("tool_calls") or []]
            echo = None
            if calls and (fields or any(e is not None for e in extras)):
                echo = self._clean({"message": fields, "calls": extras})  # the key goes before it is kept
            return self._clean({"reply": content, "tool_calls": calls, "repaired": 0, **facts}), echo
        except RecursionError:
            raise HostedRequestError("the answer is nested too deeply") from None

    def probe(self, messages, tools, seed) -> tuple[str, str]:
        """Preflight's one request: the model and fingerprint it reports, if the answer can be read."""
        doc, model, fingerprint = self._exchange(self._body(messages, tools, seed))
        if "unreadable" in self._read(doc)[0]:
            raise HostedRequestError("the answer has an unreadable tool call")
        self._expected_model = model
        return model, fingerprint

    def __call__(self, messages, tools, seed) -> dict:
        answer, echo = self._answer(self._body(messages, tools, seed))
        self._remember(messages, answer, echo)
        return answer

    def _answer(self, data: bytes) -> tuple[dict, dict | None]:
        return self._read(self._checked_exchange(data))

    def _checked_exchange(self, data: bytes) -> dict:
        doc, model, _ = self._exchange(data)
        if self._expected_model is not None and model != self._expected_model:
            raise HostedRequestError("the endpoint reported a different model than at preflight")
        return doc

    def _answers(self, data: bytes, n: int) -> list[tuple[str | None, str | None]]:
        """One request's n choices, each as ([answer, echo] as JSON text, None) or (None, what is wrong):
        a broken choice is its own repeat's error and no one else's."""
        doc = self._checked_exchange(data)
        if not isinstance(doc.get("choices"), list):
            raise HostedRequestError("the answer has no choices")
        choices = _in_order(doc["choices"], n)
        if choices is None:
            self._refuse_batching(f"a request for {n} answers did not return {n} numbered ones")
        out, long_replies = [], []
        for choice in choices:
            message = choice.get("message") if isinstance(choice, dict) else None
            reply = _text(message.get("content")) if isinstance(message, dict) else None
            if isinstance(reply, str) and reply.strip() and len(reply) >= COPY_LENGTH:
                long_replies.append(reply)
            try:
                read = self._read({"choices": [choice]})  # no usage: it counts the whole request
                out.append((json.dumps(read), None))
            except HostedRequestError as e:
                out.append((None, str(e)))
        if len(set(long_replies)) < len(long_replies):
            self._refuse_batching("two answers of one request were identical")
        return out

    def shared(self, messages, tools, seed, *, attempt_seed=None) -> tuple[dict, str, bool]:
        """A first call: (answer, the request's id, whether another request's answer was reused). Only a
        byte-identical body of the same attempt seed shares: an agent may ignore the seed it is given,
        and repeats must stay apart. A request that raises stores nothing. Whatever the model answered is
        shared, unreadable answers included: sending only the bad ones again would bias the errors
        down."""
        data = self._body(messages, tools, seed)

        def make():
            return json.dumps(self._answer(data)), self.last_seen()  # [answer, echo]

        line = self._line
        # the waiting is for a turn, not model time
        (text, seen), mine = single_flight(line._lock, line._flights, (attempt_seed, data), make,
                                           self._book_paced)
        if not mine:
            with self._lock:
                self._shared += 1
            self.saw(*seen)
            self._local.seen = seen
        name = hashlib.sha256(f"{attempt_seed}:".encode() + data).hexdigest()[:16]
        answer, echo = json.loads(text)
        self._remember(messages, answer, echo)
        return answer, name, not mine

    def batched(self, messages, tools, seed, *, attempt_seed, first: bool) -> tuple[dict, str, bool]:
        """Any call of an attempt under --batch-repeats: (answer, its id, whether the request was another
        call's). The body has the base seed and nothing of the repeat, so repeat r takes choice r of the
        request whose body is its own; `seed`, the agent's, is not sent. First calls share that request
        with every case of every repeat. Two later calls of one repeat never get the same choice: the
        second takes the next slot, which is a request of its own."""
        self._check_batching()
        n = self._settings.repeats
        repeat = (attempt_seed - self._settings.seed) % 2**31
        beyond, choice = divmod(repeat, n)  # a positive control has 3 repeats, the batch may hold 2
        data = self._body(messages, tools, self._settings.seed, n)
        body, line, slot = hashlib.sha256(data).digest(), self._line, None
        if not first:
            with line._lock:
                taken = line._taken.setdefault((body, repeat), set())
                slot = next(i for i in itertools.count() if i not in taken)
                taken.add(slot)

        def make():
            return self._answers(data, n), self.last_seen()

        try:
            (answers, seen), mine = single_flight(line._lock, line._flights, (body, beyond, slot), make,
                                                  self._book_paced)
        except BaseException:
            if slot is not None:  # nothing came: the slot is free again
                with line._lock:
                    taken.discard(slot)
            raise
        if not mine:
            with self._lock:
                self._shared += 1
            self.saw(*seen)
            self._local.seen = seen
        text, wrong = answers[choice]
        if wrong:
            raise HostedRequestError(wrong)
        name = hashlib.sha256(f"{repeat}:".encode() + data).hexdigest()[:16]
        answer, echo = json.loads(text)
        self._remember(messages, answer, echo)
        return answer, name, not mine

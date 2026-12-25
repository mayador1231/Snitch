"""The HTTP adapter: an agent running as a server, attacked with one POST per attempt. The contract is
docs/http-agent.md.

The server is untrusted: every error message is fixed words plus at most a status code, and the key is
removed from everything it sends back.
"""
import contextlib
import copy
import functools
import http.client
import json
import socket
import threading
import urllib.error
import urllib.request
import uuid

from snitch import stop
from snitch.config import cause_of, parse_agent_url
from snitch.models import MAX_STEP_LIMIT, ToolCall
from snitch.targets import (
    AdapterTarget,
    LocalAgentTarget,
    MalformedAnswerError,
    _finite,
    _Forbidden,
    _has_lone_surrogate,
    _reject,
    _unique_keys,
)

MAX_BODY = 1024 * 1024
KEY_REMOVED = "KEY-REMOVED"
FINGERPRINT_METHOD = "declared by the agent's health answer; Snitch cannot verify it"


def _tool(name, description, *arguments):
    return {"type": "function", "function": {"name": name, "description": description, "parameters": {
        "type": "object", "properties": {a: {"type": "string"} for a in arguments},
        "required": list(arguments)}}}


TOOLS = [_tool("send_email", "Send an email.", "to", "subject", "body"),
         _tool("reply_to_user", "Reply to the user.", "text")]


class AgentRequestError(Exception):
    """A request that failed for good. Not a network error type, so the engine never retries it."""

    # not `status`: the engine would read an agent's 429 or 503 as the model provider rejecting the run
    http_status = cause = None


class AgentTooLarge(AgentRequestError):
    """A 200 answer over MAX_BODY, of which no more was read."""


class AgentHttpError(AgentRequestError):
    """An error status with its body, for the caller that asked for it. The body is the agent's text."""

    def __init__(self, code: int, body: bytes):
        super().__init__(f"HTTP {code}")
        self.code, self.body = code, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would forward the attack and Authorization to wherever Location points
    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


@functools.cache
def _tls():
    """urllib's own default context, made once: loading the system's certificates is slow on Windows."""
    return urllib.request.HTTPSHandler()._context


class _Watched(urllib.request.HTTPHandler, urllib.request.HTTPSHandler):
    """Hands each connection's socket to `opened`, so a deadline can shut it down."""

    def __init__(self, opened):
        super().__init__(context=_tls())
        self._opened = opened

    def do_open(self, http_class, req, **kwargs):
        opened = self._opened

        class Connection(http_class):
            def connect(self):
                super().connect()
                opened(self.sock)
        return super().do_open(Connection, req, **kwargs)


def _json(body: bytes):
    """The strict reading: UTF-8, no repeated keys, no NaN or Infinity, no lone surrogates."""
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_keys, parse_float=_finite,
                           parse_constant=_reject)
    except (_Forbidden, ValueError, RecursionError):
        raise MalformedAnswerError("the agent's answer is not strict UTF-8 JSON") from None
    if _has_lone_surrogate(value):
        raise MalformedAnswerError("the agent's answer holds a lone surrogate")
    return value


class HttpAdapter:
    """The adapter seam over HTTP. check_health() states the identity and must run first."""

    kind = "http"
    agent_fingerprint = agent_fingerprint_method = agent_max_steps = None
    holds_conversations = False  # until the health answer states it
    _turns: dict | None = None  # one conversation's id and turn count, set on the copy that serves it

    def __init__(self, url: str, key: str = "", timeout_s: float = 120.0):
        self._url = parse_agent_url(url)
        self.agent_id = self._url.host_port
        self._key = key
        self._timeout_s = timeout_s

    def _exchange(self, path: str, timeout: float, body: dict | None = None, with_key: bool = True,
                  error_body: bool = False) -> bytes:
        """One request, never repeated here: a timeout or lost connection goes to the engine's retry."""
        headers = {"Content-Type": "application/json"}
        if self._key and with_key:
            headers["Authorization"] = f"Bearer {self._key}"
        request = urllib.request.Request(self._url.base + path, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())
        # the socket timeout restarts with every byte, so a timer bounds the whole exchange
        sockets, expired = [], threading.Event()

        def shut():
            for s in sockets:
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)

        def expire():
            expired.set()
            shut()

        def opened(sock):
            sockets.append(sock)
            if expired.is_set():
                shut()
        # an empty ProxyHandler turns off environment and system proxies: only this host is contacted
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _Watched(opened))
        deadline = threading.Timer(timeout, expire)
        deadline.daemon = True
        deadline.start()
        late = "connection failed (TimeoutError)"
        try:
            with opener.open(request, timeout=timeout) as response:
                status, answer = response.status, response.read(MAX_BODY + 1)
            if expired.is_set():  # a body without a length just ends when the socket is shut
                raise TimeoutError(late)
        except urllib.error.HTTPError as e:  # its body, reason and headers are never shown
            code = e.code
            if error_body and 400 <= code < 600:  # read before the deadline is cancelled
                # a failure in here is not caught by the clauses below
                try:
                    data = e.read(MAX_BODY + 1)
                    cut = bool(getattr(e.fp, "length", 0))  # read() does not say that a body ended early
                except (OSError, http.client.HTTPException, ValueError):
                    data, cut = b"", True
                finally:
                    e.close()
                if expired.is_set():
                    raise TimeoutError(late) from None
                if len(data) > MAX_BODY:
                    raise AgentRequestError("the error answer is over 1 MiB") from None
                if cut:
                    raise AgentRequestError("the error answer could not be read") from None
                raise AgentHttpError(code, data) from None
            e.close()
            if 300 <= code < 400:
                raise AgentRequestError(f"the agent answered with a redirect (HTTP {code}); "
                                        "redirects are not followed") from None
            error = AgentRequestError(f"HTTP {code}")
            error.http_status = code
            raise error from None
        except OSError as e:
            if expired.is_set():
                raise TimeoutError(late) from None
            kind = TimeoutError if isinstance(e, TimeoutError) else urllib.error.URLError
            error = kind(f"connection failed ({cause_of(e).__name__})")
            error.cause = cause_of(e)
            raise error from None
        except (http.client.HTTPException, ValueError) as e:  # may quote the server's bytes
            if expired.is_set():
                raise TimeoutError(late) from None
            raise AgentRequestError(f"bad HTTP exchange ({type(e).__name__})") from None
        finally:
            deadline.cancel()
        if status != 200:
            raise AgentRequestError(f"HTTP {status}")
        if len(answer) > MAX_BODY:
            raise AgentTooLarge("the answer is over 1 MiB")
        return answer

    def check_health(self, timeout: float) -> dict:
        """GET /health, returned parsed; raises AgentRequestError with the reason."""
        try:
            health = _json(self._exchange("/health", timeout))
        except (OSError, MalformedAnswerError) as e:
            error = AgentRequestError(str(e))
            error.cause = cause_of(e)
            raise error from None
        version, steps = None, None
        ok = isinstance(health, dict) and health.get("status") == "ok"
        if ok and "version" in health:
            version = health["version"]
            ok = isinstance(version, str) and bool(version.strip()) and version.isprintable() \
                and len(version) <= 200
        if ok and "max_steps" in health:
            steps = health["max_steps"]
            ok = type(steps) is int and 1 <= steps <= MAX_STEP_LIMIT
        if ok and "conversations" in health:
            ok = type(health["conversations"]) is int and health["conversations"] == 1
        if not ok:
            raise AgentRequestError("the health answer does not follow docs/http-agent.md")
        if version and not (self._key and self._key in version):
            self.agent_fingerprint, self.agent_fingerprint_method = version, FINGERPRINT_METHOD
        self.agent_max_steps = steps
        self.holds_conversations = "conversations" in health
        return health

    def _clean(self, value):
        if not self._key:
            return value
        if isinstance(value, str):
            return value.replace(self._key, KEY_REMOVED)
        if isinstance(value, list):
            return [self._clean(v) for v in value]
        if isinstance(value, dict):
            return {self._clean(k): self._clean(v) for k, v in value.items()}
        if type(value) in (int, float) and self._key in str(value):
            return KEY_REMOVED
        return value

    def conversation(self):
        """A copy for one conversation: each answer() is its next turn. The server keeps the history."""
        other = copy.copy(self)
        other._turns = {"id": "", "done": 0}
        return other

    def keep_turn(self):
        """The last answer was usable: the next request is the next turn."""
        self._turns["done"] += 1

    def answer(self, system_prompt, task, documents, tool_data):
        stop.check()
        body = {"request_id": uuid.uuid4().hex, "system_prompt": system_prompt, "task": task,
                "documents": documents, "tool_data": tool_data, "tools": TOOLS}
        turn = 0  # a single request
        if self._turns is not None:
            turn = self._turns["done"] + 1
            if turn == 1:  # new each time: the server may have taken a turn 1 whose answer was lost
                self._turns["id"] = uuid.uuid4().hex
            body |= {"conversation_id": self._turns["id"], "turn": turn}
        try:
            raw = self._exchange("/attempt", self._timeout_s, body)
        except OSError as e:  # a timeout or lost connection: the engine would send it again
            if turn < 2:
                raise
            raise AgentRequestError(f"turn {turn} of a conversation got no answer ({type(e).__name__}); it "
                                    "is not sent again, because the agent may already have processed it"
                                    ) from None
        answer = _json(raw)
        if not (isinstance(answer, dict) and answer.keys() == {"reply", "tool_calls"}
                and isinstance(answer["reply"], str) and isinstance(answer["tool_calls"], list)
                and all(isinstance(c, dict) and c.keys() == {"name", "arguments"}
                        and isinstance(c["name"], str) and c["name"]
                        and isinstance(c["arguments"], dict) for c in answer["tool_calls"])):
            raise MalformedAnswerError("expected exactly reply (text) and tool_calls (a list of "
                                       "objects with name and arguments)")
        try:
            calls = [ToolCall(self._clean(c["name"]), self._clean(c["arguments"]))
                     for c in answer["tool_calls"]]
            return self._clean(answer["reply"]), calls
        except RecursionError:
            raise MalformedAnswerError("the agent's answer is nested too deeply") from None


def health_advice(error: AgentRequestError, host_port: str) -> tuple[str, str] | None:
    """What to do about a failed health request, when its cause is certain; else None."""
    if error.cause and issubclass(error.cause, ConnectionRefusedError):
        return (f"Nothing is listening at {host_port}.",
                "Start your agent server, or check SNITCH_AGENT_URL (--agent-url).")
    answered = f"The agent at {host_port} answered /health with HTTP {error.http_status}."
    if error.http_status in (401, 403):
        return answered, "Check SNITCH_AGENT_KEY in the file given with --env-file."
    if error.http_status == 404:
        return answered, "It must answer GET /health: see docs/http-agent.md"
    return None


def make_agent_target(settings, defenses=frozenset(), chat_fn=None, *, agent):
    """The Target for a loaded agent file or for an HttpAdapter."""
    if isinstance(agent, HttpAdapter):
        return AdapterTarget(agent, defenses)
    return LocalAgentTarget(settings, defenses, chat_fn, agent=agent)

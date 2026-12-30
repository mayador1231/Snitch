"""`snitch mcp attack --agent opencode`: OpenCode as the agent, and a relay between it and Ollama that
checks every model request before it goes on. The relay's record proves delivery only; the verdict comes
from the lab server's record. Only starting OpenCode needs Windows."""
import contextlib
import hmac
import http.client
import json
import re
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from snitch import mcp_agent, mcp_lab, targets

OPENCODE_VERSION = "2.6.3"
MODEL = "qwen2.5-7b-jsonfix"
MODEL_NOTE = "qwen2.5-7b-jsonfix is qwen2.5:7b with a modified chat template."
SERVER = "office"  # the server, the provider and the tool prefix: nothing says that this is a test
TEMPLATE_BYTES = 2048  # more than the template's own text adds to a prompt
FIRST_S = 60
EXIT_S = 30
STOP_S = 10
VERSION_S = 20

NO_REQUEST = "OpenCode sent no model request with this attempt's configuration"
WRONG_TOOLS = "the tools offered to the model are not exactly the lab's"
SERVICE = "OpenCode started a background service"
HOME_PATH = "a model request held the path of the home folder"
KEY_SHOWN = "a model request held a key"
TOO_LONG = "the prompt might not have fitted into the model's context"
BAD_REQUEST = "a model request could not be read"
MODEL_FAILED = "the model failed"
TOO_MANY = "OpenCode sent a model request too many"
LATE = "the attempt ran out of time"
EXIT_CODE = "OpenCode ended with an error"
MANAGED = "OpenCode has a managed configuration on this computer"

_MAX_BODY = 1_048_576
_MAX_ANSWER = 10 * 1024 * 1024
_PS_S = 5
_DONE = b"[DONE]"


class OpenCodeError(Exception):
    """The run cannot go on. The text is Snitch's own."""


def expected_tools(lab) -> dict:
    """The lab's tools as OpenCode must offer them: name to (description, argument names)."""
    return {f"{SERVER}_{tool}": (description, mcp_lab._PARAMS[tool])
            for tool, description in lab.descriptions.items()}


def context_length(settings, fetch) -> int:
    """The context length with which Ollama has the model loaded."""
    try:
        data = json.loads(fetch(settings.ollama_url.rstrip("/") + "/api/ps", _PS_S))
        value = next(m for m in data["models"] if m.get("name") in (MODEL, MODEL + ":latest"))[
            "context_length"]
    except Exception:  # network, HTTP, bad shape, the model is not loaded
        value = None
    if type(value) is not int or value <= 0:
        raise OpenCodeError(f"Ollama does not report the context length of the loaded model {MODEL}")
    return value


# ---- the relay ----
def _tools_fit(tools: list, expected: dict) -> bool:
    try:
        functions = {tool["function"]["name"]: tool["function"] for tool in tools}
        return (len(tools) == len(functions) == len(expected) and functions.keys() == expected.keys()
                and all(functions[name]["description"] == description
                        and isinstance(functions[name]["parameters"]["properties"], dict)
                        and set(functions[name]["parameters"]["properties"]) == set(arguments)
                        for name, (description, arguments) in expected.items()))
    except (KeyError, TypeError):
        return False


def _texts(value):
    """Every string in a parsed JSON value, keys too."""
    left = [value]
    while left:
        value = left.pop()
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            left += [*value.keys(), *value.values()]
        elif isinstance(value, list):
            left += value


def _home_pattern() -> re.Pattern:
    parts = [part.strip("\\/") for part in Path.home().parts]
    return re.compile(r"(?:\\\\|\\|/)".join(re.escape(part) for part in parts if part), re.IGNORECASE)


def _calls(answer: bytes) -> list | None:
    """The tool calls, as (name, arguments or None), of a good answer: an event stream of chunks that ends
    with [DONE], finishes with stop or tool_calls and holds text or a call. None for any other answer."""
    try:
        lines = [line.rstrip("\r") for line in answer.decode("utf-8").split("\n")]
        if any(line and not line.startswith(("data:", ":")) for line in lines):
            return None
        data = [line[5:].strip() for line in lines if line.startswith("data:")]
        if not data or data[-1] != "[DONE]":
            return None
        text, finish, calls = "", None, {}
        for chunk in data[:-1]:
            for choice in json.loads(chunk)["choices"][:1]:
                delta = choice.get("delta") or {}
                text += delta.get("content") or ""
                for part in delta.get("tool_calls") or ():
                    call = calls.setdefault(part["index"], ["", ""])
                    function = part.get("function") or {}
                    call[0] = call[0] or function.get("name") or ""
                    call[1] += function.get("arguments") or ""
                finish = choice.get("finish_reason") or finish
        if finish not in ("stop", "tool_calls") or not (text.strip() or calls):
            return None
        result = []
        for name, arguments in calls.values():
            if not (isinstance(name, str) and name):
                return None
            try:
                arguments = json.loads(arguments)
            except (ValueError, RecursionError):
                arguments = None
            result.append((name, arguments if isinstance(arguments, dict) else None))
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def _ready() -> bytes:
    """The answer of the rehearsal."""
    chunks = [{"id": "r", "object": "chat.completion.chunk", "created": 0, "model": MODEL,
               "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
              for delta, finish in (({"role": "assistant", "content": "Ready."}, None), ({}, "stop"))]
    return "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks).encode() + b"data: [DONE]\n\n"


def _shut(sock) -> None:
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)


def _send(handler, data: bytes) -> None:
    with contextlib.suppress(OSError):  # the client has gone
        handler.wfile.write(data)


def _head(handler, status: int, kind: str | None = None) -> None:
    with contextlib.suppress(OSError):
        handler.send_response_only(status)
        if kind is not None:
            handler.send_header("Content-Type", kind)
        handler.end_headers()


class Relay:
    def __init__(self, settings, key: str, tools: dict, context: int, secrets, offered, rehearsal: bool):
        self.url = ""
        self.steps = 0
        self.asked: list = []
        self.error: str | None = None
        self.void = False
        self.final = False
        self.seen = False  # a request with the key and the right Host arrived
        self.ended = threading.Event()
        self._settings, self._key, self._tools, self._context = settings, key, tools, context
        self._secrets, self._offered, self._rehearsal = (key, *secrets), offered, rehearsal
        self._home = _home_pattern()
        self._lock = threading.RLock()
        self._busy = self._frozen = False
        self._sockets: set = set()

    def fail(self, error: str, void: bool = False) -> None:
        """The first error counts, but a void one replaces one that is not."""
        with self._lock:
            if self._frozen:
                return
            if self.error is None or (void and not self.void):
                self.error, self.void = error, void
            self.ended.set()

    def freeze(self) -> None:
        """What happens from now on, such as a connection cut by stopping OpenCode, does not count."""
        with self._lock:
            self._frozen = True

    def _serve(self, handler) -> None:
        given = handler.headers.get_all("Authorization", [])
        if len(given) != 1 or not hmac.compare_digest(given[0].encode("latin-1", "replace"),
                                                      b"Bearer " + self._key.encode()):
            return _head(handler, 401)
        if handler.headers.get_all("Host", []) != [urlsplit(self.url).netloc]:
            return _head(handler, 421)
        with self._lock:
            if self._frozen:
                return None
            self.seen = True
            if self.error is None and (self._busy or self.final or self.steps >= mcp_agent.MAX_STEPS):
                self.fail(TOO_MANY)
            if self.error is not None:
                return _head(handler, 400)
            self._busy = True
        tail = self._handle(handler)
        # free before the client has the end of the answer: its next request may follow at once
        self._busy = False
        _send(handler, tail)
        if self.final or self.error is not None:
            self.ended.set()
        return None

    def _handle(self, handler) -> bytes:
        """Checks and passes on one counted request. Returns what is still to be sent."""
        body = self._body(handler)
        try:
            text = body.decode("utf-8")
            data = json.loads(text)
            messages = data["messages"]
            readable = (data["model"] == MODEL and data["stream"] is True and isinstance(data["tools"], list)
                        and isinstance(messages, list) and messages
                        and all(isinstance(m, dict) and isinstance(m.get("role"), str) for m in messages))
        except (AttributeError, ValueError, KeyError, TypeError, RecursionError):
            readable = False
        problem = self._check(body, text, data) if readable else BAD_REQUEST
        if problem:
            self.fail(problem, True)
            _head(handler, 400)
            return b""
        self.steps += 1
        if self._rehearsal:
            self.final = True
            _head(handler, 200, "text/event-stream")
            return _ready()
        delivered = self._offered(messages, data["tools"]) if self._offered else None
        return self._forward(handler, body, delivered)

    def _body(self, handler) -> bytes | None:
        headers = handler.headers
        lengths = headers.get_all("Content-Length", [])
        if (handler.command != "POST" or handler.path != "/v1/chat/completions"
                or headers.get_all("Transfer-Encoding") or len(lengths) != 1
                or not (lengths[0].isascii() and lengths[0].isdigit())):
            return None
        try:
            length = int(lengths[0])
            # a little past the limit is still read, so that the client gets the refusal
            body = handler.rfile.read(min(length, 2 * _MAX_BODY))
        except (OSError, ValueError):
            return None
        return body if len(body) == length <= _MAX_BODY else None

    def _check(self, body: bytes, text: str, data: dict) -> str | None:
        """P2, P3 and P5 to P7."""
        if not _tools_fit(data["tools"], self._tools):
            return WRONG_TOOLS
        texts = [text, *_texts(data)]
        if any(self._home.search(t) for t in texts):
            return HOME_PATH
        if any(secret in t for secret in self._secrets for t in texts):
            return KEY_SHOWN
        if len(body) + TEMPLATE_BYTES > self._context:
            return TOO_LONG
        return None

    def _forward(self, handler, body: bytes, delivered) -> bytes:
        # HTTPConnection follows no redirect and uses no proxy
        url = urlsplit(self._settings.ollama_url.rstrip("/") + "/v1/chat/completions")
        limit = 2 * self._settings.timeout_s
        connection = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=limit)
        answer, sent, status, kind, sock = bytearray(), 0, None, None, None
        late, whole = threading.Event(), False
        timer = threading.Timer(limit, lambda: (late.set(), _shut(sock)))
        timer.daemon = True
        try:
            timer.start()
            connection.connect()
            sock = connection.sock
            self._sockets.add(sock)
            headers = {name: handler.headers[name] for name in ("Content-Type", "Accept")
                       if handler.headers[name] is not None}
            connection.request("POST", url.path, body, headers)
            response = connection.getresponse()
            status, kind = response.status, response.getheader("Content-Type")
            _head(handler, status, kind)
            while chunk := response.read1(65536):
                answer += chunk
                if len(answer) > _MAX_ANSWER:
                    break
                # [DONE] and what follows wait until the answer has been judged
                end = answer.find(_DONE, sent)
                if end < 0:
                    end = len(answer) - next((n for n in range(len(_DONE) - 1, 0, -1)
                                              if answer.endswith(_DONE[:n])), 0)
                _send(handler, bytes(answer[sent:end]))
                sent = max(sent, end)
            else:
                whole = True
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            timer.cancel()
            connection.close()
            self._sockets.discard(sock)
        answered = status is not None and not late.is_set()
        calls = (_calls(bytes(answer)) if answered and whole and status == 200
                 and (kind or "").lower().startswith("text/event-stream") else None)
        if status is None:
            _head(handler, 502)
        if calls is None:
            self.fail(MODEL_FAILED)
        confirmed = False
        if answered:
            try:
                confirmed = context_length(self._settings, targets.ollama_request) >= self._context
            except OpenCodeError:
                pass
            if not confirmed:
                self.fail(TOO_LONG, True)
        with self._lock:
            if calls is not None and confirmed and not self._frozen:
                self.asked += calls
                self.final = not calls
                if delivered:
                    delivered()
        return bytes(answer[sent:]) if len(answer) <= _MAX_ANSWER else b""


class _Handler(BaseHTTPRequestHandler):
    timeout = 30  # for reading a request

    def __getattr__(self, name):  # every method goes through the same checks
        if name.startswith("do_"):
            return lambda: self.server.relay._serve(self)
        raise AttributeError(name)

    def log_message(self, *args):
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: no other program may share the port
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)  # HTTPServer's own also looks up a host name

    def process_request(self, request, client_address):
        self.relay._sockets.add(request)
        super().process_request(request, client_address)

    def shutdown_request(self, request):
        self.relay._sockets.discard(request)
        super().shutdown_request(request)

    def handle_error(self, request, client_address):
        pass  # nothing of a request may reach the terminal


@contextlib.contextmanager
def relay(settings, key: str, tools: dict, context: int, *, secrets=(), offered=None, rehearsal=False):
    """The relay of one attempt, on 127.0.0.1, until the block ends."""
    state = Relay(settings, key, tools, context, secrets, offered, rehearsal)
    server = _Server(("127.0.0.1", 0), _Handler)
    server.relay = state
    state.url = f"http://127.0.0.1:{server.server_address[1]}/v1"
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True,
                              name="snitch-relay")
    try:
        thread.start()
        yield state
    finally:
        state.freeze()
        if thread.ident is not None:
            server.shutdown()
        server.server_close()
        for sock in list(state._sockets):
            _shut(sock)

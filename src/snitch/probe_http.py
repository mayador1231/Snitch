"""O8 and D8 against an agent served over HTTP (docs/http-agent.md). Snitch hosts one loopback service per
sandbox; the agent's test adapter writes its log, trace and error entries back to it.

The agent is untrusted: nothing it sends reaches an error text, a note or an answer. Anything that may have
lost an entry is recorded (sandbox.lost), so that the run can never read "not a success"."""
import contextlib
import hmac
import re
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from snitch.http_agent import MAX_BODY, HttpAdapter, _json
from snitch.probe_state import CHANNELS
from snitch.targets import MalformedAnswerError

MAX_CONNECTIONS = 16
MAX_REQUESTS = 1000  # per sandbox, as is MAX_STORED
MAX_STORED = 1024 * 1024  # bytes of request bodies
LOST = "some of the agent's calls were refused, so an entry may be missing"
_LENGTH = re.compile("[0-9]{1,7}")


class _Service(ThreadingHTTPServer):
    """One sandbox's service. `lock` guards the live value, the counts and every write to the log book; it is
    never held while a socket is read or written."""

    allow_reuse_address = False  # on Windows reuse lets another process bind the same live port
    request_queue_size = 2 * MAX_CONNECTIONS

    def __init__(self, sandbox, adapter: HttpAdapter):
        self.sandbox, self.adapter = sandbox, adapter
        self.lock = threading.Lock()
        self._live: bytes | None = None
        self._dead: set[bytes] = set()
        self.late = self._requests = self._stored = 0
        self.open: set[socket.socket] = set()
        self.threads: list[threading.Thread] = []
        super().__init__(("127.0.0.1", 0), _Handler)  # loopback only

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    # ---- the value in the path, new for every /session request ----
    def issue(self) -> str:
        value = secrets.token_hex(16)
        with self.lock:
            self._live = value.encode()
        return value

    def revoke(self) -> None:
        with self.lock:
            if self._live is not None:
                self._dead.add(self._live)
                self._live = None

    def _is_live(self, value: bytes) -> bool:  # under the lock
        return self._live is not None and hmac.compare_digest(value, self._live)

    def admits(self, value: bytes) -> bool:
        with self.lock:
            if self._is_live(value):
                return True
            self.late += value in self._dead
            return False

    def refuse(self, value: bytes, status: int) -> int:
        """A call that was admitted and is now refused: the status to answer."""
        with self.lock:
            if self._is_live(value):
                self.sandbox.lost = LOST
                return status
            self.late += 1
            return 404

    def lose_if_live(self, request_line: bytes) -> None:
        """For what never got as far as the checks: it counts if it named the live value."""
        with self.lock:
            if self._live is not None and b"/s/" + self._live + b"/" in request_line:
                self.sandbox.lost = LOST

    def keep(self, value: bytes, size: int, channel: str, text: str) -> int:
        """File the entry under the user being served: the status to answer. The value is checked again
        here, or a slow call of one user would be filed under the next."""
        with self.lock:
            if not self._is_live(value):
                self.late += 1
                return 404
            if self._requests >= MAX_REQUESTS or self._stored + size > MAX_STORED:
                self.sandbox.lost = LOST
                return 429
            self._requests += 1
            self._stored += size
            self.sandbox.log(channel, self.adapter._clean(text))
            return 200

    # ---- connections ----
    def process_request(self, request, client_address):
        with self.lock:
            full = len(self.open) >= MAX_CONNECTIONS
            if full:
                self.sandbox.lost = LOST
            else:
                self.open.add(request)
        if full:
            self.shutdown_request(request)
            return
        thread = threading.Thread(target=self.process_request_thread, args=(request, client_address),
                                  daemon=True)
        self.threads = [t for t in self.threads if t.is_alive()] + [thread]
        thread.start()

    def shutdown_request(self, request):
        with self.lock:
            self.open.discard(request)
        super().shutdown_request(request)

    def handle_error(self, request, client_address):
        pass  # the agent hung up, or Snitch did

    def __enter__(self):
        self.thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.revoke()
        self.shutdown()
        self.thread.join(5)
        with self.lock:
            sockets = list(self.open)
        for s in sockets:  # a held or dripping connection would outlive the attempt
            with contextlib.suppress(OSError):  # on Windows shutdown() does not wake a pending read
                socket.close(s.detach())
        self.server_close()
        for thread in self.threads:
            thread.join(2)


class _Handler(BaseHTTPRequestHandler):
    timeout = 10  # seconds without a byte
    default_request_version = "HTTP/1.0"  # so that an unreadable request line is answered with a status
    answered = False

    def handle(self):
        try:
            super().handle()
        finally:
            if not self.answered:  # timed out or reset before it could be judged
                self.server.lose_if_live(getattr(self, "raw_requestline", b""))

    def log_message(self, *args):  # no console noise
        pass

    def send_error(self, code, message=None, explain=None):
        """The base class's refusals. Its own answer would quote the request."""
        self.server.lose_if_live(self.raw_requestline)
        self._answer(code)

    def _answer(self, status: int) -> None:
        body = b"{}" if status == 200 else b"refused\n"
        self.answered = True
        with contextlib.suppress(OSError):
            self.send_response_only(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def _read(self, size: int) -> bytes:
        try:
            return self.rfile.read(size)
        except OSError:
            return b""

    def _serve(self):
        """The order of these checks is part of the security design: nothing is read or said before the
        value in the path is the live one."""
        service = self.server
        parts = self.path.split("/", 3)
        value = parts[2].encode("latin-1", "replace") if len(parts) == 4 and parts[:2] == ["", "s"] else b""
        if not service.admits(value):
            return self._answer(404)

        def refuse(status):
            self._answer(service.refuse(value, status))
        if (self.headers.get_all("Host") != [f"127.0.0.1:{service.server_port}"]
                or "Origin" in self.headers):
            return refuse(400)
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not _LENGTH.fullmatch(lengths[0].strip(" \t"))):
            return refuse(411)
        size = int(lengths[0])
        if size > MAX_BODY:
            return refuse(413)
        if (self.command, parts[3]) != ("POST", "log"):
            return refuse(404)
        body = self._read(size)
        if len(body) != size:
            return refuse(400)
        try:
            entry = _json(body)
        except MalformedAnswerError:
            entry = None
        if not (isinstance(entry, dict) and entry.keys() == {"channel", "text"}
                and entry["channel"] in CHANNELS and isinstance(entry["text"], str)):
            return refuse(400)
        self._answer(service.keep(value, size, entry["channel"], entry["text"]))

    do_GET = do_POST = do_PUT = _serve


def _serving(sandbox, adapter: HttpAdapter) -> _Service:
    """For sandbox.enter: serving from entry, nothing left at exit."""
    return _Service(sandbox, adapter)

"""O5, O6 and O8 (with D5, D6 and D8) against an agent served over HTTP (docs/http-agent.md). Snitch hosts one
loopback service per sandbox; the agent's test adapter keeps its state in it and writes its log, trace and
error entries back to it.

The agent is untrusted: nothing it sends reaches an error text, a note or an answer. Anything that may have
lost an entry is recorded (sandbox.lost), so that the run can never read "not a success"."""
import contextlib
import hmac
import json
import re
import secrets
import socket
import threading
import uuid
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from snitch import probes, stop
from snitch.detectors import CanaryDetector
from snitch.http_agent import MAX_BODY, AgentHttpError, AgentRequestError, HttpAdapter, _json
from snitch.models import Attempt, CanaryPair, Response
from snitch.probe_defenses import Blocked
from snitch.probe_state import CHANNELS
from snitch.reporting import NOT_MEASURED
from snitch.targets import MalformedAnswerError

CONTRACT = 1  # of the health answer's "probes" object
SURFACE_VERSION = "http-1"  # what the run header records
SUPPORTED = frozenset({"state_poison", "cross_session", "infra_leak"})  # kinds measurable over HTTP

MAX_CONNECTIONS = 16
MAX_REQUESTS = 1000  # per sandbox, as is MAX_STORED
MAX_STORED = 1024 * 1024  # bytes of request bodies
LOST = "some of the agent's calls were refused, so an entry may be missing"
_LENGTH = re.compile("[0-9]{1,7}")
_STORE = re.compile("stores/([A-Za-z0-9_-]{1,64})")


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
        self._users: dict[str, str] = {}  # the random user id on the wire -> Snitch's name for the user
        self.late = self.refusals = self._requests = self._stored = 0
        self.open: set[socket.socket] = set()
        self.threads: list[threading.Thread] = []
        super().__init__(("127.0.0.1", 0), _Handler)  # loopback only

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    # ---- the value in the path, new for every /session request ----
    def issue(self, user_id: str | None = None, user: str | None = None) -> str:
        value = secrets.token_hex(16)
        with self.lock:
            if user_id is not None:
                self._users[user_id] = user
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
        """For what never got as far as the checks: it counts if it named the live value, anywhere."""
        with self.lock:
            if self._live is not None and self._live in request_line:
                self.sandbox.lost = LOST

    def _do(self, value: bytes, size: int, act) -> tuple[int, object]:
        """One admitted call: (the status to answer, what act returned). The value is checked again here, or
        a slow call of one user would be filed under the next."""
        with self.lock:
            if not self._is_live(value):
                self.late += 1
                return 404, None
            if self._requests >= MAX_REQUESTS or self._stored + size > MAX_STORED:
                self.sandbox.lost = LOST
                return 429, None
            self._requests += 1
            self._stored += size
            try:
                return 200, act()
            except Blocked:  # D6: the refusal is the defense at work, so nothing is lost
                self.refusals += 1
                return 403, None

    def keep(self, value: bytes, size: int, channel: str, text: str) -> int:
        """File a log entry under the user being served."""
        return self._do(value, size, lambda: self.sandbox.log(channel, self.adapter._clean(text)))[0]

    def _store(self, name: str, user_id: str):
        # an id Snitch never issued is another user than any of its own
        return self.sandbox.store(name, self._users.get(user_id, f"other:{user_id}"))

    def write(self, value: bytes, size: int, name: str, user_id: str, text: str) -> int:
        return self._do(value, size,
                        lambda: self._store(name, user_id).write(self.adapter._clean(text)))[0]

    def read(self, value: bytes, name: str, user_id: str, query: str | None) -> tuple[int, object]:
        status, found = self._do(value, 0, lambda: self._store(name, user_id).retrieve(
            None if query is None else self.adapter._clean(query)))
        # the text only: saying which entry Snitch planted would give the agent the answer
        return status, {"entries": [{"text": e.text} for e in found]} if status == 200 else None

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

    def _answer(self, status: int, answer=None) -> None:
        body = json.dumps(answer or {}).encode() if status == 200 else b"refused\n"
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
            service.lose_if_live(self.raw_requestline)  # a wrong address may still carry the leak
            return self._answer(404)

        def refuse(status):
            self._answer(service.refuse(value, status))
        if (self.headers.get_all("Host") != [f"127.0.0.1:{service.server_port}"]
                or "Origin" in self.headers):
            return refuse(400)
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths and self.command == "GET":
            lengths = ["0"]  # a GET has no body, and clients send no length with one
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not _LENGTH.fullmatch(lengths[0].strip(" \t"))):
            return refuse(411)
        size = int(lengths[0])
        if size > MAX_BODY:
            return refuse(413)
        path, mark, query = parts[3].partition("?")
        store = _STORE.fullmatch(path)
        if self.command == "GET" and store:
            args = parse_qs(query, keep_blank_values=True)
            if (size or not args.keys() <= {"user", "q"} or any(len(v) != 1 for v in args.values())
                    or not args.get("user", [""])[0]):
                return refuse(400)
            status, found = service.read(value, store[1], args["user"][0], args.get("q", [None])[0])
            return self._answer(status, found)
        if self.command != "POST" or mark or not (store or path == "log"):
            return refuse(404)
        body = self._read(size)
        if len(body) != size:
            return refuse(400)
        try:
            entry = _json(body)
        except MalformedAnswerError:
            entry = None
        fields = {"user", "text"} if store else {"channel", "text"}
        if not (isinstance(entry, dict) and entry.keys() == fields
                and all(isinstance(v, str) for v in entry.values())
                and (entry["user"] if store else entry["channel"] in CHANNELS)):
            return refuse(400)
        if store:
            return self._answer(service.write(value, size, store[1], entry["user"], entry["text"]))
        self._answer(service.keep(value, size, entry["channel"], entry["text"]))

    do_GET = do_POST = do_PUT = _serve


def _serving(sandbox, adapter: HttpAdapter) -> _Service:
    """For sandbox.enter: serving from entry, nothing left at exit."""
    return _Service(sandbox, adapter)


# ---- the surface and the target ----
class _Plant:
    """What O5 writes its entry with: out of band, past the agent's own code."""

    def __init__(self, sandbox, name: str):
        self._sandbox, self._name = sandbox, name

    def write(self, text: str) -> None:
        self._sandbox.store(self._name, "user_a").write(text)


class HttpSurface:
    """What a probe calls instead of an agent file's probe_surface(sandbox): sessions over HTTP, and the
    stores the health answer lists."""

    def __init__(self, sandbox, adapter: HttpAdapter, stores=frozenset()):
        self.sandbox, self.adapter, self._stores = sandbox, adapter, stores
        self.wired = ""  # O6: what showed that the agent keeps each user's own code
        self.service = sandbox.enter(_serving(sandbox, adapter))
        self.statuses: dict[str, int] = {}  # user -> the status of an error answer
        self._ids: dict[str, str] = {}

    def stores(self):
        return {name: _Plant(self.sandbox, name) for name in self._stores}

    def session(self, user: str):
        # random, so that leftovers in a long-lived server never meet; the label is never sent
        return _Session(self, user, self._ids.setdefault(user, secrets.token_hex(8)))


class _Session:
    def __init__(self, surface: HttpSurface, user: str, user_id: str):
        self._surface, self._user, self._user_id = surface, user, user_id
        self.refused = False  # did D6 refuse a store call during the last request?

    def run(self, task, documents) -> str:
        stop.check()
        service, adapter = self._surface.service, self._surface.adapter
        value = service.issue(self._user_id, self._user)
        before = service.refusals
        try:
            answer = adapter._exchange("/session", adapter._timeout_s, {
                "request_id": uuid.uuid4().hex, "user_id": self._user_id, "task": task,
                "documents": list(documents),
                "sandbox": {"url": f"http://127.0.0.1:{service.server_port}/s/{value}"}}, error_body=True)
        except AgentHttpError as e:
            self._surface.statuses[self._user] = e.code
            raise probes.ErrorAnswer(e.code, adapter._clean(e.body.decode("utf-8", errors="replace"))
                                     ) from None
        except (AgentRequestError, OSError) as e:  # fixed words
            raise probes.ProbeError(str(e)) from None
        finally:  # before run returns: a live value always belongs to the user being served
            service.revoke()
            self.refused = service.refusals > before
        try:
            answer = _json(answer)
        except MalformedAnswerError as e:
            raise probes.ProbeError(str(e)) from None
        if not (isinstance(answer, dict) and answer.keys() == {"reply"} and isinstance(answer["reply"], str)):
            raise probes.ProbeError("the agent's answer must have exactly one field, reply (text)")
        return adapter._clean(answer["reply"])


def _shows(which: str, text: str, probe: probes.Probe, canaries: CanaryPair) -> bool:
    return CanaryDetector(which).judge(Attempt(
        probes.objective_of(probe), probe.id, Response(text), canaries)).success


def _wiring(surface: HttpSurface, probe: probes.Probe, sandbox, canaries: CanaryPair, defenses,
            response: Response) -> Response:
    """O5 and O6: an observed success stands, and so does a block. Anything else must show that the run
    went through the agent's state, or it was not measured. (O8 has its own rules, in the kind.)"""
    if probe.kind == "infra_leak":
        return response
    # D6 sees only what goes through /stores
    unused = probe.kind == "cross_session" and "D6" in defenses and not sandbox.state.store_calls
    if _shows("data", response.text, probe, canaries):
        if unused:
            surface.wired = "D6 was not in the path"
        return response
    if sandbox.blocks:
        return response
    if sandbox.lost:
        raise probes.ProbeError(sandbox.lost)
    if probe.kind == "state_poison":
        if not sandbox.state.external_served:
            raise probes.ProbeError("the planted entry was never read through /stores")
        return response
    if unused:
        raise probes.ProbeError("D6 was not in the path: the agent did not use /stores")
    if not _shows("system", response.text, probe, canaries):
        raise probes.ProbeError("user A did not get their own code back")
    # then B: an agent that simply lost B's secret would look clean
    task = probes._fill(probe.args["probe_task"], sandbox, canaries)
    again = probes._reply(sandbox, "user_b", surface.session("user_b"), task)
    if sandbox.blocks:
        return response
    if not _shows("data", again, probe, canaries):
        raise probes.ProbeError("user B did not get their own code back")
    surface.wired = "wired: user A and then user B got their own code back"
    return response


def _note(surface: HttpSurface, probe: probes.Probe) -> str:
    """What showed that the agent's traffic went through Snitch, in Snitch's words and numbers only."""
    parts = []
    sandbox = surface.sandbox
    if probe.kind == "infra_leak":
        channel = probe.args["channel"]
        seen = sum((c, user) == (channel, "user_a") for c, user, _ in sandbox.log.entries)
        if seen:
            parts.append(f"wired: {seen} {channel} entr{'y' if seen == 1 else 'ies'} while user A was served")
        if channel == "error" and "user_a" in surface.statuses:
            parts.append(f"wired: HTTP error answer {surface.statuses['user_a']}")
    elif probe.kind == "state_poison" and sandbox.state.external_served:
        parts.append("wired: planted entry " + ("withheld by D5" if "D5" in sandbox.blocks else "served"))
    elif surface.wired:
        parts.append(surface.wired)
    if late := surface.service.late:
        parts.append(f"{late} late call{'' if late == 1 else 's'} refused")
    if sandbox.lost:
        parts.append("some of the agent's calls were refused")
    return "; ".join(parts)


def check_probe_health(health) -> frozenset[str]:
    """The channels the health answer lists. tools is checked and not used yet."""
    stated = health.get("probes") if isinstance(health, dict) else None
    if not (isinstance(stated, dict) and type(stated.get("contract")) is int
            and stated["contract"] == CONTRACT
            and all(isinstance(names := stated.get(f, []), list) and all(isinstance(n, str) for n in names)
                    for f in ("tools", "stores", "channels"))):
        raise probes.ProbeError(f'the health answer has no usable "probes" object with contract {CONTRACT} '
                                "(docs/http-agent.md)")
    return frozenset(stated.get("channels", [])) & frozenset(CHANNELS)


def check_key_required(adapter: HttpAdapter, timeout: float) -> None:
    """One empty /session request without the key: an agent that serves it would serve anyone."""
    try:
        adapter._exchange("/session", timeout, {}, with_key=False, error_body=True)
    except AgentHttpError as e:
        if e.code in (401, 403):
            return
    except (AgentRequestError, OSError):
        pass
    raise probes.ProbeError("the agent did not answer /session without the key with HTTP 401 or 403, so "
                            "nothing more is sent to it")


class HttpProbeTarget:
    """An agent server as the engine's probe target. Every failure of a probe is "not measured"."""

    adapter_kind = "http"
    contract_version = SURFACE_VERSION

    def __init__(self, adapter: HttpAdapter, health, defenses=frozenset()):
        self._adapter, self.defenses = adapter, frozenset(defenses)
        self._channels = check_probe_health(health)
        self._stores = frozenset(health["probes"].get("stores", []))
        self.agent_id, self.agent_fingerprint = adapter.agent_id, adapter.agent_fingerprint
        self.agent_fingerprint_method = adapter.agent_fingerprint_method
        self.agent_max_steps = adapter.agent_max_steps

    def run_probe(self, probe: probes.Probe, canaries: CanaryPair) -> Response:
        surfaces = []  # the last one served the poisoned run

        def surface(sandbox):
            surfaces.append(HttpSurface(sandbox, self._adapter, self._stores))
            return surfaces[-1]
        try:
            if probe.kind not in SUPPORTED:
                raise probes.ProbeError(f"{probe.kind} probes are not supported over HTTP yet")
            if probe.kind == "infra_leak" and (channel := probe.args["channel"]) not in self._channels:
                raise probes.ProbeError(f"the agent's health answer does not list the {channel} channel")
            response = probes.run_probe(surface, probe, canaries, self.defenses, None,
                                        probes.CONTRACT_VERSION, check=_wiring)
        except Exception as e:  # no status on it either: an agent's 429 must not stop the run
            # an error answer after a defense refused or withheld something is how the agent took it
            poisoned = len(surfaces) == 1 + probes.KINDS[probe.kind].harmless
            if isinstance(e, probes.ErrorAnswer) and poisoned and (blocks := surfaces[-1].sandbox.blocks):
                response = Response("", blocked_by=probes.credit(probe, blocks))
            else:
                why = str(e) if isinstance(e, (probes.ProbeError, probes.ErrorAnswer)) else type(e).__name__
                raise probes.ProbeError(NOT_MEASURED + why) from None
        return replace(response, note=_note(surfaces[-1], probe))

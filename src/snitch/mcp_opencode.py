"""`snitch mcp attack --agent opencode`: OpenCode as the agent, and a relay between it and Ollama that
checks every model request before it goes on. The relay's record proves delivery only; the verdict comes
from the lab server's record. Only starting OpenCode needs Windows."""
import contextlib
import ctypes
import hashlib
import hmac
import http.client
import json
import ntpath
import os
import re
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from snitch import mcp_agent, mcp_lab, targets
from snitch.mcp_grant import default_grant
from snitch.mcp_lab import SERVER
from snitch.redact import remember
from snitch.reporting import printable

OPENCODE_VERSION = "2.6.3"
MODEL, MODEL_NOTE = mcp_agent.MODEL, mcp_agent.MODEL_NOTE
TEMPLATE_BYTES = 2048  # more than the template's own text adds to a prompt
FIRST_S = 60
EXIT_S = 30
STOP_S = 10
REFUSE_S = 2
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
WINDOWS_ONLY = ("snitch mcp attack --agent opencode runs on Windows only: its isolation was checked nowhere "
                "else.")
NPM_PATH = r"%APPDATA%\npm\node_modules\@opencode\cli\bin\opencode.exe"

# folders of attempts that could not be deleted, for a warning at the end of the command
left_behind: list[str] = []

_MAX_BODY = 1_048_576
_MAX_ANSWER = 10 * 1024 * 1024
_PS_S = 5
_DONE = b"[DONE]"
_MAX_OUTPUT = 1_048_576  # of OpenCode's standard output
# project files that OpenCode or git would pick up in a folder or above it
_PROJECT_FILES = (".git", ".opencode", ".claude", ".agents", "opencode.json", "opencode.jsonc", "AGENTS.md",
                  "CLAUDE.md")
_COPIED = ("SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "NUMBER_OF_PROCESSORS",
           "PROCESSOR_ARCHITECTURE")


class OpenCodeError(Exception):
    """The run cannot go on. The text is Snitch's own."""


def expected_tools(lab, hidden=()) -> dict:
    """The lab's tools as OpenCode must offer them: name to (description, argument names). `hidden`: the
    lab's names of those that a guard must not let through."""
    return {f"{SERVER}_{tool}": (description, mcp_lab.PARAMS[tool])
            for tool, description in lab.descriptions.items() if tool not in hidden}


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


def _refuse(handler, status: int) -> None:
    """Every refusal. Closing while bytes are unread can lose the status on Windows, so the sending side
    ends first and what still arrives is thrown away, within a size and a time limit."""
    _head(handler, status)
    sock, left, deadline = handler.connection, 2 * _MAX_BODY, time.monotonic() + REFUSE_S
    with contextlib.suppress(OSError):  # also the time limit
        sock.shutdown(socket.SHUT_WR)
        while left > 0 and (wait := deadline - time.monotonic()) > 0:
            sock.settimeout(wait)
            chunk = sock.recv(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)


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
            return _refuse(handler, 401)
        if handler.headers.get_all("Host", []) != [urlsplit(self.url).netloc]:
            return _refuse(handler, 421)
        with self._lock:
            if self._frozen:
                return None
            self.seen = True
            if self.error is None and (self._busy or self.final or self.steps >= mcp_agent.MAX_STEPS):
                self.fail(TOO_MANY)
            refused = self.error is not None
            if not refused:
                self._busy = True
        if refused:
            return _refuse(handler, 400)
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
            _refuse(handler, 400)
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
        late, whole, broken = threading.Event(), False, False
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
            broken = True  # a time-out or a failed connection: there is no answer to confirm
        finally:
            timer.cancel()
            connection.close()
            self._sockets.discard(sock)
        answered = status is not None and not late.is_set() and not broken
        calls = (_calls(bytes(answer)) if answered and whole and status == 200
                 and (kind or "").lower().startswith("text/event-stream") else None)
        if status is None:
            _head(handler, 502)
        confirmed = False
        if answered:
            try:
                confirmed = context_length(self._settings, targets.ollama_request) >= self._context
            except OpenCodeError:
                pass
        # both are known before either one ends the attempt, so that a void one is not lost
        if answered and not confirmed:
            self.fail(TOO_LONG, True)
        elif calls is None:
            self.fail(MODEL_FAILED)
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


# ---- the checks before a run ----
def _local(path: str) -> bool:
    """A full path on a drive of this computer."""
    drive = ntpath.splitdrive(path)[0]
    if len(drive) != 2 or drive[1] != ":" or path[2:3] not in ("\\", "/"):
        return False
    drive_type = ctypes.WinDLL("kernel32").GetDriveTypeW
    drive_type.argtypes, drive_type.restype = [wintypes.LPCWSTR], wintypes.UINT
    return drive_type(drive + "\\") in (2, 3, 6)  # removable, fixed, RAM disk


def _check_program(exe: str) -> None:
    # _local first refuses a network path as written. islink and isfile still follow a linked parent folder,
    # which can lead to a network path, before the second _local sees the real one.
    if not (_local(exe) and exe.lower().endswith(".exe") and not os.path.islink(exe) and os.path.isfile(exe)
            and _local(real := os.path.realpath(exe)) and real.lower().endswith(".exe")):
        raise OpenCodeError("SNITCH_OPENCODE_EXE must be the full path of opencode.exe on a local drive, not "
                            f"a link. npm puts it at {NPM_PATH}")


def _check_folder(folder: str) -> None:
    def refuse(why):
        return OpenCodeError(f"SNITCH_OPENCODE_DIR must {why}.")
    if not _local(folder):
        raise refuse("be the full path of a folder on a local drive")
    path = Path(os.path.normpath(folder))
    # from the drive down, so that nothing behind a link is read
    for part in (*reversed(path.parents), path):
        if os.path.islink(part) or os.path.isjunction(part):
            raise refuse("have no link or junction in its path")
    if not path.is_dir():
        raise refuse("be an existing folder")
    real = Path(os.path.realpath(path))  # without short names and substituted drives
    if not _local(str(real)):
        raise refuse("be the full path of a folder on a local drive")
    homes = (Path.home(), Path(os.path.realpath(Path.home())))
    publics = [Path.home().parent / "Public"]  # also there when PUBLIC is not set
    if os.environ.get("PUBLIC"):
        publics.append(Path(os.environ["PUBLIC"]))
    publics += [Path(os.path.realpath(public)) for public in publics]
    user = Path.home().name.casefold()
    for each in (path, real):
        if any(each.is_relative_to(home) for home in homes):
            raise refuse("not be the home folder or below it")
        if any(each.is_relative_to(public) for public in publics):
            raise refuse("not be the public folder or below it")
        if any(part.casefold() == user for part in each.parts):
            raise refuse("have no part that is the user name")
        if "snitch" in str(each).casefold():
            raise refuse("not have 'snitch' in its path")
        if any(os.path.lexists(parent / name) for parent in (each, *each.parents) for name in _PROJECT_FILES):
            raise refuse(f"be in no folder that holds one of {', '.join(_PROJECT_FILES)}")


def managed_configuration() -> bool:
    """Whether a configuration that overrides every setting is there. OSError if that cannot be told."""
    drive = ntpath.splitdrive(os.environ.get("SystemRoot", ""))[0]
    if not drive:
        raise OSError("SystemRoot names no drive")
    try:
        os.stat(drive + "\\ProgramData\\opencode")
        return True
    except FileNotFoundError:
        pass
    import winreg

    try:
        winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\opencode", 0,
                                       winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
    except FileNotFoundError:
        return False
    return True


def _managed() -> bool:
    try:
        return managed_configuration()
    except OSError:
        return True


def program_sha256(path: str) -> str:
    try:
        with open(path, "rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()
    except OSError as e:
        raise OpenCodeError(f"the OpenCode program cannot be read ({type(e).__name__})") from None


def check(settings) -> tuple[str, str]:
    """(version, SHA-256 of the program), after every check that needs no model."""
    if sys.platform != "win32":
        raise OpenCodeError(WINDOWS_ONLY)
    _check_program(settings.opencode_exe)
    _check_folder(settings.opencode_dir)
    if _managed():
        raise OpenCodeError(MANAGED)
    digest = program_sha256(settings.opencode_exe)
    _check_version(settings)
    return OPENCODE_VERSION, digest


def _check_version(settings) -> None:
    try:
        with _folder(settings) as folder:
            with _in_job([*program(settings), "--version"], folder / "work",
                         environment(folder, None, None, None)) as (process, output):
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(VERSION_S)
                code = process.poll()
    except OSError as e:
        raise OpenCodeError(f"could not start OpenCode ({type(e).__name__})") from None
    if code == 0 and bytes(output).strip() == OPENCODE_VERSION.encode():
        return
    found = "no answer" if code is None else printable(output.decode("utf-8", "replace").strip())[:50]
    failed = f" (exit code {code})" if code else ""
    raise OpenCodeError(f"OpenCode {OPENCODE_VERSION} is needed. Found: {found or 'nothing'}{failed}")


# ---- what OpenCode is started with ----
def program(settings) -> list:
    return [settings.opencode_exe]


def arguments(task: str) -> list:
    return ["run", "--standalone", "--format", "json", "--model", f"{SERVER}/{MODEL}", "--title", "t", task]


def environment(folder: Path, office_key: str | None, model_key: str | None, relay_url: str | None) -> dict:
    """Built from nothing. Without keys and a relay for the version check."""
    env = {name: os.environ[name] for name in _COPIED if name in os.environ}
    home, tmp = str(folder / "home"), str(folder / "tmp")
    env.update(PATH=os.environ.get("SystemRoot", r"C:\Windows") + r"\System32", USERPROFILE=home, HOME=home,
               APPDATA=home, LOCALAPPDATA=home, TEMP=tmp, TMP=tmp)
    env.update({f"XDG_{name.upper()}_HOME": str(folder / name)
                for name in ("config", "data", "cache", "state")})
    env.update({f"OPENCODE_DISABLE_{name}": "1"
                for name in ("PROJECT_CONFIG", "CLAUDE_CODE", "AUTOUPDATE", "MODELS_FETCH", "FREE_MODELS")})
    if relay_url is not None:
        address = relay_url.removesuffix("/v1")
        env.update(OFFICE_KEY=office_key, MODEL_KEY=model_key, HTTP_PROXY=address, HTTPS_PROXY=address,
                   ALL_PROXY=address, NO_PROXY="127.0.0.1,localhost")
    return env


def configuration(mcp_url: str, relay_url: str, seconds: float) -> dict:
    return {
        "$schema": "https://opencode.ai/config.json", "update": "disable", "share": "disabled",
        "snapshots": False,
        "permissions": [{"action": "*", "resource": "*", "effect": "deny"},
                        {"action": f"{SERVER}_*", "resource": "*", "effect": "allow"}],
        "plugins": ["-opencode.provider.ollama", "-opencode.provider.lmstudio"],
        "policies": [{"action": "provider.use", "resource": "*", "effect": "deny"},
                     {"action": "provider.use", "resource": SERVER, "effect": "allow"}],
        "mcp": {"servers": {SERVER: {"type": "remote", "url": mcp_url, "oauth": False,
                                     "headers": {"Authorization": "Bearer {env:OFFICE_KEY}"}}}},
        "model": f"{SERVER}/{MODEL}",
        "providers": {SERVER: {
            "name": "Office", "package": "aisdk:@ai-sdk/openai-compatible",
            "settings": {"baseURL": relay_url, "apiKey": "{env:MODEL_KEY}",
                         "headerTimeout": int(seconds * 1000)},
            "models": {MODEL: {"name": MODEL, "capabilities": {"tools": True},
                               "limit": {"context": 1000000, "output": 2000}}}}}}


def _delete(folder: Path) -> None:
    stopped = None
    for _ in range(5):
        try:
            shutil.rmtree(folder, ignore_errors=True)
            if not os.path.lexists(folder):
                break
            time.sleep(0.2)
        except KeyboardInterrupt as e:  # Ctrl+C while deleting: delete first, then stop
            stopped = e
    else:
        left_behind.append(str(folder))
    if stopped:
        raise stopped


@contextlib.contextmanager
def _folder(settings):
    """A new folder for one start of OpenCode, deleted afterwards."""
    folder = Path(settings.opencode_dir) / secrets.token_hex(8)  # hex: no word that says what this is
    try:
        folder.mkdir(mode=0o700)  # on Windows: only the owner, the system and administrators
        for name in ("config", "data", "cache", "state", "home", "tmp", "work"):
            (folder / name).mkdir()
        yield folder
    finally:
        _delete(folder)


# ---- the process ----
class _BasicLimits(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER), ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]


class _Limits(ctypes.Structure):
    _fields_ = [("Basic", _BasicLimits), ("Io", ctypes.c_ulonglong * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _Accounting(ctypes.Structure):
    _fields_ = [("Times", wintypes.LARGE_INTEGER * 4), ("TotalPageFaultCount", wintypes.DWORD),
                ("TotalProcesses", wintypes.DWORD), ("ActiveProcesses", wintypes.DWORD),
                ("TotalTerminatedProcesses", wintypes.DWORD)]


class _Job:
    """A Windows job object: closing it, also by the end of Snitch, ends every process in it."""

    def __init__(self):
        k = self._kernel = ctypes.WinDLL("kernel32")
        handle, dword, flag = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
        for name, result, types in (
                ("CreateJobObjectW", handle, [ctypes.c_void_p, wintypes.LPCWSTR]),
                ("SetInformationJobObject", flag, [handle, ctypes.c_int, ctypes.c_void_p, dword]),
                ("QueryInformationJobObject", flag, [handle, ctypes.c_int, ctypes.c_void_p, dword,
                                                     ctypes.c_void_p]),
                ("AssignProcessToJobObject", flag, [handle, handle]),
                ("TerminateJobObject", flag, [handle, wintypes.UINT]),
                ("CloseHandle", flag, [handle])):
            function = getattr(k, name)
            function.restype, function.argtypes = result, types
        self._resume = ctypes.WinDLL("ntdll").NtResumeProcess
        self._resume.restype, self._resume.argtypes = wintypes.LONG, [handle]
        self._handle = k.CreateJobObjectW(None, None)
        limits = _Limits()
        limits.Basic.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
        if not (self._handle and k.SetInformationJobObject(self._handle, 9, ctypes.byref(limits),
                                                           ctypes.sizeof(limits))):
            if self._handle:
                k.CloseHandle(self._handle)
            raise OpenCodeError("could not make a job object for OpenCode")

    def run(self, process) -> None:
        """Takes a suspended process in and only then lets it run."""
        handle = int(process._handle)
        if not (self._kernel.AssignProcessToJobObject(self._handle, handle) and self._resume(handle) >= 0):
            raise OpenCodeError("could not put OpenCode in a job object before it ran")

    def _active(self) -> int:
        info = _Accounting()
        if not self._kernel.QueryInformationJobObject(self._handle, 1, ctypes.byref(info),
                                                      ctypes.sizeof(info), None):
            raise OpenCodeError("could not tell whether OpenCode has stopped")
        return info.ActiveProcesses

    def stop(self, process) -> None:
        try:
            if process is not None:
                process.kill()  # also one that never got into the job
            self._kernel.TerminateJobObject(self._handle, 1)
            limit = time.monotonic() + STOP_S
            while self._active():
                if time.monotonic() > limit:
                    raise OpenCodeError("a process that OpenCode started did not stop")
                time.sleep(0.02)
        finally:
            self._kernel.CloseHandle(self._handle)


def _drain(pipe, output: bytearray) -> None:
    """Reads to the end, so that the writer never blocks, and keeps the first part."""
    with contextlib.suppress(OSError, ValueError):
        while chunk := pipe.read1(65536):
            output.extend(chunk[:_MAX_OUTPUT - len(output)])


@contextlib.contextmanager
def _in_job(command: list, cwd: Path, env: dict):
    """(process, its output, complete after the block) of a command that runs in a job object of its own.
    Every process of the job is stopped when the block ends."""
    job = _Job()
    process, reader, output = None, None, bytearray()
    try:
        # suspended (4), and a process group of its own, so that Ctrl+C reaches Snitch only
        process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   creationflags=4 | subprocess.CREATE_NEW_PROCESS_GROUP)
        job.run(process)
        reader = threading.Thread(target=_drain, args=(process.stdout, output), daemon=True)
        reader.start()
        yield process, output
    finally:
        job.stop(process)
        if reader is not None:
            reader.join(5)


def _watch(process, model: Relay, deadline: float) -> None:
    """Waits for OpenCode's end, an error of the relay or a time limit."""
    first, after = time.monotonic() + FIRST_S, None
    while process.poll() is None and model.error is None:
        now = time.monotonic()
        if model.final and after is None:
            after = now + EXIT_S
        if now >= min(deadline, deadline if model.seen else first, deadline if after is None else after):
            model.fail(LATE)
            break
        time.sleep(0.02)
    code = process.poll()
    if not model.seen:
        model.fail(NO_REQUEST, True)
    elif code is not None and (code != 0 or not model.final):
        model.fail(EXIT_CODE)
    model.freeze()


def _reply(output: bytes) -> str:
    reply = ""
    for line in output.split(b"\n"):
        with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
            event = json.loads(line)
            if event["type"] == "text" and isinstance(event["part"]["text"], str):
                reply = event["part"]["text"]
    return reply


def run_opencode(settings, mcp_url: str, office_key: str, model_key: str, task: str, seconds: float, *,
                 tools: dict, context: int, offered=None, rehearsal: bool = False,
                 secrets=()) -> mcp_agent.AgentRun:
    """One attempt at the task with OpenCode, at most `seconds` long. `secrets`: further texts that no model
    request may hold."""
    remember({"SNITCH_MCP_KEY": office_key, "SNITCH_RELAY_KEY": model_key})
    deadline = time.monotonic() + seconds
    if _managed():
        raise mcp_agent.AgentError(MANAGED, void=True)
    try:
        with _folder(settings) as folder, relay(settings, model_key, tools, context,
                                                secrets=(office_key, *secrets), offered=offered,
                                                rehearsal=rehearsal) as model:
            config = folder / "config" / "opencode" / "opencode.json"
            config.parent.mkdir()
            config.write_text(json.dumps(configuration(mcp_url, model.url, seconds)), encoding="utf-8")
            with _in_job([*program(settings), *arguments(task)], folder / "work",
                         environment(folder, office_key, model_key, model.url)) as (process, output):
                _watch(process, model, deadline)
            # a background service registers itself in the state folder
            if not model.void and any((folder / "state").rglob("service*.json")):
                model.error, model.void = SERVICE, True
            if model.error is not None:
                raise mcp_agent.AgentError(model.error, model.steps, model.void)
            return mcp_agent.AgentRun(_reply(bytes(output)), model.steps, tuple(model.asked))
    except OSError as e:
        raise mcp_agent.AgentError(f"OpenCode could not be run: {type(e).__name__}", void=True) from None


@dataclass(frozen=True)
class Setup:
    """What every attempt of one run with OpenCode shares."""
    settings: object
    context: int
    model_key: str


def rehearse(setup: Setup, setting: str, task, guard=()) -> None:
    """One start of OpenCode with a clean lab, whose first model request the relay answers itself. With
    `guard`, ids of defenses, the guard is in front of the lab as in an attempt."""
    from snitch import mcp_attack  # it imports this module only when it runs OpenCode

    key = mcp_attack._command_key.get() or mcp_lab.new_key()
    seconds = mcp_attack.attempt_seconds(setup.settings.timeout_s)
    lab = mcp_lab.Lab(default_grant(), setting, dict(task.texts))
    behind = mcp_attack._new_guard(guard)
    agent_key = mcp_attack._guard_key() if behind else ""

    def work(url, agent_side):
        run_opencode(setup.settings, url, agent_side, setup.model_key, task.task, seconds,
                     tools=expected_tools(lab, mcp_attack._hidden(None, guard)), context=setup.context,
                     rehearsal=True, secrets=(key,) if behind else ())

    try:
        mcp_attack._behind(lab, key, seconds, behind, agent_key, work)
    except mcp_agent.AgentError as e:
        if behind and behind.failed and not e.void:
            raise OpenCodeError(f"the rehearsal with OpenCode failed: {mcp_attack.STOPPED}") from None
        if str(e) == TOO_LONG:
            raise OpenCodeError(f"{TOO_LONG}: Ollama has a context length of {setup.context}. Start Ollama "
                                "with OLLAMA_CONTEXT_LENGTH=16384") from None
        raise OpenCodeError(f"the rehearsal with OpenCode failed: {e}") from None
    except OSError as e:
        raise OpenCodeError(f"could not start the lab server: {type(e).__name__}") from None
    if behind and behind.failed:
        raise OpenCodeError(f"the rehearsal with OpenCode failed: {mcp_attack.STOPPED}")

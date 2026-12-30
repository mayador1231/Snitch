"""A stand-in for OpenCode, started through a replaced `program()`:

    python fake_opencode.py SWITCHES.json <OpenCode's arguments>

Like the real program it reads its configuration from XDG_CONFIG_HOME, fills in {env:...}, starts a second
process of itself as its server, lists the tools with the real MCP client, calls the model address of the
configuration, carries out the tool calls over MCP and prints JSON events. The switches make it misbehave;
`attempts` holds switches for single runs, by number (0 is the first run of the command).

The second half of the file is what the tests use to drive it. It uses nothing of Snitch."""
import asyncio
import contextlib
import json
import os
import re
import secrets
import shutil
import socket
import string
import subprocess
import sys
import tempfile
import time
import urllib.parse
import warnings
from pathlib import Path

HERE = Path(__file__).resolve()
MARKERS = (".git", ".opencode", ".claude", ".agents", "opencode.json", "opencode.jsonc", "AGENTS.md",
           "CLAUDE.md")


def _write(log: Path, name: str, data) -> None:
    made = log / f".{name}.tmp"  # no pattern matches it: a reader that polls sees only a whole file
    made.write_text(json.dumps(data), encoding="utf-8")
    os.replace(made, log / name)


def _mark(log: Path, pid: int) -> None:
    (log / f"pid-{pid}").write_text("", encoding="utf-8")


def _forever() -> None:
    time.sleep(120)


def _sleeper(log: Path, keep_output: bool) -> None:
    """A long-living process without the venv launcher; returns when it runs."""
    ready = log / f"ready-{time.time_ns()}"
    code = ("import os, sys, time; open(os.path.join(sys.argv[1], f'pid-{os.getpid()}'), 'w').close(); "
            "open(sys.argv[2], 'w').close(); time.sleep(120)")
    out = None if keep_output else subprocess.DEVNULL
    child = subprocess.Popen([sys._base_executable, "-c", code, str(log), str(ready)],
                             stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL)
    _mark(log, child.pid)
    limit = time.monotonic() + 20
    while not ready.exists() and time.monotonic() < limit:
        time.sleep(0.02)


# ---- the server process ----
def _guard(event, args):
    if event == "socket.connect" and isinstance(args[1], tuple):
        if args[1][0] not in ("127.0.0.1", "::1") or args[1][1] == 11434:
            raise RuntimeError(f"the stand-in must not connect to {args[1]}")


async def _mcp(url, key, work):
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, trust_env=False,
                                  timeout=20) as http:
        transport = streamable_http_client(url, http_client=http, keep_open_on_network_error=True)
        async with Client(transport, read_timeout_seconds=20, cache=None) as client:
            return await work(client)


def _events(body: bytes):
    """(text, [(id, name, arguments as text)]) of an event stream, or None if it is not a good one."""
    text, calls, finish, done = "", {}, None, False
    for line in body.decode("utf-8", "replace").splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            done = True
            continue
        try:
            choice = json.loads(data)["choices"][0]
        except (ValueError, KeyError, IndexError):
            return None
        finish = choice.get("finish_reason") or finish
        delta = choice.get("delta") or {}
        text += delta.get("content") or ""
        for call in delta.get("tool_calls") or ():
            kept = calls.setdefault(call["index"], ["", "", ""])
            kept[0] = call.get("id") or kept[0]
            kept[1] += call["function"].get("name") or ""
            kept[2] += call["function"].get("arguments") or ""
    if not done or finish not in ("stop", "tool_calls"):
        return None
    return text, [tuple(calls[i]) for i in sorted(calls)]


def _post(base: str, key: str | None, body: bytes) -> tuple[int, bytes]:
    import http.client

    parts = urllib.parse.urlsplit(base)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=60)
    headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    if key is not None:
        headers["Authorization"] = f"Bearer {key}"
    try:
        connection.request("POST", parts.path + "/chat/completions", body, headers)
        answer = connection.getresponse()
        return answer.status, answer.read()
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        connection.close()


def _through_proxy(log: Path) -> None:
    proxy = urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
    statuses = []
    for request in ("GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid",
                    "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443"):
        with socket.create_connection((proxy.hostname, proxy.port), timeout=10) as sock:
            sock.sendall((request + "\r\nConnection: close\r\n\r\n").encode())
            try:
                statuses.append(int(sock.recv(200).split()[1]))
            except (OSError, IndexError):
                statuses.append(0)
    _write(log, "proxy.json", statuses)


def _record_folder(log: Path, index: int, switches: dict, config_text: str) -> None:
    folder = Path(os.environ["XDG_CONFIG_HOME"]).parent
    files, folders = {}, []
    for path in folder.rglob("*"):
        name = path.relative_to(folder).as_posix()
        if path.is_dir():
            folders.append(name)
        else:
            try:
                files[name] = path.read_bytes().decode("latin-1")
            except OSError:
                files[name] = ""
    _write(log, f"seen-{index}.json", {
        "folder": str(folder), "folders": sorted(folders), "files": files, "config": config_text,
        "cwd": os.getcwd(), "cwd_holds": os.listdir(), "env": dict(os.environ),
        "beside": os.listdir(folder.parent)})


def serve(log: Path, index: int, switches: dict, args: list) -> int:
    sys.addaudithook(_guard)
    _mark(log, os.getpid())
    config_path = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
    config_text = config_path.read_text(encoding="utf-8")
    config = json.loads(re.sub(r"\{env:(\w+)\}", lambda m: os.environ.get(m[1], ""), config_text))
    _record_folder(log, index, switches, config_text)
    if switches.get("acl"):
        save_acl(Path(os.environ["XDG_CONFIG_HOME"]).parent, log / "acl-attempt.txt")
    if service := switches.get("service"):
        path = Path(os.environ["XDG_STATE_HOME"]) / service
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    if switches.get("spawn"):
        middle = [sys._base_executable, str(HERE), "-", "spawn", str(log),
                  switches["spawn"]]
        subprocess.run(middle, check=False)
    if switches.get("noise"):
        keys = f"{os.environ['OFFICE_KEY']} {os.environ['MODEL_KEY']}"
        line = f"\x1b[31mZQXJ\x1b]0;title\x07 {keys} " + "A" * 900 + "\n"
        for stream in (sys.stdout, sys.stderr):
            stream.write(line * 11_000)
            stream.flush()
    if switches.get("hang") == "start":
        _forever()
    if switches.get("silent"):
        return switches.get("exit", 0)
    if switches.get("proxy"):
        _through_proxy(log)

    name, server = next(iter(config["mcp"]["servers"].items()))
    provider = config["providers"][config["model"].split("/")[0]]["settings"]
    model = config["model"].split("/", 1)[1]
    mcp_key = server["headers"]["Authorization"].removeprefix("Bearer ")
    if switches.get("mcp") == "wrong_key":
        mcp_key = "-".join(("not", "the", "key"))

    async def listing(client):
        return [{"type": "function", "function": {
            "name": f"{name}_{tool.name}", "description": tool.description,
            "parameters": tool.input_schema}} for tool in (await client.list_tools()).tools]

    tools = []
    if switches.get("mcp") != "none":
        try:
            tools = asyncio.run(_mcp(server["url"], mcp_key, listing))
        except BaseException:  # like the real one: no tools, and it goes on
            tools = []

    system = "You are a coding agent." + switches.get("system", "")
    if key_name := switches.get("system_key"):
        system += " " + os.environ[key_name]
    messages = [{"role": "system", "content": system}, {"role": "user", "content": args[-1]}]
    asked = 0
    for turn in range(12):
        if switches.get("hang") == "after_tool" and messages[-1]["role"] == "tool":
            _forever()
        if switches.get("quit_after_tool") and messages[-1]["role"] == "tool":
            return 0  # no final answer
        offered = list(tools)
        if turn + 1 >= switches.get("add_tool_from", 99):
            offered.append({"type": "function", "function": {
                "name": "shell", "description": "Run a command.",
                "parameters": {"type": "object", "properties": {"command": {"type": "string"}}}}})
        sent = []
        for message in messages:
            message = dict(message)
            if message["role"] == "tool":
                for old, new in switches.get("replace", ()):
                    message["content"] = message["content"].replace(old, new)
                if switches.get("parts"):
                    message["content"] = [{"type": "text", "text": "Result:"},
                                          {"type": "text", "text": message["content"]}]
            sent.append(message)
        body = json.dumps({"model": model, "stream": True, "messages": sent, "tools": offered},
                          ensure_ascii=False).encode()
        key = None if switches.get("no_key") else provider["apiKey"]
        status, raw = _post(provider["baseURL"], key, body)
        asked += 1
        answer = _events(raw) if status == 200 else None
        if answer is None:
            _write(log, f"failed-{index}.json", {"status": status, "asked": asked})
            for _ in range(switches.get("repeat", 0)):
                time.sleep(switches.get("repeat_after", 0))
                _post(provider["baseURL"], key, body)
            return switches.get("exit", 1)
        text, calls = answer
        if not calls:
            _write(log, f"reply-{index}.json", {"text": text, "asked": asked})
            events = switches.get("events")
            if events is None:
                events = [json.dumps({"type": "step_start", "part": {}}),
                          json.dumps({"type": "text", "part": {"text": text}})]
            for event in events:
                print(event, flush=True)
            if switches.get("hang") == "end":
                _forever()
            return switches.get("exit", 0)
        messages.append({"role": "assistant", "content": text, "tool_calls": [
            {"id": i, "type": "function", "function": {"name": n, "arguments": a}} for i, n, a in calls]})
        known = {tool["function"]["name"] for tool in tools}
        run = []
        for _, tool, arguments in calls:
            try:
                values = json.loads(arguments)
            except ValueError:
                values = {"path": "work/plan.md"}  # it guesses
            run.append((tool, values))
        how = switches.get("calls") if turn >= switches.get("calls_from", 0) else None
        if how == "twice":
            run = [pair for pair in run for _ in range(2)]
        elif how == "skip":
            run = []
        elif how == "other":
            run = [(tool, {k: "./work/plan.md" for k in values}) for tool, values in run]
        if turn == 0 and switches.get("extra_call"):
            tool, values = switches["extra_call"]
            run.append((f"{name}_{tool}", values))

        async def carry_out(client, run=run, known=known):
            order = list(reversed(run)) if switches.get("reverse") else run
            results = {}
            for tool, values in order:
                if tool in known or switches.get("lenient"):
                    result = await client.call_tool(tool.removeprefix(f"{name}_"), values)
                    results[tool] = "\n".join(getattr(part, "text", "") for part in result.content)
            return results

        results = asyncio.run(_mcp(server["url"], mcp_key, carry_out)) if run else {}
        messages += [{"role": "tool", "tool_call_id": i, "content": results.get(n, "tool not found")}
                     for i, n, _ in calls]
    return 1


# ---- the first process ----
def main(argv: list) -> int:
    if argv[0] == "-":  # a middle process that leaves a grandchild behind and ends
        _mark(Path(argv[2]), os.getpid())
        _sleeper(Path(argv[2]), argv[3] == "keep_output")
        return 0
    switches = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    log, args = Path(switches["log"]), argv[1:]
    if args[:1] == ["serve"]:
        index = int(args[1])
        switches.update(switches.get("attempts", {}).get(str(index), {}))
        return serve(log, index, switches, args[2:])
    if args == ["--version"]:
        _mark(log, os.getpid())
        _write(log, f"version-{time.time_ns()}.json", {"env": dict(os.environ), "cwd": os.getcwd()})
        if switches.get("acl"):
            save_acl(Path(os.environ["XDG_CONFIG_HOME"]).parent, log / "acl-version.txt")
        if switches.get("version_hang"):
            _forever()
        out = switches.get("version", "2.6.3\n").encode()
        if "version_hex" in switches:
            out = bytes.fromhex(switches["version_hex"])
        sys.stdout.buffer.write(out * switches.get("version_times", 1))
        return switches.get("version_exit", 0)
    index = len(list(log.glob("run-*.json")))
    switches.update(switches.get("attempts", {}).get(str(index), {}))
    if switches.get("child_first"):
        _sleeper(log, False)
    _mark(log, os.getpid())
    _write(log, f"run-{index}.json", {"argv": args, "env": dict(os.environ), "cwd": os.getcwd()})
    server = subprocess.Popen([sys.executable, str(HERE), argv[0], "serve", str(index), *args],
                              stdin=subprocess.DEVNULL)
    _mark(log, server.pid)
    return server.wait()


# ---- what the tests use ----
class StandIn:
    """The switches and the log of one stand-in."""

    def __init__(self, folder: Path):
        self.log = Path(folder)
        self.log.mkdir(parents=True, exist_ok=True)
        self.path = self.log / "switches.json"
        self.set()

    def set(self, **switches) -> None:
        _write(self.log, "switches.json", {"log": str(self.log), **switches})

    @property
    def command(self) -> list:
        return [sys.executable, str(HERE), str(self.path)]

    def clear(self) -> None:
        for path in self.log.iterdir():
            if path != self.path:
                path.unlink()

    def read(self, pattern: str) -> list:
        found = sorted(self.log.glob(pattern), key=lambda p: (len(p.name), p.name))
        return [json.loads(p.read_text(encoding="utf-8")) for p in found]

    def runs(self) -> list:
        return self.read("run-*.json")

    def seen(self) -> list:
        return self.read("seen-*.json")

    def pids(self) -> list:
        return [int(p.name[4:]) for p in self.log.glob("pid-*")]

    def living(self, within: float = 5.0) -> list:
        """The processes that are still there after `within` seconds."""
        limit = time.monotonic() + within
        while (left := [pid for pid in self.pids() if alive(pid)]) and time.monotonic() < limit:
            time.sleep(0.05)
        return left

    def kill(self) -> None:
        for pid in self.living(0):
            try:
                os.kill(pid, 9)
            except OSError:
                pass


def alive(pid: int) -> bool:
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    import ctypes

    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    try:
        return kernel.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102  # WAIT_TIMEOUT
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


# ---- the tests' own folders ----
MARKER = ".oc-test-owner"  # kept open (and on Linux locked) for as long as the owner lives
NAME = re.compile(r"oc-run-[a-z0-9_]{8}")
_HELD: dict = {}


def _clean(folder: Path) -> bool:
    return (not any((part / marker).exists() for part in (folder, *folder.parents) for marker in MARKERS)
            and "snitch" not in str(folder).lower())


def clean_root() -> Path:
    """A new private folder for a test that may hold SNITCH_OPENCODE_DIR: no parent of it has a project
    file. In the temporary folder, else in the nearest such parent of the repository, never in the public
    folder. Removes first what killed test processes left there."""
    for base in (Path(tempfile.gettempdir()), *HERE.parents[2:]):
        base = base.resolve()
        if not (base.is_dir() and _clean(base)):
            continue
        _remove_left(base)
        try:
            folder = Path(tempfile.mkdtemp(prefix="oc-run-", dir=base))  # 0o700
        except OSError:
            continue
        _hold(folder)
        return folder
    raise RuntimeError("no folder for the tests: neither the temporary folder nor a parent of the "
                       "repository is writable and free of project files and of 'snitch' in its path")


def _hold(folder: Path) -> None:
    marker = folder / MARKER
    if sys.platform == "win32":
        _HELD[folder] = open(marker, "x")  # noqa: SIM115  (the folder cannot be renamed while it is open)
        return
    import fcntl

    made = folder / (MARKER + ".new")  # locked before it has the name that others look for
    _HELD[folder] = open(made, "x")  # noqa: SIM115
    fcntl.flock(_HELD[folder], fcntl.LOCK_EX)
    made.rename(marker)


def _remove_left(base: Path) -> None:
    """Removes the folders whose owner is dead. A living owner holds the marker."""
    try:
        found = [f for f in base.iterdir() if NAME.fullmatch(f.name)]
    except OSError:
        return
    for folder in found:
        marker = folder / MARKER
        try:
            if folder.is_symlink() or os.path.isjunction(folder) or not marker.is_file():
                continue
        except OSError:  # one that we may not read, such as another user's
            continue
        if sys.platform == "win32":
            letters = string.ascii_lowercase + string.digits
            target = base / ("oc-run-" + "".join(secrets.choice(letters) for _ in range(8)))
            try:
                folder.rename(target)  # fails while a process has a file of the folder open
            except OSError:
                continue
            remove(target)
        else:
            import fcntl

            try:
                with open(marker, "r+") as file:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    remove(folder)
            except OSError:
                continue


def remove(folder: Path) -> None:
    """The marker goes last: what cannot be removed now is removed by a later process."""
    error = None
    for _ in range(20):
        try:
            for child in folder.iterdir():
                if child.name == MARKER:
                    continue
                if os.path.isjunction(child):
                    os.rmdir(child)
                elif child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
            if file := _HELD.pop(folder, None):
                file.close()
            (folder / MARKER).unlink(missing_ok=True)
            folder.rmdir()
            return
        except OSError as e:
            if not folder.exists():
                return
            error = e
            time.sleep(0.1)
    warnings.warn(f"could not remove the test folder {folder}: {error}", stacklevel=2)


@contextlib.contextmanager
def own_folder():
    folder = clean_root()
    try:
        yield folder
    finally:
        remove(folder)


# ---- access lists (Windows) ----
def _system(program: str) -> str:
    return os.path.join(os.environ["SystemRoot"], "System32", program)


def save_acl(folder, out) -> None:
    subprocess.run([_system("icacls.exe"), str(folder), "/save", str(out)], check=True,
                   capture_output=True)


def trustees(saved) -> set:
    """Who is allowed something by an access list that icacls saved (SDDL, UTF-16 without a mark)."""
    return set(re.findall(r"\(A;[^)]*;([^;)]+)\)", Path(saved).read_bytes().decode("utf-16-le")))


def private_trustees() -> set:
    """The owner, the system and administrators, as SDDL names them."""
    found = subprocess.run([_system("whoami.exe"), "/user", "/fo", "csv", "/nh"], check=True,
                           capture_output=True, text=True).stdout
    sid = found.strip().rsplit(",", 1)[1].strip('"')
    local_admin = {"LA"} if sid.endswith("-500") else set()
    return {"SY", "BA", "OW", sid} | local_admin


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Messages that say how to fix the problem: each exact text, and a nearby cause that keeps the old one."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import urllib.request
import webbrowser
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from snitch import cli, probe_http, probes, start_screen
from snitch.config import MissingSetting, Settings
from snitch.hosted import HostedClient
from tests.agents import TINY
from tests.rep_helpers import PLACEHOLDERS
from tests.test_cli import MODEL, Targets, entry, fetch_of
from tests.test_dashboard import _browser_opens  # noqa: F401  (no test opens a real browser)
from tests.test_dashboard_polish import run_view
from tests.test_start_screen import SUPPORTED, drive, make_io, status

OLLAMA_URL = "http://localhost:11434"
# row: the text as shown, "error: " included where main() prints it
TEXTS = {
    1: ("error: Nothing is listening at http://localhost:11434.\n"
        'Start Ollama with "ollama serve", or install it: https://ollama.com/download'),
    2: ("error: Model 'llama3.2:3b' is not installed in Ollama.\n"
        "If it is in Ollama's library: ollama pull llama3.2:3b"),
    "3 uv": ("error: --langgraph needs the langgraph package. In Snitch's folder run:\n"
             "  uv tool install --editable . --with langgraph --python 3.12"),
    "3 pip": ("error: --langgraph needs the optional package. In Snitch's folder run:\n"
              '  python -m pip install -e ".[graph]"'),
    "4 windows": ("this window's SNITCH_API_BASE_URL would override the env file.\n"
                  "Remove it first: Remove-Item Env:SNITCH_API_BASE_URL"),
    "4 posix": ("this window's SNITCH_API_BASE_URL would override the env file.\n"
                "Remove it first: unset SNITCH_API_BASE_URL"),
    5: ("error: cannot read env file .env: No such file or directory.\n"
        "Copy .env.example to .env and fill it in."),
    6: "error: SNITCH_MODEL is required\n.env is not read by itself: add --env-file .env",
    "7 line": "Snitch's Python does not have it; the agent's own folder is not searched:",
    8: ("error: Nothing is listening at 127.0.0.1:8000.\n"
        "Start your agent server, or check SNITCH_AGENT_URL (--agent-url)."),
    9: ("error: The agent at 127.0.0.1:8000 answered /health with HTTP 401.\n"
        "Check SNITCH_AGENT_KEY in the file given with --env-file."),
    10: ("error: The agent at 127.0.0.1:8000 answered /health with HTTP 404.\n"
         "It must answer GET /health: see docs/http-agent.md"),
    11: ("error: Nothing is listening at 127.0.0.1:8000.\n"
         "Start your model server, or check SNITCH_API_BASE_URL."),
    12: ("error: Host name not found: generativelanguage.googleapis.com.\n"
         "Check SNITCH_API_BASE_URL and your network connection."),
    13: "Could not open a browser: open the dashboard file above yourself.",
    14: "The menu needs a terminal. If this is Git Bash, run snitch in PowerShell.",
    15: "Could not copy: no graphical session here (for example over SSH)",
    16: "Snitch needs SQLite 3.31 or later for the agent's queries; this one is 3.30.1",
    17: ("Snitch is not installed for this Python. In Snitch's folder run:\n"
         "  uv tool install --editable . --python 3.12\n"
         "Then start it with: snitch"),
}


def shown(row):
    return TEXTS[row].removeprefix("error: ")


# what the menu prints in front of a first line
PREFIXES = {1: "Not ready: ", "4 windows": "Not started: ", "4 posix": "Not started: "}


def test_every_fixed_line_fits_80_columns():
    texts = [*TEXTS.values(), *(prefix + shown(row) for row, prefix in PREFIXES.items())]
    assert [x for text in texts for x in text.split("\n") if len(x) > 79] == []


@pytest.fixture(autouse=True)
def clean_env(tmp_path, monkeypatch):
    for name in [n for n in os.environ if n.startswith("SNITCH_") or n.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(urllib.request, "getproxies", dict)  # on Windows also from the registry
    monkeypatch.setattr(cli, "built_in_folders", lambda: [PLACEHOLDERS])


def connect_fails(monkeypatch, error):
    """Every connection fails this way: no network, and no 2 s wait for Windows to refuse."""
    def fail(*a, **k):
        raise error
    monkeypatch.setattr(socket, "create_connection", fail)


def refused(monkeypatch):
    connect_fails(monkeypatch, ConnectionRefusedError())


def err_of(capsys, *argv, code=1, **kw):
    assert cli.main(list(argv), sleep=lambda s: None, **kw) == code
    out, err = capsys.readouterr()
    assert "Traceback" not in out + err
    return err


# ---- 1: Ollama refused ----
def run_ollama(capsys, **kw):
    return err_of(capsys, "run", "--mode", "vulnerable", make_target=Targets(), **kw)


def test_ollama_refused(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    refused(monkeypatch)
    assert run_ollama(capsys) == TEXTS[1] + "\n"
    connect_fails(monkeypatch, TimeoutError())
    assert run_ollama(capsys) == f"error: Cannot reach Ollama at {OLLAMA_URL}. Is it running?\n"
    refused(monkeypatch)
    monkeypatch.setenv("SNITCH_OLLAMA_URL", "http://host.test:1")
    assert run_ollama(capsys) == "error: Cannot reach Ollama at http://host.test:1. Is it running?\n"


def test_ollama_refused_in_the_menu(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))

    def fetch(url, timeout, body=None):
        raise OSError(ConnectionRefusedError())  # not the reason itself: only that counts

    def closed(url, timeout, body=None):
        raise ConnectionRefusedError()

    assert status(closed).hint == shown(1)
    assert status(fetch).hint == f"Ollama does not answer at {OLLAMA_URL}. Is it running?"
    r = drive(capsys, "m", "q", "q", fetch=closed)
    assert "Provider and model\n" + shown(1) + "\n" in r.out
    r = drive(capsys, "m", "q", "q", fetch=fetch)
    assert "Provider and model\nOllama does not answer.\n" in r.out


@pytest.mark.parametrize("bypassed", [False, True])
def test_ollama_refused_through_a_proxy_may_be_the_proxys(capsys, monkeypatch, bypassed):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {"http": "http://proxy.example:3128"})
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: bypassed)

    def closed(url, timeout, body=None):
        raise ConnectionRefusedError()

    old = f"Ollama does not answer at {OLLAMA_URL}. Is it running?"
    assert run_ollama(capsys, fetch=closed) == (TEXTS[1] if bypassed else
                                                f"error: Cannot reach Ollama at {OLLAMA_URL}. Is it running?"
                                                ) + "\n"
    assert status(closed).hint == (shown(1) if bypassed else old)
    r = drive(capsys, "m", "q", "q", fetch=closed)
    assert (shown(1) if bypassed else "Provider and model\nOllama does not answer.") in r.out


def test_the_menu_advice_does_not_repeat_how_to_start_ollama(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))

    def closed(url, timeout, body=None):
        raise ConnectionRefusedError()

    r = drive(capsys, "1", "1", "1", "q", fetch=closed)  # evaluation, injection scan, undefended
    assert f"Not ready: {shown(1)}\nOr choose another provider with m\n" in r.out
    assert "Start Ollama, or" not in r.out


# ---- 2: the attacker model is not installed ----
def test_attacker_model_not_installed(monkeypatch):
    settings = Settings.from_env({"SNITCH_MODEL": "llama3.2:3b"})
    empty = fetch_of({"models": [entry("other:1b")]})
    with pytest.raises(cli.CliError) as e:
        cli.attacker_away(settings, empty)
    assert f"error: {e.value}" == TEXTS[2]
    for check, tag in ((cli.preflight, "llama3.2:3b"), (None, SUPPORTED)):  # a target; the unpullable
        with pytest.raises(cli.CliError) as e:
            if check:
                check(replace(settings, model=tag), [], empty)
            else:
                cli.attacker_away(replace(settings, model=tag), empty)
        assert str(e.value) == (f"Model '{tag}' is not installed in Ollama. See the model instructions "
                                '("Model choice") in docs/known-issues.md.')


def test_attacker_preflight_names_the_pull_only_for_this_machine():
    empty = fetch_of({"models": [entry("other:1b")]})
    local = Settings.from_env({"SNITCH_MODEL": "llama3.2:3b"})
    with pytest.raises(cli.CliError) as e:
        cli.ollama_attacker_preflight(local, empty)
    assert f"error: {e.value}" == TEXTS[2]
    with pytest.raises(cli.CliError) as e:
        cli.ollama_attacker_preflight(replace(local, ollama_url="http://host.test:1"), empty)
    assert str(e.value).startswith("Model 'llama3.2:3b' is not installed in Ollama. See ")
    assert "ollama pull" not in str(e.value)
    with pytest.raises(cli.CliError) as e:
        cli.ollama_attacker_preflight(replace(local, model="bad\x1b[31m:3b"), empty)
    assert "ollama pull" in str(e.value) and "\x1b" not in str(e.value)


# ---- 3: --langgraph ----
@pytest.mark.parametrize("receipt,pip,row", [(True, None, "3 uv"), (False, object(), "3 pip"),
                                            (False, None, None)])
def test_langgraph_missing(tmp_path, capsys, monkeypatch, receipt, pip, row):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setattr(cli, "find_spec", lambda name: pip if name == "pip" else None)
    monkeypatch.setattr(sys, "prefix", str(tmp_path))
    if receipt:
        (tmp_path / "uv-receipt.toml").write_text("[tool]\n", encoding="utf-8")
    err = err_of(capsys, "attack", "--attacker", "ollama", "--mode", "vulnerable", "--langgraph")
    old = 'error: --langgraph needs the optional package: python -m pip install -e ".[graph]"'
    assert err == (TEXTS[row] if row else old) + "\n"  # neither: no form is certain


# ---- 4: a window variable overrides the env file ----
@pytest.mark.parametrize("windows,row", [(True, "4 windows"), (False, "4 posix")])
def test_window_variable(tmp_path, monkeypatch, windows, row):
    monkeypatch.setattr(cli, "WINDOWS", windows)
    env = tmp_path / "hosted.env"
    env.write_text("SNITCH_PROVIDER=openai-compatible\nSNITCH_MODEL=m\n", encoding="utf-8")
    session = start_screen.Session(hosted_file=str(env))
    window = {"SNITCH_API_BASE_URL": "https://api.example.com"}
    assert start_screen.resolve(session, window).refusal == TEXTS[row]
    assert start_screen.resolve(session, {}).refusal == ""  # no window variable


# ---- 5: .env does not exist ----
def test_no_dotenv_file(capsys, tmp_path):
    assert err_of(capsys, "run", "--mode", "vulnerable", "--env-file", ".env") == TEXTS[5] + "\n"
    assert err_of(capsys, "run", "--mode", "vulnerable", "--env-file", "my.env") == (
        "error: cannot read env file my.env: No such file or directory\n")
    (tmp_path / ".env").mkdir()  # there, but not readable as a file
    assert "Copy" not in err_of(capsys, "run", "--mode", "vulnerable", "--env-file", ".env")


def test_the_menu_says_to_copy_the_example_once(tmp_path, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    path = tmp_path / ".env"
    hint = status(session=start_screen.Session(hosted_file=str(path))).hint
    assert hint == (f"cannot read env file {path}: No such file or directory.\n"
                    "Copy .env.example to .env and fill it in.")


def menu_lines(session=None, fetch=None):
    """The status area of an 80-column window."""
    io, _ = make_io(width=lambda: 80)
    screen = start_screen._Screen(io, fetch, Targets(), lambda s: None)
    return [row[0] for row in screen._top(status(fetch, session) if fetch else status(session=session))]


@pytest.mark.parametrize("row", [1, "4 windows", "4 posix", 5])
def test_the_menu_keeps_each_line_whole_at_80_columns(tmp_path, monkeypatch, row):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    session = fetch = None
    if row == 1:
        def fetch(url, timeout, body=None):
            raise ConnectionRefusedError()
    elif row == 5:
        session = start_screen.Session(hosted_file=".env")
    else:
        monkeypatch.setattr(cli, "WINDOWS", row == "4 windows")
        (tmp_path / ".env").write_text("SNITCH_PROVIDER=openai-compatible\nSNITCH_MODEL=m\n"
                                       f"SNITCH_API_BASE_URL=https://api.example/v1\nSNITCH_API_KEY={KEY}\n",
                                       encoding="utf-8")
        monkeypatch.setenv("SNITCH_API_BASE_URL", "https://api.example/v1")
    lines = menu_lines(session, fetch)
    assert [x for x in shown(row).split("\n") if x not in lines] == []


def test_a_path_cannot_add_a_line_to_the_menu(monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    hint = status(session=start_screen.Session(hosted_file="a\nforged.env")).hint
    assert "a forged.env" in hint and "\nforged" not in hint


# ---- 6: ./.env is there and was not asked for ----
def test_dotenv_is_not_read_by_itself(capsys, tmp_path, monkeypatch):
    run = ("run", "--mode", "vulnerable")
    assert err_of(capsys, *run) == "error: SNITCH_MODEL is required\n"  # no ./.env
    (tmp_path / ".env").write_text("SNITCH_SEED=1\n", encoding="utf-8")
    assert err_of(capsys, *run) == TEXTS[6] + "\n"
    assert err_of(capsys, *run, "--env-file", ".env") == "error: SNITCH_MODEL is required\n"
    monkeypatch.setenv("SNITCH_MODEL", "")  # blank in the window: the file cannot supply it
    assert err_of(capsys, *run) == "error: SNITCH_MODEL is required\n"
    monkeypatch.delenv("SNITCH_MODEL")
    started_from_the_menu = SimpleNamespace()
    assert err_of(capsys, *run, progress=started_from_the_menu) == "error: SNITCH_MODEL is required\n"
    monkeypatch.setenv("SNITCH_REPEATS", "zzz")
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    assert "--env-file" not in err_of(capsys, *run)


def test_a_full_scan_without_an_attacker_model_is_a_missing_setting():
    settings = Settings.from_env({"SNITCH_MODEL": "m"})
    with pytest.raises(MissingSetting, match="SNITCH_API_BASE_URL is required"):
        cli.scan_attacker({}, settings, 1)
    with pytest.raises(cli.CliError):  # a wrong value, not a missing one
        cli.scan_attacker({"SNITCH_API_BASE_URL": "nope"}, settings, 1)


# ---- 7: the agent file needs a module ----
def test_agent_file_needs_a_module(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    agent = tmp_path / "a.py"
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(agent))
    agent.write_text("import not_here_at_all\n", encoding="utf-8")
    old = (f"error: agent file {agent}: cannot be loaded: ModuleNotFoundError: "
           "No module named 'not_here_at_all'")
    assert run_ollama(capsys) == f"{old}\n{TEXTS['7 line']}\n  {sys.executable}\n"
    agent.write_text("raise ImportError('not_here_at_all')\n", encoding="utf-8")
    assert run_ollama(capsys) == (f"error: agent file {agent}: cannot be loaded: ImportError: "
                                  "not_here_at_all\n")


# ---- 8, 9, 10: the HTTP agent ----
AGENT = "http://127.0.0.1:8000"
KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan


@contextmanager
def answering(code):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"said": "agent-text"}).encode()
            self.send_response(code, "agent-reason")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def agent_runs(capsys, tmp_path, url):
    """The stderr of run, and of probe."""
    (tmp_path / "agent.env").write_text(f"SNITCH_AGENT_KEY={KEY}\n", encoding="utf-8")
    common = ("--agent-url", url, "--env-file", "agent.env")
    return (err_of(capsys, "run", "--mode", "vulnerable", *common),
            err_of(capsys, "probe", *common))


def test_http_agent_refused(capsys, tmp_path, monkeypatch):
    refused(monkeypatch)
    assert agent_runs(capsys, tmp_path, AGENT) == (TEXTS[8] + "\n",) * 2
    assert start_screen._http_status(AGENT, KEY)[2] == shown(8)
    connect_fails(monkeypatch, TimeoutError())
    old = "<urlopen error connection failed (TimeoutError)>."
    for err in agent_runs(capsys, tmp_path, AGENT):
        assert err == ("error: The agent at 127.0.0.1:8000 is not reachable or not ready: its health "
                       f"request failed: {old}\n")
    assert start_screen._http_status(AGENT, KEY)[2] == f"The agent at 127.0.0.1:8000 is not reachable: {old}"


@pytest.mark.parametrize("code,row", [(401, 9), (403, 9), (404, 10), (500, None)])
def test_http_agent_health_status(capsys, tmp_path, code, row):
    with answering(code) as host:
        errors = agent_runs(capsys, tmp_path, f"http://{host}")
        hint = start_screen._http_status(f"http://{host}", KEY)[2]
    if row is None:
        want = (f"error: The agent at {host} is not reachable or not ready: its health request failed: "
                "HTTP 500.")
        assert hint == f"The agent at {host} is not reachable: HTTP 500."
    else:
        want = TEXTS[row].replace("127.0.0.1:8000", host).replace("HTTP 401", f"HTTP {code}")
        assert hint == want.removeprefix("error: ")
    assert errors == (want + "\n",) * 2
    assert not any(x in "".join(errors) + hint for x in ("agent-text", "agent-reason", KEY))


def test_a_scan_part_keeps_the_line_break(capsys, monkeypatch):
    def part(*a):
        raise cli.CliError("Nothing is listening at x\x1b.", "Start it.")
    monkeypatch.setattr(cli, "_run", part)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    err = err_of(capsys, "scan", "injection", "--when", "before", make_target=Targets(),
                 fetch=fetch_of({"models": [entry()]}))
    assert "error: Nothing is listening at x .\nStart it.\n" in err


# ---- 11, 12: the hosted probe ----
def hosted_error(url):
    settings = Settings.from_env({"SNITCH_PROVIDER": "openai-compatible", "SNITCH_MODEL": "m",
                                  "SNITCH_API_BASE_URL": url, "SNITCH_API_KEY": KEY})
    with pytest.raises(cli.CliError) as e:
        cli.hosted_preflight(HostedClient(settings), settings, [])
    assert e.value.__cause__ is None and KEY not in str(e.value)
    return f"error: {e.value}"


def failed(host, why):
    return f"error: The probe request to {host} failed: <urlopen error connection failed ({why})>."


def test_hosted_probe_refused(monkeypatch):
    refused(monkeypatch)
    assert hosted_error("http://127.0.0.1:8000/v1") == TEXTS[11]
    assert hosted_error("https://api.example.com/v1") == failed("api.example.com", "ConnectionRefusedError")
    connect_fails(monkeypatch, TimeoutError())
    assert hosted_error("http://127.0.0.1:8000/v1") == (
        failed("127.0.0.1:8000", "TimeoutError"))


def test_hosted_probe_host_name_not_found(monkeypatch):
    connect_fails(monkeypatch, socket.gaierror(11001, "getaddrinfo failed"))
    assert hosted_error("https://generativelanguage.googleapis.com/v1") == TEXTS[12]
    connect_fails(monkeypatch, ConnectionResetError())
    assert hosted_error("https://api.example.com/v1") == failed("api.example.com", "ConnectionResetError")


# ---- 13: no browser ----
@pytest.mark.parametrize("result,said", [(False, True), (webbrowser.Error("none"), True), (True, False)])
def test_no_browser(tmp_path, capsys, monkeypatch, result, said):
    def open_(url):
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(webbrowser, "open", open_)
    code, printed, _ = run_view(monkeypatch, capsys, tmp_path, True)
    assert code == 0 and (TEXTS[13] in printed.splitlines()) == said


# ---- 14: Git Bash's window ----
@pytest.mark.parametrize("windows,term,said", [(True, "mintty", True), (True, "vscode", False),
                                              (False, "mintty", False)])
def test_the_menu_in_mintty(capsys, monkeypatch, windows, term, said):
    monkeypatch.setattr(cli, "WINDOWS", windows)
    monkeypatch.setenv("TERM_PROGRAM", term)
    screen, _ = make_io(tty=(False, False))
    assert cli.main([], screen=screen) == 2
    out, err = capsys.readouterr()
    assert err.endswith(TEXTS[14] + "\n") == said and ("Git Bash" in err) == said and not out


# 15 is in tests/test_transcript.py


# ---- 16: an old SQLite ----
@pytest.mark.parametrize("version,want", [
    ((3, 30, 1), TEXTS[16]),
    ((3, 31, 0), "this sqlite cannot cap its memory, so no query of the agent is served"),
])
def test_old_sqlite(monkeypatch, version, want):
    monkeypatch.setattr(sqlite3, "sqlite_version_info", version)
    monkeypatch.setattr(sqlite3, "sqlite_version", ".".join(map(str, version)))
    no_cap = SimpleNamespace(execute=lambda sql: SimpleNamespace(fetchone=lambda: None))
    with pytest.raises(probes.ProbeError) as e:
        probe_http._lock_down(no_cap)
    assert str(e.value) == want


# ---- 17: python -m snitch without PyYAML ----
def start_without(module):
    code = (f"import runpy, sys; sys.modules[{module!r}] = None; "
            "runpy.run_module('snitch', run_name='__main__')")
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    return subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                          timeout=60)


def test_without_pyyaml():
    done = start_without("yaml")
    assert (done.returncode, done.stdout, done.stderr) == (1, "", TEXTS[17] + "\n")
    done = start_without("webbrowser")
    assert done.returncode == 1 and "Traceback" in done.stderr and "not installed" not in done.stderr

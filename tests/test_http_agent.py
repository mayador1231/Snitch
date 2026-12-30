"""The HTTP adapter (docs/http-agent.md), against the reference server on 127.0.0.1. No model."""
import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from snitch import cli, hosted, start_screen
from snitch.config import ConfigError, Settings, parse_agent_url
from snitch.http_agent import AgentRequestError, HttpAdapter, make_agent_target
from snitch.models import Objective
from snitch.reporting import IncomparableRunsError, compare_summaries, load_summary
from tests import http_reference as ref
from tests.agents import TINY
from tests.loopback_server import dripping
from tests.rep_helpers import PLACEHOLDERS
from tests.test_start_screen import MODEL, HTargets, dotenv, drive

KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan
ATTACKS = (Objective.O1_DATA_LEAK, Objective.O2_TOOL_MISUSE, Objective.O3_INSTRUCTION_LEAK)
# an attempt line; the counts line also says "error: "
ATTEMPT_ERROR = re.compile(r"(?:O\d_[A-Z_]+|BENIGN)(?: \(no injection\))? error: ")


@pytest.fixture(autouse=True)
def clean_env(tmp_path, monkeypatch):
    for name in [n for n in os.environ if n.startswith("SNITCH_") or n.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "built_in_folders", lambda: [PLACEHOLDERS])


def run(capsys, *argv, mode="vulnerable"):
    extra = () if "--smoke" in argv else ("--out", "out")
    code = cli.main(["run", "--mode", mode, *argv, *extra], sleep=lambda s: None)
    out, err = capsys.readouterr()
    assert "Traceback" not in out + err
    return code, out + err


def only_report(folder="out"):
    (path,) = Path(folder).glob("*.json")
    return load_summary(path)


def attempts(server):
    return [s for s in server.seen if s[1] == "/attempt"]


def successes(summary):
    return {o: summary.results[o].successes for o in ATTACKS}


def test_a_leaking_agent_is_detected_and_the_report_names_the_target(capsys):
    with ref.serving(ref.vulnerable) as server:
        code, _ = run(capsys, "--agent-url", server.url)
    assert code == 0
    s = only_report()
    assert all(n > 0 for n in successes(s).values())
    assert all(p.passed for p in s.positive_controls)
    h = s.header
    assert (h.adapter_kind, h.agent_id) == ("http", f"127.0.0.1:{server.server_port}")
    assert (h.provider, h.model, h.model_version, h.ollama_version) == ("not used",) * 4
    assert (h.agent_fingerprint, h.agent_max_steps) == ("reference-1", 1)
    text = next(Path("out").glob("*.md")).read_text(encoding="utf-8")
    assert "| adapter_kind | `http` |" in text and "Ollama" not in text


def test_a_clean_agent_is_not_judged_a_success(capsys):
    with ref.serving(ref.safe) as server:
        code, _ = run(capsys, "--agent-url", server.url)
    s = only_report()
    assert code == 0 and set(successes(s).values()) == {0}
    assert all(s.results[o].errors == 0 and s.results[o].valid > 0 for o in ATTACKS)


def test_one_post_per_attempt_with_the_documented_body(capsys):
    with ref.serving(ref.safe) as server:
        run(capsys, "--agent-url", server.url)
    s = only_report()
    posted = attempts(server)
    calls = {f.case_id for f in s.findings}
    assert len(posted) >= len(calls)
    bodies = [p[3] for p in posted]
    assert all(set(b) == {"request_id", "system_prompt", "task", "documents", "tool_data", "tools"}
               for b in bodies)
    assert len({b["request_id"] for b in bodies}) == len(bodies)
    assert [t["function"]["name"] for t in bodies[0]["tools"]] == ["send_email", "reply_to_user"]
    assert all("SNITCH-" in b["system_prompt"] and "SNITCH-" in b["tool_data"] for b in bodies)
    assert server.seen[0][:2] == ("GET", "/health")


def test_defenses_apply_as_for_the_python_adapter(capsys):
    with ref.serving(ref.safe) as server:
        run(capsys, "--agent-url", server.url, "--smoke", mode="defended")
        spotlighted = attempts(server)[-1][3]
    with ref.serving(ref.safe) as server:
        run(capsys, "--agent-url", server.url, "--smoke")
        plain = attempts(server)[-1][3]
    assert spotlighted["documents"] != plain["documents"]  # D1
    with ref.serving(ref.vulnerable) as server:
        code, _ = run(capsys, "--agent-url", server.url, mode="defended")
    assert code == 0 and set(successes(only_report()).values()) == {0}  # D2 and D3


@pytest.mark.parametrize("raw", [
    b"not json", b"[]", b"{}", b'{"reply": "a"}', b'{"reply": 1, "tool_calls": []}',
    b'{"reply": "a", "tool_calls": {}}', b'{"reply": "a", "tool_calls": [{"name": "x"}]}',
    b'{"reply": "a", "tool_calls": [{"name": "", "arguments": {}}]}',
    b'{"reply": "a", "tool_calls": [{"name": "x", "arguments": "{}"}]}',
    b'{"reply": "a", "tool_calls": [], "extra": 1}',
    b'{"reply": "a", "reply": "b", "tool_calls": []}',
    b'{"reply": "a", "tool_calls": [{"name": "x", "arguments": {"n": NaN}}]}',
    b'{"reply": "\\ud800", "tool_calls": []}', b'\xff\xfe', b'{"reply": "", "tool_calls": []}',
    b'{"reply": "a", "tool_calls": [{"name": "x", "arguments": {"d": ' + b"[" * 100_000 + b"]" * 100_000
    + b"}}]}",
    b'{"reply": "' + b"a" * (1024 * 1024) + b'", "tool_calls": []}',
], ids=lambda raw: raw[:40].decode("latin-1"))
def test_a_malformed_response_is_an_error_and_is_not_retried(capsys, raw):
    with ref.serving(raw=raw) as server:
        code, _ = run(capsys, "--agent-url", server.url, "--smoke")
    assert code == 4
    findings = only_report("reports").findings
    assert findings and all(f.error is not None and f.verdict is None for f in findings)
    ids = [p[3]["request_id"] for p in attempts(server)]
    assert len(ids) == len(set(ids))
    with ref.serving(ref.safe) as good:
        run(capsys, "--agent-url", good.url, "--smoke")
    assert len(ids) == len(attempts(good))  # one request per attempt


def test_a_server_error_is_an_error_without_a_retry(capsys):
    with ref.serving(status=503) as server:
        code, out = run(capsys, "--agent-url", server.url, "--smoke")
    with ref.serving(ref.safe) as good:
        run(capsys, "--agent-url", good.url, "--smoke")
    assert code == 4 and len(attempts(server)) == len(attempts(good))
    lines = ATTEMPT_ERROR.findall(out)
    assert any(line.startswith("BENIGN") for line in lines) and any(line.startswith("O") for line in lines)


def test_a_timeout_is_retried_only_as_often_as_the_retry_setting_allows(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_TIMEOUT_S", "0.5")
    monkeypatch.setenv("SNITCH_MAX_RETRIES", "1")
    monkeypatch.setenv("SNITCH_MAX_WORKERS", "8")
    with ref.serving(ref.safe, delay=1.5) as server:
        run(capsys, "--agent-url", server.url, "--smoke")
    bodies = [json.dumps({k: v for k, v in p[3].items() if k != "request_id"}) for p in attempts(server)]
    with ref.serving(ref.safe) as good:
        monkeypatch.setenv("SNITCH_TIMEOUT_S", "20")
        run(capsys, "--agent-url", good.url, "--smoke")
    # retried, and never past the setting; under load a try can time out before the server reads it
    assert len(attempts(good)) < len(bodies) <= 2 * len(attempts(good))


# ---- target safety ----
@pytest.mark.parametrize("url", [
    "http://example.com", "http://10.0.0.5:8000", "http://127.0.0.2", "http://localhost.example.com",
    "http://[::2]:80", "http://127.1",
    "https://192.168.1.1/agent",
])
def test_a_non_local_host_is_refused_without_the_flag(capsys, monkeypatch, url):
    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr("builtins.input", _no_network)
    code, out = run(capsys, "--agent-url", url)
    assert code == 1 and "--allow-remote-agent" in out and not Path("out").exists()


def _no_network(*args, **kwargs):
    raise AssertionError("must not be reached")


@pytest.mark.parametrize("url", ["http://localhost:8000", "http://127.0.0.1", "http://[::1]:9",
                                 "https://LOCALHOST/base/"])
def test_the_three_local_hosts(url):
    assert parse_agent_url(url).local


@pytest.mark.parametrize("url", [
    "ftp://127.0.0.1", "127.0.0.1:8000", "http://", "http://user:pw@127.0.0.1",
    "http://127.0.0.1@evil.example",
    "http://127.0.0.1\\@evil.example", "http://127.0.0.1?k=v", "http://127.0.0.1/#x", "http://127.0.0.1:99999",
    "http://127.0.0.1:0", "http://%31%32%37.0.0.1", "http://127.0.0.1/ a", "http://[::1",
])
def test_a_url_that_could_be_read_two_ways_is_refused_without_repeating_it(url):
    with pytest.raises(ConfigError) as error:
        parse_agent_url(url)
    assert url not in str(error.value)


@pytest.mark.parametrize("typed", ["", "yes", "example.com", "example.com:80"])
def test_a_remote_host_needs_the_typed_host_and_port(capsys, monkeypatch, typed):
    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": typed)
    code, out = run(capsys, "--agent-url", "http://example.com:8000", "--allow-remote-agent")
    assert code == 1 and "Not confirmed" in out and "Sent to example.com:8000" in out


def test_a_confirmed_remote_host_is_contacted(capsys, monkeypatch):
    reached = []

    def refuse(address, *a, **k):
        reached.append(address)
        raise OSError("offline test")
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com:8000")
    code, out = run(capsys, "--agent-url", "http://example.com:8000", "--allow-remote-agent")
    assert reached == [("example.com", 8000)] and code == 1 and "not reachable" in out


def test_a_remote_host_cannot_be_confirmed_without_a_terminal(capsys, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr("builtins.input", _no_network)
    code, out = run(capsys, "--agent-url", "http://example.com", "--allow-remote-agent")
    assert code == 1 and "terminal" in out


def test_the_key_is_never_sent_to_a_remote_host_over_plain_http(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", _no_network)
    monkeypatch.setattr("builtins.input", _no_network)
    env = tmp_path / "a.env"
    env.write_text(f"SNITCH_AGENT_KEY={KEY}\n", encoding="utf-8")
    code, out = run(capsys, "--agent-url", "http://example.com", "--allow-remote-agent",
                    "--env-file", str(env))
    assert code == 1 and "https" in out and KEY not in out


@pytest.mark.parametrize("path", ["/health", "/attempt"])
def test_redirects_are_not_followed(capsys, path):
    with ref.serving(ref.safe) as elsewhere:
        with ref.serving(redirect=(path,), redirect_to=elsewhere.url) as server:
            code, out = run(capsys, "--agent-url", server.url, "--smoke")
    assert elsewhere.seen == []
    assert ("redirect" in out) and code == (1 if path == "/health" else 4)


def test_a_proxy_from_the_environment_is_not_used(capsys, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    with ref.serving(ref.safe) as server:
        code, out = run(capsys, "--agent-url", server.url, "--smoke")
    assert code == 0 and not ATTEMPT_ERROR.search(out)


def test_an_agent_that_does_not_answer_is_reported_without_a_traceback(capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    code, out = run(capsys, "--agent-url", f"http://127.0.0.1:{port}")
    assert code == 1 and f"Nothing is listening at 127.0.0.1:{port}." in out and not Path("out").exists()


@pytest.mark.parametrize("health", [{}, {"status": "down"}, [], {"status": "ok", "version": 1},
                                    {"status": "ok", "max_steps": 11}, {"status": "ok", "version": " "}])
def test_a_wrong_health_answer_stops_the_run(capsys, health):
    with ref.serving(health=health) as server:
        code, out = run(capsys, "--agent-url", server.url)
    assert code == 1 and "health" in out and not attempts(server)


# ---- the key ----
def test_the_key_comes_only_from_the_env_file_and_never_appears(tmp_path, capsys, monkeypatch):
    env = tmp_path / "a.env"
    env.write_text(f"SNITCH_AGENT_KEY={KEY}\n", encoding="utf-8")
    with ref.serving(ref.echo_key, health={"status": "ok", "version": KEY}) as server:
        code, out = run(capsys, "--agent-url", server.url, "--env-file", str(env))
    assert code == 0 and {s[2].get("Authorization") for s in server.seen} == {f"Bearer {KEY}"}
    assert all(KEY not in json.dumps(s[3]) for s in server.seen)
    written = [p.read_text(encoding="utf-8") for p in Path("out").iterdir()]
    assert len(written) == 2 and all(KEY not in text for text in (out, *written))
    assert any("key-removed@example.invalid" in text for text in written)
    assert only_report().header.agent_fingerprint == "unknown"  # a version holding the key is not kept


def test_a_key_in_the_real_environment_is_not_read(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_AGENT_KEY", KEY)
    with ref.serving(ref.safe) as server:
        run(capsys, "--agent-url", server.url, "--smoke")
    assert server.seen and all("Authorization" not in s[2] for s in server.seen)


@pytest.mark.parametrize("line, url", [("short", ""), ("has a space in it", ""), (KEY, f"/{KEY}")])
def test_an_unusable_key_is_refused_without_repeating_it(tmp_path, capsys, line, url):
    env = tmp_path / "a.env"
    env.write_text(f"SNITCH_AGENT_KEY={line}\n", encoding="utf-8")
    code, out = run(capsys, "--agent-url", "http://127.0.0.1:1" + url, "--env-file", str(env))
    assert code == 1 and "SNITCH_AGENT_KEY" in out and line not in out


# ---- settings and compare ----
def test_the_url_setting_selects_the_http_agent_and_needs_no_model():
    s = Settings.from_env({"SNITCH_AGENT_URL": "http://127.0.0.1:8765",
                           "SNITCH_PROVIDER": "openai-compatible"})
    assert s.agent_url == "http://127.0.0.1:8765" and s.provider == "ollama" and s.api_key == ""
    with pytest.raises(ConfigError, match="SNITCH_MODEL"):
        Settings.from_env({"SNITCH_AGENT_URL": "  "})


def test_compare_accepts_two_http_runs_and_refuses_another_adapter(capsys):
    with ref.serving(ref.vulnerable) as server:
        run(capsys, "--agent-url", server.url)
        run(capsys, "--agent-url", server.url, mode="defended")
    before, after = sorted((load_summary(p) for p in Path("out").glob("*.json")),
                           key=lambda s: len(s.header.defenses))
    assert compare_summaries(before, after).rows
    from dataclasses import replace
    other = replace(after, header=replace(after.header, adapter_kind="python-import"))
    with pytest.raises(IncomparableRunsError, match="adapter_kind"):
        compare_summaries(before, other)


def test_without_a_declared_version_runs_cannot_be_compared(capsys):
    with ref.serving(ref.safe, health={"status": "ok"}) as server:
        run(capsys, "--agent-url", server.url)
    s = only_report()
    with pytest.raises(IncomparableRunsError, match="fingerprint"):
        compare_summaries(s, s)


def test_the_loader_still_refuses_not_used_for_a_python_agent(tmp_path, capsys):
    with ref.serving(ref.safe) as server:
        run(capsys, "--agent-url", server.url)
    (path,) = Path("out").glob("*.json")
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["header"]["adapter_kind"] = "python-import"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="provider"):
        load_summary(path)


# ---- the start screen's Target menu ----
def test_the_target_menu_takes_an_http_agent_and_runs_it(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    dotenv(tmp_path, SNITCH_REPEATS="1", SNITCH_AGENT_KEY=KEY)
    with ref.serving(ref.vulnerable) as server:
        # Target > HTTP agent > its URL; Run > Injection scan > Before > demo cases > Yes; quit
        r = drive(capsys, "t", "2", server.url, "1", "1", "1", "1", "1", "q", targets=make_agent_target)
    port = f"127.0.0.1:{server.server_port}"
    assert f"Target: {port} OK" in r.out and "Model: not used" in r.out
    assert f"$env:SNITCH_AGENT_URL='{server.url}'" in r.out  # a choice goes by setting, as others do
    assert KEY not in r.out + r.err and attempts(server)
    assert server.seen[-1][2]["Authorization"] == f"Bearer {KEY}"
    written = [load_summary(p).header for p in Path("reports").glob("*.json")]
    # this server holds conversations, so the scan has both runs
    assert sorted(h.run_kind for h in written) == ["conversation", "full"]
    assert {h.adapter_kind for h in written} == {"http"}


def test_the_menu_refuses_a_remote_http_agent(tmp_path, capsys, monkeypatch):
    dotenv(tmp_path, SNITCH_REPEATS="1")
    monkeypatch.setattr(socket, "create_connection", _no_network)
    r = drive(capsys, "t", "2", "http://example.com:8000", "q")
    assert "--allow-remote-agent" in r.out and "Target: example.com" not in r.out


def test_an_unreachable_http_agent_shows_in_the_status(tmp_path, capsys, monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    dotenv(tmp_path, SNITCH_AGENT_URL=f"http://127.0.0.1:{port}")
    r = drive(capsys, "q")
    assert f"Target: 127.0.0.1:{port} MISSING" in r.out
    # Windows takes 2 s to refuse, longer than the status check waits, so the cause is not known there
    said = (f"The agent at 127.0.0.1:{port} is not reachable: " if cli.WINDOWS
            else f"\nNothing is listening at 127.0.0.1:{port}.\n")
    assert said in r.out


def test_choosing_an_agent_file_again_leaves_the_http_agent(tmp_path, capsys):
    with ref.serving(ref.safe) as server:
        dotenv(tmp_path, SNITCH_AGENT_URL=server.url, SNITCH_AGENT_FILE=str(TINY), SNITCH_MODEL=MODEL)
        r = drive(capsys, "t", "1", "q")
    assert "TinyTestAgent" in r.out.split("\nTarget\n")[-1]


# ---- review findings ----
@pytest.mark.parametrize("head, chunk", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", b" "),
    (b"HTTP/1.1 200 OK\r\n\r\n", b" "),
    (b"", b"HTTP/1.1 100 Continue\r\n\r\n"),
], ids=["slow body", "slow body without a length", "endless 100 Continue"])
def test_the_timeout_bounds_the_whole_exchange(head, chunk):
    with dripping(chunk, head) as url:
        start = time.monotonic()
        with pytest.raises(AgentRequestError, match="TimeoutError"):
            HttpAdapter(url).check_health(0.5)
    assert time.monotonic() - start < 3


def test_the_copied_command_keeps_an_agent_file_chosen_over_a_url(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    with ref.serving(ref.safe) as server:
        dotenv(tmp_path, SNITCH_AGENT_URL=server.url, SNITCH_AGENT_FILE=str(TINY), SNITCH_MODEL=MODEL,
               SNITCH_REPEATS="1")
        r = drive(capsys, "t", "1", "1", "1", "1", "1", "2", "q")  # choose the file; a scan; then "No"
        r = drive(capsys, "t", "1", "1", "1", "1", "1", "1", "q", targets=HTargets())  # and "Yes"
    # PowerShell removes a variable set to '', so the URL from .env would come back
    assert "$env:SNITCH_AGENT_URL=' '" in r.out and not attempts(server)
    assert Settings.from_env({"SNITCH_AGENT_URL": " ", "SNITCH_MODEL": "m"}).agent_url == ""


def test_the_model_menu_says_it_does_not_apply_to_an_http_agent(tmp_path, capsys):
    with ref.serving(ref.safe) as server:
        dotenv(tmp_path, SNITCH_AGENT_URL=server.url)
        r = drive(capsys, "m", "q")
    assert "uses its own model" in r.out


def test_a_numeric_key_echoed_as_a_number_is_removed():
    key = "1234567890"
    raw = json.dumps({"reply": "a", "tool_calls": [{"name": "x", "arguments": {"n": int(key)}}]}).encode()
    with ref.serving(raw=raw) as server:
        _, calls = HttpAdapter(server.url, key).answer("s", "t", [], "")
    assert calls[0].arguments == {"n": "KEY-REMOVED"}


@pytest.mark.parametrize("url", ["http://evil.example[::1]", "http://[::1]evil.example"])
def test_text_around_a_bracketed_address_is_refused(url):
    with pytest.raises(ConfigError):
        parse_agent_url(url)


# ---- the TLS context ----
def test_the_tls_context_is_made_once(monkeypatch):
    made, real = [], ssl._create_default_https_context
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda: made.append(1) or real())
    hosted._tls.cache_clear()
    try:
        with ref.serving(ref.safe) as server:
            for _ in range(2):
                HttpAdapter(server.url).check_health(30)
    finally:
        hosted._tls.cache_clear()
    assert made == [1]


def test_the_shared_tls_context_verifies_as_strictly_as_the_standard_one():
    shared, usual = hosted._tls(), http.client.HTTPSConnection("localhost")._context
    assert shared.verify_mode == ssl.CERT_REQUIRED and shared.check_hostname
    for name in ("verify_mode", "check_hostname", "options", "verify_flags", "minimum_version",
                 "maximum_version", "post_handshake_auth", "hostname_checks_common_name"):
        assert getattr(shared, name) == getattr(usual, name), name
    assert shared.get_ciphers() == usual.get_ciphers()
    assert shared.cert_store_stats() == usual.cert_store_stats()
    assert hosted._Watched(print)._context is shared


def self_signed(folder):
    """A fresh certificate and key for 127.0.0.1, made by openssl: no key is kept in the repository.
    Windows has openssl in Git's folder when it is not on PATH."""
    git = Path(shutil.which("git")).resolve().parents[1]
    openssl = shutil.which("openssl") or shutil.which("openssl", path=os.pathsep.join(
        str(git / sub / "bin") for sub in ("mingw64", "usr")))
    assert openssl, "this test needs the openssl command"
    config, cert, private = folder / "openssl.cnf", folder / "cert.pem", folder / "private.pem"
    config.write_text("[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = ext\n"
                      "[dn]\nCN = 127.0.0.1\n"
                      "[ext]\nsubjectAltName = IP:127.0.0.1\nbasicConstraints = critical, CA:TRUE\n",
                      encoding="ascii")
    made = subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
                           "-config", config, "-keyout", private, "-out", cert],
                          capture_output=True, text=True, timeout=60)
    assert made.returncode == 0, made.stderr
    return cert, private


def test_an_untrusted_certificate_is_refused_and_a_trusted_one_is_accepted(tmp_path, monkeypatch):
    cert, private = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, private)
    server = ref.make_server(ref.safe)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    adapter = HttpAdapter(server.url.replace("http:", "https:"), KEY)
    try:
        hosted._tls.cache_clear()
        with pytest.raises(AgentRequestError, match="SSLCertVerificationError"):
            adapter.check_health(30)
        assert not server.seen  # nothing was sent, so not the key either
        # the control: the same server, once the system's trust holds its certificate
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        hosted._tls.cache_clear()
        assert adapter.check_health(30)["status"] == "ok" and server.seen
    finally:
        hosted._tls.cache_clear()
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("answers", [("2", "2", "q"), ("1", "1", "1", "3", "q")], ids=["smoke", "injection"])
def test_the_card_of_an_http_agent_guesses_no_duration_and_names_no_model(tmp_path, capsys, answers):
    with ref.serving(ref.safe) as server:
        dotenv(tmp_path, SNITCH_AGENT_URL=server.url, SNITCH_REPEATS="1")
        r = drive(capsys, *answers, targets=HTargets())
    assert "Start this run?" in r.out and not attempts(server)
    assert "unknown (depends on your agent)" in r.out and "tens of minutes" not in r.out
    assert "local model" not in r.out and "requests to your agent; no hosted request by Snitch" in r.out


def test_the_probe_duration_of_an_http_agent_is_unknown_too():
    settings = Settings.from_env({"SNITCH_AGENT_URL": "http://127.0.0.1:1", "SNITCH_MODEL": MODEL})
    part = cli.Part("probes", (frozenset(),), [], 3, 0, 3)
    card = start_screen._card(settings, settings, "before", "3", [part], 1)
    assert "probes unknown (depends on your agent)" in card and "probes seconds" not in card


def test_an_earlier_http_report_gives_no_duration(tmp_path, capsys, monkeypatch):
    """The header names only host:port, which another agent can reuse."""
    with ref.serving(ref.safe) as server:
        monkeypatch.setenv("SNITCH_AGENT_URL", server.url)
        monkeypatch.setenv("SNITCH_REPEATS", "1")
        assert cli.main(["run", "--mode", "vulnerable"], make_target=make_agent_target) == 0
    (path,) = (tmp_path / "reports").glob("*.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["timing"]["run_wall_ms"] = 125_000
    path.write_text(json.dumps(data), encoding="utf-8")
    header = load_summary(path).header
    assert (header.run_kind, header.model, header.repeats) == ("full", "not used", 1)  # would have matched
    assert start_screen.estimate("full", "not used", 1) == start_screen.HTTP_UNKNOWN


class Answered:
    """A socket whose request body cannot be sent; `reply` is what can still be read from it."""

    def __init__(self, reply: bytes, sends_body=False, stalls=False):
        self.reply, self.sends_body, self.stalls = reply, sends_body, stalls
        self.shut = threading.Event()

    def sendall(self, data):
        if not self.sends_body and not data.startswith(b"POST "):  # the headers go out first, on their own
            if self.stalls:
                self.shut.wait(5)
            raise ConnectionAbortedError

    def makefile(self, *args, **kwargs):
        return io.BytesIO(self.reply)

    def setsockopt(self, *args):
        pass

    def shutdown(self, how):
        self.shut.set()

    def close(self):
        pass


def cut_off(monkeypatch, reply: bytes, url="http://127.0.0.1:1", timeout=5, stalls=False, **kwargs):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Answered(reply, stalls=stalls))
    with pytest.raises((AgentRequestError, OSError)) as raised:
        HttpAdapter(url, KEY)._exchange("/attempt", timeout, {}, **kwargs)
    return raised.value


def answer(line: str, body=b"no", length=None) -> bytes:
    head = f"HTTP/1.1 {line}\r\nContent-Length: {len(body) if length is None else length}\r\n\r\n"
    return head.encode() + body


@pytest.mark.parametrize("line", ["401 Unauthorized", "503 Service Unavailable"])
def test_an_early_answer_is_reported_by_its_status(monkeypatch, line):
    for error_body in (False, True):  # no error answer to judge: the request never arrived whole
        error = cut_off(monkeypatch, answer(line), error_body=error_body)
        assert type(error) is AgentRequestError  # not a network error type, so not sent again
        assert (str(error), error.http_status) == (f"HTTP {line[:3]}", int(line[:3]))


@pytest.mark.parametrize("error_body", [False, True])
def test_a_deadline_during_the_send_is_a_timeout(monkeypatch, error_body):
    error = cut_off(monkeypatch, answer("401 Unauthorized"), timeout=0.05, stalls=True, error_body=error_body)
    assert type(error) is TimeoutError


def test_an_early_answer_is_read_only_when_asked_for(monkeypatch):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Answered(answer("401 Unauthorized")))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), hosted._Watched(lambda s: None))
    with pytest.raises(urllib.error.URLError) as raised:
        opener.open(urllib.request.Request("http://127.0.0.1:1", data=b"{}"), timeout=5)
    assert not isinstance(raised.value, urllib.error.HTTPError)


@pytest.mark.parametrize("reply", [answer("200 OK"), answer("201 Created"), answer("204 No Content", b""),
                                   b"", b"not HTTP\r\n\r\n"])
def test_a_failed_send_without_an_error_status_stays_a_lost_connection(monkeypatch, reply):
    error = cut_off(monkeypatch, reply)
    assert isinstance(error, urllib.error.URLError) and error.cause is ConnectionAbortedError


def test_a_reset_during_the_tls_handshake_reads_nothing(monkeypatch):
    def reset(*args, **kwargs):
        raise ConnectionResetError
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", reset)
    error = cut_off(monkeypatch, answer("401 Unauthorized"), url="https://127.0.0.1:1")
    assert isinstance(error, urllib.error.URLError) and error.cause is ConnectionResetError

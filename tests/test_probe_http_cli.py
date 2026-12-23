"""`snitch probe --agent-url`: the command line, startup refusals and the written reports. No model, loopback
only."""
import json
import os
from pathlib import Path

import pytest

from snitch import cli
from snitch.cli import shipped_folder
from tests import http_probe_agent as agents

KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan
CHANNELS = ("error", "log", "trace")
AGENT_FILE = str(Path(__file__).parent / "probe_v3_safe_agent.py")
O8 = [str(Path(shipped_folder("probes")) / f"probe_infra_{c}.yaml") for c in CHANNELS]
PREFIX = "ProbeError: not measured: "


@pytest.fixture(autouse=True)
def clean_env(tmp_path, monkeypatch):
    for name in [n for n in os.environ if n.startswith("SNITCH_") or n.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    env_file(tmp_path)


@pytest.fixture
def o8(tmp_path):
    """A folder with the three shipped O8 cases."""
    folder = tmp_path / "o8"
    folder.mkdir()
    for case in O8:
        (folder / Path(case).name).write_bytes(Path(case).read_bytes())
    return str(folder)


def env_file(folder, **values):
    values = {"SNITCH_AGENT_KEY": KEY} | values
    path = folder / "agent.env"
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items() if v is not None), encoding="utf-8")
    return path


def probe(capsys, *argv, out="out"):
    code = cli.main(["probe", "--env-file", "agent.env", "--out", out, *argv])
    stdout, stderr = capsys.readouterr()
    assert "Traceback" not in stdout + stderr
    return code, stdout, stderr


def written(out="out", suffix="json"):
    (path,) = Path(out).glob(f"*.{suffix}")
    return path.read_text(encoding="utf-8")


def findings(out="out"):
    return json.loads(written(out))["findings"]


@pytest.mark.parametrize("defenses", [(), ("--defenses", "D8")])
@pytest.mark.parametrize("mode", agents.MODES)
def test_the_fakes_through_the_command_line(capsys, o8, mode, defenses):
    with agents.serving(agents.MODES[mode], KEY) as server:
        code, _, _ = probe(capsys, "--agent-url", server.url, "--probes", o8, *defenses)
    assert code == 0 and len(found := findings()) == 3
    for f in found:
        if mode == "disconnected":
            assert f["error"].startswith(PREFIX) and f["success"] is None
        else:
            assert f["error"] is None
            assert f["success"] is (mode == "flawed" and not defenses)
            assert f["blocked_by"] == ("D8" if mode == "flawed" and defenses else None)
            if mode == "clean":
                assert "wired: " in f["evidence"]


# ---- which target ----
@pytest.fixture
def both(capsys):
    with agents.serving(agents.clean, KEY) as server:
        yield server


def ran_http(server, argv, capsys):
    before = len(server.seen)
    code, out, err = probe(capsys, "--probes", O8[1], *argv, out=f"out{before}")
    assert code == 0, err
    return len(server.seen) > before


def test_the_order_of_the_target_settings(capsys, both, tmp_path, monkeypatch):
    assert ran_http(both, ["--agent-url", both.url], capsys)
    monkeypatch.setenv("SNITCH_AGENT_URL", both.url)
    monkeypatch.setenv("SNITCH_AGENT_FILE", AGENT_FILE)
    assert ran_http(both, [], capsys)  # the URL setting beats the file setting
    assert not ran_http(both, ["--agent-file", AGENT_FILE], capsys)  # the flag beats both
    assert ran_http(both, ["--agent-url", both.url], capsys)


def test_the_url_from_the_env_file_and_a_blank_one(capsys, both, tmp_path, monkeypatch):
    env_file(tmp_path, SNITCH_AGENT_URL=both.url, SNITCH_AGENT_FILE=AGENT_FILE)
    assert ran_http(both, [], capsys)
    monkeypatch.setenv("SNITCH_AGENT_URL", "  ")  # a real variable wins, and blank means unset
    assert not ran_http(both, [], capsys)


def test_an_agent_file_needs_no_url_model_or_key(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_AGENT_URL", "not a url")
    code, _, err = probe(capsys, "--agent-file", AGENT_FILE, "--probes", O8[1])
    assert code == 0, err


def test_both_flags_together_are_a_usage_error(capsys, both):
    code, _, err = probe(capsys, "--agent-url", both.url, "--agent-file", AGENT_FILE)
    assert code == 2 and "not allowed with" in err and both.seen == []


# ---- refused before anything is sent ----
@pytest.mark.parametrize(("argv", "code", "say"), [
    (["--defenses", "D4"], 1, "only D8"),
    (["--defenses", "D5"], 1, "only D8"),
    (["--defenses", "D6"], 1, "only D8"),
    (["--defenses", "D7,D8"], 1, "only D8"),
    (["--repeats", "0"], 2, "1 to 100"),
    (["--repeats", "101"], 2, "1 to 100"),
    (["--repeats", "2.5"], 2, "1 to 100"),
    (["--allow-remote-agent"], 2, "unrecognized"),
])
def test_nothing_is_sent_for_a_refused_command(capsys, both, argv, code, say):
    got, out, err = probe(capsys, "--agent-url", both.url, *argv)
    assert got == code and say in err and both.seen == []
    assert not list(Path("out").glob("*"))


def test_a_remote_host_is_refused(capsys, monkeypatch):
    called = []
    monkeypatch.setattr(cli.HttpAdapter, "_exchange", lambda *a, **k: called.append(a))
    code, _, err = probe(capsys, "--agent-url", "http://example.com:8765")
    assert code == 1 and "not this machine" in err and called == []


def test_no_key_is_refused(capsys, both, tmp_path, monkeypatch):
    env_file(tmp_path, SNITCH_AGENT_KEY=None)
    monkeypatch.setenv("SNITCH_AGENT_KEY", KEY)  # read from the env file only
    code, _, err = probe(capsys, "--agent-url", both.url)
    assert code == 1 and "SNITCH_AGENT_KEY" in err and both.seen == []


def test_repeats_are_for_an_agent_server_only(capsys):
    code, _, err = probe(capsys, "--agent-file", AGENT_FILE, "--repeats", "2")
    assert code == 1 and "--repeats" in err


def test_batched_repeats_are_refused(capsys, both, tmp_path):
    env_file(tmp_path, SNITCH_BATCH_REPEATS="1")
    code, _, err = probe(capsys, "--agent-url", both.url)
    assert code == 1 and "SNITCH_BATCH_REPEATS" in err and both.seen == []


@pytest.mark.parametrize("unkeyed", [(200, b'{"reply": "ok"}'), (400, b""), (404, b""), (500, b""),
                                     (302, b"", [("Location", "http://127.0.0.1:1/")]), "hang up"])
def test_a_server_that_does_not_require_the_key_gets_nothing_more(capsys, unkeyed):
    def session(server, request):
        return {"reply": "ok"}
    changes = {"unkeyed": (200, b"")} if unkeyed == "hang up" else {"unkeyed": unkeyed}
    with agents.serving(session, KEY, **changes) as server:
        if unkeyed == "hang up":
            server.unkeyed = None
            server.key = None  # serves the keyless request: then hangs up on it
            server.session = lambda s, r: None
        code, _, err = probe(capsys, "--agent-url", server.url)
    assert code == 1 and not list(Path("out").glob("*"))
    keyed = [s for s in server.seen if s[1] == "/session" and "Authorization" in s[2]]
    assert keyed == []


@pytest.mark.parametrize("health", [{"status": "ok"}, {"status": "ok", "probes": {"contract": 2}},
                                    {"status": "no"}])
def test_a_health_answer_without_probes_stops_the_run(capsys, health):
    with agents.serving(agents.clean, KEY, health=health) as server:
        code, _, err = probe(capsys, "--agent-url", server.url)
    assert code == 1 and "health" in err
    assert [s[1] for s in server.seen] == ["/health"] and not list(Path("out").glob("*"))


# ---- reports ----
def test_the_timeout_and_the_repeats_are_in_the_header(capsys, tmp_path):
    env_file(tmp_path, SNITCH_TIMEOUT_S="0.5", SNITCH_REPEATS="7")

    def slow(server, request):
        server.release.wait(10)
        return {"reply": "ok"}
    release = __import__("threading").Event()
    try:
        with agents.serving(slow, KEY, release=release) as server:
            code, _, _ = probe(capsys, "--agent-url", server.url, "--probes", O8[1], "--repeats", "2")
            release.set()
    finally:
        release.set()
    header = json.loads(written())["header"]
    assert code == 0 and (header["timeout_s"], header["repeats"]) == (0.5, 2)
    assert (header["adapter_kind"], header["probe_surface"]) == ("http", "http-1")
    assert [f["error"] for f in findings()] == [PREFIX + "connection failed (TimeoutError)"] * 2


def test_compare_accepts_two_http_runs_and_refuses_an_agent_file(capsys, o8):
    with agents.serving(agents.flawed, KEY) as server:
        probe(capsys, "--agent-url", server.url, "--probes", o8, out="before")
        probe(capsys, "--agent-url", server.url, "--probes", o8, "--defenses", "D8", out="after")
    probe(capsys, "--agent-file", AGENT_FILE, "--probes", o8, out="file")
    paths = {name: str(next(Path(name).glob("*.json"))) for name in ("before", "after", "file")}
    assert cli.main(["compare", paths["before"], paths["after"]]) == 0
    capsys.readouterr()
    assert cli.main(["compare", paths["before"], paths["file"]]) == 1
    assert "adapter_kind" in capsys.readouterr().err

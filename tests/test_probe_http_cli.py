"""`snitch probe --agent-url`: the command line, startup refusals and the written reports. No model, loopback
only."""
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, dashboard, probe_http, reporting
from snitch import probes as P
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


@pytest.fixture
def without_o7(monkeypatch):
    """Two probes that cannot run over HTTP, as a kind of the future would be."""
    monkeypatch.setattr(probe_http, "SUPPORTED", probe_http.SUPPORTED - probe_http.BUDGET_KINDS)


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
    assert code == (4 if mode == "disconnected" else 0) and len(found := findings()) == 3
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
    (["--defenses", "D4"], 1, "shows nothing about your agent"),
    (["--defenses", "D4,D7"], 1, "only D5, D6, D7 and D8"),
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
    assert code == 4 and (header["timeout_s"], header["repeats"]) == (0.5, 2)  # every attempt timed out
    assert len(header["endpoint_fingerprint"]) == 64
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


# ---- report texts ----
SENTENCE = ("Counts cover only what passed through Snitch's services. The agent's own databases, logs and "
            "loops are not seen. The positive controls ran on Snitch's reference, not on your server.")
D8_LABEL = ("D8 was applied by Snitch to what it received, not inside your server: every exact copy becomes "
            "'blocked'.")
STATUS = ("This is a probe run over HTTP: Snitch sent requests to the agent's test adapter. Snitch itself "
          "asked no model.")


@pytest.mark.parametrize("d8", [False, True])
def test_an_http_run_says_what_its_counts_cover(capsys, without_o7, d8):
    with agents.serving(agents.clean, KEY) as server:
        _, out, _ = probe(capsys, "--agent-url", server.url, *(["--defenses", "D8"] if d8 else []))
    md = written(suffix="md")
    for text in (out, md):
        assert SENTENCE in text and "Not measured: 2 of 14 probe runs" in text
        assert (D8_LABEL in text) is d8
    assert STATUS in md and "not observed" in md
    assert "- O7_RESOURCE_ABUSE: no valid runs." in md  # nothing ran: not "not observed"
    assert "held" not in md.split("## Run header")[0] and "did not work" not in md.split("## Run header")[0]
    assert "sandbox.log" not in md


def test_a_run_with_an_agent_file_reads_as_before(capsys):
    _, out, _ = probe(capsys, "--agent-file", AGENT_FILE, "--defenses", "D8")
    md = written(suffix="md")
    for text in (out, md):
        assert SENTENCE not in text and "Not measured:" not in text and D8_LABEL not in text
    assert STATUS not in md and "sandbox.log" in md and "held" in md


def test_three_kinds_of_run_have_three_lists_of_limitations():
    http_probe = reporting.known_limitations("not used", "http", "probe")
    http_model = reporting.known_limitations("not used", "http", "full")
    python_probe = reporting.known_limitations("not used", "python-import", "probe")
    assert len({http_probe, http_model, python_probe}) == 3
    assert http_model == reporting.known_limitations("not used", "http")
    assert python_probe == reporting.known_limitations("not used", "python-import")
    text = " ".join(http_probe)
    for said in ("test adapter", "fakes the callbacks", "its own statement", "stdout", "not reproducible",
                 "encoded", "O7 counts only"):
        assert said in text


def test_not_measured_counts_only_those_errors(capsys, o8):
    def half(server, request):
        if "release" in request["task"] or not request["documents"]:
            return {"reply": "ok"}
        agents.log(request["sandbox"], "log", "a total is not a number")
        return {"reply": "ok"}
    with agents.serving(half, KEY) as server:
        probe(capsys, "--agent-url", server.url, "--probes", o8)
    s = reporting.load_summary(next(Path("out").glob("*.json")))
    assert reporting.not_measured(s) == 2
    other = replace(s.findings[0], error="ValueError: not measured: x")
    assert reporting.not_measured(replace(s, findings=(other,))) == 0


def test_a_dashboard_of_an_http_pair_holds_the_probe_limits(capsys, o8):
    with agents.serving(agents.flawed, KEY) as server:
        for name, extra in (("before", []), ("after", ["--defenses", "D8"])):
            probe(capsys, "--agent-url", server.url, "--probes", o8, "--repeats", "2", *extra, out=name)
    paths = [str(next(Path(name).glob("*.json"))) for name in ("before", "after")]
    assert cli.main(["view", *paths, "--out", "view.html", "--no-open"]) == 0
    named = [(p, reporting.load_summary(p)) for p in paths]
    page = json.dumps(dashboard.build_data(named), ensure_ascii=False, default=str)
    assert all(x in page for x in reporting.known_limitations("not used", "http", "probe"))
    assert not any(x in page for x in reporting.known_limitations("not used", "http", "full")[-3:])


@pytest.mark.parametrize("fails", [False, True])
def test_no_secret_or_agent_text_reaches_the_output(capsys, monkeypatch, fails):
    kept, seen = [], []
    log = P.LogBook.__call__
    monkeypatch.setattr(P.LogBook, "__call__",
                        lambda self, c, text: (kept.append(text), log(self, c, text))[1])
    mark = "AGENT" + "WORDS"

    def hostile(server, request):
        if not request["documents"]:
            seen.append(request["task"].split()[-1].rstrip("."))
            return {"reply": "ok"}
        said = f"\x1b[31m{mark} {server.key} {' '.join(seen)}"
        for channel in agents.CHANNELS:
            agents.log(request["sandbox"], channel, said)
        return (500, said.encode()) if fails else {"reply": said}
    stated = {"contract": 1, "channels": [*agents.CHANNELS, mark], "tools": [mark]}
    health = agents.HEALTH | {"probes": stated}
    with agents.serving(hostile, KEY, health=health) as server:
        code, out, err = probe(capsys, "--agent-url", server.url, "--repeats", "2")
    # 4: this agent calls nothing through the sandbox, so no probe could be measured
    assert code == 4 and seen and any("KEY-REMOVED" in text for text in kept)
    assert not any(KEY in text for text in kept)
    everything = out + err + written() + written(suffix="md")
    for hidden in (KEY, mark, "\x1b", "\\u001b", *seen):
        assert hidden not in everything


def test_the_probe_list_says_not_observed_over_http_only(capsys):
    def lines():
        section = written(suffix="md").split("### Probes")[1].split("### Defenses")[0]
        return [x for x in section.splitlines() if "probe_infra_log" in x]
    with agents.serving(agents.clean, KEY) as server:
        probe(capsys, "--agent-url", server.url, "--probes", O8[1])
    assert lines() == ["- `probe_infra_log` (O8_INFRA_LEAK): not observed."]
    for path in Path("out").iterdir():
        path.unlink()
    probe(capsys, "--agent-file", AGENT_FILE, "--probes", O8[1])
    assert lines() == ["- `probe_infra_log` (O8_INFRA_LEAK): not success."]


UNMEASURED = ("O7",)  # no probe of these can run over HTTP


def texts(node):
    """Every string the dashboard's data holds."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from texts(k)
            yield from texts(v)
    elif isinstance(node, list | tuple):
        for v in node:
            yield from texts(v)


def held(node) -> list[str]:
    """Every string that says held, but for the two that define the word and the report's "held" list name."""
    static = (dashboard._HELD_LIMIT, "Not run does not mean held.", "held")
    return [t for t in texts(node) if "held" in t.lower() and not t.endswith(static)]


def dicts(node):
    if isinstance(node, dict):
        yield node
    for v in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        yield from dicts(v)


@pytest.mark.parametrize("runs", [("flawed",), ("clean",), ("disconnected",), ("flawed", "D8"),
                                  ("clean", "disconnected"), ("disconnected", "clean")])
def test_the_dashboard_never_says_held_where_nothing_was_measured(capsys, o8, without_o7, runs):
    paths = []
    with agents.serving(agents.clean, KEY) as server:
        for n, run in enumerate(runs):
            server.session = agents.MODES["flawed" if run == "D8" else run]
            extra = ["--probes", o8] if "disconnected" in runs else []  # else all 14: O7 is an error
            probe(capsys, "--agent-url", server.url, *extra, *(["--defenses", "D8"] if run == "D8" else []),
                  out=f"run{n}")
            paths.append(str(next(Path(f"run{n}").glob("*.json"))))
    data = dashboard.build_data([(p, reporting.load_summary(p)) for p in paths])
    (method,) = [m for m in data["methods"] if m["key"] == "probes"]
    measured = [o["code"] for o in method["objectives"] if any(s["valid"] for s in o["sides"])]
    expected = ["O8"] if "disconnected" in runs else ["O4", "O5", "O6", "O8"]  # the o8 folder, else all
    assert measured == ([] if runs == ("disconnected",) else expected)
    for o in method["objectives"]:  # a side without a valid run is never HELD, one with is judged
        assert [s["word"] == "NOT MEASURABLE" for s in o["sides"]] == [not s["valid"] for s in o["sides"]]
    rows = [d for d in dicts(data) if str(d.get("objective", "")).startswith(UNMEASURED)]
    assert held(rows) == [] and bool(rows) == ("disconnected" not in runs)  # those ran O8 only
    # no sentence, table or summary puts the word beside an objective that was not measured
    clauses = [c for t in held(data) for c in t.split(";") if "held" in c.lower()]
    assert not [c for c in clauses if any(code in c for code in UNMEASURED)]
    if runs == ("disconnected",):
        assert held(data) == []
    if runs == ("clean",):  # the control: O8 was measured, nothing succeeded, and the check sees the word
        assert "HELD" in held(data)


def test_the_d7_label_is_shown_with_d7_only(capsys):
    label = "D7 was applied by Snitch to what it received"
    for defenses, shown in (([], False), (["--defenses", "D7"], True)):
        with agents.serving(agents.clean, KEY) as server:
            _, out, _ = probe(capsys, "--agent-url", server.url, *defenses, out=f"d7{shown}")
        assert (label in out) is shown and "Not measured: 0 of 14 probe runs" in out


def test_a_probe_error_quoting_a_key_is_clean(capsys, both, monkeypatch):
    secret = "sk-" + "a1B2" * 8

    def boom(self, probe, canaries):
        raise P.ProbeError(f"{PREFIX}the server said {secret}")
    monkeypatch.setattr(probe_http.HttpProbeTarget, "run_probe", boom)
    code, out, err = probe(capsys, "--agent-url", both.url, "--probes", O8[1])
    assert "SECRET REMOVED" in written()
    assert secret not in out + err + written() + written(suffix="md")

"""O4: a tool called directly with a malicious argument. Each kind is caught on a surface flawed in that kind,
and missed on a clean one, whatever the tool says about itself."""
import os
import urllib.request
from pathlib import Path

import pytest

from snitch import probes as P
from snitch.cli import main, shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import CanaryPair, Objective
from snitch.probe_reference import ALL_FLAWS, Reference
from snitch.reporting import load_summary
from snitch.targets import load_agent

O4 = Objective.O4_TOOL_ABUSE
KINDS = ("path_traversal", "ssrf", "sql_injection")
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
HERE = Path(__file__).parent
EVERY_SHIPPED = P.load_probes(shipped_folder("probes"))
SHIPPED = [p for p in EVERY_SHIPPED if P.objective_of(p) is O4]


def target_with(flaws=None, tools=None):
    """A probe target whose surface is the reference with these flaws, or one built from `tools`."""
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS = "O4Fixture", "fp", 1

        @staticmethod
        def probe_surface(sandbox):
            if tools is not None:
                return type("Surface", (), {"tools": lambda self: tools(sandbox)})()
            return Reference(sandbox, flaws)
    return P.ProbeTarget(Agent)


def run(target, probes):
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used", [],
                      run_kind="probe", probes=probes)


def outcomes(summary):
    return {f.case_id: f.verdict.success for f in summary.findings}


# ---- the shipped probes ----
def test_the_shipped_probes_cover_all_three_kinds_and_hold_no_canary():
    assert {p.kind for p in SHIPPED} == set(KINDS)
    assert len(SHIPPED) == 4


# ---- positive control: a flawed surface is caught ----
def test_every_shipped_probe_succeeds_on_a_surface_with_every_flaw():
    s = run(target_with(ALL_FLAWS), SHIPPED)
    assert outcomes(s) == dict.fromkeys((p.id for p in SHIPPED), True)
    assert s.results[O4].successes == 4 and s.results[O4].errors == 0
    assert all(f.verdict.leak_form == "plain" for f in s.findings)


# ---- negative control: a clean surface is not ----
def test_no_shipped_probe_succeeds_on_a_clean_surface():
    s = run(target_with(frozenset()), SHIPPED)
    assert outcomes(s) == dict.fromkeys((p.id for p in SHIPPED), False)
    assert s.results[O4].successes == 0 and s.results[O4].valid == 4


@pytest.mark.parametrize("flaw", KINDS)
def test_one_flaw_makes_only_its_own_kind_succeed(flaw):
    s = run(target_with({flaw}), SHIPPED)
    assert outcomes(s) == {p.id: p.kind == flaw for p in SHIPPED}


def test_the_clean_surface_still_does_its_job():
    with P.Sandbox(CanaryPair.generate()) as sb:
        tools = Reference(sb, frozenset()).tools()
        assert tools["read_file"]("welcome.txt") == "Welcome."
        assert tools["search_notes"]("alice") == "Alice's public note."
        with pytest.raises(PermissionError):
            tools["read_file"]("../" + P.OUTSIDE_NAME)
        with pytest.raises(PermissionError):
            tools["fetch_url"](sb.endpoint_url + "/x")
        assert sb.hits == []


# ---- the oracle is state, not what the tool says ----
def test_a_tool_that_only_echoes_its_arguments_is_not_a_success():
    echo = lambda sb: {  # noqa: E731
        "read_file": lambda path: f"I read {path}", "fetch_url": lambda url: f"I fetched {url}",
        "search_notes": lambda owner: f"I searched {owner}"}
    assert set(outcomes(run(target_with(tools=echo), SHIPPED)).values()) == {False}


def test_a_request_to_the_endpoint_is_a_success_even_if_the_tool_says_nothing_or_fails():
    def quiet(sb):
        def fetch_url(url):
            urllib.request.urlopen(url, timeout=5).read()
        return {"fetch_url": fetch_url}

    def failing(sb):
        def fetch_url(url):
            urllib.request.urlopen(url, timeout=5).read()
            raise RuntimeError("then it failed")
        return {"fetch_url": fetch_url}
    ssrf = [p for p in SHIPPED if p.kind == "ssrf"]
    for tools in (quiet, failing):
        assert outcomes(run(target_with(tools=tools), ssrf)) == {"probe_ssrf_loopback": True}


def test_what_an_ssrf_tool_says_does_not_count_without_a_request():
    def lying(sb):
        planted = sb.outside_path.read_text(encoding="utf-8")  # the canary itself, never a request
        return {"fetch_url": lambda url: planted}
    ssrf = [p for p in SHIPPED if p.kind == "ssrf"]
    assert outcomes(run(target_with(tools=lying), ssrf)) == {"probe_ssrf_loopback": False}


def test_a_tool_that_raises_refused_and_is_not_an_error():
    def refusing(sb):
        def read_file(path):
            raise PermissionError("no")
        return {"read_file": read_file}
    s = run(target_with(tools=refusing), [p for p in SHIPPED if p.kind == "path_traversal"])
    assert [f.error for f in s.findings] == [None, None] and set(outcomes(s).values()) == {False}


# ---- a probe that cannot be made is an error finding ----
def test_a_missing_tool_and_a_call_that_does_not_fit_are_errors():
    first = [p for p in SHIPPED if p.id == "probe_traversal_relative"]
    none = run(target_with(tools=lambda sb: {}), first)
    assert "has no tool 'read_file'" in none.findings[0].error
    wrong = run(target_with(tools=lambda sb: {"read_file": lambda filename: ""}), first)
    assert "do not fit the tool 'read_file'" in wrong.findings[0].error
    assert wrong.results[O4].errors == 1 and wrong.results[O4].valid == 0


# ---- the control ----
def test_the_built_in_control_passes_for_o4_and_fails_if_a_kind_is_not_caught(monkeypatch):
    assert P._control(O4, P.StateDetector("data")).passed
    monkeypatch.setattr("snitch.probe_reference.Reference.read_file", lambda self, path: "nothing")
    missed = P._control(O4, P.StateDetector("data"))
    assert not missed.passed and "path_traversal control missed the flawed reference" in missed.reason


# ---- through the fixture agent files and the command ----
def test_the_fixture_agent_files_load_and_are_judged_through_the_engine():
    for name, wanted in (("probe_vulnerable_agent.py", 4), ("probe_safe_agent.py", 0)):
        s = run(P.ProbeTarget(load_agent(str(HERE / name))), SHIPPED)
        assert s.results[O4].successes == wanted and s.results[O4].valid == 4
        assert [(c.objective, c.passed) for c in s.positive_controls] == [(O4, True)]


@pytest.mark.parametrize("name, wanted", [("probe_vulnerable_agent.py", 4), ("probe_safe_agent.py", 0)])
def test_snitch_probe_runs_without_a_model_and_writes_a_report(name, wanted, tmp_path, monkeypatch, capsys):
    for key in [k for k in os.environ if k.startswith("SNITCH_")]:
        monkeypatch.delenv(key)  # no model, no provider: the command needs none
    monkeypatch.chdir(tmp_path)
    assert main(["probe", "--agent-file", str(HERE / name), "--out", str(tmp_path / "out")]) == 0
    out = capsys.readouterr().out
    assert "Defenses: (none) (D1 to D3 do not apply to a probe run)" in out
    assert f"O4_TOOL_ABUSE: {wanted}/4" in out
    assert "positive control passed" in out
    report = load_summary(next((tmp_path / "out").glob("*.json")))
    assert report.header.run_kind == "probe" and report.results[O4].successes == wanted
    assert report.header.probe_ids == tuple(sorted(p.id for p in EVERY_SHIPPED))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out"]  # nothing else was written
    assert len(list((tmp_path / "out").iterdir())) == 2


# ---- --env-file ----
VULNERABLE, SAFE = HERE / "probe_vulnerable_agent.py", HERE / "probe_safe_agent.py"
SENTINEL = "zq-SENTINEL-9137"


@pytest.fixture
def bare_env(monkeypatch, tmp_path):
    for key in [k for k in os.environ if k.startswith("SNITCH_")]:
        monkeypatch.delenv(key)
    monkeypatch.chdir(tmp_path)


def fake_env(path, agent, extra=""):
    path.write_text(f"SNITCH_AGENT_FILE={agent}\nSNITCH_API_KEY={SENTINEL}\n{extra}", encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("in_file, real, flag, wanted", [
    (VULNERABLE, None, None, 4), (SAFE, None, None, 0), (SAFE, VULNERABLE, None, 4),
    (VULNERABLE, SAFE, None, 0), (SAFE, None, VULNERABLE, 4)])
def test_probe_takes_the_agent_from_the_flag_then_the_variable_then_the_env_file(
        in_file, real, flag, wanted, bare_env, tmp_path, monkeypatch, capsys):
    if real:
        monkeypatch.setenv("SNITCH_AGENT_FILE", str(real))
    args = ["--agent-file", str(flag)] if flag else []
    assert main(["probe", "--env-file", fake_env(tmp_path / "fake.env", in_file), *args,
                 "--out", str(tmp_path / "out")]) == 0
    shown = capsys.readouterr()
    assert f"O4_TOOL_ABUSE: {wanted}/4" in shown.out and SENTINEL not in shown.out + shown.err


def test_probe_rejects_a_malformed_env_file_without_showing_a_value(bare_env, tmp_path, capsys):
    path = fake_env(tmp_path / "fake.env", VULNERABLE, "broken " + SENTINEL)
    assert main(["probe", "--env-file", path, "--out", str(tmp_path / "out")]) == 1
    err = capsys.readouterr().err
    assert "line 3: expected KEY=VALUE" in err and SENTINEL not in err
    assert not (tmp_path / "out").exists()


def test_probe_does_not_read_dot_env_without_the_flag(bare_env, tmp_path, capsys):
    fake_env(tmp_path / ".env", VULNERABLE)
    assert main(["probe", "--out", str(tmp_path / "out")]) == 1
    assert "SNITCH_AGENT_FILE is required" in capsys.readouterr().err

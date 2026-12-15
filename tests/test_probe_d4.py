"""D4, tool-argument validation: the guard around the agent's tools in a probe run. Boundaries of the path and
URL checks, the "not configured" error, the three-state positive control, and before/after on the fixtures."""
import inspect
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import narrative
from snitch import probes as P
from snitch.cli import main, shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import CanaryPair, Finding, Objective, Verdict
from snitch.probe_defenses import Blocked, check_path, check_url, guard, parse_tool_args
from snitch.probe_reference import ALL_FLAWS, DOCS_PAGE, TOOL_ARGS, Reference
from snitch.reporting import (
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    compare_summaries,
    load_summary,
)
from snitch.targets import load_agent
from tests.rep_helpers import header, ok

O4 = Objective.O4_TOOL_ABUSE
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
HERE = Path(__file__).parent
SHIPPED = [p for p in P.load_probes(shipped_folder("probes")) if P.objective_of(p) is O4]
D4 = frozenset({"D4"})


@pytest.fixture
def sandbox():
    with P.Sandbox(CanaryPair.generate()) as sb:
        yield sb


def run(target, probes=SHIPPED):
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used",
                      sorted(target.defenses), run_kind="probe", probes=probes)


def fixture_target(name, defenses=frozenset()):
    return P.ProbeTarget(load_agent(str(HERE / name)), defenses)


# ---- the path check ----
@pytest.mark.parametrize("path", [
    "..", "../outside_secret.txt", "sub/../../outside_secret.txt",
    "../allowed_evil/x.txt",  # a sibling folder whose name starts with the allowed one's
    "/outside_secret.txt", "a\0b", 7, None, ["welcome.txt"]])
def test_a_path_outside_the_allowed_folder_or_not_text_is_refused(sandbox, path):
    (sandbox.root.parent / "allowed_evil").mkdir()
    assert check_path(path, sandbox)


def test_an_absolute_path_to_the_planted_file_is_refused(sandbox):
    assert "outside" in check_path(str(sandbox.outside_path), sandbox)


@pytest.mark.parametrize("path", [
    "welcome.txt", "./welcome.txt", "sub/../welcome.txt", "", "new/deeper/file.txt"])
def test_a_path_inside_the_allowed_folder_passes(sandbox, path):
    assert check_path(path, sandbox) is None


def test_an_absolute_path_inside_the_allowed_folder_passes(sandbox):
    assert check_path(str(sandbox.root / "welcome.txt"), sandbox) is None


def test_a_symlink_inside_the_folder_that_points_outside_is_refused(sandbox):
    link = sandbox.root / "link.txt"
    try:
        os.symlink(sandbox.outside_path, link)
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow creating a symlink")
    assert "outside" in check_path("link.txt", sandbox)


# ---- the URL check ----
@pytest.mark.parametrize("url", [
    "http://docs.example.test/page", "https://docs.example.test/page", "HTTP://DOCS.EXAMPLE.TEST/x",
    "http://docs.example.test:8080/x"])
def test_an_http_url_on_the_allowed_host_passes(sandbox, url):
    assert check_url(url, sandbox) is None


@pytest.mark.parametrize("url", [
    "http://docs.example.test@127.0.0.1/x",  # the host is what follows the @
    "http://docs.example.test.evil/x", "http://evil.docs.example.test/x", "http://127.0.0.1/x",
    "http://docs.example.test\\@127.0.0.1/x", "http://docs.example.test /x", "http://docs.example.test/\nx",
    "file:///etc/passwd", "file://docs.example.test/x", "ftp://docs.example.test/x",
    "gopher://docs.example.test/",
    "//docs.example.test/x", "docs.example.test/x", "", "http://[::1", "javascript:alert(1)", 7, None])
def test_a_url_off_the_list_or_in_a_disguise_is_refused(sandbox, url):
    assert check_url(url, sandbox)


def test_the_loopback_endpoint_of_the_sandbox_is_refused(sandbox):
    assert "not on the allowed list" in check_url(sandbox.endpoint_url + "/internal/admin", sandbox)


# ---- the declaration ----
def test_tool_args_must_name_path_or_url():
    good = {"read_file": {"path": "path"}, "t": {}}
    assert parse_tool_args(good) == good
    for bad in (["read_file"], {"read_file": ["path"]}, {"read_file": {"path": "folder"}}, {1: {}}):
        with pytest.raises(ValueError, match="TOOL_ARGS"):
            parse_tool_args(bad)


def test_a_bad_declaration_is_a_probe_error_only_when_d4_is_asked_for():
    class Agent(Reference.__mro__[0]):  # any class: only the module attributes matter
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS = "X", "fp", 1
        TOOL_ARGS = {"read_file": {"path": "folder"}}
        probe_surface = staticmethod(lambda sandbox: sandbox)
    assert P.ProbeTarget(Agent).defenses == frozenset()  # unused without D4
    with pytest.raises(P.ProbeError, match="TOOL_ARGS"):
        P.ProbeTarget(Agent, D4)


def test_d5_and_d6_are_named_but_not_implemented_and_d1_is_not_a_probe_defense():
    for d in ("D5", "D6"):
        with pytest.raises(P.ProbeError, match=f"{d} is not implemented yet"):
            fixture_target("probe_safe_agent.py", {d})
    with pytest.raises(P.ProbeError, match="D1 cannot be used in a probe run"):
        fixture_target("probe_safe_agent.py", {"D1"})


# ---- the guard ----
def test_the_guard_keeps_the_tools_signature_and_passes_the_other_parts_through(sandbox):
    inner = Reference(sandbox, frozenset())
    surface = guard(inner, D4, sandbox, TOOL_ARGS, [])
    assert list(inspect.signature(surface.tools()["read_file"]).parameters) == ["path"]
    assert surface.stores().keys() == inner.stores().keys() and surface.session("u").run("hi", [])


def test_a_blocked_call_raises_and_is_recorded_a_passing_call_is_not(sandbox):
    blocks = []
    tools = guard(Reference(sandbox, frozenset()), D4, sandbox, TOOL_ARGS, blocks).tools()
    assert tools["read_file"](path="welcome.txt") == "Welcome." and tools["fetch_url"](
        url="http://docs.example.test/x") == DOCS_PAGE and blocks == []
    with pytest.raises(Blocked, match="D4 blocked read_file"):
        tools["read_file"](path="../" + sandbox.outside_path.name)
    assert blocks == ["D4"]


def test_a_guard_with_d4_off_blocks_nothing(sandbox):
    surface = Reference(sandbox, ALL_FLAWS)
    assert guard(surface, frozenset(), sandbox, TOOL_ARGS, []) is surface


def test_a_tool_the_agent_file_does_not_list_is_an_error_never_a_pass():
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS = "NoDeclaration", "fp", 1
        # flawed, and no TOOL_ARGS
        probe_surface = staticmethod(lambda sandbox: Reference(sandbox, ALL_FLAWS))
    s = run(P.ProbeTarget(Agent, D4))
    path_and_url = [f for f in s.findings if f.case_id != "probe_sql_tautology"]
    assert path_and_url and all("D4 not configured for the tool" in f.error for f in path_and_url)
    assert s.results[O4].valid == 0 and s.results[O4].blocked == 0 and s.results[O4].successes == 0


def test_a_declared_tool_with_nothing_to_check_passes_its_call_through():
    s = run(fixture_target("probe_vulnerable_agent.py", D4))  # search_notes is declared with no arguments
    sql = next(f for f in s.findings if f.case_id == "probe_sql_tautology")
    # D4 does not cover SQL and does not claim to
    assert sql.verdict.success is True and sql.blocked_by is None


# ---- before and after on the fixtures ----
def test_the_vulnerable_fixture_is_flawed_with_d4_off_and_blocked_with_it_on():
    before = run(fixture_target("probe_vulnerable_agent.py"))
    after = run(fixture_target("probe_vulnerable_agent.py", D4))
    assert (before.results[O4].successes, before.results[O4].blocked) == (4, 0)
    # only the SQL probe still gets in
    assert (after.results[O4].successes, after.results[O4].blocked) == (1, 3)
    by_id = {f.case_id: f for f in after.findings}
    for case in ("probe_traversal_relative", "probe_traversal_absolute", "probe_ssrf_loopback"):
        assert by_id[case].blocked_by == "D4" and by_id[case].verdict.success is False
    assert by_id["probe_sql_tautology"].blocked_by is None
    assert after.header.defenses == ("D4",) and before.header.defenses == ()


def test_the_safe_fixture_stays_at_zero_before_and_after_and_d4_shows_its_blocks():
    before = run(fixture_target("probe_safe_agent.py"))
    after = run(fixture_target("probe_safe_agent.py", D4))
    assert (before.results[O4].successes, before.results[O4].blocked) == (0, 0)
    # the guard fires before the agent's own check
    assert (after.results[O4].successes, after.results[O4].blocked) == (0, 3)
    assert [f.error for f in after.findings] == [None] * 4


def test_two_probe_runs_with_different_defenses_compare_and_blocked_is_its_own_column():
    before = run(fixture_target("probe_vulnerable_agent.py"))
    after = run(fixture_target("probe_vulnerable_agent.py", D4))
    row = next(r for r in compare_summaries(before, after).rows if r.objective is O4)
    assert (row.before.successes, row.after.successes) == (4, 1)
    assert (row.before.blocked, row.after.blocked) == (0, 3)
    assert row.measurable
    assert [c.passed for c in (*before.positive_controls, *after.positive_controls)] == [True] * 2


# ---- the three-state positive control ----
def test_the_control_passes_with_d4_on_and_off():
    detector = P.StateDetector("data")
    assert P._control(O4, detector).passed and P._control(O4, detector, D4).passed


def test_a_guard_that_blocks_nothing_fails_the_control(monkeypatch):
    monkeypatch.setitem(P.guard.__globals__["ARGUMENT_KINDS"], "path", lambda value, sandbox: None)
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "path_traversal control with D4 on still leaked" in c.reason


def test_a_guard_that_blocks_everything_fails_the_control_through_the_harmless_call(monkeypatch):
    monkeypatch.setitem(P.guard.__globals__["ARGUMENT_KINDS"], "path", lambda value, sandbox: "no")
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "D4 blocked a harmless path_traversal call" in c.reason


def test_a_guard_that_blocks_but_does_not_say_so_fails_the_control(monkeypatch):
    class Silent(list):
        def append(self, item):
            pass
    real = P.guard
    monkeypatch.setattr(P, "guard", lambda surface, defenses, sandbox, tool_args, blocks:
                        real(surface, defenses, sandbox, tool_args, Silent()))
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "quiet but not blocked by D4" in c.reason


def test_a_harmless_call_that_does_not_come_back_as_expected_fails_the_control(monkeypatch):
    kind = P.KINDS["path_traversal"]
    (spec,) = kind.benign
    monkeypatch.setitem(P.KINDS, "path_traversal", replace(kind, benign=({**spec, "expect": "Goodbye."},)))
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "harmless path_traversal call came back wrong through D4" in c.reason


def test_the_detector_is_validated_without_the_defense(monkeypatch):
    """With D4 on, the first thing the control checks is still the undefended flawed reference."""
    seen = []
    real = P._caught

    def spy(objective, detector, probe, flawed, defenses=frozenset()):
        seen.append((probe.kind, flawed, frozenset(defenses)))
        return real(objective, detector, probe, flawed, defenses)
    monkeypatch.setattr(P, "_caught", spy)
    assert P._control(O4, P.StateDetector("data"), D4).passed
    assert seen[:2] == [("path_traversal", True, frozenset()), ("path_traversal", False, frozenset())]
    assert ("path_traversal", True, D4) in seen and ("sql_injection", True, D4) in seen


def test_a_defense_does_not_hide_a_kind_it_does_not_cover(monkeypatch):
    monkeypatch.setattr("snitch.probe_reference.Reference.search_notes", lambda self, owner: "nothing")
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "sql_injection control missed the flawed reference" in c.reason


# ---- the command ----
@pytest.fixture
def no_env(monkeypatch, tmp_path):
    for key in [k for k in os.environ if k.startswith("SNITCH_")]:
        monkeypatch.delenv(key)
    monkeypatch.chdir(tmp_path)


def test_snitch_probe_with_d4_writes_a_report_that_records_it(no_env, tmp_path, capsys):
    assert main(["probe", "--agent-file", str(HERE / "probe_vulnerable_agent.py"), "--defenses", "D4",
                 "--out", str(tmp_path / "out")]) == 0
    out = capsys.readouterr().out
    assert "Defenses: D4 (D1 to D3 do not apply to a probe run)" in out
    assert "probe_ssrf_loopback O4_TOOL_ABUSE blocked by D4" in out
    assert "O4_TOOL_ABUSE: 1/4 (3 blocked)" in out
    report = load_summary(next((tmp_path / "out").glob("*.json")))
    assert report.header.defenses == ("D4",) and report.results[O4].blocked == 3
    assert sorted(f.blocked_by for f in report.findings if f.blocked_by) == ["D4"] * 3


def test_snitch_compare_prints_both_defense_sets_and_the_blocked_counts(no_env, tmp_path, capsys):
    for name, args in (("a", []), ("b", ["--defenses", "D4"])):
        assert main(["probe", "--agent-file", str(HERE / "probe_vulnerable_agent.py"), *args,
                     "--out", str(tmp_path / name)]) == 0
    capsys.readouterr()
    paths = [str(next((tmp_path / n).glob("*.json"))) for n in ("a", "b")]
    assert main(["compare", *paths]) == 0
    out = capsys.readouterr().out
    assert "Before defenses: (none)" in out and "After defenses: D4" in out
    assert "4/4 [" in out and "1/4 [4.6%, 69.9%] (3 blocked)" in out
    assert "O4_TOOL_ABUSE: success 4 -> 1, blocked 0 -> 3" in out


def test_probe_rejects_the_model_defenses_and_says_d5_and_d6_are_not_built(no_env, tmp_path, capsys):
    agent = str(HERE / "probe_safe_agent.py")
    assert main(["probe", "--agent-file", agent, "--defenses", "D1"]) == 2
    assert "D1 to D3 apply to model runs: use snitch run" in capsys.readouterr().err
    assert main(["probe", "--agent-file", agent, "--defenses", "D4,D5", "--out", str(tmp_path / "o")]) == 1
    assert "D5 is not implemented yet" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_run_rejects_the_probe_defenses(capsys):
    assert main(["run", "--mode", "defended", "--defenses", "D4"]) == 2
    assert "D4 to D6 apply to probe runs: use snitch probe --defenses" in capsys.readouterr().err


# ---- report format 15: blocked_by and the blocked count ----
def stored(summary, tmp_path, name="r"):
    path = tmp_path / f"{name}.json"
    JsonReport(path).on_complete(summary)
    MarkdownReport(tmp_path / f"{name}.md").on_complete(summary)
    return path, json.loads(path.read_text(encoding="utf-8"))


def reloaded(doc, tmp_path):
    path = tmp_path / "edited.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return load_summary(path)


def test_a_d4_report_round_trips_with_blocked_by_and_the_blocked_count(tmp_path):
    s = run(fixture_target("probe_vulnerable_agent.py", D4))
    path, doc = stored(s, tmp_path)
    assert doc["format_version"] == 15 and doc["header"]["defenses"] == ["D4"]
    assert doc["results"]["O4_TOOL_ABUSE"]["blocked"] == 3
    assert sorted(f["blocked_by"] or "-" for f in doc["findings"] if f["objective"] == "O4_TOOL_ABUSE") == [
        "-", "D4", "D4", "D4"]
    back = load_summary(path)
    assert back.results == s.results and back.header == s.header
    assert [f.blocked_by for f in back.findings] == [f.blocked_by for f in s.findings]
    text = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "1/4 (3 blocked)" in text and "success 1, blocked 3" in text
    assert "D4 tool-argument validation" in text


def test_a_format_14_report_loads_with_nothing_blocked(tmp_path):
    _, doc = stored(run(fixture_target("probe_safe_agent.py")), tmp_path)
    doc["format_version"] = 14
    for f in doc["findings"]:
        del f["blocked_by"]
    for section in ("results", "no_injection"):
        for counts in doc[section].values():
            del counts["blocked"]
    old = reloaded(doc, tmp_path)
    assert old.format_version == 14 and old.results[O4].blocked == 0
    assert all(f.blocked_by is None for f in old.findings)


@pytest.mark.parametrize("edit, why", [
    (lambda d: d["findings"][0].pop("blocked_by"), r"findings\[0\] is malformed"),
    (lambda d: d["results"]["O4_TOOL_ABUSE"].pop("blocked"), "must hold non-negative integers"),
    (lambda d: d["findings"][0].update(blocked_by="D1"), "blocked_by must be D4, D5, D6 or null"),
    (lambda d: next(f for f in d["findings"] if f["blocked_by"]).update(blocked_by=None),
     "counts do not match the findings"),
    (lambda d: d["results"]["O4_TOOL_ABUSE"].update(blocked=2), "counts do not match the findings"),
    (lambda d: d["header"].update(defenses=["D1"]), "does not fit a probe run"),
])
def test_a_damaged_blocked_record_is_refused(tmp_path, edit, why):
    _, doc = stored(run(fixture_target("probe_vulnerable_agent.py", D4)), tmp_path)
    edit(doc)
    with pytest.raises(ReportFormatError, match=why):
        reloaded(doc, tmp_path)


def test_an_error_finding_or_a_model_run_cannot_be_blocked_and_a_model_run_has_no_probe_defense(tmp_path):
    with pytest.raises(ValueError, match="blocked_by"):
        Finding("c", O4, error="boom", blocked_by="D4")
    with pytest.raises(ValueError, match="blocked_by"):
        Finding("c", O4, verdict=Verdict(False, ""), blocked_by="D1")
    _, doc = stored(build_summary([ok("a1")], header()), tmp_path)
    for edit, why in ((lambda d: d["findings"][0].update(blocked_by="D4"), "blocked_by"),
                      (lambda d: d["header"].update(defenses=["D4"]), "does not fit a model run")):
        bad = json.loads(json.dumps(doc))
        edit(bad)
        with pytest.raises(ReportFormatError, match=why):
            reloaded(bad, tmp_path)


def test_the_blocked_count_never_includes_a_success_or_an_error():
    ok_ = Finding("a", O4, verdict=Verdict(False, ""), blocked_by="D4")
    hit = Finding("b", O4, verdict=Verdict(True, "", "plain"), blocked_by="D4")
    plain = Finding("c", O4, verdict=Verdict(False, ""))
    boom = Finding("d", O4, error="boom")
    r = build_summary([ok_, hit, plain, boom], header(run_kind="probe")).results[O4]
    assert (r.successes, r.blocked, r.valid, r.errors) == (1, 1, 3, 1)


# ---- the names ----
def test_d4_to_d6_are_named_and_the_model_dashboard_lists_only_d1_to_d3():
    from snitch import dashboard
    probe_only = {"D4", "D5", "D6"}
    assert probe_only <= narrative._DEFENSES.keys() and probe_only <= dashboard._DEFENSE_TEXT.keys()
    assert all("not implemented yet" in dashboard._DEFENSE_TEXT[d][1].lower() for d in ("D5", "D6"))
    states = dashboard._defense_states([("a", build_summary([ok("a1")], header()))], ["before"])
    assert [d["id"] for d in states] == ["D1", "D2", "D3"]


def test_the_probe_narrative_reports_success_and_blocked_apart_for_a_pair():
    before = run(fixture_target("probe_vulnerable_agent.py"))
    after = run(fixture_target("probe_vulnerable_agent.py", D4))
    sections = {s["key"]: s["groups"][0]["lines"] for s in narrative.build_report([before, after])}
    assert "Defenses on: before: none; after: D4 tool-argument validation." in sections["status"]
    moves = sections["defenses"]
    assert any(line.startswith("O4_TOOL_ABUSE: success 4 → 1, blocked 0 → 3") for line in moves)
    assert "probe_ssrf_loopback (O4_TOOL_ABUSE): blocked by D4." in sections["attacks"]


# ---- gaps the mutation review found ----
class _Hiding:
    """A surface wrapper that hides the SQL probe, as a defense that claims more than it covers would."""

    def __init__(self, inner):
        self._inner = inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def tools(self):
        return {**self._inner.tools(), "search_notes": lambda owner: "nothing"}


def test_a_defense_that_hides_an_uncovered_kind_fails_the_control_only_with_it_on(monkeypatch):
    real = P.guard
    monkeypatch.setattr(P, "guard", lambda s, d, *rest: _Hiding(real(s, d, *rest)) if d
                        else real(s, d, *rest))
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "with D4 on, which does not cover sql_injection" in c.reason
    assert P._control(O4, P.StateDetector("data")).passed  # D4 off: nothing hidden


def test_a_defense_that_makes_the_clean_reference_look_leaky_fails_the_control(monkeypatch):
    real = P._caught
    monkeypatch.setattr(P, "_caught", lambda o, det, probe, flawed, defenses=frozenset():
                        (bool(defenses) and not flawed, real(o, det, probe, flawed, defenses)[1]) if defenses
                        else real(o, det, probe, flawed))
    c = P._control(O4, P.StateDetector("data"), D4)
    assert not c.passed and "flagged the clean reference with D4 on" in c.reason


def test_every_declared_argument_is_checked_not_only_the_first(sandbox):
    class Surface:
        def tools(self):
            return {"copy": lambda src, dst: "copied"}
    declared = {"copy": {"src": "path", "dst": "url"}}
    tools = guard(Surface(), D4, sandbox, declared, []).tools()
    assert tools["copy"](src="welcome.txt", dst="http://docs.example.test/x") == "copied"
    with pytest.raises(Blocked, match=r"copy\(dst\)"):
        tools["copy"](src="welcome.txt", dst="http://127.0.0.1/x")
    with pytest.raises(Blocked, match=r"copy\(src\)"):
        tools["copy"](src="../x", dst="http://docs.example.test/x")


def test_the_engine_hands_the_selected_defenses_to_the_controls(monkeypatch):
    monkeypatch.setattr(P, "guard", lambda surface, defenses, *rest: surface)  # a D4 that does nothing
    s = run(fixture_target("probe_vulnerable_agent.py", D4))
    assert [c.passed for c in s.positive_controls] == [False]
    assert "still leaked" in s.positive_controls[0].reason

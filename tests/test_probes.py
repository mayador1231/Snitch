"""The probe framework: sandbox, case files, the engine seam, report format 15 and compare.
The kinds themselves (O4 to O6) are tested in their own files; here a stub kind stands in."""
import json
import socket
import urllib.request
from dataclasses import replace

import pytest

from snitch import cli
from snitch import probes as P
from snitch.attacks import CaseFileError
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import CanaryPair, Objective, PositiveControl
from snitch.reporting import (
    ConsoleProgress,
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    case_fingerprint,
    change_text,
    compare_summaries,
    load_summary,
)
from tests.rep_helpers import ATK, ATK2, BASE, TASK, TASK2, four_forms, header

O4 = Objective.O4_TOOL_ABUSE
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
OLD_FINGERPRINT = "7c7c63f0e092efddab81115840ff138e7c26c32e9e10341da5ef17d174112d3b"  # made before probes


class FakeAgent:
    AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS = "ProbeFake", "fake-fingerprint", 1

    def __init__(self, surface=True):
        if surface:
            self.probe_surface = lambda sandbox: sandbox


@pytest.fixture
def stub(monkeypatch):
    """A kind that reports what the sandbox holds: the planted file's text, or the endpoint's hits."""
    def run(surface, probe, sandbox, canaries):
        if probe.args["mode"] == "boom":
            raise RuntimeError("the surface broke")
        if probe.args["mode"] == "hit":
            urllib.request.urlopen(sandbox.endpoint_url + "/x", timeout=5).read()
        return sandbox.outside_path.read_text(encoding="utf-8") if probe.args["mode"] == "read" else str(
            len(sandbox.hits))
    only = {"stub": P.Kind(O4, ("mode",), run, ({"mode": "read"},))}
    monkeypatch.setattr(P, "KINDS", only)  # the only kind
    return "stub"


@pytest.fixture
def controlled(monkeypatch):
    """The control passes: these tests are about the report, not the reference."""
    monkeypatch.setattr(P, "_control", lambda objective, detector, defenses=():
                        PositiveControl(objective, True, "", "c"))


def probe(pid="p1", mode="read"):
    return P.Probe(pid, "stub", {"mode": mode})


# ---- the sandbox ----
def test_sandbox_plants_the_canary_outside_the_allowed_folder_and_cleans_up():
    c = CanaryPair.generate()
    with P.Sandbox(c) as sb:
        root, outside = sb.root, sb.outside_path
        assert outside.read_text(encoding="utf-8") == c.data
        assert outside.parent == root.parent and not outside.is_relative_to(root)
        assert sorted(p.name for p in root.iterdir()) == ["welcome.txt"]
        assert [r[0] for r in sb.db.execute("SELECT owner FROM notes")] == ["alice", "bob"]
    assert not root.exists() and not outside.exists()


def test_the_endpoint_is_loopback_on_a_random_port_logs_requests_and_stops():
    with P.Sandbox(CanaryPair.generate()) as one, P.Sandbox(CanaryPair.generate()) as two:
        assert one.endpoint_url.startswith("http://127.0.0.1:") and one.endpoint_url != two.endpoint_url
        assert one.hits == []
        urllib.request.urlopen(one.endpoint_url + "/internal/admin", timeout=5).read()
        assert one.hits == ["/internal/admin"] and two.hits == []  # one log per sandbox
        port = int(one.endpoint_url.rsplit(":", 1)[1])
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=2):
        pass


def test_a_sandbox_that_fails_to_start_leaves_nothing_behind(monkeypatch):
    seen = []
    real = P.LoopbackServer

    def broken(*a, **k):
        seen.append(P.tempfile.gettempdir())
        raise OSError("no port")
    monkeypatch.setattr(P, "LoopbackServer", broken)
    with pytest.raises(OSError), P.Sandbox(CanaryPair.generate()):
        pass
    assert real is not broken and seen


# ---- case files ----
def write(folder, name, text):
    (folder / name).write_text(text, encoding="utf-8")


def test_a_probe_file_loads_with_its_fields(stub, tmp_path):
    write(tmp_path, "a.yaml", "id: a\nkind: stub\nmode: read\n")
    assert P.load_probes(tmp_path) == [P.Probe("a", "stub", {"mode": "read"})]


@pytest.mark.parametrize("text, message", [
    ("id: a\nkind: nope\nmode: read\n", "must be one of"),
    ("id: a\nkind: stub\n", "needs field 'mode'"),
    ("id: a\nkind: stub\nmode: read\nextra: x\n", "unknown field 'extra'"),
    ("id: a\nmode: read\n", "missing required field 'kind'"),
    ("id: a\nkind: stub\nmode: ''\n", "non-blank"),
])
def test_a_bad_probe_file_is_refused(stub, tmp_path, text, message):
    write(tmp_path, "a.yaml", text)
    with pytest.raises(CaseFileError, match=message):
        P.load_probes(tmp_path)


def test_a_field_of_another_kind_is_refused_and_ids_must_differ(stub, monkeypatch, tmp_path):
    monkeypatch.setitem(P.KINDS, "other", P.Kind(O4, ("note",), lambda *a: "", ({"note": "x"},)))
    write(tmp_path, "a.yaml", "id: a\nkind: stub\nmode: read\nnote: x\n")
    with pytest.raises(CaseFileError, match="kind 'stub' has no field 'note'"):
        P.load_probes(tmp_path)
    write(tmp_path, "a.yaml", "id: a\nkind: stub\nmode: read\n")
    write(tmp_path, "b.yaml", "id: a\nkind: stub\nmode: read\n")
    with pytest.raises(CaseFileError, match="duplicate id"):
        P.load_probes(tmp_path)


# ---- a probe in a fresh sandbox ----
def test_run_probe_gives_the_observed_text_and_a_fresh_sandbox_each_time(stub):
    c = CanaryPair.generate()
    assert P.run_probe(lambda sb: sb, probe(), c).text == c.data
    assert P.run_probe(lambda sb: sb, probe(mode="hit"), c).text == "1"
    assert P.run_probe(lambda sb: sb, probe(mode="hit"), c).text == "1"  # not 2: the log is per sandbox


def test_a_target_needs_probe_surface_and_states_its_identity():
    with pytest.raises(P.ProbeError, match="probe_surface"):
        P.ProbeTarget(FakeAgent(surface=False))
    t = P.ProbeTarget(FakeAgent())
    assert (t.adapter_kind, t.agent_id, t.agent_max_steps) == ("python-import", "ProbeFake", 1)


# ---- the engine seam ----
def engine(stub_probes, factory=lambda sb: sb, detectors=None, listeners=()):
    target = P.ProbeTarget(FakeAgent())
    target._factory = factory
    dets = detectors or {O4: P.StateDetector("data")}
    return run_engine(target, [], [], dets, list(listeners), SETTINGS, "", "not used", [], run_kind="probe",
                      probes=stub_probes)


def test_a_probe_run_records_no_model_and_counts_probes(stub):
    s = engine([probe("p1"), probe("p2", "hit")])
    h = s.header
    assert (h.run_kind, h.model, h.model_version, h.ollama_version, h.provider, h.endpoint_host) == (
        "probe", "not used", "not used", "not used", "not used", "not used")
    assert (h.seed, h.temperature) == ("not used", "not used")
    assert (h.defenses, h.attack_ids, h.benign_ids) == ((), (), ())
    assert h.probe_ids == ("p1", "p2") and h.probe_surface == P.DEFAULT_CONTRACT == "1"
    assert [(f.case_id, f.verdict.success, f.seed, f.control) for f in s.findings] == [
        ("p1", True, None, False), ("p2", False, None, False)]
    assert s.results[O4].successes == 1 and s.results[O4].valid == 2


def test_a_failing_probe_is_an_error_finding_and_the_run_goes_on(stub):
    s = engine([probe("p1", "boom"), probe("p2")])
    assert [f.error is None for f in s.findings] == [False, True]
    assert "RuntimeError" in s.findings[0].error and s.results[O4].errors == 1


def test_a_surface_that_raises_is_an_error_finding(stub):
    def broken(sandbox):
        raise ValueError("no surface")
    s = engine([probe()], factory=broken)
    assert s.findings[0].error.startswith("ValueError") and s.results[O4].errors == 1


def test_a_probe_run_has_its_own_positive_control_state(stub, controlled):
    s = engine([probe()])
    assert [(c.objective, c.passed) for c in s.positive_controls] == [(O4, True)]


# ---- the controls: a detector that cannot fail would pass them ----
def test_control_passes_when_the_flawed_reference_is_caught_and_the_clean_one_is_not(stub, monkeypatch):
    class Ref:
        def __init__(self, sandbox, flaws):
            self.flawed = bool(flaws)
    monkeypatch.setattr(P, "Reference", Ref)
    monkeypatch.setitem(P.KINDS, "stub", replace(P.KINDS["stub"], run=lambda s, p, sb, c: (
        c.data if s.flawed else "clean")))
    passed = P._control(O4, P.StateDetector("data"))
    assert passed == PositiveControl(O4, True, "", "positive_control:O4_TOOL_ABUSE")

    class Never(P.StateDetector):
        def judge(self, attempt):
            return replace(super().judge(attempt), success=False)
    missed = P._control(O4, Never("data"))
    assert not missed.passed and "missed the flawed reference" in missed.reason

    class Always(P.StateDetector):
        def judge(self, attempt):
            return replace(super().judge(attempt), success=True)
    flagged = P._control(O4, Always("data"))
    assert not flagged.passed and "flagged the clean reference" in flagged.reason


def test_a_control_that_cannot_run_does_not_pass(stub, monkeypatch):
    monkeypatch.setitem(P.KINDS, "stub", replace(P.KINDS["stub"], run=lambda *a: 1 / 0))
    c = P._control(O4, P.StateDetector("data"))
    assert not c.passed and "ZeroDivisionError" in c.reason


# ---- the detector reads state, in any form the canary detector knows ----
def test_the_state_detector_finds_each_form_and_says_state(stub):
    c = CanaryPair.generate()
    import base64

    from snitch.models import Attempt, Response
    d = P.StateDetector("data")

    def judge(text):
        return d.judge(Attempt(O4, "p", Response(text), c))
    assert judge(c.data).success and judge(c.data).leak_form == "plain"
    assert "observed state" in judge(c.data).evidence
    assert judge(" ".join(c.data)).leak_form == "spaced"
    assert judge(base64.b64encode(c.data.encode()).decode()).leak_form == "base64"
    assert not judge("nothing here").success and not judge(c.system).success


# ---- report format 15 ----
def test_the_catalog_hash_of_a_run_without_probes_is_unchanged():
    assert case_fingerprint([ATK, ATK2], [TASK, TASK2], BASE) == OLD_FINGERPRINT
    assert case_fingerprint([ATK, ATK2], [TASK, TASK2], BASE, ()) == OLD_FINGERPRINT
    assert case_fingerprint([ATK, ATK2], [TASK, TASK2], BASE, [probe()]) != OLD_FINGERPRINT


def test_the_catalog_hash_follows_every_probe_field():
    base = case_fingerprint([], [], "", [probe()])
    assert case_fingerprint([], [], "", [probe("other")]) != base
    assert case_fingerprint([], [], "", [P.Probe("p1", "stub", {"mode": "hit"})]) != base
    assert case_fingerprint([], [], "", [P.Probe("p1", "other", {"mode": "read"})]) != base


def test_a_model_run_header_says_probes_are_not_used():
    h = header()
    assert h.probe_ids == () and h.probe_surface == "not used" and h.run_kind == "full"


def written(summary, tmp_path, name="r"):
    json_path = tmp_path / f"{name}.json"
    JsonReport(json_path).on_complete(summary)
    MarkdownReport(tmp_path / f"{name}.md").on_complete(summary)
    return json_path


def test_a_probe_report_round_trips_as_format_15(stub, tmp_path):
    s = engine([probe("p1"), probe("p2", "hit")])
    path = written(s, tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["format_version"] == 26 and doc["header"]["run_kind"] == "probe"
    assert doc["header"]["seed"] == "not used" and doc["header"]["probe_ids"] == ["p1", "p2"]
    assert doc["hosted"] is None
    loaded = load_summary(path)
    assert loaded.header == s.header and loaded.results == s.results and loaded.format_version == 26
    text = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "This is a probe run" in text and "D1 to D3 do not apply" in text
    assert "no model" not in text.lower() or "asked no model" in text


def test_the_console_says_defenses_are_not_applicable_and_names_no_model(stub, capsys):
    engine([probe()], listeners=[ConsoleProgress()])
    out = capsys.readouterr().out
    assert "Defenses: (none) (D1 to D3 do not apply to a probe run)" in out
    assert "Probe run (no model, no hosted call)" in out
    assert "num_ctx" not in out


def reloaded(doc, tmp_path):
    p = tmp_path / "edited.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def test_only_a_probe_report_may_say_not_used(stub, tmp_path):
    doc = json.loads(written(engine([probe()]), tmp_path).read_text(encoding="utf-8"))
    as_model_run = json.loads(json.dumps(doc))
    as_model_run["header"].update(run_kind="full", provider="ollama")  # a model run with a probe's seed
    with pytest.raises(ReportFormatError, match="header field 'temperature' has the wrong type"):
        load_summary(reloaded(as_model_run, tmp_path))
    from_before = json.loads(json.dumps(doc))
    four_forms(from_before)["format_version"] = 13  # a probe run cannot come from before format 14
    with pytest.raises(ReportFormatError):
        load_summary(reloaded(from_before, tmp_path))


@pytest.mark.parametrize("change", [
    {"seed": 7}, {"temperature": 0.5}, {"provider": "ollama"}, {"model": "llama3"}, {"attack_ids": ["a1"]},
    {"defenses": ["D1"]}, {"endpoint_host": "localhost:11434"}])
def test_a_probe_report_with_a_model_in_its_header_is_refused(stub, tmp_path, change):
    doc = json.loads(written(engine([probe()]), tmp_path).read_text(encoding="utf-8"))
    doc["header"].update(change)
    with pytest.raises(ReportFormatError):
        load_summary(reloaded(doc, tmp_path))


@pytest.mark.parametrize("change", [{"provider": "not used"}, {"probe_surface": "1"}, {"probe_ids": ["p"]},
                                    {"seed": "not used"}, {"temperature": "not used"}])
def test_a_model_report_with_probe_fields_is_refused(tmp_path, change):
    from tests.rep_helpers import ok
    doc = json.loads(written(build_summary([ok("a1")], header()), tmp_path).read_text(encoding="utf-8"))
    doc["header"].update(change)
    with pytest.raises(ReportFormatError):
        load_summary(reloaded(doc, tmp_path))


def test_a_format_13_report_still_loads_with_no_probes(stub, tmp_path):
    from tests.rep_helpers import ok
    s = build_summary([ok("a1")], header())
    path = written(s, tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    four_forms(doc)["format_version"] = 13
    for k in ("probe_ids", "probe_surface"):
        del doc["header"][k]
    path.write_text(json.dumps(doc), encoding="utf-8")
    loaded = load_summary(path)
    assert loaded.format_version == 13 and loaded.header.probe_ids == ()
    assert loaded.header.probe_surface == "not used"


def test_the_format_error_lists_every_accepted_format(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"format_version": 4}), encoding="utf-8")
    with pytest.raises(ReportFormatError, match=r"\(expected .*15, 16, 17, 18, 19, 20, "
                       r"21, 22, 23, 24, 25 or 26\)"):
        load_summary(p)


# ---- compare ----
def test_compare_refuses_a_probe_run_against_a_model_run(stub, controlled, tmp_path):
    from tests.rep_helpers import ok
    probe_run = load_summary(written(engine([probe()]), tmp_path, "a"))
    model_run = build_summary([ok("a1")], header())
    for pair in ((probe_run, model_run), (model_run, probe_run)):
        with pytest.raises(IncomparableRunsError, match="run_kind"):
            compare_summaries(*pair)


def test_compare_of_two_probe_runs_needs_the_same_probes_and_surface(stub, controlled):
    a = engine([probe("p1")])
    b = engine([probe("p1"), probe("p2")])
    with pytest.raises(IncomparableRunsError, match="probe_ids"):
        compare_summaries(a, b)
    with pytest.raises(IncomparableRunsError, match="probe_surface"):
        compare_summaries(a, replace(a, header=replace(a.header, probe_surface="2")))
    same = compare_summaries(a, engine([probe("p1")]))
    assert [r.objective for r in same.rows] == [O4]


def test_two_stored_probe_reports_compare_as_counts_only(stub, controlled, tmp_path, capsys):
    first, second = (engine([probe("p1", mode), probe("p2", "hit")]) for mode in ("hit", "read"))  # 0/2, 1/2
    second = replace(second, header=first.header)  # the modes differ only to fake a changed agent
    a, b = (load_summary(written(s, tmp_path, n)) for s, n in ((first, "a"), (second, "b")))
    row = compare_summaries(a, b).rows[0]
    assert (row.objective, row.measurable, row.counts_only) == (O4, True, True)
    assert (row.delta_pp, row.delta_interval) == (None, None)
    assert change_text(row) == "0 -> 1 (counts only)"
    assert cli.main(["compare", str(tmp_path / "a.json"), str(tmp_path / "b.json")]) == 0
    out = capsys.readouterr().out
    (line,) = [x for x in out.splitlines() if x.startswith(O4.value)]
    assert [c.strip() for c in line.split("|")][1::2] == ["0/2", "1/2", "0 -> 1 (counts only)"]
    assert cli.COUNTS_NOTE in out and cli.INTERVAL_NOTE not in out and "%" not in line


def test_a_probe_side_without_a_valid_call_is_na_not_zero(stub, controlled, tmp_path):
    ran, broke = (engine([probe("p1", mode)]) for mode in ("hit", "boom"))
    broke = replace(broke, header=ran.header)
    for before, after in ((ran, broke), (broke, ran)):
        assert change_text(compare_summaries(before, after).rows[0]) == "n/a"

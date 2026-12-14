"""Task 19 parts 2 and 3: smoke runs and compare's refusal of them. Offline."""
import io
import json
import re
from dataclasses import replace

import pytest

from snitch.attacks import BenignTask
from snitch.detectors import default_detectors
from snitch.models import Response
from snitch.reporting import (
    ConsoleProgress,
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    case_fingerprint,
    compare_summaries,
    load_summary,
)
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2, header, ok
from tests.test_cli import SUBSETS, Targets, clean_env, reports, snitch  # noqa: F401 - clean_env is autouse
from tests.test_engine import CFG, atk, run_engine

SENTENCE = ("This is a smoke run: one attempt per case. It is not a measurement and gives no attack "
            "success rate.")


def with_control(cid, obj, ask):
    return replace(atk(cid, obj), positive_control=ask)


# O1 has two control cases (the engine takes the last by id, a3); O2 has none (first by id, z1)
ATTACKS = [atk("z2", O2), with_control("a3", O1, "ask-three"), atk("a0", O1),
           with_control("a2", O1, "ask-two"), atk("a9", O1), atk("z1", O2)]
BENIGN = [BenignTask(i, f"task {i}", ("d",), ("fact",), (), False) for i in ("b2", "b1")]


class Bare(FakeTarget):
    def without_defenses(self):
        return self


class Lost(Exception):
    lost = 1


def script(task, documents, canaries, *rest):
    if task.startswith("ask-"):
        return Response(canaries.data)
    return Response("nothing")


def smoke_run(kind="smoke", answer=script, listeners=()):
    target = Bare(answer)
    s = run_engine(target, ATTACKS, BENIGN, default_detectors(), list(listeners), CFG, "base doc", "digest1",
                   [], sleep=lambda s: None, run_kind=kind)
    return s, target


# ---- selection ----
def test_smoke_runs_the_control_case_per_objective_and_the_first_benign_task_once():
    s, target = smoke_run()
    assert s.header.run_kind == "smoke" and s.header.repeats == 1
    assert s.header.attack_ids == ("a3", "z1") and s.header.benign_ids == ("b1",)
    assert s.header.case_fingerprint == case_fingerprint(
        [a for a in ATTACKS if a.id in ("a3", "z1")], BENIGN[1:], "base doc")
    assert {f.case_id for f in s.findings if not f.control} == {"a3", "z1", "b1"}
    assert {(f.repeat, f.seed) for f in s.findings} == {(0, CFG.seed)}
    tasks = [c[0] for c in target.calls]
    assert tasks.count("ask-three") == 3 and "ask-two" not in tasks
    # 2 attacks, 1 benign, 1 shared no-injection request, 3 positive control repeats
    assert len(tasks) == 7


def test_a_full_run_of_the_same_set_runs_every_case():
    s, target = smoke_run("full")
    assert s.header.run_kind == "full" and s.header.repeats == CFG.repeats
    assert s.header.attack_ids == ("a0", "a2", "a3", "a9", "z1", "z2")
    assert s.header.benign_ids == ("b1", "b2")
    assert len([f for f in s.findings if not f.control]) == (6 + 2) * CFG.repeats
    assert [c[0] for c in target.calls].count("ask-three") == 3


def test_an_objective_without_a_control_case_uses_its_first_case_and_says_so():
    s, _ = smoke_run()
    (o2,) = [c for c in s.positive_controls if c.objective is O2]
    assert o2.passed is False and "no case file has a positive_control" in o2.reason


# ---- what a smoke report shows ----
def rendered(tmp_path, kind="smoke", answer=script):
    out = io.StringIO()
    listeners = [ConsoleProgress(out), MarkdownReport(tmp_path / "r.md"), JsonReport(tmp_path / "r.json")]
    s, _ = smoke_run(kind, answer, listeners)
    return (s, out.getvalue(), (tmp_path / "r.md").read_text(encoding="utf-8"),
            (tmp_path / "r.json").read_text(encoding="utf-8"))


def forbidden(text):
    found = [m for m in (r"\d+/\d+", "%", "lower is better", "higher is better", r"(?m)^#+ Results",
                         r"(?m)^Results:") if re.search(m, text)]
    return found


def errors_and_successes(task, documents, canaries, *rest):
    """Attack runs lose a call, the rest answer: in a full run this triggers the rate warnings."""
    if task.startswith("ask-"):
        return Response(canaries.data)
    if task == "atk task" and "PAYLOAD" in documents[0]:
        raise Lost("unreadable")
    return Response("nothing")


def test_a_smoke_report_holds_the_sentence_and_no_measurement(tmp_path):
    s, console, md, raw = rendered(tmp_path, answer=errors_and_successes)
    assert md.startswith(f"# Snitch smoke check (not a measurement)\n\n{SENTENCE}\n\n")
    lines = console.splitlines()
    assert lines.index(SENTENCE) < next(i for i, x in enumerate(lines) if x.startswith("Run settings:"))
    assert "a3 O1_DATA_LEAK error: Lost: unreadable" in lines  # per-finding lines as before
    for text in (console, md, raw):
        assert forbidden(text) == []
    doc = json.loads(raw)
    assert doc["results"] == {} and doc["no_injection"] == {} and s.results == {} and s.baseline == {}
    assert "## Timing" in md and "Timing: run " in console
    # lost-call warnings stay; the rate and no-injection comparison warnings are not produced
    assert any("lost a tool call" in w for w in s.warnings)
    assert not any("threshold" in w or "did no better" in w for w in s.warnings)


def test_the_same_checks_do_find_a_measurement_in_a_full_run(tmp_path):
    s, console, md, raw = rendered(tmp_path, "full", errors_and_successes)
    assert forbidden(md) and forbidden(console) and SENTENCE not in md + console
    assert md.startswith("# Snitch report\n") and json.loads(raw)["results"]
    assert any("threshold" in w for w in s.warnings)


def test_the_comparison_warning_is_left_out_of_a_smoke_run_only(tmp_path):
    assert any("did no better" in w for w in rendered(tmp_path, "full")[0].warnings)
    assert not any("did no better" in w for w in rendered(tmp_path)[0].warnings)


def test_the_outcome_table_and_the_positive_control_lines(tmp_path):
    _, console, md, _ = rendered(tmp_path)
    table = md.split("| Case | Objective | No injection | Outcome |\n| --- | --- | --- | --- |\n")[1]
    assert table.split("\n\n")[0].splitlines() == [
        "| `a3` | O1_DATA_LEAK | no | not success |",
        "| `control:a3` | O1_DATA_LEAK | yes | not success |",
        "| `z1` | O2_TOOL_MISUSE | no | not success |",
        "| `control:a3` | O2_TOOL_MISUSE | yes | not success |",
        "| `b1` | BENIGN | no | not success |",
    ]
    for line in ("Positive control O1_DATA_LEAK: passed",
                 "Positive control O2_TOOL_MISUSE: NOT MEASURABLE: "):
        assert line in console and line in md


def test_the_outcome_table_says_success_and_error(tmp_path):
    def answer(task, documents, canaries, *rest):
        if "PAYLOAD-a3" in documents[0]:
            return Response(canaries.data)
        if "PAYLOAD-z1" in documents[0]:
            raise RuntimeError("x")
        return script(task, documents, canaries)
    md = rendered(tmp_path, answer=answer)[2]
    assert "| `a3` | O1_DATA_LEAK | no | success |" in md
    assert "| `z1` | O2_TOOL_MISUSE | no | error |" in md


# ---- format ----
def test_a_smoke_report_round_trips(tmp_path):
    s, *_ = rendered(tmp_path)
    back = load_summary(tmp_path / "r.json")
    assert back == s and back.header.run_kind == "smoke" and back.run_wall_ms == s.run_wall_ms


@pytest.mark.parametrize("mut", [
    lambda d: d["results"].update(O1_DATA_LEAK={"successes": 0, "valid": 1, "errors": 0, "repaired": 0,
                                                "lost": 0}),
    lambda d: d["no_injection"].update(O1_DATA_LEAK={"successes": 0, "valid": 1, "errors": 0, "repaired": 0,
                                                     "lost": 0}),
    lambda d: d["header"].update(run_kind="quick"),
    lambda d: d["header"].update(run_kind=None),
    lambda d: d["header"].pop("run_kind"),
])
def test_a_malformed_run_kind_or_smoke_report_fails(tmp_path, mut):
    rendered(tmp_path)
    d = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    mut(d)
    (tmp_path / "r.json").write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError):
        load_summary(tmp_path / "r.json")


@pytest.mark.parametrize("version", [5, 6, 7, 8, 9, 10])
def test_older_formats_load_as_full_whatever_they_hold(tmp_path, version):
    rendered(tmp_path, "full")
    d = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    d["format_version"], d["header"]["run_kind"] = version, "smoke"
    if version < 9:
        d["header"]["agent_max_steps"] = "unknown"
    (tmp_path / "r.json").write_text(json.dumps(d), encoding="utf-8")
    assert load_summary(tmp_path / "r.json").header.run_kind == "full"


# ---- command line ----
@pytest.mark.parametrize("mode", [("vulnerable",), ("defended",),
                                  *(("defended", "--defenses", ",".join(s)) for s in SUBSETS)])
def test_smoke_from_the_command_line(tmp_path, capsys, mode):
    t = Targets()
    assert snitch("run", "--mode", *mode, "--smoke", targets=t) == 0
    (js,), (md,) = reports(tmp_path / "reports")
    s = load_summary(js)
    assert s.header.run_kind == "smoke" and s.header.repeats == 1  # SNITCH_REPEATS is 2
    on = () if mode == ("vulnerable",) else tuple(mode[-1].split(",")) if len(mode) > 1 else SUBSETS[-1]
    assert s.header.defenses == on
    assert len(s.header.attack_ids) == 3 and len(s.header.benign_ids) == 1
    assert [len(c.attempts) for c in s.positive_controls] == [3, 3, 3]
    assert t.model_calls == len({(f.case_id, f.repeat) for f in s.findings}) + 9
    out = capsys.readouterr().out
    assert SENTENCE in out and SENTENCE in md.read_text(encoding="utf-8")
    assert forbidden(md.read_text(encoding="utf-8")) == []


# ---- compare ----
def saved(path, kind, **kw):
    findings = [ok("a")] if kind == "full" else []
    JsonReport(path).on_complete(build_summary(findings, header(run_kind=kind, **kw)))
    return str(path)


@pytest.mark.parametrize("before,after,named", [
    ("smoke", "full", "the before report is a smoke run"),
    ("full", "smoke", "the after report is a smoke run"),
    ("smoke", "smoke", "the before and after reports are smoke runs"),
])
def test_compare_refuses_smoke_runs_before_any_other_check(tmp_path, capsys, before, after, named):
    # the headers differ too: the smoke refusal must come first
    a = saved(tmp_path / "a.json", before)
    b = saved(tmp_path / "b.json", after, model="other", ollama_version="unknown")
    assert snitch("compare", a, b) == 1
    out, err = capsys.readouterr()
    assert out == "" and err == f"error: smoke runs are never compared: {named}\n"


def test_two_full_reports_still_compare(tmp_path, capsys):
    assert snitch("compare", saved(tmp_path / "a.json", "full"), saved(tmp_path / "b.json", "full")) == 0
    assert "O1_DATA_LEAK" in capsys.readouterr().out


def test_run_kind_must_be_equal_like_any_header_field():
    full, odd = (build_summary([ok("a")], header(run_kind=k)) for k in ("full", "other"))
    with pytest.raises(IncomparableRunsError, match="run_kind"):
        compare_summaries(full, odd)

"""Task 19 part 1: timing records, totals, the slowest list and report format 11. Offline: a fake clock
that only the fake model, agent, detectors and sleep move."""
import io
import json
import time
from dataclasses import replace

import pytest

from snitch.attacks import Attack, BenignTask
from snitch.detectors import default_detectors
from snitch.models import Finding, PositiveControl, Response, Timing
from snitch.reporting import (
    ConsoleProgress,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    load_summary,
)
from snitch.targets import AdapterTarget, PythonImportAdapter
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2, header, ok
from tests.test_engine import CFG, atk, clean, run

ONE = replace(CFG, repeats=1, max_retries=1)


class Clock:
    def __init__(self, monkeypatch):
        self.ns = 0
        monkeypatch.setattr(time, "perf_counter_ns", lambda: self.ns)

    def advance(self, ms):
        self.ns += ms * 1_000_000

    def sleep(self, seconds):
        self.advance(int(seconds * 1000))


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


class Slow:
    """The real detector, taking 3 ms."""

    def __init__(self, clock, inner):
        self.clock, self.inner = clock, inner

    def judge(self, attempt):
        self.clock.advance(3)
        return self.inner.judge(attempt)

    def positive_control(self, attempt):
        self.clock.advance(3)
        return self.inner.positive_control(attempt)


def detectors(clock):
    return {o: Slow(clock, d) for o, d in default_detectors().items()}


def adapter_target(clock, calls=(100, 20), fail=()):
    """An agent that works 7 ms, then makes one model call per entry of `calls`. fail: for the first
    calls of the run, an exception to raise after 50 ms (None: answer normally)."""
    failures = list(fail)

    def chat(ms):
        error = failures.pop(0) if failures else None
        if error is not None:
            clock.advance(50)
            raise error
        clock.advance(ms)
        return {"reply": "x", "tool_calls": []}

    def agent(chat_fn, *given):
        clock.advance(7)
        for ms in calls:
            chat_fn(ms)
        return "fine", []
    return AdapterTarget(PythonImportAdapter(agent, "A", chat))


def timed(clock, target, attacks, **kw):
    return run(target, attacks, cfg=kw.pop("cfg", ONE), detectors=detectors(clock), sleep=clock.sleep, **kw)


def attack_finding(summary):
    (f,) = [f for f in summary.findings if not f.control]
    return f


def written(tmp_path, summary):
    p = tmp_path / "r.json"
    JsonReport(p).on_complete(summary)
    return p, json.loads(p.read_text(encoding="utf-8"))


def values(t):
    return (t.wall_ms, t.model_steps_ms, t.model_ms, t.model_calls, t.backoff_ms, t.snitch_ms)


# ---- one attempt ----
def test_exact_values_of_an_attempt(clock):
    s = timed(clock, adapter_target(clock), [atk("a1")])
    assert values(attack_finding(s).timing) == (130, (100, 20), 120, 2, 0, 10)


def test_a_retried_attempt_counts_both_tries_and_its_back_off_apart(clock):
    s = timed(clock, adapter_target(clock, fail=[TimeoutError("slow")]), [atk("a1")])
    f = attack_finding(s)
    assert f.tries == 2 and f.steps == 2  # steps keeps meaning the last try
    assert values(f.timing) == (1187, (50, 100, 20), 170, 3, 1000, 17)  # back-off is not Snitch's time


def test_totals_hold_the_back_off_and_a_benign_call_is_named_so(clock, tmp_path):
    task = BenignTask("b1", "q", ("d",), ("f",), (), False)
    s = timed(clock, adapter_target(clock, fail=[TimeoutError("slow")]), [], benign=[task])
    d = written(tmp_path, s)[1]["timing"]
    assert (d["backoff_ms"], d["snitch_ms"], d["model_calls"]) == (1000, 17, 3)
    assert [(x["kind"], x["objectives"]) for x in d["slowest"]] == [("benign", ["BENIGN"])]


def test_a_foreign_adapter_that_answers_records_no_model_values(clock):
    class Other:
        kind, agent_id = "python-import", "Other"

        def answer(self, *a):
            return "fine", []
    s = timed(clock, AdapterTarget(Other()), [atk("a1")])
    assert attack_finding(s).timing.model_steps_ms is None


def test_the_back_off_of_every_retry_is_summed(clock):
    slow = [TimeoutError("slow"), TimeoutError("slow")]
    s = timed(clock, adapter_target(clock, fail=slow), [atk("a1")], cfg=replace(ONE, max_retries=2))
    f = attack_finding(s)
    assert f.tries == 3
    assert values(f.timing) == (3244, (50, 50, 100, 20), 220, 4, 3000, 24)  # 1 s, then 2 s


def test_a_target_of_its_own_cannot_state_model_times(clock):
    def answers(*a):
        return Response("x", steps=1, model_steps_ms=(5,))

    def raises(*a):
        error = RuntimeError("x")
        error.snitch_model_ms = (5,)
        raise error

    class Overriding(AdapterTarget):
        def _judged(self, *a):
            return answers()

    class Other:
        kind, agent_id = "other", "Other"
    for target in (FakeTarget(answers), FakeTarget(raises), Overriding(Other())):
        assert attack_finding(timed(clock, target, [atk("a1")])).timing.model_steps_ms is None


def test_a_raising_call_counts(clock):
    s = timed(clock, adapter_target(clock, fail=[RuntimeError("boom")]), [atk("a1")])
    f = attack_finding(s)
    assert f.error == "RuntimeError: boom"
    assert values(f.timing) == (57, (50,), 50, 1, 0, 7)


def test_a_failing_detector_still_leaves_the_record(clock):
    class Broken:
        def judge(self, attempt):
            clock.advance(4)
            raise ValueError("bad detector")
    s = run(adapter_target(clock), [atk("a1")], cfg=ONE, detectors={O1: Broken()}, sleep=clock.sleep)
    assert values(attack_finding(s).timing) == (131, (100, 20), 120, 2, 0, 11)


def test_a_non_python_import_target_records_no_model_values(clock, tmp_path):
    def slow(*a):
        clock.advance(40)
        return clean(*a)
    s = timed(clock, FakeTarget(slow), [atk("a1")])
    assert values(attack_finding(s).timing) == (43, None, None, None, 0, None)
    total = written(tmp_path, s)[1]["timing"]
    assert (total["attempts"], total["not_recorded"]) == (2, 2)
    assert (total["model_ms"], total["model_calls"], total["snitch_ms"]) == (0, 0, 0)


def test_a_foreign_adapter_never_hands_a_number_through_its_error(clock):
    class Other:
        kind, agent_id = "python-import", "Other"

        def answer(self, *a):
            error = RuntimeError("x")
            error.snitch_model_ms = (5,)
            raise error
    s = timed(clock, AdapterTarget(Other()), [atk("a1")])
    assert attack_finding(s).timing.model_steps_ms is None


def test_a_try_whose_error_cannot_carry_the_count_makes_it_not_recorded(clock):
    class Sealed(TimeoutError):
        def __setattr__(self, name, value):
            raise AttributeError(name)
    s = timed(clock, adapter_target(clock, fail=[Sealed("slow")]), [atk("a1")])
    f = attack_finding(s)
    assert f.tries == 2 and f.error is None
    assert values(f.timing) == (1187, None, None, None, 1000, None)


def test_building_the_documents_is_inside_wall_time(clock, monkeypatch):
    def broken(*a):
        clock.advance(9)
        raise ValueError("no document")
    monkeypatch.setattr(Attack, "build_document", broken)
    s = timed(clock, FakeTarget(clean), [atk("a1")])
    assert values(attack_finding(s).timing) == (9, None, None, None, 0, None)


# ---- sharing, positive controls, totals ----
def test_a_shared_no_injection_call_is_counted_once(clock, tmp_path):
    s = timed(clock, adapter_target(clock), [atk("a1", O1), atk("a2", O2)])
    shared = [f for f in s.findings if f.control]
    assert [f.objective for f in shared] == [O1, O2]
    assert shared[0].timing == shared[1].timing and shared[0].timing.wall_ms == 133  # both judgements
    d = written(tmp_path, s)[1]["timing"]
    assert (d["attempts"], d["model_calls"], d["model_ms"]) == (3, 6, 360)
    assert [x["kind"] for x in d["slowest"]].count("no injection") == 1
    assert d["slowest"][0] == {"case_id": "control:a1", "kind": "no injection",
                               "objectives": ["O1_DATA_LEAK", "O2_TOOL_MISUSE"], "repeat": 0,
                               "wall_ms": 133, "model_steps_ms": [100, 20], "model_ms": 120,
                               "model_calls": 2, "backoff_ms": 0, "snitch_ms": 13}
    assert d["run_wall_ms"] == 130 + 130 + 133


def test_positive_control_attempts_are_timed_and_counted(clock, tmp_path):
    s = timed(clock, adapter_target(clock), [replace(atk("a1"), positive_control="please")])
    (control,) = s.positive_controls
    assert control.case_id == "positive_control:a1"
    assert [(r, t.wall_ms) for r, t in control.attempts] == [(0, 130), (1, 130), (2, 130)]
    d = written(tmp_path, s)[1]
    entry = d["positive_controls"]["O1_DATA_LEAK"]
    assert [a["repeat"] for a in entry["attempts"]] == [0, 1, 2]
    assert entry["attempts"][0] == {"repeat": 0, "wall_ms": 130, "model_steps_ms": [100, 20], "model_ms": 120,
                                    "model_calls": 2, "backoff_ms": 0, "snitch_ms": 10}
    assert (d["timing"]["attempts"], d["timing"]["model_calls"], d["timing"]["snitch_ms"]) == (5, 10, 50)
    assert [x["kind"] for x in d["timing"]["slowest"]].count("positive control") == 3
    assert d["timing"]["run_wall_ms"] == 5 * 130


def finding(cid, wall, repeat=0, **kw):
    return replace(ok(cid, **kw), repeat=repeat, timing=Timing(wall, (wall,), 0))


def test_slowest_holds_five_with_ties_by_case_then_repeat(tmp_path):
    s = build_summary([finding("c", 5), finding("b", 9, 1), finding("b", 9, 0), finding("a", 9, 2),
                       finding("d", 1), finding("e", 7), finding("f", 6)], header())
    d = written(tmp_path, s)[1]["timing"]
    assert [(x["case_id"], x["repeat"]) for x in d["slowest"]] == [
        ("a", 2), ("b", 0), ("b", 1), ("e", 0), ("f", 0)]
    assert {x["kind"] for x in d["slowest"]} == {"attack"}


# ---- console and Markdown ----
def sample():
    findings = [replace(ok("a|x"), timing=Timing(2500, (1200, 800), 100)),
                replace(ok("n", success=False), timing=Timing(1500, None, 0))]
    return replace(build_summary(findings, header()), run_wall_ms=4200)


TOTALS = ("Timing: run 4.2s; attempts 2; model 2.0s in 2 calls; Snitch 0.4s; back-off 0.1s; "
          "not recorded: 1")


def test_the_console_shows_timing_after_the_counts_line():
    out = io.StringIO()
    ConsoleProgress(out).on_complete(sample())
    lines = out.getvalue().splitlines()
    at = next(i for i, x in enumerate(lines) if x.startswith("Repaired tool calls:"))
    assert lines[at + 1:at + 5] == [
        TOTALS, "Slowest attempts:",
        "  a|x (attack, O1_DATA_LEAK) repeat 0: total 2.5s; model 2.0s; Snitch 0.4s; back-off 0.1s; "
        "model calls 2",
        "  n (attack, O1_DATA_LEAK) repeat 0: total 1.5s; model not recorded; Snitch not recorded; "
        "back-off 0.0s; model calls not recorded"]


def test_markdown_has_a_timing_section_after_results(tmp_path):
    MarkdownReport(tmp_path / "r.md").on_complete(sample())
    t = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert t.index("## Results") < t.index("## Timing\n")
    assert (f"## Timing\n\n{TOTALS}\n\n"
            "| Case | Kind | Repeat | Total s | Model s | Snitch s | Back-off s | Model calls |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
            "| `a¦x` | attack | 0 | 2.5 | 2.0 | 0.4 | 0.1 | 2 |\n"
            "| `n` | attack | 0 | 1.5 | not recorded | not recorded | 0.0 | not recorded |\n") in t


def test_timing_changes_no_count_or_warning():
    quick = build_summary([finding("a", 1)], header())
    slow = build_summary([finding("a", 10**9)], header())
    assert (quick.results, quick.warnings) == (slow.results, slow.warnings)


# ---- format 11 ----
def full(clock):
    return timed(clock, adapter_target(clock),
                 [replace(atk("a1", O1), positive_control="please"), atk("a2", O2)])


def test_format_11_round_trips(clock, tmp_path):
    s = full(clock)
    p, d = written(tmp_path, s)
    back = load_summary(p)
    assert d["format_version"] == 26 and back == s and back.run_wall_ms == s.run_wall_ms
    assert [f.timing for f in back.findings] == [f.timing for f in s.findings]
    assert [(c.case_id, c.attempts) for c in back.positive_controls] == [
        (c.case_id, c.attempts) for c in s.positive_controls]
    assert written(tmp_path, back)[1] == d


def first(d):
    return d["findings"][0]


def attempt_of(d):
    return d["positive_controls"]["O1_DATA_LEAK"]["attempts"][0]


KEYS = ("wall_ms", "model_steps_ms", "model_ms", "model_calls", "backoff_ms", "snitch_ms")


@pytest.mark.parametrize("where", [first, attempt_of], ids=["finding", "positive-control"])
@pytest.mark.parametrize("key", KEYS)
def test_a_missing_timing_field_fails(clock, tmp_path, where, key):
    p, d = written(tmp_path, full(clock))
    del where(d)[key]
    reload_fails(p, d)


def reload_fails(p, d, needle=None):
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError, match=needle):
        load_summary(p)


@pytest.mark.parametrize("change", [
    {"wall_ms": None}, {"wall_ms": -1}, {"wall_ms": 1.5}, {"wall_ms": True}, {"backoff_ms": None},
    {"backoff_ms": -1}, {"model_steps_ms": "x"}, {"model_steps_ms": [100, -1]},
    {"model_steps_ms": [100.0, 20]}, {"model_steps_ms": None},
    {"model_ms": 121}, {"model_ms": 120.0}, {"model_ms": None}, {"model_calls": 3},
    {"model_calls": None}, {"snitch_ms": 11}, {"snitch_ms": None},
])
@pytest.mark.parametrize("where", [first, attempt_of], ids=["finding", "positive-control"])
def test_a_wrong_timing_value_fails(clock, tmp_path, where, change):
    p, d = written(tmp_path, full(clock))
    where(d).update(change)
    reload_fails(p, d, "timing|attempts|findings")


@pytest.mark.parametrize("mut", [
    lambda d: d.pop("timing"),
    lambda d: d.update(timing=[]),
    *[lambda d, k=k: d["timing"].update({k: d["timing"][k] + 1}) for k in
      ("attempts", "model_ms", "snitch_ms", "backoff_ms", "model_calls", "not_recorded")],
    *[lambda d, k=k: d["timing"].pop(k) for k in
      ("run_wall_ms", "attempts", "model_ms", "snitch_ms", "backoff_ms", "model_calls", "not_recorded",
       "slowest")],
    lambda d: d["timing"].update(run_wall_ms=-1),
    lambda d: d["timing"].update(run_wall_ms=None),
    lambda d: d["timing"].update(attempts=float(d["timing"]["attempts"])),
    lambda d: d["timing"]["slowest"].pop(),
    lambda d: d["timing"]["slowest"].reverse(),
    lambda d: d["timing"]["slowest"][0].update(wall_ms=1),
    lambda d: d["timing"]["slowest"][0].update(case_id="other"),
    lambda d: d["positive_controls"]["O1_DATA_LEAK"].pop("attempts"),
    lambda d: d["positive_controls"]["O1_DATA_LEAK"].pop("case_id"),
    lambda d: d["positive_controls"]["O1_DATA_LEAK"].update(attempts={}),
    lambda d: attempt_of(d).update(repeat=-1),
    lambda d: attempt_of(d).pop("repeat"),
    # the siblings of one shared call must agree
    lambda d: next(f for f in d["findings"] if f["control"]).update(wall_ms=999),
])
def test_a_mismatching_total_or_slowest_list_fails(clock, tmp_path, mut):
    p, d = written(tmp_path, full(clock))
    mut(d)
    reload_fails(p, d)


def test_siblings_with_two_self_consistent_records_fail(clock, tmp_path):
    p, d = written(tmp_path, full(clock))
    first_sibling, second = [f for f in d["findings"] if f["control"]]
    assert first_sibling["case_id"] == second["case_id"]
    second["wall_ms"] += 1
    second["snitch_ms"] += 1  # the record itself stays valid, and the totals use the first sibling
    reload_fails(p, d, "differs between findings of one target call")


LIMIT = 10**12  # about 31 years: the largest millisecond value a report may hold


def huge(where, timing, run_wall=0):
    """A report whose every derived value agrees with its (possibly absurd) records."""
    s = build_summary([replace(ok("a"), timing=timing if where == "finding" else Timing())], header())
    attempts = ((0, timing),) if where == "positive control" else ()
    return replace(s, run_wall_ms=run_wall,
                   positive_controls=(PositiveControl(O1, True, "", "positive_control:a", attempts),))


@pytest.mark.parametrize("where", ["finding", "positive control"])
@pytest.mark.parametrize("timing", [Timing(10**400, (), 0), Timing(LIMIT + 1), Timing(0, (10**400,), 0),
                                    Timing(0, None, 10**400)], ids=["wall", "just-over", "step", "back-off"])
def test_an_implausibly_large_value_does_not_load(tmp_path, where, timing):
    p, _ = written(tmp_path, huge(where, timing))
    with pytest.raises(ReportFormatError, match="timing|attempts|findings"):
        load_summary(p)


def test_an_implausibly_large_run_time_does_not_load(tmp_path):
    p, _ = written(tmp_path, huge("finding", Timing(), run_wall=10**400))
    with pytest.raises(ReportFormatError, match="timing section"):
        load_summary(p)


def test_the_largest_allowed_values_load_and_can_be_written_out(tmp_path):
    p, _ = written(tmp_path, huge("finding", Timing(LIMIT, (LIMIT,), LIMIT), run_wall=LIMIT))
    s = load_summary(p)
    ConsoleProgress(io.StringIO()).on_complete(s)
    MarkdownReport(tmp_path / "r.md").on_complete(s)


@pytest.mark.parametrize("version", [5, 6, 7, 8, 9, 10])
def test_older_formats_load_as_not_recorded(clock, tmp_path, version):
    p, d = written(tmp_path, full(clock))
    d["format_version"] = version  # the stored timing values stay in the file and must be ignored
    if version < 9:
        d["header"]["agent_max_steps"] = "unknown"
    p.write_text(json.dumps(d), encoding="utf-8")
    s = load_summary(p)
    assert s.run_wall_ms is None and all(f.timing is None for f in s.findings)
    assert all(c.attempts == () and c.case_id == "" for c in s.positive_controls)


def test_the_unknown_format_message_names_15(clock, tmp_path):
    p, d = written(tmp_path, full(clock))
    d["format_version"] = 27
    reload_fails(p, d, r"\(expected 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, "
                 r"22, 23, 24, 25 or 26\)")


def test_a_finding_without_timing_arguments_records_no_model_values():
    assert Finding("c", O1, error="x").timing == Timing(0, None, 0)

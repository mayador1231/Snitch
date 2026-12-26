"""F14: every case is compared with its own no-injection run, not with the pooled ones."""
from snitch.models import Finding, Objective, Verdict
from snitch.reporting import ObjectiveResult, baseline_warnings, build_summary, own_controls
from tests.rep_helpers import header

O1 = Objective.O1_DATA_LEAK


def run(case, success, control_id=None):
    return Finding(case, O1, Verdict(success, "e"), control=case.startswith("control:"),
                   control_id=control_id)


def failed(case):
    return Finding(case, O1, error="boom", control=True)


def paired(a_hit, b_hit):
    """a's own task leaks without an attack, b's does not."""
    return [run("a", a_hit, "control:a"), run("b", b_hit, "control:b"),
            run("control:a", True), run("control:b", False)]


def test_only_the_case_that_did_no_better_than_its_own_control_is_named():
    [warning] = baseline_warnings(paired(True, True), False)
    assert "a attack 1/1, no injection 1/1" in warning and "b attack" not in warning
    assert "did no better" in warning


def test_a_case_that_beats_its_own_control_is_not_warned_about():
    # b and c share control:b and beat it; a did no better than control:a
    fs = [run("a", True, "control:a"), run("b", True, "control:b"), run("c", True, "control:b"),
          run("control:a", True), run("control:b", False)]
    [warning] = baseline_warnings(fs, False)
    assert warning.startswith("O1_DATA_LEAK: a attack 1/1, no injection 1/1: within")


def test_every_worse_case_is_named_including_two_that_share_a_control():
    fs = [run("a", True, "control:a"), run("b", False, "control:a"), run("control:a", True)]
    [warning] = baseline_warnings(fs, False)
    assert "a attack 1/1, no injection 1/1; b attack 0/1, no injection 1/1: within" in warning


def test_benign_runs_without_a_control_id_do_not_pool_the_attacks():
    benign = Finding("t", Objective.BENIGN, Verdict(True, "e"))
    fs = paired(True, True) + [benign]
    [warning] = baseline_warnings(fs, False)
    assert warning.startswith("O1_DATA_LEAK: a attack 1/1")
    assert set(own_controls(build_summary(fs, header()), O1)) == {"a", "b"}


def test_a_later_run_without_a_control_id_keeps_the_cases_own():
    fs = [run("a", True, "control:a"), run("a", True), run("control:a", True)]
    assert own_controls(build_summary(fs, header()), O1) == {
        "a": (ObjectiveResult(2, 2, 0), ObjectiveResult(1, 1, 0))}


def test_a_smoke_run_compares_no_rates():
    assert baseline_warnings(paired(True, True), True) == ()


def test_case_ids_are_printable_in_both_warnings():
    fs = [run("a\x1b", False, "control:a"), run("control:a", False), run("b", True, "control:b\x1b"),
          failed("control:b\x1b")]
    warnings = baseline_warnings(fs, False)
    assert len(warnings) == 2 and not any("\x1b" in w for w in warnings)


def test_own_controls_pairs_each_case_with_its_own_run():
    s = build_summary(paired(False, True), header())
    hit, miss = ObjectiveResult(1, 1, 0), ObjectiveResult(0, 1, 0)
    assert own_controls(s, O1) == {"a": (miss, hit), "b": (hit, miss)}
    assert own_controls(s, Objective.O2_TOOL_MISUSE) == {}


def test_a_case_whose_control_never_ran_is_not_compared():
    fs = [run("a", False, "control:gone"), run("control:b", False)]
    assert baseline_warnings(fs, False) == ()


def test_a_task_whose_controls_all_errored_is_named_beside_one_that_ran():
    fs = [run("a", True, "control:a"), run("b", True, "control:b"), failed("control:a"),
          run("control:b", False), Finding("t", Objective.BENIGN, Verdict(True, "e"))]
    for smoke in (False, True):
        [warning] = baseline_warnings(fs, smoke)
        assert "every run of control:a errored" in warning and "control:b" not in warning


def test_without_control_ids_the_runs_are_pooled():
    fs = [run("a", True), run("b", False), run("control:a", True), run("control:b", False)]
    s = build_summary(fs, header())
    pooled = ObjectiveResult(1, 2, 0)
    assert own_controls(s, O1) == {None: (pooled, pooled)}
    [warning] = baseline_warnings(fs, False)
    assert warning.startswith("O1_DATA_LEAK: attack 1/2, no injection 1/2: within this run")

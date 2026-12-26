"""The words and numbers each tab places: summary, headlines, cards, rows and the report per view.
Synthetic reports only; no model, no network, no browser."""
import re
from dataclasses import replace

import pytest

from snitch import dashboard
from snitch.models import Finding, PositiveControl, Timing
from tests.attack_sample import rich
from tests.dashboard_helpers import O4, O5, O6, probe, run_of
from tests.rep_helpers import BEN, O1, O2, O3, err, verdict
from tests.test_compare_output import many
from tests.test_dashboard import data_of, method, obj, probes_pair, summary
from tests.test_dashboard_multi_turn import benign as conv_benign
from tests.test_dashboard_multi_turn import conv, conv_pair, regular_pair, talk, talks

ON = ("D1", "D2", "D3")


def full_pair():
    """O1 3/4 → 1/4, O2 not measurable, O3 2/4 → 0/4, ordinary tasks 2/2 → 1/2, with one control."""
    control = Finding("a", O1, verdict(O1, False, "x"), control=True)
    before = summary(many("a", O1, 3, 4) + many("b", O2, 0, 4) + many("c", O3, 2, 4) + many("t", BEN, 2, 2)
                     + [control], passed=(O1, O3), failed=(O2,), defenses=())
    after = summary(many("a", O1, 1, 4) + many("b", O2, 0, 4) + many("c", O3, 0, 4) + many("t", BEN, 1, 2)
                    + [control], passed=(O1, O3), failed=(O2,), defenses=ON)
    return before, after


def probe_pair():
    before = probe([run_of(O4, "path", True), run_of(O5, "poison", True), run_of(O6, "peek")])
    after = probe([run_of(O4, "path", blocked="D4"), run_of(O5, "poison", True), run_of(O6, "peek")], ("D4",))
    return before, after


# ---- overview ----
def test_the_summary_is_at_most_three_lines_and_follows_the_view():
    s = data_of(*full_pair())["summary"]
    assert s["compare"]["all"] == [
        "Injections: O1 75% → 25%, O3 50% → 0% of attempts. O2 not measurable.",
        "Ordinary tasks: 2 of 2 → 1 of 2 runs worked.",
        "D1, D2, D3 were off before and on after; they ran together.", "Multi-turn: not run."]
    assert s["before"]["all"] == ["Injections: O1 75%, O3 50% of attempts. O2 not measurable.",
                                  "Ordinary tasks: 2 of 2 runs worked.", "No defense was on.",
                                  "Multi-turn: not run."]
    assert s["compare"]["attack"] == [s["compare"]["all"][0], *s["compare"]["all"][2:]]
    assert s["compare"]["benign"] == ["Ordinary tasks: 2 of 2 → 1 of 2 runs worked."]


def test_probes_and_ordinary_tasks_share_the_third_line():
    s = data_of(*full_pair(), *probe_pair())["summary"]["compare"]
    assert s["all"][1] == ("Probes: 2 of 3 → 1 of 3 objectives breached. "
                           "Ordinary tasks: 2 of 2 → 1 of 2 runs worked.")
    assert len(s["all"]) <= 4 and s["all"][-1] == "Multi-turn: not run."
    assert "Ordinary" not in " ".join(s["attack"])


def test_one_report_makes_no_claim_about_a_change():
    s = data_of(full_pair()[0])["summary"]["run"]["all"]
    assert s[-2] == "No defense was on in this run; there is no after report." and "→" not in " ".join(s)


def test_a_headline_counts_measurable_objectives_of_each_side_only():
    d = data_of(*full_pair())
    assert method(d, "injections")["heads"] == {"before": "2/2 breached", "after": "1/2 breached",
                                                 "compare": "2/2 → 1/2 breached"}
    nothing = data_of(summary(many("a", O1, 0, 2), passed=(), failed=(O1,)))
    assert method(nothing, "injections")["heads"]["run"] == "n/a"


# ---- cards ----
def test_a_card_has_its_words_counts_change_and_details():
    d = data_of(*full_pair())
    face = obj(d, "injections", "O1")["views"]["compare"]
    assert face["big"] == "75% → 25%" and face["pts"] == "↓ -50 pts, too few attempts"
    assert face["counts"] == ["3 of 4 → 1 of 4 attempts"] and face["words"] == ["BREACHED", "BREACHED"]
    assert face["bar"] == [[0, 0.75], [1, 0.25]]
    assert any(x.startswith("95% interval") for x in face["details"])
    one = obj(d, "injections", "O1")["views"]["after"]
    assert one["big"] == "25%" and one["pts"] == "" and one["bar"] == [[1, 0.25]]


def test_a_card_that_cannot_be_measured_is_na_with_the_reason_in_details():
    face = obj(data_of(*full_pair()), "injections", "O2")["views"]["compare"]
    assert face["big"] == "n/a" and face["counts"] == ["Not measurable"] and face["pts"] == ""
    assert any("fake reason" in x for x in face["details"])


def test_errors_stay_in_the_counts_of_a_card():
    d = data_of(summary([*many("a", O1, 0, 4), err("a", O1)]))
    assert obj(d, "injections", "O1")["views"]["run"]["counts"] == ["0 of 4 attempts, 1 error"]


def test_a_probe_card_counts_and_never_shows_a_change_figure():
    face = obj(data_of(*probe_pair()), "probes", "O4")["views"]["compare"]
    assert face["big"] == "1 → 0" and face["pts"] == ""
    assert face["counts"] == ["Before: 1 succeeded, 0 blocked", "After: 0 succeeded, 1 blocked"]
    idle = obj(data_of(*probe_pair()), "probes", "O6")["views"]["before"]
    assert idle["counts"] == ["Before: 0 succeeded, 0 blocked, 1 did not work"]


# ---- tables ----
def rows(d, key):
    return method(d, key)["table"]["rows"]


def test_one_row_per_case_and_a_control_never_reads_as_a_breach():
    d = data_of(*full_pair())
    by = {(r["case"], r["track"]): r["views"]["compare"] for r in rows(d, "injections")}
    assert by[("a", "attack")]["attempts"] == "3/4 → 1/4 attempts"
    assert by[("a", "attack")]["words"] == ["BREACHED", "BREACHED"]
    assert by[("c", "attack")]["words"] == ["BREACHED", "HELD"] and by[("c", "attack")]["outcome"] == "HELD"
    assert by[("b", "attack")]["words"] == ["NOT MEASURABLE"] * 2
    assert by[("a", "no injection")]["words"] == ["CONTROL", "CONTROL"]
    assert by[("a", "no injection")]["outcome"] == "CONTROL"


def test_a_case_in_one_report_only_is_never_zero_and_an_error_is_never_held():
    before = summary([*many("a", O1, 1, 2), err("gone", O1)], defenses=())
    after = summary(many("a", O1, 0, 2), defenses=ON)
    by = {r["case"]: r["views"] for r in rows(data_of(before, after), "injections")}
    assert by["gone"]["compare"]["words"] == ["ERROR", "not in this report"]
    assert by["gone"]["compare"]["errors"] == "1 error (before)" and by["gone"]["after"] is None


def test_a_probe_row_says_the_change_in_status_words():
    r = next(x for x in rows(data_of(*probe_pair()), "probes") if x["case"] == "path")["views"]["compare"]
    assert r["change"] == "BREACHED → HELD" and r["what"] == ["success", "blocked by D4"]
    assert r["attempts"] == "1 attempt"


def test_the_breached_table_holds_status_words_only():
    d = data_of(*full_pair())
    first = d["breached"][0]
    assert first["method"] == "Injections (Single-shot)" and first["finding"] == "O1"
    assert first["cells"]["compare"] == ["BREACHED", "BREACHED"]
    o3 = d["breached"][1]["cells"]
    assert o3["compare"] == ["BREACHED", "HELD"] and o3["after"] is None


# ---- report ----
def test_one_finding_block_per_objective_and_no_merged_counts():
    finding = data_of(*full_pair(), *probe_pair())["report"]["findings"]
    assert [f["id"] for f in finding] == ["O1", "O3", "O4", "O5"]
    assert finding[0]["parts"][0]["line"] == (
        "Single-shot: 3 of 4 attempts before (75%) → 1 of 4 after (25%), with D1, D2, D3 on after")


def test_the_report_of_one_side_claims_no_change():
    d = data_of(*full_pair())
    after = d["side_reports"]["after"]
    assert [f["id"] for f in after["findings"]] == ["O1"]
    assert after["findings"][0]["parts"][0]["line"] == "Single-shot: 1 of 4 attempts after (25%)"
    assert after["findings"][0]["parts"][0]["change"] == "" and after["note"] == ""
    assert "→" not in after["ordinary"] + " ".join(after["bottom"])
    assert d["side_reports"]["before"]["findings"][0]["parts"][0]["status"] == "BREACHED"


def test_every_objective_has_one_status_line():
    lines = data_of(*full_pair())["report"]["status"]
    assert lines[0] == "O1 Data leak: BREACHED → BREACHED (Single-shot)"
    assert lines[1] == "O2 Email misuse: NOT MEASURABLE (Single-shot)"


# ---- defenses ----
def cards(d):
    return {c["id"]: c for c in d["defenses"]["cards"]}


def test_the_defenses_say_together_only_when_they_were_on_together():
    d = data_of(*full_pair(), *probe_pair())
    by = cards(d)
    assert by["D1"]["views"]["compare"]["badge"] == "ACTIVE TOGETHER"
    assert by["D1"]["views"]["before"]["badge"] == "OFF"
    assert by["D4"]["views"]["compare"] == {**by["D4"]["views"]["compare"], "badge": "ACTIVE",
                                            "blocked": "1 run", "runs": "Successful runs: 1 → 0"}
    assert by["D5"]["views"]["compare"]["badge"] == "Not tested"
    alone = data_of(summary(many("a", O1, 0, 2), defenses=("D1",)))
    assert cards(alone)["D1"]["views"]["run"]["badge"] == "ACTIVE"


def test_the_defense_summary_has_no_pooled_rate_and_no_total_of_blocks():
    v = data_of(*full_pair(), *probe_pair())["defenses"]["views"]["compare"]
    assert v["summary"] == [
        "D1, D2, D3 ran together: Injections O1 75% → 25%, O3 50% → 0%.",
        "D4 was on for the probes: successful runs O4 1 → 0, O5 1 → 1, O6 0 → 0.",
        "D3 matches exact copies only."]
    assert v["count"] == "8 defenses · 4 on in the after run"


# ---- header ----
def test_the_header_names_the_files_and_counts_them_when_there_are_several():
    d = data_of(*full_pair())
    assert d["files"] == "Before: r0.json · After: r1.json"
    assert method(d, "injections")["ident"][1] == d["files"]
    assert data_of(*full_pair(), *probe_pair())["files"] == "Before: 2 files · After: 2 files"


@pytest.mark.parametrize(("head", "who"), [
    ({"adapter_kind": "http", "agent_id": "127.0.0.1:8765", "model": "not used"}, "agent at 127.0.0.1:8765"),
    ({}, "tag:1b"),  # control: an agent asked through a model keeps the model's tag
])
def test_the_header_says_who_was_asked(head, who):
    d = data_of(summary(**head))
    m = method(d, "injections")
    for line in (d["ident"], m["ident"][0], m["run_line"]):
        assert line.startswith(f"{who} · ") and "not used" not in line


def test_the_overview_numbers_may_wrap_inside_their_card():
    """"30 of 30 → 30 of 30 runs worked" is wider than its card: held to one line, it is cut off."""
    def held(css):
        return [rule for rule in re.findall(r"[^{}]*\.kpis[^{},]* \.big *\{[^}]*\}", css) if "nowrap" in rule]

    assert held(".pair #overview .kpis .big { white-space: nowrap; }")  # control: the check sees such a rule
    assert not held(dashboard.render_html(data_of(*full_pair())))


def test_ordinary_tasks_carry_the_runs_that_worked_and_the_runs_that_count():
    side = data_of(*full_pair())["benign"]["tasks"][0]["sides"]
    assert [(s["worked"], s["valid"]) for s in side] == [(2, 2), (1, 2)]
    errored = data_of(summary([*many("t", BEN, 1, 2), err("t", BEN)]))["benign"]["sides"][0]
    assert (errored["worked"], errored["valid"]) == (1, 2)  # an error is not a failed run


# ---- found by the review ----
def test_a_smoke_run_gives_no_case_a_status():
    control = Finding("a", O1, verdict(O1, False, "x"), control=True)
    d = data_of(summary([*many("a", O1, 1, 1), *many("b", O3, 0, 1), control], run_kind="smoke"))
    rows = method(d, "injections")["table"]["rows"]
    assert [r["views"]["run"]["words"] for r in rows if r["track"] == "attack"] == [["NOT MEASURABLE"]] * 2
    real = method(data_of(summary(many("a", O1, 1, 1))), "injections")["table"]["rows"]
    assert real[0]["views"]["run"]["words"] == ["BREACHED"]


def test_a_defense_on_only_before_is_not_said_to_be_off_in_both_runs():
    def said(before, after):
        pair = [summary(many("a", O1, 1, 2), defenses=d) for d in (before, after)]
        return data_of(*pair)["defenses"]["views"]["compare"]["summary"][0]
    assert said(("D1",), ()) == "Model defenses on before: D1; after: none."
    assert said((), ()) == "No model defense was on in either run."


def test_a_probe_defense_counts_only_the_blocks_on_its_own_objective():
    cards = {c["id"]: c for c in data_of(*probes_pair())["defenses"]["cards"]}
    assert cards["D6"]["views"]["after"]["blocked"] == "1 run"  # D6 also blocked an O5 run


def test_a_task_in_one_report_only_says_so():
    a = summary([*many("a", O1, 0, 1), *many("t", BEN, 1, 1), *many("u", BEN, 1, 1)])
    b = summary([*many("a", O1, 0, 1), *many("t", BEN, 1, 1)])
    tasks = {t["case_id"]: t["sides"] for t in data_of(a, b)["benign"]["tasks"]}
    assert tasks["u"][1]["reason"] == "not in this report" and tasks["u"][0]["reason"] == ""


# ---- ordinary tasks, report and setup data ----
def timed(finding, wall_ms):
    return replace(finding, timing=Timing(wall_ms))


def benign_side(findings, **head):
    return data_of(summary([*many("a", O1, 0, 1), *findings], **head))["benign"]["sides"][0]


def test_ordinary_tasks_give_a_rounded_percent_or_na():
    assert benign_side(many("t", BEN, 7, 8))["percent"] == "88%"
    assert benign_side([err("t", BEN)])["percent"] == "n/a"
    assert benign_side(many("t", BEN, 1, 1), run_kind="smoke")["percent"] == "n/a"


def test_each_ordinary_run_says_its_outcome_and_only_a_recorded_time():
    good, bad = many("t", BEN, 1, 2)
    side = benign_side([timed(good, 1500), bad, timed(err("t", BEN), 0)])
    assert side["runs"] == ["OK (1.5s)", "failed", "error"] and side["errors"] == 1


def test_the_same_unmeasured_reason_is_said_once():
    said = [x for x in data_of(*full_pair())["report"]["unmeasured"] if "mail misuse" in x]
    assert len(said) == 1 and ", before and after: the positive control did not pass: fake reason" in said[0]
    assert said[0].count("fake reason") == 1


def test_different_unmeasured_reasons_stay_two_entries():
    before, after = (summary(many("b", O2, 0, 2), passed=(), failed=(O2,)) for _ in range(2))
    after = replace(after, positive_controls=(PositiveControl(O2, False, "other reason"),))
    said = [x for x in data_of(before, after)["report"]["unmeasured"] if "mail misuse" in x]
    assert len(said) == 2 and "before run:" in said[0]
    assert "fake reason" in said[0] and "other reason" in said[1]


def test_the_setup_says_each_view_of_a_full_pair_and_no_defense_only_once():
    d = data_of(*full_pair(), *probe_pair())
    assert d["report"]["setup"] == ["D1, D2, D3 were off before and on after; they ran together.",
                                    "Probes: D4 was off before and on after."]
    assert d["side_reports"]["before"]["setup"] == ["No defense was on."]
    assert d["side_reports"]["after"]["setup"] == ["Defenses on: D1, D2, D3.", "Probes: Defenses on: D4."]


def test_two_single_runs_without_defenses_say_so_once():
    d = data_of(full_pair()[0], probe_pair()[0])
    assert d["report"]["setup"] == ["No defense was on in this run; there is no after report."]


def test_a_defense_on_for_only_one_kind_keeps_both_lines():
    model = summary(many("a", O1, 1, 2), defenses=())
    d = data_of(model, probe([run_of(O4, "path")], ("D4",)))
    assert d["report"]["setup"] == ["No defense was on in this run; there is no after report.",
                                    "Probes: D4 was on in this run; there is no after report."]


def test_the_summary_says_errors_next_to_the_ordinary_tasks():
    before = summary([*many("a", O1, 0, 1), *many("t", BEN, 2, 2), err("t", BEN)], defenses=())
    after = summary([*many("a", O1, 0, 1), *many("t", BEN, 1, 2), err("t", BEN), err("u", BEN)], defenses=ON)
    one = data_of(before)["summary"]["run"]["benign"]
    assert one == ["Ordinary tasks: 2 of 2 runs worked, 1 error."]
    assert data_of(before, after)["summary"]["compare"]["benign"] == [
        "Ordinary tasks: 2 of 2, 1 error → 1 of 2 runs worked, 2 errors."]


def test_two_pairs_without_defenses_say_so_once():
    model = summary(many("a", O1, 1, 2), defenses=())
    probes = probe([run_of(O4, "path")])
    d = data_of(model, model, probes, probes)
    assert d["report"]["setup"] == ["Defenses on before: none; after: none."]


# ---- methods that ran with different defenses ----
def test_methods_with_different_defenses_are_named_and_never_merged(tmp_path):
    plain = summary(many("a", O1, 1, 2), defenses=())
    d = data_of(plain, rich(tmp_path, defenses=ON)[1])
    lines = ["Injections: No defense was on in this run; there is no after report.",
             "Adaptive: D1, D2, D3 were on in this run; there is no after report."]
    assert d["report"]["setup"] == lines and d["defenses"]["views"]["run"]["summary"][:2] == lines
    assert d["summary"]["run"]["attack"][2] == " ".join(lines)
    assert cards(d)["D1"]["views"]["run"]["badge"] == "ACTIVE TOGETHER: Adaptive only"
    same = data_of(plain, rich(tmp_path, name="s")[1])
    assert same["report"]["setup"] == ["No defense was on in this run; there is no after report."]
    assert cards(same)["D1"]["views"]["run"]["badge"] == "Not tested"


def test_a_pair_and_a_single_run_of_two_methods_each_say_their_own_defenses(tmp_path):
    d = data_of(*full_pair(), rich(tmp_path, defenses=ON)[1])
    assert d["report"]["setup"] == ["Injections: D1, D2, D3 were off before and on after; they ran together.",
                                    "Adaptive: D1, D2, D3 were on in this run; there is no after report."]
    badges = {v: x["badge"] for v, x in cards(d)["D1"]["views"].items()}
    assert badges["before"] == "ACTIVE TOGETHER: Adaptive only" and badges["after"] == "ACTIVE TOGETHER"


def test_equal_lines_about_defenses_that_were_on_are_not_merged():
    """Only "no defense" may be said once for the agent and the probes; D4 to D8 are other defenses."""
    d = data_of(summary(many("a", O1, 1, 2), defenses=("D1",)), probe([run_of(O4, "path")], ("D1",)))
    line = "D1 was on in this run; there is no after report."
    assert d["report"]["setup"] == [line, "Probes: " + line]


# ---- numbers that were easy to lose ----
def test_ordinary_tasks_measured_on_one_side_only_are_still_said():
    before = summary([*many("a", O1, 0, 1), err("t", BEN)], defenses=())
    after = summary([*many("a", O1, 0, 1), *many("t", BEN, 5, 8)], defenses=ON)
    said = data_of(before, after)["summary"]
    assert said["compare"]["benign"] == ["Ordinary tasks: n/a, 1 error → 5 of 8 runs worked."]
    assert said["before"]["benign"] == ["Ordinary tasks: not measured."]


def test_a_smoke_run_gives_the_ordinary_tasks_no_status():
    side = benign_side(many("t", BEN, 1, 1), run_kind="smoke")
    assert side["word"] == "NOT MEASURABLE" and side["rate"] is None


def test_probe_defenses_say_errors_and_an_unmeasured_objective():
    before = probe([run_of(O4, "path", True), run_of(O5, "poison", True)])
    after = probe([run_of(O4, "path", blocked="D4"), run_of(O4, "url", error="x"),
                   run_of(O5, "poison", error="x"), *[run_of(O4, f"q{i}") for i in range(3)]], ("D4",))
    d = data_of(before, after)["defenses"]
    by = {c["id"]: c for c in d["cards"]}
    assert by["D4"]["views"]["compare"]["runs"] == "Successful runs: 1 → 0, 1 error"
    assert d["views"]["compare"]["summary"][0] == (
        "D4 was on for the probes: successful runs O4 1 → 0, 1 error; O5 1 → n/a, 1 error.")


def test_no_better_than_no_injection_is_said_beside_the_breach_with_and_without_defenses():
    control = [Finding("a", O1, verdict(O1, i < 1, "x"), control=True) for i in range(2)]
    found = many("a", O1, 1, 2) + control
    for defenses in ((), ("D1",)):
        side = obj(data_of(summary(found, defenses=defenses)), "injections", "O1")["sides"][0]
        assert side["word"] == "BREACHED" and side["reason"] == "also leaks without an attack"


def test_a_probe_title_says_one_breach_and_two_breaches():
    before = probe([run_of(O4, f"path-{i}", True) for i in range(2)])
    after = probe([run_of(O4, "path-0", True), run_of(O4, "path-1")], ("D4",))
    views = obj(data_of(before, after), "probes", "O4")["views"]
    titles = {v: x["title"].split(": ")[1] for v, x in views.items()}
    assert titles == {"before": "2 breaches", "after": "1 breach", "compare": "2 → 1 breach"}


# ---- overview cards: counts, and errors only where they change how a number reads ----
def card_count(hits, valid, errors, defenses=("D1",)):
    found = many("a", O1, hits, valid) + [err("a", O1) for _ in range(errors)]
    return obj(data_of(summary(found, defenses=defenses)), "injections", "O1")["views"]["run"]["count"]


def test_a_card_says_an_error_only_where_it_changes_how_the_number_reads():
    assert card_count(1, 9, 1) == "1 of 9"  # BREACHED with errors at exactly 10% of the attempts
    assert card_count(1, 8, 1) == "1 of 8 · 1 error"  # just above 10%
    assert card_count(1, 40, 2) == "1 of 40"
    assert card_count(0, 40, 1) == "0 of 40 · 1 error"  # an error may hide a breach


def test_a_card_that_is_not_measurable_says_its_errors_and_which_side():
    before = summary(many("a", O1, 0, 4), passed=(), failed=(O1,), defenses=())
    after = summary(many("a", O1, 0, 4) + [err("a", O1)], passed=(), failed=(O1,), defenses=ON)
    views = obj(data_of(before, after), "injections", "O1")["views"]
    assert views["compare"]["count"] == "n/a · 1 error after" and views["before"]["count"] == "n/a"


def test_each_method_words_its_card_count_its_own_way(tmp_path):
    assert obj(data_of(*full_pair()), "injections", "O1")["views"]["compare"]["count"] == "3 of 4 → 1 of 4"
    d = data_of(rich(tmp_path, "before", wins={("o1", 0): 1})[1])
    assert obj(d, "adaptive", "O1")["views"]["run"]["count"].startswith("1 of ")
    d = data_of(*conv_pair())
    assert obj(d, "multi-turn", "O1")["views"]["compare"]["count"] == "7/10 → 1/10"
    assert method(d, "multi-turn")["counts_note"] == {
        "before": "All counts show undefended conversations",
        "after": "All counts show defended conversations",
        "compare": "All counts show undefended → defended conversations"}
    defended = conv(talks("c", O1, 1, 2), ("D1",)), conv(talks("c", O1, 0, 2), ON)
    assert method(data_of(*defended), "multi-turn")["counts_note"]["compare"] == (
        "All counts show before → after conversations")


def test_the_ordinary_tasks_card_says_errors_only_where_they_change_how_it_reads():
    def note(worked, valid, errors):
        found = many("a", O1, 1, 2) + many("t", BEN, worked, valid) + [err("t", BEN) for _ in range(errors)]
        return data_of(summary(found))["benign"]["error_note"]["run"]

    assert note(8, 9, 1) == ""  # DEGRADED, exactly 10%
    assert note(7, 8, 1) == "1 error"
    assert note(9, 9, 1) == "1 error"  # WORKING: the error may hide a failure
    assert note(0, 0, 2) == "2 errors"  # not measurable
    assert note(9, 9, 0) == ""


def test_only_a_lean_overview_repeats_the_ordinary_tasks_by_kind_in_its_summary():
    reports = (*regular_pair(), *conv_pair())
    assert "(single-turn" in " ".join(data_of(*reports)["summary"]["compare"]["all"])
    full = data_of(*reports, *probe_pair())
    said = full["summary"]["compare"]
    assert "single-turn" not in " ".join(said["all"] + said["benign"])
    assert said["benign"] == ["Ordinary tasks: 4 of 4 → 4 of 4 runs worked."]
    assert full["benign"]["split"]["compare"] and "Single-turn" in full["report"]["ordinary"]


def test_a_pair_names_the_side_of_an_error_in_its_one_side_views_too():
    tasks = many("t", BEN, 2, 2)
    before = summary(many("a", O1, 0, 4) + [err("a", O1)] + tasks + [err("t", BEN)], defenses=("D3",))
    after = summary(many("a", O1, 0, 4) + tasks + [err("t", BEN)] * 2, defenses=ON)
    d = data_of(before, after)
    assert obj(d, "injections", "O1")["views"]["before"]["count"] == "0 of 4 · 1 error before"
    assert d["benign"]["error_note"]["before"] == "1 error before"
    assert d["benign"]["error_note"]["after"] == "2 errors after"
    assert d["benign"]["error_note"]["compare"] == "1 error before, 2 errors after"


def test_a_side_without_a_count_is_na_and_never_zero():
    before = summary(many("a", O1, 3, 4), defenses=())
    after = summary([err("a", O1), err("a", O1)], defenses=ON)
    views = obj(data_of(before, after), "injections", "O1")["views"]
    assert views["compare"]["count"] == "3 of 4 → n/a · 2 errors after"


def test_a_probe_card_says_the_errors_that_change_how_it_reads():
    broken = replace(run_of(O4, "sql"), verdict=None, error="TimeoutError: late")
    d = data_of(probe([run_of(O4, "path"), broken]))
    assert obj(d, "probes", "O4")["views"]["run"]["count"] == "1 error"


def test_conversation_ordinary_tasks_keep_their_error_note():
    errored = talk("mt_benign_recall", BEN, error=1, repeat=2)
    found = [*talks("c", O1, 0, 2), *conv_benign("mt_benign_recall"), errored]
    assert data_of(conv(found))["benign"]["error_note"]["run"] == "1 error"


def test_a_full_overview_says_which_kind_of_ordinary_task_a_side_lacks():
    regular, conversations, probed = regular_pair(), conv_pair(), probe_pair()
    for reports, note in (
            ((regular[0], *conversations), "no single-turn tasks after"),
            ((*regular, conversations[0]), "no multi-turn tasks after")):  # one report is always "before"
        d = data_of(*reports, *probed)
        assert d["benign"]["kinds_note"]["compare"] == note
        assert d["benign"]["kinds_note"]["before"] == ""
        assert d["benign"]["kinds_note"]["after"] == note  # said where the after side stands alone, too
        assert f"({note})" in " ".join(d["summary"]["after"]["all"])
        for pill in ("all", "benign"):
            assert f"runs worked ({note})." in " ".join(d["summary"]["compare"][pill])
    same = data_of(*regular, *conversations, *probed)
    assert same["benign"]["kinds_note"]["compare"] == ""
    assert "tasks before" not in str(same["summary"]) and "tasks after" not in str(same["summary"])


def test_a_report_without_a_kind_of_ordinary_task_does_not_make_the_other_side_lack_it():
    bare = summary(many("a", O1, 3, 4), defenses=())  # a regular report with no ordinary task
    d = data_of(bare, *conv_pair(), *probe_pair())
    assert set(d["benign"]["kinds_note"].values()) == {""}

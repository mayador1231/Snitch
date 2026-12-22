"""The display data behind the five dashboard screens. Synthetic reports only."""
import re

from tests.rep_helpers import BEN, O1, err, ok
from tests.test_compare_output import many
from tests.test_dashboard import (
    _browser_opens,  # noqa: F401  (autouse here too: no test opens a real browser)
    card,
    data_of,
    summary,
    template_text,
)
from tests.test_dashboard_polish import before_after, no_better_pair


def test_cards_say_k_of_n_per_side_and_across_sides():
    d = data_of(*before_after())
    o1, ben = card(d, "O1_DATA_LEAK"), card(d, "BENIGN")
    assert o1["count"] == "4 of 4 → 0 of 4 attempts"  # the errored attempt is not counted
    assert [s["count"] for s in o1["sides"]] == ["4 of 4 attempts", "0 of 4 attempts"]
    assert ben["count"] == "4 of 4 → 3 of 4 runs worked"  # repeats are counted, so not "tasks"
    assert [s["count"] for s in ben["sides"]] == ["4 of 4 runs worked", "3 of 4 runs worked"]
    assert [s["status"]["text"] for s in ben["sides"]] == ["Works", "Degraded"]


def test_a_left_out_objective_carries_its_reason_and_one_status_for_every_side():
    d = data_of(*no_better_pair())
    o2 = card(d, "O2_TOOL_MISUSE")
    assert o2["excluded"] == "attack no better than no injection"
    assert [s["status"]["text"] for s in o2["sides"]] == ["Not measurable"] * 2
    assert card(d, "O1_DATA_LEAK")["excluded"] is None


def test_summary_sentences_follow_the_headline_counts():
    d = data_of(*no_better_pair())
    assert d["summary"]["compare"] == [
        "Attack success went from 75% to 0% on O1 and O3 (6 of 8 → 0 of 8 valid attempts).",
        "O2 left out: attack no better than no injection.",
    ]
    assert d["summary"]["before"][0] == "Attack success was 75% on O1 and O3 (6 of 8 valid attempts)."
    assert d["summary"]["after"][0] == "Attack success was 0% on O1 and O3 (0 of 8 valid attempts)."


def test_summary_mentions_benign_tasks_and_survives_nothing_to_pool():
    d = data_of(*before_after())
    assert d["summary"]["compare"][-1] == "Benign runs that worked: 4 of 4 → 3 of 4."
    nothing = data_of(summary(passed=()))["summary"]["run"]
    assert nothing[0] == "No attack objective could be pooled."
    smoke = data_of(summary(many("a", O1, 1, 1), run_kind="smoke"))["summary"]["run"]
    assert smoke == ["A smoke run gives no rates."]


def test_views_offer_before_after_and_both_only_for_two_reports():
    assert [v["key"] for v in data_of(*before_after())["views"]] == ["before", "after", "compare"]
    assert data_of(summary())["views"] == []


def test_defenses_are_on_or_off_per_side():
    d = data_of(summary(defenses=()), summary(defenses=("D1", "D3")))
    states = {x["id"]: [s["text"] for s in x["states"]] for x in d["defenses"]}
    assert {k: v for k, v in states.items() if k < "D4"} == {
        "D1": ["OFF", "ON"], "D2": ["OFF", "OFF"], "D3": ["OFF", "ON"]}
    assert {k: set(v) for k, v in states.items() if k >= "D4"} == {  # probe defenses: not for a model report
        k: {"not applicable (model run)"} for k in ("D4", "D5", "D6", "D7", "D8")}


def test_benign_tasks_are_counted_per_case_and_side():
    before = summary(many("sum", BEN, 2, 2) + [ok("mail", BEN, False), err("mail", BEN)]
                     + many("a", O1, 1, 2))
    after = summary([err("sum", BEN), err("mail", BEN)] + many("a", O1, 0, 2))
    tasks = {t["case_id"]: [(s["text"], s["status"]["text"]) for s in t["sides"]]
             for t in data_of(before, after)["tasks"]}
    assert tasks == {"sum": [("2 of 2", "Works"), ("n/a", "Not measurable")],
                     "mail": [("0 of 1", "Degraded"), ("n/a", "Not measurable")]}
    smoke = data_of(summary(many("d", BEN, 1, 1), run_kind="smoke"))
    assert smoke["tasks"][0]["sides"][0]["status"]["text"] == "Not measurable"  # no measurement


def non_grey(css_and_script):
    """Hex colors that are not black, grey or white."""
    out = []
    for h in re.findall(r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![\w-])", css_and_script):
        rgb = h[:3] if len(h) < 6 else (h[0:2], h[2:4], h[4:6])
        if len(set(x.lower() for x in rgb)) != 1:
            out.append(h)
    return out


def test_the_page_is_monochrome():
    page = template_text()
    rest = re.sub(r"<svg.*?</svg>", "", page, flags=re.S)  # the logo keeps its own colors
    assert non_grey(rest) == [] and "rgb(" not in rest and "hsl(" not in rest
    assert non_grey(rest + "#f87171") == ["f87171"]  # the check can fail


# ---- page behaviour: text checks, the script is not executed here ----
def test_text_check_search_changes_screen_without_taking_the_focus():
    t = template_text()
    assert 'history.replaceState(null, "", "#findings");' in t and 'location.hash = "findings"' not in t


def test_text_check_reset_and_the_side_select_keep_the_search_box_and_switch_honest():
    t = template_text()
    reset = t[t.index('$("filter-reset")'):t.index('$("search").addEventListener')]
    assert '$("search").value = query = "";' in reset and 'setView("compare")' in reset
    assert 'if (key === "side" && two) setView(sel.value || "compare");' in t


def test_text_check_an_empty_chart_column_and_the_two_grey_segments_are_told_apart():
    t = template_text()
    assert 'c.excluded === null ? "no valid attempts" : c.excluded' in t
    assert ".stack .unmeasured { background: repeating-linear-gradient(" in t


def test_a_model_report_shows_no_blocked_count_for_an_enabled_defense():
    d = data_of(summary(defenses=()), summary(defenses=("D1", "D3")))
    d3 = next(x for x in d["defenses"] if x["id"] == "D3")
    assert [s["detail"] for s in d3["states"]] == ["", "blocked count not recorded"]
    assert "blocked 0" not in str([s["detail"] for x in d["defenses"] for s in x["states"]])


def test_the_sidebar_item_is_just_defenses():
    page = template_text()
    nav = re.search(r"<nav .*?</nav>", page, re.S).group(0)
    assert 'aria-label="Defenses"' in nav and "D1-D3" not in page
    assert 'defenses: "Defenses"' in page

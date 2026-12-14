"""The dashboard's headline, grouped table, card faces, banner and auto-open. Synthetic reports only."""
import re
import sys
import webbrowser
from dataclasses import replace

import pytest

from snitch import cli
from snitch.models import Finding
from tests.rep_helpers import BEN, O1, O2, O3, err, ok, verdict
from tests.test_compare_output import many
from tests.test_dashboard import (
    _browser_opens,  # noqa: F401  (autouse here too: no test opens a real browser)
    card,
    data_of,
    html_of,
    pair,
    summary,
    template_text,
)


def ctl(cid, obj=O1, success=True):
    return Finding(cid, obj, verdict(obj, success, "x"), control=True)


def before_after(passed=(O1, O2, O3), after_o3=None):
    # per-objective n differs, so averaging the percentages (42%) is not pooling the counts (31%)
    before = (many("a", O1, 4, 4) + [err("a", O1)] + many("b", O2, 0, 8) + many("c", O3, 1, 4)
              + many("d", BEN, 4, 4) + [ctl("ctl", success=False)])
    after = (many("a", O1, 0, 4) + many("b", O2, 0, 8) + (after_o3 or many("c", O3, 0, 4))
             + many("d", BEN, 3, 4) + [ctl("ctl", success=False)])
    failed = tuple(o for o in (O1, O2, O3) if o not in passed)  # compare wants the same on both sides
    return summary(before, passed=passed, failed=failed), summary(after, passed=passed, failed=failed)


# ---- headline ----
def test_headline_pools_attack_attempts_only():
    h = data_of(*before_after())["headline"]
    assert (h["text"], h["change"], h["tone"]) == ("31% → 0%", "-31 pts", "good")
    assert h["detail"] == "5/16 → 0/16 valid attempts, pooled over O1, O2, O3"
    assert h["left_out"] is None


def test_headline_leaves_an_unmeasurable_objective_out_of_both_sides():
    h = data_of(*before_after(passed=(O1, O2)))["headline"]
    assert h["text"] == "33% → 0%"  # 4/12, without O3 on either side
    assert h["detail"] == "4/12 → 0/12 valid attempts"
    assert h["left_out"] == "O1 and O2 pooled, O3 left out: not measurable"


def test_headline_leaves_out_an_objective_with_no_valid_attempt_on_one_side():
    h = data_of(*before_after(after_o3=[err("c", O3)]))["headline"]
    assert h["text"] == "33% → 0%" and h["left_out"] == "O1 and O2 pooled, O3 left out: no valid attempts"


def test_headline_with_nothing_to_pool_is_na_and_has_no_change():
    s = summary(passed=())
    h = data_of(s, s)["headline"]
    assert (h["text"], h["change"], h["tone"]) == ("n/a", None, "")
    assert h["left_out"] == "Nothing pooled, O1 left out: no control run"


def test_headline_of_one_report_is_the_rate_only_and_a_rise_is_bad():
    before, after = before_after()
    one = data_of(before)["headline"]
    assert (one["text"], one["change"]) == ("31%", None)
    assert one["detail"] == "5/16 valid attempts, pooled over O1, O2, O3"
    up = data_of(summary(many("a", O1, 1, 4)), summary(many("a", O1, 3, 4)))["headline"]
    assert (up["text"], up["change"], up["tone"]) == ("25% → 75%", "+50 pts", "bad")


def test_a_smoke_run_has_no_headline():
    assert data_of(summary(many("a", O1, 1, 1), run_kind="smoke"))["headline"] is None


# ---- headline: no better than no injection ----
NO_BETTER = "attack no better than no injection"


def no_better_pair(defenses=(), o2_attack=0, o1_attack=4):
    """O2: the attack does no better than no injection; O1 does better. Three O1 and O2 attempts differ."""
    base = [ctl("c1", O1, False), ctl("c2", O2, False), ctl("c3", O3, False)]
    before = many("a", O1, o1_attack, 4) + many("b", O2, o2_attack, 8) + many("c", O3, 2, 4) + base
    after = many("a", O1, 0, 4) + many("b", O2, 0, 8) + many("c", O3, 0, 4) + base
    return summary(before, defenses=defenses), summary(after, defenses=("D1",))


def test_an_attack_no_better_than_no_injection_before_is_left_out_of_both_sides():
    d = data_of(*no_better_pair())
    h = d["headline"]
    assert (h["text"], h["change"]) == ("75% → 0%", "-75 pts")  # 6/8, not 6/16
    assert h["detail"] == "6/8 → 0/8 valid attempts"
    assert h["left_out"] == f"O1 and O3 pooled, O2 left out: {NO_BETTER}"
    assert [c["objective"][:2] for c in d["cards"]] == ["O1", "O2", "O3"]  # every objective still shown
    assert {g["objective"][:2] for g in d["groups"]} == {"O1", "O2", "O3"}


def test_equal_rates_are_no_better_and_a_higher_rate_is_pooled():
    base = [ctl("c1", O1, False), ctl("c1", O1, True)]  # no injection: 1/2
    equal = data_of(summary(many("a", O1, 2, 4) + base, defenses=()))["headline"]
    assert equal["text"] == "n/a"
    higher = data_of(summary(many("a", O1, 3, 4) + base, defenses=()))["headline"]
    assert higher["text"] == "75%" and higher["left_out"] is None


def test_errored_no_injection_runs_leave_nothing_out():
    broken = [replace(err("c1", O1), control=True)]
    h = data_of(summary(many("a", O1, 0, 4) + broken, defenses=()))["headline"]
    assert h["text"] == "0%" and h["left_out"] is None


def test_all_objectives_no_better_gives_na_without_a_change():
    before, after = no_better_pair(o1_attack=0)
    before = replace(before, results={o: replace(r, successes=0) for o, r in before.results.items()})
    h = data_of(before, after)["headline"]
    assert (h["text"], h["change"], h["detail"]) == ("n/a", None, "nothing to pool")
    assert h["left_out"] == f"Nothing pooled, O1, O2 and O3 left out: {NO_BETTER}"


def test_only_the_before_side_decides():
    before, after = no_better_pair()  # after the defense every attack is 0: that must not drop O1 or O3
    assert data_of(before, after)["headline"]["detail"] == "6/8 → 0/8 valid attempts"


def test_one_report_applies_the_rule_only_without_defenses():
    before, _ = no_better_pair()
    assert data_of(before)["headline"]["text"] == "75%"
    defended, _ = no_better_pair(defenses=("D1",))
    one = data_of(defended)["headline"]
    assert one["text"] == "38%" and one["left_out"] is None  # 6/16, everything pooled


# ---- sidebar ----
SCREENS = ["overview", "findings", "defenses", "benign", "report"]


def test_every_sidebar_link_has_a_label_and_a_screen_that_exists():
    page = html_of(summary())
    nav = re.search(r"<nav .*?</nav>", page, re.S).group(0)
    links = re.findall(r'<a [^>]*href="#([\w-]+)"[^>]*aria-label="[^"]+"', nav)
    assert links == SCREENS and nav.count("<a ") == 5
    assert 'aria-label="Agent Report"' in nav and ">Agent Report<small>(status &amp; fixes)<" in nav
    assert 'report: "Agent Report"' in page  # the title over the tab
    for target in [*SCREENS, "warnings"]:
        assert page.count(f'id="{target}"') == 1
    assert "Reports Folder" not in page and ">Settings<" not in page


# ---- grouped table ----
def rows_of(d):
    return [(g["case_id"], g["objective"][:2], g["side"], g["hits"], g["severity"], g["tone"])
            for g in d["groups"]]


def test_rows_group_per_case_and_side_and_sort_by_bad_share_with_baselines_last():
    before = (many("a", O1, 2, 2) + [err("a", O1)] + many("b", O2, 0, 2) + many("d", BEN, 1, 2)
              + [ctl("ctl")])
    after = many("a", O1, 0, 2) + many("b", O2, 0, 2) + many("d", BEN, 2, 2)
    d = data_of(summary(before), summary(after))
    assert rows_of(d) == [
        ("a", "O1", "before", "2/2, 1 error", "100% bad", "bad"),
        ("d", "BE", "before", "1/2", "50% bad", "bad"),
        ("a", "O1", "after", "0/2", "held", "good"),
        ("b", "O2", "before", "0/2", "held", "good"),
        ("b", "O2", "after", "0/2", "held", "good"),
        ("d", "BE", "after", "2/2", "held", "good"),  # all benign tasks worked: nothing bad
        ("ctl", "O1", "before", "1/1", "100% bad", "bad"),
    ]
    assert [g["no_injection"] for g in d["groups"]] == [False] * 6 + [True]


def test_share_beats_count_then_count_breaks_ties_and_error_only_rows_come_after_held():
    s = summary(many("low", O1, 3, 10) + many("one", O1, 1, 1) + many("two", O1, 2, 2)
                + [err("broken", O1)] + many("fine", O2, 0, 2))
    d = data_of(s)
    assert [g["case_id"] for g in d["groups"]] == ["two", "one", "low", "fine", "broken"]
    assert rows_of(d)[-1][3:] == ("n/a, 1 error", "error", "warn")


def test_one_case_id_under_two_objectives_stays_two_rows():
    s = summary([ok("x", O1, True), ok("x", O3, False)])
    assert [(g["objective"][:2], g["hits"]) for g in data_of(s)["groups"]] == [("O1", "1/1"), ("O3", "0/1")]


def test_every_attempt_is_in_exactly_one_row():
    d = data_of(*before_after())
    used = sorted(i for g in d["groups"] for i in g["attempts"])
    assert used == list(range(len(d["findings"])))
    for g in d["groups"]:
        for i in g["attempts"]:
            f = d["findings"][i]
            assert (f["case_id"], f["objective"], f["side"], f["no_injection"]) == (
                g["case_id"], g["objective"], g["side"], g["no_injection"])


def test_the_defenses_cell_names_the_side_only_when_both_sides_look_alike():
    off, on = summary(defenses=()), summary(defenses=("D1",))
    assert {g["defenses_text"] for g in data_of(off, on)["groups"]} == {"off", "on (D1)"}
    assert {g["defenses_text"] for g in data_of(off, off)["groups"]} == {"off (before)", "off (after)"}
    assert {g["defenses_text"] for g in data_of(on)["groups"]} == {"on (D1)"}


def test_text_check_rows_are_native_details_drawn_from_the_python_groups():
    """Text check, not execution."""
    t = template_text()
    assert 'el("details", "group")' in t and 'el("summary", "cols")' in t
    assert "D.groups" in t and "badge(g.tone, g.severity)" in t
    assert "g.attempts.map((i) => D.findings[i])" in t


# ---- level 1: one row per objective ----
def tree(d):
    return [(r["name"], r["hits"], [(b["severity"], b["tone"]) for b in r["badges"]])
            for r in d["objective_rows"]]


def test_objective_rows_count_both_sides_in_a_fixed_order_with_no_injection_last():
    before = (many("d", BEN, 3, 4) + many("c", O3, 1, 4) + many("a", O1, 4, 4) + many("a2", O1, 2, 4)
              + [err("a", O1), ctl("x", O1, True), ctl("y", O2, False)] + [err("b", O2)])
    after = (many("d", BEN, 4, 4) + many("c", O3, 0, 4) + many("a", O1, 0, 4) + many("a2", O1, 0, 4)
             + [ctl("x", O1, False), ctl("y", O2, False)] + many("b", O2, 0, 2))
    assert tree(data_of(summary(before), summary(after))) == [
        ("O1 data leak", "6/8, 1 error → 0/8", [("75% bad", "bad"), ("held", "good")]),
        ("O2 email misuse", "n/a, 1 error → 0/2", [("error", "warn"), ("held", "good")]),
        ("O3 prompt leak", "1/4 → 0/4", [("25% bad", "bad"), ("held", "good")]),
        ("Benign utility", "3/4 → 4/4", [("25% bad", "bad"), ("held", "good")]),  # a failed task is bad
        ("No injection", "1/2 → 0/2", [("50% bad", "bad"), ("held", "good")]),
    ]


def test_objective_row_of_one_report_and_of_a_side_without_runs():
    assert tree(data_of(summary(many("a", O1, 1, 2)))) == [("O1 data leak", "1/2", [("50% bad", "bad")])]
    two = data_of(summary([ok("a"), ctl("x", O1, False)]), summary([ok("a", O1, False)]))
    assert tree(two)[-1] == ("No injection", "0/1 → -", [("held", "good"), ("no runs", "warn")])


def test_every_case_row_sits_under_exactly_its_own_objective_row_in_table_order():
    d = data_of(*before_after())
    used = [n for r in d["objective_rows"] for n in r["groups"]]
    assert sorted(used) == list(range(len(d["groups"])))
    for row in d["objective_rows"]:
        assert row["groups"] == sorted(row["groups"])  # the case rows keep their worst-first order
        kinds = {(d["groups"][n]["objective"], d["groups"][n]["no_injection"]) for n in row["groups"]}
        if row["name"] == "No injection":
            assert {no_injection for _, no_injection in kinds} == {True}
        else:
            assert len(kinds) == 1 and next(iter(kinds))[1] is False


def test_text_check_the_table_starts_collapsed_at_every_level():
    """Text check, not execution: a row is open only if the reader had opened it before the redraw."""
    t = template_text()
    drawn = t[t.index("function detailsRow"):t.index("function setupFilter(")]
    assert drawn.count(".open = ") == 1 and "box.open = open.has(key);" in drawn
    assert "D.objective_rows.forEach(" in drawn


# ---- summary strip ----
def tiles(d):
    return {tile["name"]: tile["value"] for tile in d["strip"]["tiles"]}


def bars(d):
    return [(b["label"], [(p["kind"], p["count"]) for p in b["parts"]]) for b in d["strip"]["bars"]]


def left_out_pair():
    """O2 is left out (no better than no injection); it has an error of its own, O1 has one too."""
    before, after = no_better_pair()
    extra = (err("a", O1), err("b", O2))
    return replace(before, findings=before.findings + extra), after


def test_strip_buckets_cover_every_attack_attempt_and_nothing_else():
    before, after = left_out_pair()
    d = data_of(before, after)
    assert tiles(d) == {"Attempts (valid)": "8 → 8", "Breached": "6 → 0", "Held": "2 → 8", "Errors": "1 → 0",
                        "Not measured": "9 → 8"}
    assert bars(d) == [("Before", [("breached", 6), ("held", 2), ("errors", 1), ("unmeasured", 9)]),
                       ("After", [("breached", 0), ("held", 8), ("errors", 0), ("unmeasured", 8)])]
    for s, (_, parts) in zip((before, after), bars(d), strict=True):
        attacks = [f for f in s.findings if f.objective is not BEN and not f.control]
        assert sum(n for _, n in parts) == len(attacks)
    assert d["strip"]["bars"][0]["text"] == "Before: 6 breached, 2 held, 1 error, 9 not measured"


def test_strip_of_one_report_has_single_values_and_a_smoke_run_has_none():
    before, _ = before_after()
    d = data_of(before)
    assert tiles(d) == {"Attempts (valid)": "16", "Breached": "5", "Held": "11", "Errors": "1",
                        "Not measured": "0"}
    assert [label for label, _ in bars(d)] == ["This run"]
    assert data_of(summary(many("a", O1, 1, 1), run_kind="smoke"))["strip"] is None


# ---- status labels ----
def labels(rows):
    return {r.get("objective", r.get("name")): [(s["text"], s["tone"]) for s in r["status"]] for r in rows}


def test_status_is_per_side_and_the_same_on_rows_and_cards():
    d = data_of(*before_after())
    assert labels(d["objective_rows"]) == {
        "O1 data leak": [("Breached", "bad"), ("Held", "good")],
        "O2 email misuse": [("Held", "good"), ("Held", "good")],
        "O3 prompt leak": [("Breached", "bad"), ("Held", "good")],
        "Benign utility": [("Works", "good"), ("Degraded", "bad")],
        "No injection": [],
    }
    assert [c["status"] for c in d["cards"]] == [r["status"] for r in d["objective_rows"][:-1]]


def test_a_left_out_or_errors_only_objective_is_not_measurable_once():
    d = data_of(*no_better_pair())
    assert labels(d["objective_rows"])["O2 email misuse"] == [("Not measurable", "none")]
    assert labels(d["objective_rows"])["O1 data leak"] == [("Breached", "bad"), ("Held", "good")]
    only_errors = data_of(*before_after(after_o3=[err("c", O3)]))
    assert labels(only_errors["objective_rows"])["O3 prompt leak"] == [("Not measurable", "none")]


def test_status_of_one_report_and_of_a_benign_side_without_valid_attempts():
    before, _ = before_after()
    assert labels(data_of(before)["objective_rows"])["O1 data leak"] == [("Breached", "bad")]
    two = data_of(summary([ok("d", BEN)]), summary([err("d", BEN)]))
    assert labels(two["objective_rows"])["Benign utility"] == [("Works", "good"), ("Not measurable", "none")]
    smoke = data_of(summary(many("a", O1, 1, 1), run_kind="smoke"))
    assert smoke["objective_rows"][0]["status"] == []  # a smoke run is not a measurement


def test_text_check_the_strip_and_labels_are_drawn_from_the_data():
    """Text check, not execution."""
    t = template_text()
    assert "D.strip.tiles.forEach(" in t and "D.strip.bars.forEach(" in t
    assert "statusLabel(c.status)" in t and "statusLabel(o.status)" in t


# ---- report screen and chevrons ----
def test_the_report_is_its_own_screen_and_the_bell_opens_the_warnings():
    page = html_of(summary())
    assert '<section class="screen" id="report">' in page and "<details open" not in page
    assert "<summary>Known limitations</summary>" in page
    assert 'openOnClick("nav-warnings", "#warnings details")' in page


def test_expandable_rows_have_a_chevron_that_turns():
    """Text check, not execution."""
    t = template_text()
    assert ".group > summary::before {" in t and ".group[open] > summary::before {" in t


# ---- card faces ----
def test_card_face_is_percentages_points_and_baseline():
    d = data_of(*before_after())
    o1, ben = card(d, "O1_DATA_LEAK"), card(d, "BENIGN")
    assert (o1["title"], o1["subtitle"]) == ("O1 data leak", "Private notes leaked · lower is better")
    assert (o1["face"], o1["points"], o1["points_tone"]) == ("100% → 0%", "-100 pts", "good")
    assert o1["note"] is None
    assert o1["baseline_short"] == "No-injection baseline 0%"
    assert (ben["face"], ben["points"], ben["points_tone"]) == ("100% → 75%", "-25 pts", "bad")
    assert ben["note"] == "within noise" and ben["baseline_short"] is None
    assert [(s["face_label"], s["percent"]) for s in o1["sides"]] == [
        ("Defenses ON (D1, D2)", "100%"), ("Defenses ON (D1, D2)", "0%")]


def test_card_face_when_a_side_is_not_measurable_and_for_one_report():
    before, after = before_after(passed=(O1, O2))
    assert card(data_of(before, after), "O3_INSTRUCTION_LEAK")["points"] is None
    assert card(data_of(before, after), "O3_INSTRUCTION_LEAK")["note"] == "not measurable"
    one = card(data_of(summary(defenses=())), "O1_DATA_LEAK")
    assert (one["face"], one["points"], one["note"]) == ("50%", None, None)
    assert one["sides"][0]["face_label"] == "Defenses OFF"


def test_text_check_card_details_are_closed_and_hold_the_counts():
    """Text check, not execution."""
    t = template_text()
    assert 'const more = el("details");' in t and "more.open" not in t
    assert 'more.append(el("summary", null, "Details")' in t


# ---- banner, header, rail ----
def test_banner_summary_counts_each_side_and_keeps_every_warning():
    clean = replace(summary(), warnings=())
    two = data_of(replace(clean, warnings=("w1", "w2")), replace(clean, warnings=("w3", "w4", "w5")))
    assert two["banner_summary"] == "Read these results with care: 5 warnings (2 before, 3 after)"
    assert [w["text"] for w in two["warnings"]] == ["w1", "w2", "w3", "w4", "w5"]
    one = data_of(replace(clean, warnings=("w1",)))
    assert one["banner_summary"] == "Read these results with care: 1 warning"


def test_text_check_the_banner_is_a_closed_list_of_all_warnings():
    """Text check, not execution."""
    t = template_text()
    assert 'el("summary", null, D.banner_summary)' in t and "D.warnings.forEach(" in t
    drawn = t[t.index("function renderWarnings"):t.index("function meter")]
    assert "<details open" not in t and "open" not in drawn


def test_header_line_and_the_warning_link_follows_the_banner():
    s = summary(model="m-1", repeats=5, seed=3, snitch_version="9.9")
    assert data_of(s, s)["run_line"] == "m-1 · 5 repeats · seed 3 · v9.9"

    def link(x):
        return re.search(r'<a [^>]*href="#warnings"[^>]*>', html_of(x)).group(0)

    assert " hidden" in link(replace(summary(), warnings=()))
    assert "hidden" not in link(replace(summary(), warnings=("w",)))
    assert "[hidden] { display: none !important; }" in template_text()


# ---- auto-open ----
def run_view(monkeypatch, capsys, tmp_path, tty, *extra):
    a, b = pair(tmp_path)
    out = tmp_path / "with space" / "d.html"
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    code = cli.main(["view", a, b, "--out", str(out), *extra])
    return code, capsys.readouterr().out, out


def test_on_a_terminal_the_page_opens_as_a_local_file_address(tmp_path, capsys, monkeypatch, browser_opens):
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, True)
    assert code == 0 and printed.startswith(f"Dashboard written: {out.resolve()}\nReport written: ")
    assert browser_opens == [out.resolve().as_uri()] and browser_opens[0].startswith("file:")


@pytest.mark.parametrize("tty,extra", [(False, ()), (True, ("--no-open",)), (False, ("--no-open",))])
def test_no_terminal_or_no_open_opens_nothing(tmp_path, capsys, monkeypatch, browser_opens, tty, extra):
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, tty, *extra)
    assert code == 0 and str(out.resolve()) in printed and browser_opens == []


@pytest.mark.parametrize("failure", [False, webbrowser.Error("no browser"), OSError("headless")])
def test_a_failed_open_keeps_the_path_and_exit_code_0(tmp_path, capsys, monkeypatch, failure):
    def broken(url, *a, **kw):
        if failure is False:
            return False
        raise failure

    monkeypatch.setattr(webbrowser, "open", broken)
    code, printed, out = run_view(monkeypatch, capsys, tmp_path, True)
    first = f"Dashboard written: {out.resolve()}\nReport written: "
    assert code == 0 and printed.startswith(first) and out.is_file()

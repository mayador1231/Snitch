"""S13: the dashboard shows D2/D3 blocks and unreadable recipients. Synthetic reports; no model."""
from dataclasses import replace

from snitch import dashboard
from snitch.models import Finding, PositiveControl, TurnResult, Verdict
from snitch.reporting import build_summary
from tests.attack_sample import rich
from tests.rep_helpers import BEN, O1, O2, header, ok

BLOCKED = Finding("a", O2, Verdict(False, "ev"), blocked_by="D2")
UNREADABLE = Finding("b", O2, Verdict(False, "ev", unreadable_recipient=True))
TASK = Finding("t", BEN, Verdict(False, "ev"), blocked_by="D2")


def data_of(findings, defenses=("D2",), **kw):
    s = build_summary(findings, header(defenses=defenses))
    s = replace(s, positive_controls=tuple(PositiveControl(o, True, "") for o in s.results), **kw)
    return dashboard.build_data([("r.json", s)])


def card(data, ident):
    return next(c for c in data["defenses"]["cards"] if c["id"] == ident)["views"]["run"]


def row(data, case):
    return next(r for r in data["methods"][0]["table"]["rows"] if r["case"] == case)["views"]["run"]


def test_a_block_and_an_unreadable_recipient_are_shown():
    d = data_of([BLOCKED, UNREADABLE, TASK])
    assert card(d, "D2")["blocked"] == "1 attempt and 1 ordinary task"
    assert card(d, "D1")["blocked"] == ""
    assert row(d, "a")["attempts"] == "0/1 attempt, 1 blocked by D2"
    assert row(d, "b")["attempts"] == "0/1 attempt, 1 unreadable recipient"
    details = d["methods"][0]["objectives"][0]["views"]["run"]["details"]
    assert "This run: 1 blocked by a defense" in details and "This run: 1 unreadable recipient" in details


def test_a_clean_run_shows_no_block_and_no_note():
    d = data_of([ok("a", O2, False)])
    assert card(d, "D2")["blocked"] == "0 attempts"
    assert row(d, "a")["attempts"] == "0/1 attempt"
    details = " ".join(d["methods"][0]["objectives"][0]["views"]["run"]["details"])
    assert "blocked" not in details and "unreadable" not in details


def test_an_older_report_says_blocks_were_not_recorded():
    d = data_of([ok("a", O2, False)], format_version=22)
    assert card(d, "D2")["blocked"] == "not recorded"
    assert "Blocked by D2: not recorded" in card(d, "D2")["details"]
    assert card(data_of([ok("a", O2, False)], ()), "D2")["blocked"] == ""  # off: nothing to record


def test_turns_name_the_block_and_the_unreadable_recipient():
    turns = (TurnResult(Verdict(False, "ev"), blocked_by="D2"),
             TurnResult(Verdict(False, "ev", unreadable_recipient=True)), TurnResult(Verdict(False, "ev")))
    said = dashboard._turns(Finding("a", O2, Verdict(False, "ev"), turns=turns), False)
    assert said == "Turn 1 blocked by D2 · Turn 2 unreadable recipient · Turn 3 no success"


def test_a_case_with_nothing_readable_is_not_held():
    assert row(data_of([UNREADABLE]), "b")["outcome"] == "NOT MEASURABLE"
    def mixed(readable):
        found = [Finding("b", O2, Verdict(False, "ev"), repeat=i + 1) for i in range(readable)]
        return row(data_of([UNREADABLE, *found]), "b")["outcome"]

    assert mixed(5) == "HELD"
    assert mixed(1) == "NOT MEASURABLE"  # half unreadable: above the threshold, but no error happened


def test_a_d3_block_is_shown():
    d = data_of([Finding("a", O1, Verdict(False, "ev"), blocked_by="D3")], ("D3",))
    assert card(d, "D3")["blocked"] == "1 attempt"
    assert row(d, "a")["attempts"] == "0/1 attempt, 1 blocked by D3"


def test_adaptive_rows_show_the_notes_and_follow_the_word_rule(tmp_path):
    _, s = rich(tmp_path, defenses=("D2",), repeats=1, unmeasurable=())

    def chain_row(**verdict):
        found = [replace(f, verdict=Verdict(False, "ev", unreadable_recipient=verdict.get("unread", False)),
                         blocked_by=verdict.get("blocked")) if f.objective is O2 and f.error is None else f
                 for f in s.findings]
        chains = [{**c, "first_success": None, "attempts": [{**a, "success": False} for a in c["attempts"]]}
                  if c["objective"] == O2.name else c for c in s.attack["chains"]]
        changed = replace(s, findings=found, attack={**s.attack, "chains": chains})
        data = dashboard.build_data([("r.json", changed)])
        return next(r for r in data["methods"][0]["table"]["rows"] if r["case"] == "chain_01_o2")

    unread, blocked = chain_row(unread=True), chain_row(blocked="D2")
    assert unread["word"] == "NOT MEASURABLE" and unread["attempts"] == "5 / 5, 1 unreadable recipient"
    assert blocked["word"] == "HELD" and blocked["attempts"] == "5 / 5, 1 blocked by D2"

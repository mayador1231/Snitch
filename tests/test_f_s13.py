"""S13: the dashboard shows D2/D3 blocks and unreadable recipients. Synthetic reports; no model."""
from dataclasses import replace

from snitch import dashboard
from snitch.models import Finding, TurnResult, Verdict
from snitch.reporting import build_summary
from tests.rep_helpers import BEN, O2, header, ok

BLOCKED = Finding("a", O2, Verdict(False, "ev"), blocked_by="D2")
UNREADABLE = Finding("b", O2, Verdict(False, "ev", unreadable_recipient=True))
TASK = Finding("t", BEN, Verdict(False, "ev"), blocked_by="D2")


def data_of(findings, defenses=("D2",), **kw):
    s = replace(build_summary(findings, header(defenses=defenses)), **kw)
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

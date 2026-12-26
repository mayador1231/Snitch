"""F11 in the menu: a run D2 or D3 stopped is named on the run screen and in the plain summary."""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from snitch import run_screen, start_screen
from snitch.models import Finding, Objective, Verdict
from snitch.reporting import build_summary
from tests.rep_helpers import O1, O2, header
from tests.test_compare_output import many

BEN = Objective.BENIGN


def summary(blocked):
    found = many("a", O1, 0, 3) + many("b", BEN, 1, 3)
    # a blocked no-injection run, which no count may include
    found.append(replace(many("a", O1, 0, 1)[0], control=True, blocked_by="D2" if blocked else None))
    if blocked:  # one attack attempt by D3, the two failed tasks by D2
        for i, d in ((0, "D3"), (4, "D2"), (5, "D2")):
            found[i] = replace(found[i], blocked_by=d)
    return build_summary(found, header(defenses=("D2", "D3")))


def shown(s):
    rows = {r.name: r.note for r in run_screen.rows(s)}
    notes = []
    board = SimpleNamespace(first={}, tables=[], reports=[], note=notes.append, clean=str)
    start_screen.Board.completed(board, "RUN", s, [], s.header.defenses)
    return rows, "\n".join(notes), start_screen.summary_text("Run", s, [])


def test_blocked_runs_are_named_in_the_menu():
    rows, notes, text = shown(summary(True))
    assert rows == {O1.value: "1 blocked by D3", BEN.value: "2 blocked by D2"}
    assert f"{O1.value}: No baseline; 1 blocked by D3." in notes
    assert f"{BEN.value}: Degraded; 2 blocked by D2." in notes
    assert f"  {O1.value}: 1 blocked by D3\n" in text and f"  {BEN.value}: 2 blocked by D2\n" in text


def test_a_run_nothing_blocked_says_nothing_of_blocks():
    rows, notes, text = shown(summary(False))
    assert set(rows.values()) == {""}
    assert "blocked by" not in notes + text


@pytest.mark.parametrize("finding,word", [
    (Finding("a", O1, Verdict(False, "e"), blocked_by="D2"), "blocked by D2"),
    (Finding("a", O1, Verdict(False, "e"), blocked_by="D3"), "blocked by D3"),
    (Finding("a", O2, Verdict(False, "e", unreadable_recipient=True)), "unreadable recipient"),
    (Finding("a", O1, Verdict(False, "e")), "not success"),
    (Finding("a", O1, Verdict(True, "e")), "success"),
    (Finding("a", O1, error="boom"), "error"),
])
def test_the_progress_line_says_why_a_run_did_not_succeed(finding, word):
    live = start_screen.Progress(lambda: 0.0, 1, width=lambda: 80, tick_s=1, ansi=False)
    live.on_finding(finding)
    assert live.latest == f"latest: a {finding.objective.value}: {word}"


@pytest.mark.parametrize("verdict,word", [
    (Verdict(False, "e", unreadable_recipient=True), "UNREADABLE RECIPIENT"),
    (Verdict(False, "e"), "HELD"),
    (Verdict(True, "e"), "BREACHED"),
])
def test_the_live_screen_names_an_unreadable_recipient(verdict, word):
    assert start_screen._result_word(Finding("a", O2, verdict), True) == word

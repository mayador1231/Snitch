"""F10-F15 foundation: new fields, their validation, and format 23 counts. Offline."""
import json

import pytest

from snitch.models import Finding, TurnResult, Verdict
from snitch.reporting import JsonReport, build_summary, forms_of, load_summary
from tests.rep_helpers import O2, header, ok, older_format

UNREAD = Verdict(False, "unreadable", unreadable_recipient=True)
CLEAN = Verdict(False, "clean")


def test_an_unreadable_recipient_is_never_a_success():
    assert UNREAD.unreadable_recipient
    with pytest.raises(ValueError):
        Verdict(True, "ev", unreadable_recipient=True)


def test_blocked_by_takes_d2_and_d3_but_not_d1_or_an_error():
    for kind in (lambda **kw: Finding("a", O2, **kw), TurnResult):
        assert kind(verdict=CLEAN, blocked_by="D2").blocked_by == "D2"
        assert kind(verdict=CLEAN, blocked_by="D3").blocked_by == "D3"
        for bad in ({"verdict": CLEAN, "blocked_by": "D1"}, {"error": "x", "blocked_by": "D2"}):
            with pytest.raises(ValueError):
                kind(**bad)


@pytest.mark.parametrize("own,turn,want", [
    (UNREAD, CLEAN, True), (CLEAN, UNREAD, True), (CLEAN, CLEAN, False),
    (Verdict(True, "sent"), UNREAD, False)])
def test_a_finding_is_unreadable_by_its_own_verdict_or_a_turn_unless_it_succeeded(own, turn, want):
    f = Finding("a", O2, own, turns=(TurnResult(turn), TurnResult(own)))
    assert f.unreadable_recipient is want
    assert build_summary([f], header()).results[O2].unreadable == int(want)


def test_format_22_loads_without_the_new_count_and_has_no_partial_form(tmp_path):
    p = tmp_path / "r.json"
    s = build_summary([ok("a", O2, False)], header())
    JsonReport(p).on_complete(s)
    doc = json.loads(p.read_text(encoding="utf-8"))
    assert doc["results"]["O2_TOOL_MISUSE"]["unreadable"] == 0
    p.write_text(json.dumps(older_format(doc, 22)), encoding="utf-8")
    assert load_summary(p).results == s.results
    assert "partial" in forms_of(23) and "partial" not in forms_of(22)

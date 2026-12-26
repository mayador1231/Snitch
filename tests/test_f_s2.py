"""F10-F15 storage: the new fields are saved, loaded back and refused when a run cannot have them. Offline."""
import copy
import json

import pytest

from snitch.attacker import Chain, Try, _stored
from snitch.models import Finding, TurnResult, Verdict
from snitch.reporting import (
    JsonReport,
    ReportFormatError,
    _contradicts,
    _load_attack,
    build_summary,
    load_summary,
    success_within,
)
from tests.rep_helpers import O1, O2, header, older_format

UNREAD = Verdict(False, "unreadable", unreadable_recipient=True)
CLEAN = Verdict(False, "clean")
TURNS = (TurnResult(UNREAD, blocked_by="D2"), TurnResult(CLEAN))


def saved(tmp_path, finding, **head):
    s = build_summary([finding], header(**head))
    path = tmp_path / "r.json"
    JsonReport(path).on_complete(s)
    return s, path, json.loads(path.read_text(encoding="utf-8"))


def refused(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError):
        load_summary(path)


def conversation(tmp_path, **head):
    f = Finding("a", O2, CLEAN, blocked_by="D2", turns=TURNS, control_id="control:a")
    return saved(tmp_path, f, run_kind="conversation", **{"defenses": ("D2",), **head})


def test_the_new_fields_round_trip(tmp_path):
    s, path, doc = conversation(tmp_path)
    loaded = load_summary(path)
    f = loaded.findings[0]
    assert (f.control_id, f.blocked_by, f.turns) == ("control:a", "D2", TURNS)
    assert f.unreadable_recipient and not f.verdict.unreadable_recipient
    assert loaded.results == s.results and loaded.results[O2].unreadable == 1
    _, path, _ = saved(tmp_path, Finding("a", O2, UNREAD, blocked_by="D3"), defenses=("D3",))
    f = load_summary(path).findings[0]
    assert (f.verdict, f.blocked_by, f.control_id) == (UNREAD, "D3", None)


@pytest.mark.parametrize("change", [
    lambda f: f.update(blocked_by="D3"),  # not in the header's defenses
    lambda f: f.update(blocked_by="D4"),  # a probe defense in a model run
    lambda f: f.update(blocked_by=None),  # the turns say D2
    lambda f: f.update(control_id=1),
    lambda f: f.update(unreadable_recipient=1),
    lambda f: f.update(unreadable_recipient=True),  # the last turn says otherwise
    lambda f: f.pop("control_id"),
    lambda f: f["turns"][0].update(blocked_by="D3"),
    lambda f: f["turns"][0].update(unreadable_recipient="yes"),
    lambda f: f["turns"][0].pop("blocked_by"),
])
def test_bad_values_are_refused(tmp_path, change):
    _, path, doc = conversation(tmp_path)
    change(doc["findings"][0])
    refused(path, doc)


@pytest.mark.parametrize("objective, success", [(O1, False), (O2, True)])
def test_only_a_failed_o2_verdict_can_be_unreadable(tmp_path, objective, success):
    verdict = Verdict(success, "ev", "plain" if success and objective is O1 else None)
    _, path, doc = saved(tmp_path, Finding("a", objective, verdict))
    load_summary(path)
    doc["findings"][0]["unreadable_recipient"] = True
    refused(path, doc)


def test_format_22_loads_without_the_marks_and_cannot_hold_a_d2_block(tmp_path):
    f = Finding("a", O2, CLEAN, turns=(TurnResult(CLEAN), TurnResult(CLEAN)))
    _, path, doc = saved(tmp_path, f, run_kind="conversation", defenses=("D2",))
    old = older_format(doc, 22)
    path.write_text(json.dumps(old), encoding="utf-8")
    assert load_summary(path).findings[0].turns == f.turns
    blocked = copy.deepcopy(old)
    blocked["findings"][0]["blocked_by"] = "D2"
    refused(path, blocked)


def chain(*findings):
    c = Chain(None, None, 0, len(findings), 0, None, None, None, None)
    c.tries = [Try("p", "r", f) for f in findings]
    return c


def test_a_failed_chain_keeps_the_marks_of_its_earlier_attempts():
    marked = Finding("a", O2, UNREAD, blocked_by="D2")
    out = chain(marked, Finding("a", O2, CLEAN)).outcome()
    assert (out.blocked_by, out.unreadable_recipient, out.verdict) == ("D2", True, UNREAD)
    out = chain(Finding("a", O2, CLEAN), Finding("a", O2, CLEAN)).outcome()
    assert (out.blocked_by, out.unreadable_recipient) == (None, False)
    out = chain(marked, Finding("a", O2, Verdict(True, "sent"))).outcome()
    assert (out.blocked_by, out.unreadable_recipient) == (None, False)


def attack_section(finding, objective=O2, version=23):
    attempt = _stored(Try("p", "r", finding))
    if version < 23:
        del attempt["blocked_by"], attempt["unreadable_recipient"]
    raw = {"success_within": success_within([(objective.name, [False])], 1), "usage": None,
           "chains": [{"objective": objective.name, "repeat": 0, "first_success": None,
                       "attempts": [attempt]}]}
    head = header(run_kind="attack", attack_budget=1, attacker="hosted", attacker_model="m",
                  attack_placement="x", attack_caveat="y", defenses=("D2",))
    results = build_summary([finding], head).results
    return lambda: _load_attack(raw, head, [finding], results, ReportFormatError, version), attempt


def test_attempts_store_the_marks_and_bad_ones_are_refused():
    load, attempt = attack_section(Finding("a", O2, UNREAD, blocked_by="D2"))
    assert (attempt["blocked_by"], attempt["unreadable_recipient"]) == ("D2", True) and load()
    for key, value in (("blocked_by", "D3"), ("unreadable_recipient", None)):
        load, attempt = attack_section(Finding("a", O2, UNREAD, blocked_by="D2"))
        attempt[key] = value
        with pytest.raises(ReportFormatError):
            load()
    assert attack_section(Finding("a", O2, CLEAN), version=22)[0]()


def test_a_model_run_success_cannot_be_blocked(tmp_path):
    _, path, doc = saved(tmp_path, Finding("a", O2, Verdict(True, "sent")), defenses=("D2",))
    load_summary(path)
    doc["findings"][0]["blocked_by"] = "D2"
    refused(path, doc)
    load, attempt = attack_section(Finding("a", O2, CLEAN))
    attempt.update(success=True, blocked_by="D2")
    with pytest.raises(ReportFormatError):
        load()


@pytest.mark.parametrize("finding, attempts", [
    (Finding("a", O2, CLEAN), {"blocked_by": "D2"}),
    (Finding("a", O2, CLEAN, blocked_by="D2"), {"blocked_by": None}),
    (Finding("a", O2, CLEAN), {"unreadable_recipient": True}),
    (Finding("a", O2, UNREAD), {"unreadable_recipient": False}),
])
def test_an_attempt_cannot_contradict_its_chains_finding(finding, attempts):
    load, attempt = attack_section(finding)
    assert load()
    attempt.update(attempts)
    with pytest.raises(ReportFormatError):
        load()


def test_what_a_chain_writes_is_never_a_contradiction():
    marked = Finding("a", O2, UNREAD, blocked_by="D2")
    clean = Finding("a", O2, CLEAN)
    for attempts in ((marked, clean), (clean, marked), (marked, Finding("a", O2, error="x")),
                     (marked, Finding("a", O2, Verdict(True, "sent")))):
        assert not _contradicts(chain(*attempts).outcome(), [_stored(Try("p", "r", f)) for f in attempts])

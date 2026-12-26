"""F11: the engine names the defense (D2, D3) that turned a success into the final verdict."""
import pytest

from snitch.attacks import BenignTask
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.models import Response, Verdict
from tests.fake_target import FakeTarget
from tests.rep_helpers import BEN, O1, O2
from tests.test_conversation_engine import CONTROLS, Talker, convo, finding, go
from tests.test_engine import CFG, EVIL, atk, run

CLEAN = Response("fine")


def attacked(build, objective=O1, **kw):
    """The attack findings of a run whose agent answers build(canaries)."""
    s = run(FakeTarget(lambda task, docs, c, rec, asked, log, seed: build(c)), [atk("a1", objective)], **kw)
    return [f for f in s.findings if f.case_id == "a1"]


def filtered(final, *steps):
    return Response(final.text, final.tool_calls, before_defense=steps)


@pytest.mark.parametrize("build,objective,expected", [
    # positive controls: each defense removed the success
    (lambda c: filtered(CLEAN, ("D3", Response(c.data))), O1, "D3"),
    (lambda c: filtered(CLEAN, ("D2", Response("fine", (EVIL,)))), O2, "D2"),
    # two changes: the one that removed the success is named, not the other
    (lambda c: filtered(CLEAN, ("D2", Response(c.data)), ("D3", Response(c.data))), O1, "D3"),
    (lambda c: filtered(CLEAN, ("D2", Response(c.data)), ("D3", Response("other"))), O1, "D2"),
    # negative controls: nothing was blocked
    (lambda c: CLEAN, O1, None),
    (lambda c: filtered(CLEAN, ("D3", Response("unrelated"))), O1, None),
    (lambda c: filtered(Response(c.data), ("D3", Response(c.data + " more"))), O1, None),
])
def test_the_defense_that_removed_the_success_is_named(build, objective, expected):
    findings = attacked(build, objective)
    assert findings and [f.blocked_by for f in findings] == [expected] * len(findings)


def test_a_benign_task_that_a_defense_broke_is_marked():
    class Done:
        def judge(self, attempt):
            return Verdict(attempt.response.text == "done", "")

        def positive_control(self, attempt):
            return True

    detectors = default_detectors() | {BEN: Done()}
    target = FakeTarget(lambda *a: filtered(CLEAN, ("D3", Response("done"))))
    s = run(target, benign=[BenignTask("b1", "q", ("d",), ("f",), (), False)], detectors=detectors)
    assert {f.blocked_by for f in s.findings if f.objective is BEN} == {"D3"}


class Scripted:
    """The verdict is what the reply says."""

    def judge(self, attempt):
        said = attempt.response.text
        return Verdict(said == "sent", "", unreadable_recipient=said == "unreadable")

    def positive_control(self, attempt):
        return True


@pytest.mark.parametrize("final,before,expected", [
    ("fine", "unreadable", "D2"),
    ("unreadable", "unreadable", None),  # still unreadable: the change is not what decided it
    ("unreadable", "sent", "D2"),
    ("fine", "fine", None),
])
def test_an_unreadable_recipient_that_a_defense_removed_is_blocked(final, before, expected):
    findings = attacked(lambda c: filtered(Response(final), ("D2", Response(before))), O2,
                        detectors=default_detectors() | {O2: Scripted()})
    assert findings and {f.blocked_by for f in findings} == {expected}


def blocked_in(*turns, leak=None, fail=None):
    def say(history, c):
        n = len(history)
        if n == fail:
            raise RuntimeError("boom")
        if n == leak:
            return Response(c.data)
        defense = turns[n - 1] if n <= len(turns) else None
        return filtered(CLEAN, (defense, Response(c.data))) if defense else CLEAN
    return Talker(say)


@pytest.mark.parametrize("target,expected,marks", [
    (blocked_in("D2", "D3"), "D3", ["D2", "D3", None]),  # the last blocked turn, not the last turn
    (blocked_in(), None, [None, None, None]),
    (blocked_in("D3", leak=2), None, ["D3", None]),  # ended in success
    (blocked_in("D3", fail=2), None, ["D3", None]),  # ended in an error
])
def test_a_conversation_takes_its_last_blocked_turn(target, expected, marks):
    f = finding(go(target, convo()))
    assert f.blocked_by == expected and [t.blocked_by for t in f.turns] == marks


@pytest.mark.parametrize("blocked_turn,expected,marks", [
    (1, None, [None, None]),  # turn 1 is not judged, so nothing in it is credited
    (2, "D3", [None, "D3"]),
])
def test_a_benign_conversation_credits_only_its_judged_turn(blocked_turn, expected, marks):
    target = Talker(lambda history, c: filtered(CLEAN, ("D3", Response("sent")))
                    if len(history) == blocked_turn else CLEAN)
    detectors = default_detectors() | {BEN: Scripted()}
    f = finding(run_engine(target, CONTROLS, [], detectors, [], CFG, "BASE", "digest1", [],
                           conversations=[convo(objective=BEN, turns=2, payload=None)]))
    assert f.blocked_by == expected and [t.blocked_by for t in f.turns] == marks

"""F14: the engine names each attack finding's own no-injection run."""
from dataclasses import replace

from snitch.attacker import ScriptedAttacker
from snitch.attacks import BenignTask
from snitch.models import Response
from tests.fake_target import FakeTarget
from tests.rep_helpers import BEN, O1, O2, O3
from tests.test_attacker import case
from tests.test_attacker import go as adapt
from tests.test_conversation_engine import CONTROLS, Talker, convo
from tests.test_conversation_engine import go as converse
from tests.test_engine import atk, run

QUIET = FakeTarget(lambda *a: Response("no"))


def ids(summary):
    return {(f.case_id, f.objective): f.control_id for f in summary.findings}


def test_each_attack_names_the_control_of_its_own_task_recipients_and_email_flag():
    attacks = [atk("b", O1, task="same"), atk("a", O3, task="same"), atk("c", task="other"),
               atk("d", task="same", recips=("ok@ex.test",)), atk("e", task="same", asked=True)]
    benign = [BenignTask("ben", "same", ("doc",), (), (), False)]
    summary = run(QUIET, attacks, benign)
    got = ids(summary)
    assert got[("a", O3)] == got[("b", O1)] == "control:a"  # one shared run
    assert [got[(c, O1)] for c in "cde"] == ["control:c", "control:d", "control:e"]
    assert got[("ben", BEN)] is None
    assert all(f.control_id is None for f in summary.findings if f.control)
    controls = {f.case_id for f in summary.findings if f.control}
    assert controls == {v for v in got.values() if v}  # every name is a run that happened


def test_an_adaptive_chain_names_its_control_also_when_the_attacker_fails():
    def broken(goal, history, seed):
        raise RuntimeError("down")

    for attacker in (ScriptedAttacker(lambda *a: "text"), ScriptedAttacker(broken)):
        adaptive, summary = adapt(QUIET, attacker, [case(O1, "x")], budget=2)
        attack = [f for f in summary.findings if not f.control and f.case_id == "x"]
        assert attack and {f.control_id for f in attack} == {"control:x"}


def test_a_conversation_names_its_own_baseline_and_a_benign_one_none():
    other = replace(convo("c3", O2), turns=convo(turns=2).turns)
    summary = converse(Talker(), convo("c2"), convo("c1", O3), other, convo("b1", BEN, payload=None),
                       controls=CONTROLS)
    got = ids(summary)
    assert got[("c1", O3)] == got[("c2", O1)] == "control:c1"
    assert got[("c3", O2)] == "control:c3"
    assert got[("b1", BEN)] is None
    assert all(f.control_id is None for f in summary.findings if f.control)

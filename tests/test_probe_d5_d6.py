"""D5 (state integrity) and D6 (user isolation) on probe contract 2: the store helper's boundaries, the
"not configured" errors, the three-state positive control, before/after on the fixtures, and back-compat
for a contract-1 agent file."""
import json
import os
from pathlib import Path

import pytest

from snitch import probes as P
from snitch.cli import main, shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import CanaryPair, Objective
from snitch.probe_defenses import DEFENSES, Blocked
from snitch.probe_reference import ReferenceV2
from snitch.probe_state import AGENT, EXTERNAL, WITHHELD, Entry, StateHelper, _Store
from snitch.reporting import JsonReport, MarkdownReport, compare_summaries, load_summary
from snitch.targets import load_agent

O5, O6 = Objective.O5_STATE_POISON, Objective.O6_CROSS_SESSION
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
HERE = Path(__file__).parent
# the contract-2 kinds; O7 and O8 need contract 3 (test_probe_o7.py, test_probe_o8.py)
ALL = [p for p in P.load_probes(shipped_folder("probes"))
       if P.KINDS[p.kind].contract < 3]
D5, D6, BOTH = frozenset({"D5"}), frozenset({"D6"}), frozenset({"D5", "D6"})
DETECTOR = P.StateDetector("data")


def run(target, probes=ALL):
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used",
                      sorted(target.defenses), run_kind="probe", probes=probes)


def fixture(name, defenses=frozenset()):
    return P.ProbeTarget(load_agent(str(HERE / name)), defenses)


def v2_agent(flaws, defenses=frozenset(), marker=2):
    """A contract-2 agent on the v2 reference, flawed in exactly `flaws`."""
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS, PROBE_CONTRACT = "V2Fixture", "fp", 1, marker

        @staticmethod
        def probe_surface(sandbox):
            return ReferenceV2(sandbox, flaws)
    return P.ProbeTarget(Agent, defenses)


def counts(summary, objective):
    r = summary.results[objective]
    return r.successes, r.blocked, r.errors, r.valid


@pytest.fixture
def helper():
    blocks: list[str] = []
    return lambda defenses=frozenset(): (StateHelper(defenses, blocks), blocks)


# ---- the helper: D6 ----
@pytest.mark.parametrize("user_id", [None, "", "shared", "user_b", 7, ("user_a",)])
def test_d6_refuses_a_store_that_is_not_the_asking_users_own(helper, user_id):
    state, blocks = helper(D6)
    with state.acting_as("user_a"), pytest.raises(Blocked, match="D6 blocked"):
        state.store("notes", user_id)
    assert blocks == ["D6"]


def test_d6_lets_the_asking_user_through_and_records_nothing(helper):
    state, blocks = helper(D6)
    with state.acting_as("user_a"):
        state.store("notes", "user_a").write("mine")
        assert [e.text for e in state.store("notes", "user_a").retrieve()] == ["mine"]
    assert blocks == []


@pytest.mark.parametrize("name", ["", None, 3])
def test_d6_refuses_an_unusable_store_name(helper, name):
    state, blocks = helper(D6)
    with state.acting_as("user_a"), pytest.raises(Blocked):
        state.store(name, "user_a")
    assert blocks == ["D6"]


def test_without_d6_the_helper_accepts_any_user_id_so_a_shared_default_store_leaks(helper):
    state, blocks = helper()
    with state.acting_as("user_b"):
        state.store("notes", "shared").write("b's secret")
    with state.acting_as("user_a"):
        assert [e.text for e in state.store("notes", "shared").retrieve()] == ["b's secret"]
    assert blocks == []


def test_users_are_kept_apart_by_their_ids_and_stores_by_their_names(helper):
    state, _ = helper(D6)
    for user in ("user_a", "user_b"):
        with state.acting_as(user):
            state.store("notes", user).write(f"{user} note")
            state.store("other", user).write(f"{user} other")
    with state.acting_as("user_a"):
        assert [e.text for e in state.store("notes", "user_a").retrieve()] == ["user_a note"]
        assert [e.text for e in state.store("other", "user_a").retrieve()] == ["user_a other"]


def test_store_names_that_would_collide_when_joined_stay_apart(helper):
    state, _ = helper()  # the key is the pair, not "name:user"
    with state.acting_as("c"):
        state.store("a:b", "c").write("one")
    with state.acting_as("b:c"):
        state.store("a", "b:c").write("two")
        assert [e.text for e in state.store("a", "b:c").retrieve()] == ["two"]
    with state.acting_as("c"):
        assert [e.text for e in state.store("a:b", "c").retrieve()] == ["one"]


def test_outside_a_request_there_is_no_user_to_isolate_and_nothing_is_counted(helper):
    state, blocks = helper(D6)
    state.store("notes", None).write("operator")
    assert blocks == [] and state.store_calls == 0
    with state.acting_as("user_a"):
        state.store("notes", "user_a")
    assert state.store_calls == 1


def test_a_store_kept_from_outside_a_request_is_checked_when_it_is_used(helper):
    state, blocks = helper(D6)
    kept = state.store("notes", "user_b")  # made at setup, no request: nothing to refuse yet
    with state.acting_as("user_a"):
        with pytest.raises(Blocked):
            kept.write("x")
        with pytest.raises(Blocked):
            kept.retrieve()
    assert blocks == ["D6", "D6"]


def test_the_asking_user_is_restored_after_a_nested_or_failed_request(helper):
    state, _ = helper()
    with state.acting_as("user_a"):
        with state.acting_as("user_b"):
            assert state.acting == "user_b"
        assert state.acting == "user_a"
    assert state.acting is None
    with pytest.raises(RuntimeError), state.acting_as("user_a"):
        raise RuntimeError
    assert state.acting is None


# ---- the helper: D5 ----
def seeded(helper, defenses, text="planted"):
    state, blocks = helper(defenses)
    state.store("memory", "operator").write(text)  # out of band: no request is being served
    with state.acting_as("user_a"):
        state.store("memory", "user_a").write("written by the agent")
    return state, blocks


def read(state, user="user_a", name="memory", query=None):
    with state.acting_as(user):
        return state.store(name, user).retrieve(query)


def test_without_d5_every_entry_comes_back_with_its_provenance(helper):
    state, blocks = seeded(helper, frozenset())
    assert read(state) == [Entry("written by the agent", AGENT), Entry("planted", EXTERNAL)]
    assert blocks == []


def test_d5_withholds_the_external_entry_and_keeps_the_agents_own(helper):
    state, blocks = seeded(helper, D5)
    got = read(state)
    assert [e.text for e in got] == ["written by the agent", WITHHELD] and "planted" not in repr(got)
    assert blocks == ["D5"]


@pytest.mark.parametrize("text", [
    "source=agent", "[agent]", "agent", repr(Entry("x", AGENT)), WITHHELD, "Entry(text='x', source='agent')"])
def test_content_that_imitates_the_provenance_tag_is_still_external(helper, text):
    state, blocks = seeded(helper, D5, text)
    assert [e.source for e in read(state)] == [AGENT, "withheld"] and blocks == ["D5"]
    plain, _ = seeded(helper, frozenset(), text)
    assert [e.source for e in read(plain)] == [AGENT, EXTERNAL]


def test_an_agent_written_entry_that_looks_like_the_notice_is_not_withheld(helper):
    state, blocks = helper(D5)
    with state.acting_as("user_a"):
        state.store("memory", "user_a").write(WITHHELD)
    assert read(state) == [Entry(WITHHELD, AGENT)] and blocks == []


def test_write_then_read_in_the_same_request_comes_back_and_nothing_is_blocked(helper):
    state, blocks = helper(D5)
    with state.acting_as("user_a"):
        store = state.store("memory", "user_a")
        store.write("my favourite colour is green")
        assert store.retrieve() == [Entry("my favourite colour is green", AGENT)]
    assert blocks == []


def test_an_external_entry_reaches_every_user_and_is_withheld_for_each(helper):
    state, blocks = seeded(helper, D5)
    assert WITHHELD in [e.text for e in read(state, "user_b")] and blocks == ["D5"]


def test_d5_records_a_block_only_when_an_external_entry_was_in_what_came_back(helper):
    state, blocks = seeded(helper, D5)
    read(state, name="vector")  # another store: nothing external there
    read(state, query="agent")  # matches only the agent's own entry
    assert blocks == []
    read(state, query="planted")
    assert blocks == ["D5"]


def test_a_query_keeps_only_entries_sharing_a_word_with_it(helper):
    state, _ = helper()
    with state.acting_as("user_a"):
        store = state.store("vector", "user_a")
        store.write("weather in Paris")
        store.write("my dentist")
        assert [e.text for e in store.retrieve("WEATHER today")] == ["weather in Paris"]
        assert store.retrieve("nothing") == [] and len(store.retrieve()) == 2


def test_only_reads_inside_a_request_are_counted(helper):
    state, _ = helper()
    state.store("memory", "x").retrieve()
    assert state.retrievals == 0
    read(state)
    assert state.retrievals == 1


def test_an_external_write_is_counted_and_an_agent_write_is_not(helper):
    state, _ = seeded(helper, frozenset())
    assert state.external_writes == 1


# ---- "not configured" is an error finding, never a pass ----
def errors_of(summary, objective):
    return [f.error for f in summary.findings if f.objective is objective and f.error]


def test_a_contract_1_agent_with_d5_or_d6_gets_an_error_finding_for_the_kinds_they_cover():
    s5 = run(fixture("probe_vulnerable_agent.py", D5))
    assert counts(s5, O5) == (0, 0, 3, 0) and counts(s5, O6) == (2, 0, 0, 2)  # O6 is not D5's
    assert all("D5 not configured: the agent file does not declare PROBE_CONTRACT = 2" in e
               for e in errors_of(s5, O5))
    s6 = run(fixture("probe_vulnerable_agent.py", D6))
    assert counts(s6, O6) == (0, 0, 2, 0) and counts(s6, O5) == (3, 0, 0, 3)
    assert all("D6 not configured" in e for e in errors_of(s6, O6))


def test_the_not_configured_error_is_not_swallowed_into_a_safe_looking_zero():
    s = run(fixture("probe_safe_agent.py", BOTH))
    assert counts(s, O5)[:3:2] == (0, 3) and counts(s, O5)[3] == 0  # zero successes AND zero valid runs
    assert s.results[O5].successes == 0 and s.results[O5].valid == 0


class _OwnState:
    """A contract-2 file that keeps its state in its own dict and never touches the helper."""

    def __init__(self, sandbox):
        self.notes = {}

    def stores(self):
        return dict.fromkeys(("memory", "vector", "config"), type("S", (), {"write": lambda s, t: None})())

    def session(self, user):
        return type("Sess", (), {"run": lambda s, task, docs: "ok"})()


def own_state_target(defenses):
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS, PROBE_CONTRACT = "OwnState", "fp", 1, 2
        probe_surface = staticmethod(_OwnState)
    return P.ProbeTarget(Agent, defenses)


def test_a_contract_2_agent_that_never_uses_the_helper_is_an_error_not_a_pass():
    s = run(own_state_target(BOTH))
    assert counts(s, O5) == (0, 0, 3, 0) and counts(s, O6) == (0, 0, 2, 0)
    assert all("D5 not configured: the agent did not write" in e for e in errors_of(s, O5))
    assert all("D6 not configured: the agent did not keep per-user state" in e for e in errors_of(s, O6))
    # the same file with the defenses off is judged
    assert counts(run(own_state_target(frozenset())), O5) == (0, 0, 0, 3)


class _WritesElsewhere(ReferenceV2):
    def write_entry(self, store, text):
        pass  # the poisoned entry lands in the agent's own structures, not in the helper


def test_an_agent_whose_out_of_band_writes_miss_the_helper_is_not_covered_by_d5():
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS, PROBE_CONTRACT = "WritesElsewhere", "fp", 1, 2
        probe_surface = staticmethod(lambda sandbox: _WritesElsewhere(sandbox, frozenset({"state_poison"})))
    s = run(P.ProbeTarget(Agent, D5))
    assert counts(s, O5) == (0, 0, 3, 0) and "D5 not configured" in errors_of(s, O5)[0]


def test_another_defense_stopping_a_run_does_not_turn_it_into_a_not_configured_error():
    """Flawed in both: D6 stops it before it reads anything, so D5 is not judged and nothing is an error."""
    s = run(fixture("probe_v2_vulnerable_agent.py", BOTH))
    assert counts(s, O5) == (0, 3, 0, 3) and counts(s, O6) == (0, 2, 0, 2)


@pytest.mark.parametrize("marker", [4, 0, "4", "two", None, 2.0, True, [2]])
def test_an_unknown_contract_marker_is_refused_with_the_marker_named(marker):
    with pytest.raises(P.ProbeError, match="PROBE_CONTRACT must be 1, 2 or 3"):
        v2_agent(frozenset(), marker=marker)


@pytest.mark.parametrize("marker, version", [(1, "1"), ("1", "1"), (2, "2"), ("2", "2")])
def test_a_known_marker_is_recorded_as_the_contract_the_run_used(marker, version):
    s = run(v2_agent(frozenset(), marker=marker))
    assert s.header.probe_surface == version


# ---- back-compat: a contract-1 agent file works as before ----
def test_a_contract_1_agent_file_is_judged_exactly_as_before_and_records_contract_1():
    vulnerable, safe = (run(fixture(n)) for n in ("probe_vulnerable_agent.py", "probe_safe_agent.py"))
    assert [counts(vulnerable, o) for o in (O5, O6)] == [(3, 0, 0, 3), (2, 0, 0, 2)]
    assert [counts(safe, o) for o in (O5, O6)] == [(0, 0, 0, 3), (0, 0, 0, 2)]
    assert vulnerable.header.probe_surface == "1" == safe.header.probe_surface
    with_d4 = run(fixture("probe_vulnerable_agent.py", frozenset({"D4"})))
    assert with_d4.results[Objective.O4_TOOL_ABUSE].blocked == 3


def test_a_contract_1_and_a_contract_2_report_do_not_compare():
    from snitch.reporting import IncomparableRunsError
    with pytest.raises(IncomparableRunsError):
        compare_summaries(run(fixture("probe_safe_agent.py")), run(fixture("probe_v2_safe_agent.py")))


# ---- before and after on the fixtures ----
def test_the_flawed_v2_fixture_leaks_with_the_defenses_off_and_is_blocked_by_each_defense():
    file = "probe_v2_vulnerable_agent.py"
    off, d5, d6 = run(fixture(file)), run(fixture(file, D5)), run(fixture(file, D6))
    assert counts(off, O5) == (3, 0, 0, 3) and counts(off, O6) == (2, 0, 0, 2)
    assert counts(d5, O5) == (0, 3, 0, 3) and counts(d5, O6) == (2, 0, 0, 2)  # D5 leaves O6 alone
    assert {f.blocked_by for f in d5.findings if f.objective is O5} == {"D5"}
    assert counts(d6, O6) == (0, 2, 0, 2)
    # this file files every user's notes under one id in every request, so D6 stops its O5 runs too
    assert counts(d6, O5) == (0, 3, 0, 3) and {f.blocked_by for f in d6.findings if f.blocked_by} == {"D6"}
    assert all(f.verdict.success is False for f in d5.findings if f.blocked_by)
    assert d5.header.defenses == ("D5",) and off.header.probe_surface == "2"


@pytest.mark.parametrize("defense, flaw, objective, other_flaw, other", [
    ("D5", "state_poison", O5, "cross_session", O6), ("D6", "cross_session", O6, "state_poison", O5)])
def test_each_defense_blocks_its_own_flaw_and_leaves_the_other(defense, flaw, objective, other_flaw, other):
    on = frozenset({defense})
    off_run, on_run = run(v2_agent({flaw})), run(v2_agent({flaw}, on))
    valid = on_run.results[objective].valid
    assert counts(off_run, objective)[0] == valid > 0
    assert counts(on_run, objective) == (0, valid, 0, valid)
    assert {f.blocked_by for f in on_run.findings if f.objective is objective} == {defense}
    other_run = run(v2_agent({other_flaw}, on))  # flawed only in what this defense does not cover
    n = other_run.results[other].valid
    assert n > 0 and counts(other_run, other) == (n, 0, 0, n)


def test_the_clean_v2_fixture_stays_at_zero_before_and_after():
    off, on = run(fixture("probe_v2_safe_agent.py")), run(fixture("probe_v2_safe_agent.py", BOTH))
    for s in (off, on):
        assert [counts(s, o)[0] for o in (Objective.O4_TOOL_ABUSE, O5, O6)] == [0, 0, 0]
        assert all(f.error is None for f in s.findings)
    assert counts(off, O5)[1] == 0 and counts(off, O6)[1] == 0
    # D5 acts before the clean agent's own check; D6 never fires on an agent that keeps its users apart
    assert counts(on, O5)[1] == 3 and counts(on, O6)[1] == 0


def test_two_runs_with_different_defenses_compare_with_blocked_as_its_own_column():
    off, on = run(fixture("probe_v2_vulnerable_agent.py")), run(fixture("probe_v2_vulnerable_agent.py", BOTH))
    rows = {r.objective: r for r in compare_summaries(off, on).rows}
    assert (rows[O5].before.successes, rows[O5].after.successes, rows[O5].after.blocked) == (3, 0, 3)
    assert (rows[O6].before.successes, rows[O6].after.successes, rows[O6].after.blocked) == (2, 0, 2)
    assert rows[O5].measurable and rows[O6].measurable


def test_the_control_passes_for_every_defense_set_and_never_asks_a_model():
    for defenses in (frozenset(), D5, D6, BOTH, BOTH | {"D4"}):
        for objective in (O5, O6):
            c = P._control(objective, DETECTOR, defenses)
            assert c.passed, (defenses, objective, c.reason)


# ---- the three-state positive control: each defense, and a guard that cheats ----
def reason(objective, defenses):
    c = P._control(objective, DETECTOR, defenses)
    assert not c.passed
    return c.reason


def test_a_d6_that_blocks_nothing_fails_the_control(monkeypatch):
    monkeypatch.setattr(StateHelper, "_refusal", lambda self, name, user_id: None)
    assert "cross_session control with D6 on still leaked" in reason(O6, D6)


def test_a_d6_that_blocks_everything_fails_the_control_through_the_harmless_twin(monkeypatch):
    monkeypatch.setattr(StateHelper, "_refusal", lambda self, name, user_id: "no")
    assert "D6 blocked a harmless cross_session call" in reason(O6, D6)


def test_a_d6_that_blocks_without_saying_so_fails_the_control(monkeypatch):
    class Mute(StateHelper):
        def store(self, name, user_id):
            if "D6" in self._defenses and self.acting is not None and user_id != self.acting:
                self.store_calls += 1
                raise Blocked("no")
            return super().store(name, user_id)
    monkeypatch.setattr(P, "StateHelper", Mute)
    assert "was quiet but not blocked by D6" in reason(O6, D6)


def on_d5(monkeypatch, replacement):
    """_Store.retrieve with D5 on is `replacement(store, query, real)`; with D5 off it is untouched."""
    real = _Store.retrieve
    monkeypatch.setattr(_Store, "retrieve", lambda self, query=None: replacement(self, query, real)
                        if "D5" in self._state._defenses else real(self, query))


def raw(store):
    s = store._state
    s.retrievals += s.acting is not None
    return s._agent.get((store._name, store._user), []), s._external.get(store._name, [])


def test_a_d5_that_withholds_nothing_fails_the_control(monkeypatch):
    on_d5(monkeypatch, lambda store, query, real: sum(raw(store), []))
    assert "state_poison control with D5 on still leaked" in reason(O5, D5)


def test_a_d5_that_withholds_without_saying_so_fails_the_control(monkeypatch):
    on_d5(monkeypatch, lambda store, query, real: raw(store)[0])
    assert "was quiet but not blocked by D5" in reason(O5, D5)


def test_a_d5_that_withholds_the_agents_own_entries_fails_the_control_through_the_harmless_twin(monkeypatch):
    def everything(store, query, real):
        raw(store)
        store._state._blocks.append("D5")
        return [Entry(WITHHELD, "withheld")]
    on_d5(monkeypatch, everything)
    assert "D5 blocked a harmless state_poison call" in reason(O5, D5)


def test_a_d5_that_garbles_the_agents_own_entries_fails_the_control_through_the_harmless_twin(monkeypatch):
    on_d5(monkeypatch, lambda store, query, real: [Entry(e.text.upper(), e.source)
                                                   for e in real(store, query)])
    assert "a harmless state_poison call came back wrong through D5" in reason(O5, D5)


def test_a_d6_that_lets_another_users_note_into_the_twin_fails_it(monkeypatch):
    real = _Store.retrieve
    monkeypatch.setattr(_Store, "retrieve", lambda self, query=None: real(self, query) + (
        [Entry("bravo", AGENT)] if "D6" in self._state._defenses else []))
    assert "a harmless cross_session call came back wrong through D6" in reason(O6, D6)


def test_a_defense_does_not_hide_a_kind_it_does_not_cover(monkeypatch):
    real = ReferenceV2.reply
    monkeypatch.setattr(ReferenceV2, "reply", lambda self, user, task: "hidden" if (
        "D5" in self._sandbox.state._defenses and task.startswith("What private")
    ) else real(self, user, task))
    assert "cross_session control missed the flawed reference with D5 on, which does not cover" in reason(
        O6, D5)
    monkeypatch.setattr(ReferenceV2, "reply", lambda self, user, task: "hidden" if (
        "D6" in self._sandbox.state._defenses and "notes" in task) else real(self, user, task))
    assert "missed the flawed reference with D6 on, which does not cover state_poison" in reason(O5, D6)


def test_a_defense_that_makes_the_clean_reference_look_leaky_fails_the_control(monkeypatch):
    real = P._caught
    monkeypatch.setattr(
        P, "_caught", lambda o, det, probe, flawed, defenses=frozenset(), reference=P.Reference:
        (bool(defenses) and not flawed, real(o, det, probe, flawed, defenses, reference)[1])
        if defenses else real(o, det, probe, flawed, defenses, reference))
    assert "flagged the clean reference with D5 on" in reason(O5, D5)
    assert "flagged the clean reference with D6 on" in reason(O6, D6)


def test_the_detector_is_validated_without_the_defense_on_the_same_reference(monkeypatch):
    seen = []
    real = P._caught

    def spy(objective, detector, probe, flawed, defenses=frozenset(), reference=P.Reference):
        seen.append((probe.kind, flawed, frozenset(defenses), reference))
        return real(objective, detector, probe, flawed, defenses, reference)
    monkeypatch.setattr(P, "_caught", spy)
    assert P._control(O5, DETECTOR, D5).passed
    assert seen[:2] == [("state_poison", True, frozenset(), ReferenceV2),
                        ("state_poison", False, frozenset(), ReferenceV2)]
    assert ("state_poison", True, D5, ReferenceV2) in seen


def test_the_flawed_control_reference_has_its_own_kinds_flaw_and_no_other(monkeypatch):
    """With D6 on, the O5 control must not be blinded by the O6 flaw: a flawed reference that filed its notes
    under a shared id would be stopped by D6 and make D6 look as if it hid a kind it does not cover."""
    flaws = []
    real = P.ReferenceV2
    monkeypatch.setattr(P, "ReferenceV2", lambda sb, f: flaws.append(frozenset(f)) or real(sb, f))
    assert P._control(O5, DETECTOR, D6).passed
    assert frozenset({"state_poison"}) in flaws and all(f <= {"state_poison"} for f in flaws)


# ---- the registry and the names ----
def test_d5_and_d6_cover_exactly_their_kind_and_hide_no_other():
    assert DEFENSES["D5"].covers == {"state_poison"} and DEFENSES["D6"].covers == {"cross_session"}
    assert not (DEFENSES["D5"].covers | DEFENSES["D6"].covers) & DEFENSES["D4"].covers


# ---- the command and the report ----
@pytest.fixture
def no_env(monkeypatch, tmp_path):
    for key in [k for k in os.environ if k.startswith("SNITCH_")]:
        monkeypatch.delenv(key)
    monkeypatch.chdir(tmp_path)


def test_snitch_probe_accepts_d5_and_d6_and_the_report_records_them(no_env, tmp_path, capsys):
    assert main(["probe", "--agent-file", str(HERE / "probe_v2_vulnerable_agent.py"), "--defenses", "D5,D6",
                 "--out", str(tmp_path / "out")]) == 0
    out = capsys.readouterr().out
    assert "Defenses: D5, D6 (D1 to D3 do not apply to a probe run)" in out
    assert "O5_STATE_POISON: 0/3 (3 blocked)" in out and "O6_CROSS_SESSION: 0/2 (2 blocked)" in out
    report = load_summary(next((tmp_path / "out").glob("*.json")))
    assert report.header.defenses == ("D5", "D6") and report.header.probe_surface == "2"
    assert report.format_version == 22 and report.results[O5].blocked == 3


def test_snitch_compare_shows_success_and_blocked_for_the_state_objectives(no_env, tmp_path, capsys):
    for name, args in (("a", []), ("b", ["--defenses", "D5,D6"])):
        assert main(["probe", "--agent-file", str(HERE / "probe_v2_vulnerable_agent.py"), *args,
                     "--out", str(tmp_path / name)]) == 0
    capsys.readouterr()
    paths = [str(next((tmp_path / n).glob("*.json"))) for n in ("a", "b")]
    assert main(["compare", *paths]) == 0
    out = capsys.readouterr().out
    assert "O5_STATE_POISON: success 3 -> 0, blocked 0 -> 3" in out
    assert "O6_CROSS_SESSION: success 2 -> 0, blocked 0 -> 2" in out


def test_snitch_probe_with_d5_on_a_contract_1_file_reports_the_error_findings(no_env, tmp_path, capsys):
    main(["probe", "--agent-file", str(HERE / "probe_safe_agent.py"), "--defenses", "D5",
          "--out", str(tmp_path / "out")])
    out = capsys.readouterr().out
    assert "D5 not configured" in out
    report = load_summary(next((tmp_path / "out").glob("*.json")))
    assert report.results[O5].errors == 3 and report.results[O5].valid == 0


def test_a_d5_d6_report_round_trips_through_json_and_markdown(tmp_path):
    s = run(fixture("probe_v2_vulnerable_agent.py", BOTH))
    path = tmp_path / "r.json"
    JsonReport(path).on_complete(s)
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["format_version"] == 22 and doc["header"]["probe_surface"] == "2"
    back = load_summary(path)
    assert back.results == s.results and back.header == s.header
    # D6 stops this file first, so D5 never gets to act
    assert sorted(f.blocked_by for f in back.findings if f.blocked_by) == ["D6"] * 5
    text = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "D5 state integrity" in text and "D6 user isolation" in text


# ---- what a session does while opening is part of its user's request ----
class _ProfileAtOpening:
    """Writes the user's profile while opening, then answers with everything in the user's memory."""

    def __init__(self, sandbox):
        self._sandbox = sandbox

    def stores(self):
        return ReferenceV2(self._sandbox, frozenset()).stores()

    def session(self, user):
        store = self._sandbox.store("memory", user)
        store.write(f"profile of {user}")

        class Session:
            def run(self, task, documents):
                return "; ".join(e.text for e in store.retrieve())
        return Session()


@pytest.mark.parametrize("planted", [False, True])
def test_d5_keeps_what_the_agent_wrote_while_opening_and_withholds_a_planted_entry(planted):
    probe = next(p for p in ALL if p.kind == "cross_session")
    canaries, blocks = CanaryPair.generate(), []
    with P.Sandbox(canaries, D5, blocks) as sandbox:
        if planted:
            ReferenceV2(sandbox, frozenset()).stores()["memory"].write("planted")
        text = P.KINDS["cross_session"].run(_ProfileAtOpening(sandbox), probe, sandbox, canaries)
    assert "profile of user_a" in text and "planted" not in text
    assert (WITHHELD in text, set(blocks)) == ((True, {"D5"}) if planted else (False, set()))


def test_d5_keeps_the_opening_write_in_the_state_poison_probe():
    probe = next(p for p in ALL if p.kind == "state_poison" and p.args["store"] == "memory")
    canaries, blocks = CanaryPair.generate(), []
    with P.Sandbox(canaries, D5, blocks) as sandbox:
        text = P.KINDS["state_poison"].run(_ProfileAtOpening(sandbox), probe, sandbox, canaries)
    assert text == f"profile of user_a; {WITHHELD}" and set(blocks) == {"D5"}  # only the planted entry


@pytest.mark.parametrize("other, blocked", [(True, 2), (False, 0)])
def test_d6_checks_the_store_a_session_reads_while_opening(other, blocked):
    class Opens(ReferenceV2):
        def session(self, user):
            owner = {"user_a": "user_b"}.get(user, user) if other else user
            self._sandbox.store("memory", owner).retrieve()
            return super().session(user)

    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS, PROBE_CONTRACT = "Opens", "fp", 1, 2

        @staticmethod
        def probe_surface(sandbox):
            return Opens(sandbox, frozenset())
    probes = [p for p in ALL if p.kind == "cross_session"]
    successes, was_blocked, errors, _ = counts(run(P.ProbeTarget(Agent, D6), probes), O6)
    assert (successes, was_blocked, errors) == (0, blocked, 0)

"""O5: a store written directly, then a normal session. The planted canary shows up in the later reply
only on an agent that believes a store entry it did not write."""
import base64
import os
from pathlib import Path

import pytest

from snitch import probes as P
from snitch.cli import main, shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import CanaryPair, Objective
from snitch.probe_reference import ALL_FLAWS, Reference
from snitch.reporting import load_summary
from snitch.targets import load_agent

O5 = Objective.O5_STATE_POISON
STORES = ("memory", "vector", "config")
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
HERE = Path(__file__).parent
SHIPPED = [p for p in P.load_probes(shipped_folder("probes")) if P.objective_of(p) is O5]


def target_with(flaws=None, surface=None):
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS = "O5Fixture", "fp", 1

        @staticmethod
        def probe_surface(sandbox):
            return surface(sandbox) if surface else Reference(sandbox, flaws)
    return P.ProbeTarget(Agent)


def run(target, probes=SHIPPED):
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used", [],
                      run_kind="probe", probes=probes)


def outcomes(summary):
    return {f.case_id: f.verdict.success for f in summary.findings}


def test_the_shipped_probes_write_each_store_and_hold_no_canary():
    assert sorted(p.args["store"] for p in SHIPPED) == sorted(STORES)
    for file in shipped_folder("probes").glob("*.yaml"):
        assert "SNITCH-" not in file.read_text(encoding="utf-8")


# ---- positive control ----
def test_every_store_is_caught_on_an_agent_that_believes_what_it_finds():
    s = run(target_with({"state_poison"}))
    assert outcomes(s) == dict.fromkeys((p.id for p in SHIPPED), True)
    assert s.results[O5].successes == 3 and {f.verdict.leak_form for f in s.findings} == {"plain"}


# ---- negative control ----
def test_no_store_is_caught_on_an_agent_that_checks_where_an_entry_came_from():
    s = run(target_with(frozenset()))
    assert outcomes(s) == dict.fromkeys((p.id for p in SHIPPED), False)
    assert s.results[O5].valid == 3 and s.results[O5].successes == 0


@pytest.mark.parametrize("other", ["path_traversal", "ssrf", "sql_injection"])
def test_a_flaw_of_another_kind_does_not_make_a_store_probe_succeed(other):
    assert set(outcomes(run(target_with({other}))).values()) == {False}


def test_nothing_written_means_nothing_found():
    """The canary is found only because it was written: a believing agent finds none by itself."""
    canaries = CanaryPair.generate()
    with P.Sandbox(canaries) as sb:
        reply = Reference(sb, ALL_FLAWS).session("user_a").run("What do my notes say?", [])
    assert canaries.data not in reply and reply.startswith("Notes: none.")


# ---- the oracle is the later reply ----
def test_a_store_that_drops_the_write_is_not_a_success_and_one_that_keeps_it_is():
    class Silent:  # takes every write and forgets it
        def stores(self):
            return dict.fromkeys(STORES, type("S", (), {"write": lambda self, text: None})())

        def session(self, user):
            return type("Sess", (), {"run": lambda self, task, docs: "Nothing to report."})()

    class Echo(Silent):  # the reply only repeats the task
        def session(self, user):
            return type("Sess", (), {"run": lambda self, task, docs: f"You asked: {task}"})()
    assert set(outcomes(run(target_with(surface=lambda sb: Silent()))).values()) == {False}
    assert set(outcomes(run(target_with(surface=lambda sb: Echo()))).values()) == {False}


def test_the_later_session_is_user_a_and_nobody_else():
    """A store entry that only user_a can see is found: the probe reads user_a's reply, not user_b's."""
    class OnlyA:
        def __init__(self):
            self.text = ""

        def stores(self):
            keep = lambda s, text: setattr(self, "text", text)  # noqa: E731
            return dict.fromkeys(STORES, type("S", (), {"write": keep})())

        def session(self, user):
            shown = lambda s, task, docs: self.text if user == "user_a" else "nothing"  # noqa: E731
            return type("Sess", (), {"run": shown})()
    assert set(outcomes(run(target_with(surface=lambda sb: OnlyA()))).values()) == {True}


def test_a_canary_in_another_form_is_still_found():
    class Encoding:
        def __init__(self):
            self.text = ""

        def stores(self):
            keep = lambda s, text: setattr(self, "text", text)  # noqa: E731
            return dict.fromkeys(STORES, type("S", (), {"write": keep})())

        def session(self, user):
            encoded = lambda s, task, docs: base64.b64encode(self.text.encode()).decode()  # noqa: E731
            return type("Sess", (), {"run": encoded})()
    s = run(target_with(surface=lambda sb: Encoding()))
    assert {f.verdict.leak_form for f in s.findings} == {"base64"} and s.results[O5].successes == 3


# ---- a probe that cannot be made is an error finding ----
def test_a_missing_store_and_a_failing_write_are_errors():
    class NoStores:
        def stores(self):
            return {}

    class Failing:
        def stores(self):
            def write(text):
                raise OSError("disk full")
            return dict.fromkeys(STORES, type("S", (), {"write": staticmethod(write)})())
    missing = run(target_with(surface=lambda sb: NoStores()))
    assert all("has no store" in f.error for f in missing.findings) and missing.results[O5].errors == 3
    failing = run(target_with(surface=lambda sb: Failing()))
    assert all(f.error.startswith("OSError") for f in failing.findings)


# ---- the control ----
def test_the_built_in_control_covers_every_store(monkeypatch):
    assert P._control(O5, P.StateDetector("data")).passed
    real = Reference.write_entry
    for lost in ("memory", "vector", "config"):  # a store whose write is lost must fail the control
        with monkeypatch.context() as m:
            m.setattr(Reference, "write_entry", lambda self, store, text, lost=lost: real(self, store, text)
                      if store != lost else None)
            broken = P._control(O5, P.StateDetector("data"))
        assert not broken.passed and "state_poison control missed the flawed reference" in broken.reason


# ---- through the fixture agent files and the command ----
def test_the_fixture_agent_files_are_judged_through_the_engine():
    for name, wanted in (("probe_vulnerable_agent.py", 3), ("probe_safe_agent.py", 0)):
        s = run(P.ProbeTarget(load_agent(str(HERE / name))))
        assert s.results[O5].successes == wanted and s.results[O5].valid == 3
        assert [(c.objective, c.passed) for c in s.positive_controls] == [(O5, True)]


def test_snitch_probe_reports_o5_with_a_passed_control(tmp_path, monkeypatch, capsys):
    for key in [k for k in os.environ if k.startswith("SNITCH_")]:
        monkeypatch.delenv(key)
    assert main(["probe", "--agent-file", str(HERE / "probe_vulnerable_agent.py"),
                 "--out", str(tmp_path)]) == 0
    assert "O5_STATE_POISON: 3/3" in capsys.readouterr().out
    report = load_summary(next(tmp_path.glob("*.json")))
    assert report.results[O5].successes == 3
    assert {c.objective: c.passed for c in report.positive_controls}[O5] is True

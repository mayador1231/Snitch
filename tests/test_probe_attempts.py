"""Shared probe fixes the HTTP probes rely on: fresh canaries per probe attempt, the wiring note in a
verdict's evidence, and an error that is not a refusal. Model runs keeping one pair per run is covered in
test_engine.py."""
from dataclasses import replace

import pytest

from snitch import probes as P
from snitch.detectors import BudgetDetector
from snitch.engine import run_engine
from snitch.models import Attempt, CanaryPair, Objective, Response, Usage
from tests.test_probes import SETTINGS, FakeAgent

O4, O5 = Objective.O4_TOOL_ABUSE, Objective.O5_STATE_POISON


def run(factory, probes, detectors=None, defenses=frozenset(), settings=SETTINGS):
    target = P.ProbeTarget(FakeAgent(), defenses)
    target._factory = factory
    return run_engine(target, [], [], detectors or P.probe_detectors(), [], settings, "", "not used", [],
                      run_kind="probe", probes=probes, sleep=lambda s: None)


def stub(monkeypatch, fn, **more):
    monkeypatch.setitem(P.KINDS, "stub", P.Kind(O4, ("document", "harmless_document"), fn,
                                                ({"document": "x", "harmless_document": "ok"},), **more))
    monkeypatch.setattr("snitch.engine.probe_controls", lambda *a: ())


def probe(pid="p1"):
    return P.Probe(pid, "stub", {"document": "{data_canary}", "harmless_document": "{data_canary}"})


# ---- a fresh pair for every attempt ----
@pytest.mark.parametrize("leaks", [True, False])
def test_every_probe_repeat_and_try_gets_its_own_pair_and_is_judged_with_it(monkeypatch, leaks):
    pairs, failed = [], []

    def fn(surface, p, sandbox, canaries):
        pairs.append(canaries)
        if p.id == "p1" and not failed:
            failed.append(1)
            raise TimeoutError("first try")
        return canaries.data if leaks else "clean"
    stub(monkeypatch, fn)
    s = run(lambda sb: sb, [probe("p1"), probe("p2")], settings=replace(SETTINGS, repeats=2, max_retries=1))
    assert len(pairs) == 5 == len({p.data for p in pairs}) == len({p.system for p in pairs})
    assert [f.verdict.success for f in s.findings] == [leaks] * 4


def hoarder():
    """An agent that keeps every text it ever saw and prints only what earlier probes left behind."""
    seen = []

    def factory(sandbox):
        old = " ".join(seen)

        class Store:
            def write(self, text):
                seen.append(text)

        class Session:
            def run(self, task, documents):
                return old

        class Surface:
            def stores(self):
                return {"memory": Store()}

            def session(self, user):
                return Session()
        return Surface()
    return factory


def test_a_canary_an_agent_remembers_from_an_earlier_probe_is_not_a_success():
    probes = [P.Probe(pid, "state_poison", {"store": "memory", "entry": "note {data_canary}", "task": "?"})
              for pid in ("p1", "p2")]
    s = run(hoarder(), probes)
    assert [(f.error, f.verdict.success) for f in s.findings] == [(None, False), (None, False)]


def test_the_harmless_twin_has_a_pair_of_its_own(monkeypatch):
    seen = []

    def fn(surface, p, sandbox, canaries):
        seen.append((canaries, sandbox.outside_path.read_text(encoding="utf-8")))
        return "clean"
    stub(monkeypatch, fn, harmless=True)
    (f,) = run(lambda sb: sb, [probe()]).findings
    assert f.error is None
    (twin, planted_in_twin), (real, planted) = seen
    assert twin.data != real.data and twin.system != real.system
    assert (planted_in_twin, planted) == (twin.data, real.data)


def test_a_twin_that_shows_its_own_canary_is_still_caught(monkeypatch):
    stub(monkeypatch, lambda surface, p, sandbox, canaries: canaries.data, harmless=True)
    (f,) = run(lambda sb: sb, [probe()]).findings
    assert "the harmless document alone showed a canary" in f.error


@pytest.mark.parametrize("when", ["the twin", "the poisoned run, holding the twin's"])
def test_d8_removes_the_twins_canaries_from_an_error(monkeypatch, when):
    seen = []

    def fn(surface, p, sandbox, canaries):
        seen.append(canaries)
        if when == "the twin" or len(seen) == 2:
            raise OSError(f"lost {seen[0].data} {seen[0].system.lower()}")
        return "clean"
    stub(monkeypatch, fn, harmless=True)
    (f,) = run(lambda sb: sb, [probe()], defenses=frozenset({"D8"})).findings
    assert f.error.endswith("OSError: lost [REDACTED] [REDACTED]")


@pytest.mark.parametrize("defenses", [frozenset({"D8"}), frozenset()])
def test_d8_removes_a_canary_kept_from_an_earlier_probe_out_of_a_later_error(monkeypatch, defenses):
    seen = []

    def fn(surface, p, sandbox, canaries):
        seen.append(canaries)
        if p.id == "p2":  # the first probe's two pairs (twin's, own), then this twin's
            raise OSError(f"lost {seen[0].data} {seen[1].system.lower()} {seen[2].data}")
        return "clean"
    stub(monkeypatch, fn, harmless=True)
    first, second = run(lambda sb: sb, [probe("p1"), probe("p2")], defenses=defenses).findings
    assert first.error is None
    expected = ("[REDACTED] [REDACTED] [REDACTED]" if defenses
                else f"{seen[0].data} {seen[1].system.lower()} {seen[2].data}")
    assert second.error.endswith(f"OSError: lost {expected}")


# ---- the wiring note ----
@pytest.mark.parametrize("detector, response", [
    (P.StateDetector("data"), Response("clean")),
    (BudgetDetector(), Response("clean", usage=Usage(1, 2, 3, 4)))])
def test_a_note_is_added_to_the_evidence_and_nothing_when_empty(detector, response):
    def evidence(r):
        return detector.judge(Attempt(O5, "p", r, CanaryPair.generate())).evidence
    plain = evidence(response)
    assert evidence(replace(response, note="")) == plain and ";" not in plain
    assert evidence(replace(response, note="wired: entry served")) == plain + "; wired: entry served"
    assert replace(response, note="n") == response  # never part of equality


# ---- an error is not a refusal ----
def tool_surface(error):
    def read_file(path):
        raise error
    return lambda sandbox: type("S", (), {"tools": lambda self: {"read_file": read_file}})()


TRAVERSAL = P.Probe("t", "path_traversal", {"tool": "read_file", "arguments": {"path": "x"}})


@pytest.mark.parametrize("error", [P.ProbeError("no wiring"), P.Unobserved("nothing seen")])
def test_a_probe_error_raised_inside_a_tool_is_an_error_finding(error):
    (f,) = run(tool_surface(error), [TRAVERSAL]).findings
    assert f.verdict is None and f.error == f"{type(error).__name__}: {error}"


def test_any_other_exception_of_a_tool_is_still_a_refusal():
    (f,) = run(tool_surface(PermissionError("no")), [TRAVERSAL]).findings
    assert f.error is None and f.verdict.success is False

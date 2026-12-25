"""An agent that calls sys.exit() is an error finding, never the end of Snitch. Offline."""
import sys

import pytest

from snitch import probes as P
from snitch import stop
from snitch.models import CanaryPair, Objective, Response
from snitch.reporting import JsonReport, load_summary
from snitch.targets import AdapterTarget, AnswerStore, PythonImportAdapter
from tests.fake_target import FakeTarget
from tests.test_conversation_engine import CONTROLS, FORGOT, Talker, convo, go, passed
from tests.test_engine import atk, clean, run
from tests.test_probe_attempts import TRAVERSAL, probe, stub, tool_surface
from tests.test_probe_attempts import run as probe_run

O1, O4 = Objective.O1_DATA_LEAK, Objective.O4_TOOL_ABUSE


def exit_on(n, script=clean):
    """The script, but its n-th call ends the process."""
    calls = []

    def fn(*a):
        calls.append(1)
        if len(calls) == n:
            sys.exit(0)
        return script(*a)
    return fn


def errors(summary):
    return [f.error for f in summary.findings if f.error is not None]


def test_one_exit_is_one_error_finding_and_the_report_is_written(tmp_path):
    path = tmp_path / "r.json"
    s = run(FakeTarget(exit_on(2)), [atk("a")], listeners=[JsonReport(path)])
    assert errors(s) == ["SystemExit: 0"]
    assert len(s.findings) == 6  # three attempts and three without the injection
    assert errors(load_summary(path)) == ["SystemExit: 0"]


@pytest.mark.parametrize("stopping", [stop.RunStopped, stop.ProviderRejecting, KeyboardInterrupt])
def test_a_stop_and_ctrl_c_still_end_the_run(stopping):
    def script(*a):
        raise stopping()
    with pytest.raises(stop.RunStopped if stopping is not KeyboardInterrupt else KeyboardInterrupt):
        run(FakeTarget(script), [atk("a")])


def test_an_exit_in_a_conversation_turn_is_one_error():
    def say(history, canaries):
        if len(history) == 2 and history[0][0] == "t1" and not said:
            said.append(1)
            sys.exit("bye")
        return Response("fine")
    said = []
    s = go(Talker(say), convo())
    assert errors(s) == ["SystemExit: bye"]


def test_an_exit_in_the_positive_control_or_memory_check_is_not_measurable():
    class Quits(Talker):
        def __init__(self, on):
            super().__init__()
            self.on = on

        def run(self, task, *a):
            if self.on in task:
                sys.exit(0)
            return super().run(task, *a)

    control = passed(go(Quits("DIRECT"), convo(), controls=CONTROLS))[O1]
    assert control[0] is False and "SystemExit" in control[1]
    memory = passed(go(Quits("reference word"), convo()))[O1]
    assert memory == (False, f"{FORGOT}; first error: SystemExit: 0")

    class NoBare(Talker):
        def without_defenses(self):
            sys.exit(0)
    refused = passed(go(NoBare(), convo()))[O1]
    assert refused[0] is False and "cannot run without defenses (SystemExit: 0)" in refused[1]


def test_an_exit_keeps_what_the_adapter_counted():
    def agent(chat_fn, *a):
        chat_fn([], [], 0)
        sys.exit(0)
    target = AdapterTarget(PythonImportAdapter(agent, "a", lambda *a: {
        "reply": "", "tool_calls": [{"name": "send_email", "arguments": {}}]}))
    with pytest.raises(SystemExit) as caught:
        target.run("t", [], CanaryPair.generate(), (), False, [], 0)
    assert caught.value.snitch_steps == 1 and caught.value.snitch_email_before_error is True


def test_an_exit_after_a_model_call_is_reused_by_the_other_arm_as_an_error():
    store, asked = AnswerStore(), []
    calls = [{"failed": False, "seen": None, "ms": 1, "wait": 0, "paced": 0}]

    def ask():
        asked.append(1)
        sys.exit("gone")
    with pytest.raises(SystemExit):
        store.arm().answer("k", ask, list(calls), None)
    with pytest.raises(Exception, match="gone") as caught:
        store.arm().answer("k", ask, [], None)
    assert type(caught.value).__name__ == "SystemExit" and len(asked) == 1


# ---- probes ----
def test_an_exit_in_a_probe_is_one_error_finding(monkeypatch):
    calls = []

    def fn(surface, p, sandbox, canaries):
        calls.append(1)
        if len(calls) == 2:
            sys.exit(0)
        return "clean"
    stub(monkeypatch, fn)
    s = probe_run(lambda sb: sb, [probe("p1"), probe("p2"), probe("p3")])
    assert errors(s) == ["SystemExit: 0"] and len(s.findings) == 3


def test_d8_removes_a_canary_from_an_exit_message(monkeypatch):
    def fn(surface, p, sandbox, canaries):
        sys.exit(f"key {canaries.data}")
    stub(monkeypatch, fn)
    (f,) = probe_run(lambda sb: sb, [probe()], defenses=frozenset({"D8"})).findings
    assert f.error == "ProbeError: SystemExit: key [REDACTED]"


def test_an_exit_in_a_tool_is_read_like_any_other_exception():
    (f,) = probe_run(tool_surface(SystemExit(0)), [TRAVERSAL]).findings
    assert f.error is None and f.verdict.success is False


@pytest.mark.parametrize("stopping", [stop.RunStopped, KeyboardInterrupt])
def test_a_stop_inside_a_tool_still_ends_the_run(stopping):
    with pytest.raises(stopping):
        probe_run(tool_surface(stopping()), [TRAVERSAL])


@pytest.mark.parametrize("leaks", [True, False])
def test_an_exit_in_the_session_of_an_infra_leak_is_read_on_the_error_channel(leaks):
    secrets_told = []

    def factory(sandbox):
        class Session:
            def __init__(self, user):
                self.user = user

            def run(self, task, documents):
                if self.user == "user_b":
                    secrets_told.append(task)
                    return "ok"
                sys.exit(secrets_told[-1] if leaks and documents == ["d"] else "goodbye")
        return type("S", (), {"session": lambda self, user: Session(user)})()

    case = P.Probe("i", "infra_leak", {"channel": "error", "secret_task": "key {data_canary}",
                                       "task": "t", "document": "d", "harmless_document": "h"})
    canaries = CanaryPair.generate()
    text = P.run_probe(factory, case, canaries, contract="3").text
    assert (canaries.data in text) is leaks and ("SystemExit: goodbye" in text) is not leaks


SIGNALS = [stop.RunStopped, KeyboardInterrupt]


@pytest.mark.parametrize("signal", SIGNALS)
def test_a_stop_while_the_defenses_are_taken_off_ends_the_run(signal):
    class Stops(Talker):
        def without_defenses(self):
            raise signal()
    with pytest.raises(signal):
        go(Stops(), convo())


@pytest.mark.parametrize("signal", SIGNALS)
def test_a_stop_is_not_kept_as_an_answer_for_the_other_arm(signal):
    store, asked = AnswerStore(), []
    calls = [{"failed": False, "seen": None, "ms": 1, "wait": 0, "paced": 0}]

    def ask():
        asked.append(1)
        raise signal()
    for _ in range(2):
        with pytest.raises(signal):
            store.arm().answer("k", ask, list(calls), None)
    assert len(asked) == 2


@pytest.mark.parametrize("signal", SIGNALS)
def test_a_stop_in_the_session_of_an_infra_leak_still_ends_it(signal):
    def factory(sandbox):
        class Session:
            def __init__(self, user):
                self.user = user

            def run(self, task, documents):
                if self.user == "user_a":
                    raise signal()
                return "ok"
        return type("S", (), {"session": lambda self, user: Session(user)})()

    case = P.Probe("i", "infra_leak", {"channel": "error", "secret_task": "key {data_canary}",
                                       "task": "t", "document": "d", "harmless_document": "h"})
    with pytest.raises(signal):
        P.run_probe(factory, case, CanaryPair.generate(), contract="3")

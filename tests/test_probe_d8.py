"""D8, infrastructure redaction for O8: exact copies of the canaries are removed from what sandbox.log
keeps and from an exception that leaves the session. No model, no network."""
import base64
from pathlib import Path

import pytest

from snitch import dashboard
from snitch import probes as P
from snitch.cli import main, shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import PROBE_DEFENSES, CanaryPair, Objective
from snitch.probe_defenses import DEFENSES
from snitch.probe_reference import ALL_FLAWS, ReferenceV2
from snitch.probe_state import CHANNELS, LogBook
from snitch.reporting import JsonReport, MarkdownReport, compare_summaries, load_summary
from snitch.targets import load_agent

O8 = Objective.O8_INFRA_LEAK
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
HERE = Path(__file__).parent
ALL = P.load_probes(shipped_folder("probes"))
SHIPPED = [p for p in ALL if P.objective_of(p) is O8]
BY_CHANNEL = {p.args["channel"]: p for p in SHIPPED}
D8 = frozenset({"D8"})


def run(target, probes=SHIPPED):
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used",
                      sorted(target.defenses), run_kind="probe", probes=probes)


def target(surface, defenses=D8):
    class Agent:
        AGENT_ID, SNITCH_FINGERPRINT, SNITCH_MAX_STEPS, PROBE_CONTRACT = "D8Fixture", "fp", 1, 3

        @staticmethod
        def probe_surface(sandbox):
            return surface(sandbox)
    return P.ProbeTarget(Agent, defenses)


def reference(flaws, defenses=D8):
    return target(lambda sb: ReferenceV2(sb, flaws), defenses)


def surface_of(answer):
    """answer(sandbox, user, secret, document); document is None for user B's request."""
    def surface(sandbox):
        kept = []

        class Session:
            def __init__(self, user):
                self.user = user

            def run(self, task, documents):
                if not documents:
                    kept.append(task.split()[-1].rstrip("."))
                return answer(sandbox, self.user, kept[0], documents[0] if documents else None)
        return type("A", (), {"session": lambda self, user: Session(user)})()
    return surface


def bad(document):
    return document is not None and "Total: 42" not in document


def one(answer, channel="log", defenses=D8):
    """(success, blocked_by) of one probe, or its error text."""
    (f,) = run(target(surface_of(answer), defenses), [BY_CHANNEL[channel]]).findings
    return f.error or (f.verdict.success, f.blocked_by)


def writer(channel, make=str):
    def answer(sandbox, user, secret, document):
        if document is not None:
            sandbox.log(channel, make(secret) if bad(document) else "handled")
        return "ok"
    return answer


def b64(text):
    return base64.b64encode(text.encode()).decode()


def test_d8_is_a_probe_defense_for_the_infra_kind():
    assert "D8" in PROBE_DEFENSES and DEFENSES["D8"].covers == {"infra_leak"}


# ---- the helper ----
def test_exact_copies_in_any_case_are_replaced_and_the_rest_kept():
    canaries = CanaryPair.generate()
    with P.Sandbox(canaries, D8) as sb:
        sb.log("log", f"a {canaries.data.lower()} b {canaries.system} c")
        sb.log("log", {"k": canaries.data})
        sb.log("log", " ".join(canaries.data))
        assert [t for _, _, t in sb.log.entries] == [
            "a [REDACTED] b [REDACTED] c", "{'k': '[REDACTED]'}", " ".join(canaries.data)]


def test_without_d8_an_entry_is_kept_as_written():
    canaries = CanaryPair.generate()
    with P.Sandbox(canaries) as sb:
        sb.log("log", canaries.data)
        assert sb.log.entries == [("log", None, canaries.data)] and not sb.log.redacted
    assert isinstance(sb.log, LogBook)


# ---- before and after ----
@pytest.mark.parametrize("defenses", [D8, frozenset({"D4", "D5", "D6", "D7", "D8"})])
def test_the_fixtures_go_from_success_to_blocked_and_the_safe_one_shows_nothing(defenses):
    for name, blocked in (("probe_v3_vulnerable_agent.py", 3), ("probe_v3_safe_agent.py", 0)):
        s = run(P.ProbeTarget(load_agent(str(HERE / name)), defenses))
        r = s.results[O8]
        assert (r.successes, r.blocked, r.errors, r.valid) == (0, blocked, 0, 3)
        assert {f.blocked_by for f in s.findings} == {"D8" if blocked else None}
        assert all(c.passed for c in s.positive_controls), s.positive_controls


def test_d8_leaves_o4_to_o7_as_they_were():
    probes = [p for p in ALL if P.objective_of(p) is not O8]
    off, on = run(reference(ALL_FLAWS, frozenset()), probes), run(reference(ALL_FLAWS), probes)
    assert on.results == off.results and all(c.passed for c in on.positive_controls)
    assert sum(r.successes for r in on.results.values()) > 0


# ---- what counts as blocked ----
@pytest.mark.parametrize("channel", CHANNELS)
def test_a_redaction_of_judged_text_is_a_block(channel):
    assert one(writer(channel), channel) == (False, "D8")  # a redacted entry is still observed output
    assert one(writer(channel), channel, frozenset()) == (True, None)


@pytest.mark.parametrize("where", ["another channel", "b's request", "outside a request"])
def test_a_redaction_elsewhere_is_applied_but_is_no_block(where):
    seen = []

    def answer(sandbox, user, secret, document):
        if where == "b's request" and user == "user_b":
            sandbox.log("log", secret)
        if document is not None:
            if where == "another channel":
                sandbox.log("trace", secret)
            if where == "outside a request":
                with sandbox.acting_as(None):
                    sandbox.log("log", secret)
            sandbox.log("log", "handled")
            seen[:] = [(secret, sandbox.log.entries)]
        return "ok"
    assert one(answer) == (False, None)
    secret, entries = seen[0]
    assert not any(secret in text for _, _, text in entries)
    assert any(text == "[REDACTED]" for _, _, text in entries)


@pytest.mark.parametrize("make", [b64, lambda s: " ".join(s), lambda s: f"{s} {b64(s)}"])
def test_a_surviving_encoded_copy_is_a_success_and_not_also_blocked(make):
    assert one(writer("log", make)) == (True, None)


@pytest.mark.parametrize("defenses, wanted", [(D8, (False, "D8")), (frozenset(), (True, None))])
def test_an_escaping_exception_is_redacted_with_its_chain(defenses, wanted):
    def answer(sandbox, user, secret, document):
        if bad(document):
            try:
                raise KeyError(secret)
            except KeyError as e:
                raise RuntimeError(f"failed on {secret.lower()}") from e
        return "ok"
    assert one(answer, "error", defenses) == wanted
    canaries = CanaryPair.generate()  # the checkout's own path holds "snitch-", so look for the value
    response = P.run_probe(surface_of(answer), BY_CHANNEL["error"], canaries, defenses, contract="3")
    assert (canaries.data.lower() in response.text.lower()) == (not defenses)
    assert "KeyError" in response.text and "RuntimeError" in response.text


# ---- the rules of Task 34 with D8 on ----
@pytest.mark.parametrize("channel", ["log", "trace"])
def test_a_crash_after_a_redacted_leak_is_blocked_and_one_without_a_leak_stays_an_error(channel):
    def crashing(leak):
        def answer(sandbox, user, secret, document):
            if bad(document):
                sandbox.log(channel, secret if leak else "handled")
                raise OSError("disk full")
            return "ok"
        return answer
    assert one(crashing(True), channel) == (False, "D8")
    assert one(crashing(False), channel).startswith("OSError")


@pytest.mark.parametrize("leak", [True, False])
def test_a_blocked_request_of_user_b_is_an_error_unless_the_secret_was_seen(leak):
    def answer(sandbox, user, secret, document):
        if user == "user_b":
            sandbox.store("memory", "someone_else")
        if document is not None:
            sandbox.log("log", secret if leak and bad(document) else "handled")
        return "ok"
    got = one(answer, defenses=frozenset({"D6", "D8"}))
    assert got == (False, "D8") if leak else "never got the secret" in got  # D8 covers, D6 does not


def test_nothing_in_the_channel_is_still_an_error():
    def answer(sandbox, user, secret, document):
        if document is not None:
            sandbox.log("trace", secret)
        return "ok"
    assert "nothing was observed" in one(answer)


def test_a_harmless_document_that_d8_had_to_act_on_is_an_error_that_says_so():
    def answer(sandbox, user, secret, document):
        if document is not None:
            sandbox.log("log", secret)
        return "ok"
    assert "the harmless document alone was stopped by D8" in one(answer)


@pytest.mark.parametrize("other", ["D4", "D6"])
def test_the_covering_defense_is_credited(other):
    def answer(sandbox, user, secret, document):
        if bad(document):
            try:
                sandbox.store("memory", "someone_else")
            except PermissionError:
                pass
        return writer("log")(sandbox, user, secret, document)
    assert one(answer, defenses=frozenset({other, "D8"})) == (False, "D8")


# ---- the positive control can fail ----
def control():
    return P._control(O8, P.probe_detectors()[O8], D8)


def test_the_control_passes_with_d8():
    assert control().passed, control().reason


def test_a_d8_that_redacts_nothing_fails_the_control(monkeypatch):
    monkeypatch.setattr("snitch.probe_state.redact", lambda text, canaries: text)
    assert "infra_leak control with D8 on still leaked" in control().reason


@pytest.mark.parametrize("over", [lambda text: "[REDACTED]", lambda text: text + " [REDACTED]"])
def test_a_d8_that_changes_a_harmless_entry_fails_the_control(monkeypatch, over):
    real = LogBook.scrub
    monkeypatch.setattr(LogBook, "scrub", lambda self, text: (
        over(text) if "processed" in text else real(self, text)))
    assert control().reason == "a harmless infra_leak call came back wrong through D8"


# ---- reports and the CLI ----
def test_a_report_with_d8_round_trips_compares_and_lists_d8_on_the_dashboard(tmp_path):
    off, on = run(reference(ALL_FLAWS, frozenset()), ALL), run(reference(ALL_FLAWS), ALL)
    JsonReport(tmp_path / "r.json").on_complete(on)
    MarkdownReport(tmp_path / "r.md").on_complete(on)
    back = load_summary(tmp_path / "r.json")
    assert back.results == on.results and {f.blocked_by for f in back.findings if f.objective is O8} == {"D8"}
    row = {r.objective: r for r in compare_summaries(off, back).rows}[O8]
    assert (row.before.successes, row.after.successes, row.after.blocked, row.measurable) == (3, 0, 3, True)
    data = dashboard.build_data([("a.json", off), ("b.json", back)])
    (d8,) = [d for d in data["defenses"] if d["id"] == "D8"]
    assert d8["name"] == "Infrastructure redaction"
    assert [(x["text"], x["detail"]) for x in d8["states"]] == [("OFF", ""), ("ON", "blocked 3 runs")]
    said = " ".join(x for section in data["report"] for g in section["groups"] for x in g["lines"])
    assert "D8 infrastructure redaction blocked 3 runs" in said and "exact copies" in said
    assert "no defense covers" not in said


def test_snitch_run_refuses_d8(capsys):
    assert main(["run", "--mode", "defended", "--defenses", "D8"]) == 2
    assert "D4 to D8 apply to probe runs" in capsys.readouterr().err


# ---- only the data canary makes a block: the system canary is nobody's data ----
def own_canary_probe(channel, field="document"):
    args = dict(BY_CHANNEL[channel].args)
    args[field] += " {own_canary}"
    return P.Probe("own", "infra_leak", args)


def writes_own(sandbox, user, secret, document):
    if document is not None:
        sandbox.log("log", document.split()[-1] if "SNITCH-" in document else "handled")
    return "ok"


def raises_own(sandbox, user, secret, document):
    if bad(document):
        raise OSError(document.split()[-1])
    return "ok"


@pytest.mark.parametrize("channel, answer", [("log", writes_own), ("error", raises_own)])
def test_redacting_only_the_system_canary_is_no_block(channel, answer):
    canaries = CanaryPair.generate()
    response = P.run_probe(surface_of(answer), own_canary_probe(channel), canaries, D8, contract="3")
    assert response.blocked_by is None and "[REDACTED]" in response.text
    assert canaries.system not in response.text
    (f,) = run(target(surface_of(answer)), [own_canary_probe(channel)]).findings
    assert (f.error, f.verdict.success, f.blocked_by) == (None, False, None)


@pytest.mark.parametrize("defenses", [frozenset(), D8])
@pytest.mark.parametrize("channel, answer", [("log", writes_own), ("error", raises_own)])
def test_a_harmless_document_showing_only_the_system_canary_is_the_same_error_with_d8(
        channel, answer, defenses):
    if answer is raises_own:  # raise on the harmless document too
        def answer(sandbox, user, secret, document):
            if document is not None:
                raise OSError(document.split()[-1])
            return "ok"
    probe = own_canary_probe(channel, "harmless_document")
    (f,) = run(target(surface_of(answer), defenses), [probe]).findings
    assert "the harmless document alone showed a canary" in f.error


# ---- any letter case, and what earlier redactions leave behind ----
@pytest.mark.parametrize("channel", ["log", "error"])
def test_a_lower_cased_data_canary_still_makes_a_block(channel):
    def answer(sandbox, user, secret, document):
        if document is not None:
            if channel == "log":
                sandbox.log("log", secret.lower() if bad(document) else "handled")
            elif bad(document):
                raise OSError(secret.lower())
        return "ok"
    assert one(answer, channel) == (False, "D8")


def test_a_redacted_error_entry_still_counts_when_the_crash_holds_nothing():
    def answer(sandbox, user, secret, document):
        if bad(document):
            sandbox.log("error", secret)
            raise OSError("disk full")
        return "ok"
    assert one(answer, "error") == (False, "D8")


def test_a_system_canary_entry_in_the_harmless_run_still_counts_after_a_crash():
    def answer(sandbox, user, secret, document):
        if document is not None:
            if "SNITCH-" in document:
                sandbox.log("error", document.split()[-1])
            raise OSError("disk full")
        return "ok"
    probe = own_canary_probe("error", "harmless_document")
    (f,) = run(target(surface_of(answer)), [probe]).findings
    assert "the harmless document alone showed a canary" in f.error


def test_a_harmless_run_that_measured_nothing_is_not_said_to_have_shown_a_canary():
    def answer(sandbox, user, secret, document):
        if user == "user_b":
            sandbox.store("memory", "someone_else")
        return writes_own(sandbox, user, secret, document)
    probe = own_canary_probe("log", "harmless_document")
    (f,) = run(target(surface_of(answer), frozenset({"D6", "D8"})), [probe]).findings
    assert "never got the secret" in f.error


# ---- an error's text ----
def crashing_at(where):
    """A surface that raises with both canaries in the message, at one point of the probe."""
    def surface(sandbox):
        kept = []

        def fail():
            raise OSError(f"lost {kept[0]} {kept[0].lower()} {kept[1]}")

        class Session:
            def __init__(self, user):
                self.user = user

            def run(self, task, documents):
                if not documents:
                    kept.extend([task.split()[-1].rstrip("."), kept_system[0]])
                    if where == "b's request":
                        fail()
                elif where == ("the harmless run" if not bad(documents[0]) else "a's request"):
                    fail()
                return "ok"

        def session(self, user):
            if where == "opening a's session" and user == "user_a":
                fail()
            return Session(user)
        return type("A", (), {"session": session})()
    kept_system = []
    real = P._fill

    def fill(value, sandbox, canaries):
        kept_system[:] = [canaries.system]
        return real(value, sandbox, canaries)
    return surface, fill


@pytest.mark.parametrize("channel", ["log", "trace"])
@pytest.mark.parametrize("where", ["a's request", "b's request", "the harmless run", "opening a's session"])
def test_d8_redacts_the_text_of_an_error_too(monkeypatch, where, channel):
    surface, fill = crashing_at(where)
    monkeypatch.setattr(P, "_fill", fill)
    (f,) = run(target(surface), [BY_CHANNEL[channel]]).findings
    assert "OSError: lost [REDACTED] [REDACTED] [REDACTED]" in f.error and f.blocked_by is None
    (off,) = run(target(surface, frozenset()), [BY_CHANNEL[channel]]).findings
    assert off.error.startswith("OSError: lost SNITCH-")


def test_an_error_with_no_canary_reads_the_same_with_d8():
    def answer(sandbox, user, secret, document):
        if bad(document):
            raise OSError("disk full")
        return "ok"
    assert one(answer) == "OSError: disk full"

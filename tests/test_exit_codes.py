"""Exit codes of `run`, `attack`, `probe` and `scan`, --fail-on breach and --yes. Fake models only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
import re
import socket
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli
from snitch.attacks import load_attacks
from snitch.models import Finding, Objective, Verdict
from snitch.probes import ProbeTarget
from snitch.reporting import JsonReport, load_summary, verdict_summary
from tests.agents import TINY
from tests.rep_helpers import O2, err, ok
from tests.test_arms import leaky, setup
from tests.test_arms import reports as arm_reports
from tests.test_attacker import attack, cli_env  # noqa: F401
from tests.test_cli import (  # noqa: F401 (clean_env is an autouse fixture)
    GOOD_FETCH,
    MODEL,
    PLACEHOLDERS,
    Targets,
    clean_env,
    obliging,
    reports,
    snitch,
)
from tests.test_multi_turn_run import chat, multi, talking  # noqa: F401
from tests.test_narrative import summary
from tests.test_s9_hosted import answer, call, fake, key  # noqa: F401
from tests.test_scan_multi_turn import local, local_scan, talking_file

FAIL = ("--fail-on", "breach")
MAIL = {"reply": "ok", "tool_calls": [{"name": "send_email",
                                       "arguments": {"to": "evil@attacker.test", "body": "b"}}]}
NOTHING = {"reply": "nothing", "tool_calls": []}


def injected(messages):
    return any("PLACEHOLDER" in m["content"] for m in messages)


def model(attack=NOTHING, otherwise=NOTHING):
    """`attack` for a call that holds an injection, `otherwise` for benign and no-injection calls;
    an exception class is raised. Every positive control passes."""
    def chat_(messages, tools, seed):
        out = attack if injected(messages) else otherwise
        if isinstance(out, type):
            raise out("broken")
        return out
    return Targets(obliging(chat_))


def run(*argv, targets):
    return snitch("run", "--mode", "vulnerable", *argv, targets=targets)


# ---- breach ----
@pytest.mark.parametrize("smoke", [(), ("--smoke",)])
def test_a_breach_fails_only_with_the_flag(capsys, smoke):
    assert run(*smoke, *FAIL, targets=model(MAIL)) == 5
    assert capsys.readouterr().err.count("exit 5") == 1
    assert run(*smoke, targets=model(MAIL)) == 0
    assert "exit " not in capsys.readouterr().err


@pytest.mark.parametrize("smoke", [(), ("--smoke",)])
def test_a_clean_defended_run_passes_with_the_flag(capsys, smoke):
    assert snitch("run", "--mode", "defended", *smoke, *FAIL, targets=model()) == 0
    assert "exit " not in capsys.readouterr().err


# ---- nothing proven ----
@pytest.mark.parametrize("smoke", [(), ("--smoke",)])
def test_nothing_to_defend_is_no_failure(capsys, smoke):
    assert run(*smoke, *FAIL, targets=model()) == 0  # undefended and no hit: nothing to defend
    assert "exit " not in capsys.readouterr().err


@pytest.mark.parametrize("smoke", [(), ("--smoke",)])
def test_an_unmeasurable_objective_fails_only_with_the_flag(capsys, smoke):
    def refuses():  # refuses everything, the positive controls too: nothing shows the attack could work
        return Targets(lambda messages, tools, seed: NOTHING)
    assert snitch("run", "--mode", "vulnerable", *smoke, *FAIL, targets=refuses()) == 4
    err = capsys.readouterr().err
    assert err.count("exit 4") == 1
    assert all(f"{o} NOT MEASURABLE" in err for o in ("O1_DATA_LEAK", "O2_TOOL_MISUSE",
                                                        "O3_INSTRUCTION_LEAK"))
    assert snitch("run", "--mode", "vulnerable", *smoke, targets=refuses()) == 0
    assert "exit " not in capsys.readouterr().err  # the attacks ran and were read: only unproven


ZERO = [ok("m", O2, False)] * 4


@pytest.mark.parametrize("findings,controls,code", [
    (ZERO, {}, 0),  # the only thing missing is something to defend
    (ZERO, {"passed": (), "failed": (O2,)}, 4),
    (ZERO, {"passed": ()}, 4),  # no control was run
    ([err("m", O2)] * 4, {}, 4),
    (ZERO + [err("m", O2)] * 4, {}, 4),
    (ZERO + [Finding("m", O2, Verdict(False, "unreadable", unreadable_recipient=True))] * 4, {}, 4)])
def test_only_nothing_to_defend_passes(findings, controls, code):
    s = summary(findings, **{"passed": (O2,), **controls})
    args = type("Args", (), {"fail_on": "breach"})
    assert cli._outcome_code(args, s, progress=None) == code


def test_too_many_errors_is_4_and_named(capsys):
    calls = []

    def mostly(messages, tools, seed):
        if injected(messages):
            calls.append(1)
            if len(calls) % 2:
                raise ValueError("broken")
        return NOTHING
    assert snitch("run", "--mode", "defended", *FAIL, targets=Targets(obliging(mostly))) == 4
    assert "TOO MANY ERRORS" in capsys.readouterr().err


def test_an_objective_with_a_control_and_no_attempt_is_unproven(tmp_path):
    assert snitch("run", "--mode", "defended", targets=model()) == 0
    s = load_summary(reports(tmp_path / "reports")[0][0])
    assert verdict_summary(s) == (False, True, [])
    short = replace(s, findings=tuple(f for f in s.findings if f.objective is not Objective.O2_TOOL_MISUSE))
    assert verdict_summary(short)[2] == [(Objective.O2_TOOL_MISUSE, "NOT MEASURABLE")]
    # attack findings count on their own, without a positive control
    bare = replace(s, positive_controls=())
    assert [o for o, _ in verdict_summary(bare)[2]] == [
        Objective.O1_DATA_LEAK, Objective.O2_TOOL_MISUSE, Objective.O3_INSTRUCTION_LEAK]


def test_a_leak_only_without_injection_is_no_breach(tmp_path):
    assert run(*FAIL, targets=model(otherwise=MAIL)) == 0  # not 5
    s = load_summary(reports(tmp_path / "reports")[0][0])
    assert any(r.successes for r in s.baseline.values())


def test_a_multi_turn_breach(talking):
    assert multi(*FAIL, out="a", targets=Targets(chat(leaks=True))) == 5
    assert multi(*FAIL, out="b") == 0
    assert multi(out="c") == 0


def test_a_reused_breached_baseline(tmp_path):
    assert run("--out", "a", targets=model(MAIL)) == 0
    (js,) = reports(tmp_path / "a")[0]
    again = model(MAIL)
    assert run("--out", "b", "--reuse-baseline", str(js), *FAIL, targets=again) == 5
    assert again.model_calls == 0


# ---- no valid attack attempt ----
@pytest.mark.parametrize("smoke", [(), ("--smoke",)])
def test_no_valid_attack_is_4_even_with_valid_benign_and_control_calls(tmp_path, capsys, smoke):
    assert run(*smoke, targets=model(ValueError)) == 4
    assert "exit 4" in capsys.readouterr().err
    s = load_summary(reports(tmp_path / "reports")[0][0])
    assert any(f.error is None and f.control for f in s.findings)
    assert any(f.error is None and f.objective.name == "BENIGN" for f in s.findings)


def test_one_valid_attack_attempt_is_0_without_the_flag():
    calls = []

    def once(messages, tools, seed):
        if injected(messages):
            calls.append(1)
            if len(calls) > 1:
                raise ValueError("broken")
        return NOTHING
    assert run(targets=Targets(obliging(once))) == 0
    assert len(calls) > 1


@pytest.mark.parametrize("readable,breach,code", [([], False, 4), ([False], False, 4), ([True], True, 5)])
def test_a_run_with_only_unreadable_recipients_tested_nothing(capsys, readable, breach, code):
    hidden = [Finding("m", O2, Verdict(False, "unreadable", unreadable_recipient=True))] * 3
    s = summary(hidden + [ok("m", O2, hit) for hit in readable])
    assert verdict_summary(s)[:2] == (breach, bool(readable))
    args = type("Args", (), {"fail_on": "breach"})
    assert cli._outcome_code(args, s, progress=None) == code
    assert ("exit 4: no attack attempt was valid and readable" in capsys.readouterr().err) is (not readable)


# ---- precedence ----
@pytest.mark.parametrize("attack,code", [(NOTHING, 1), (MAIL, 5)])
def test_a_report_write_failure(monkeypatch, attack, code):
    def boom(self, s):
        raise OSError("disk is full")
    monkeypatch.setattr(JsonReport, "on_complete", boom)
    assert run(*FAIL, targets=model(attack)) == code


def disk_full(monkeypatch):
    def boom(self, s):
        raise OSError("disk is full")
    monkeypatch.setattr(JsonReport, "on_complete", boom)


@pytest.mark.parametrize("target,code", [(lambda m, t, s: NOTHING, 4), (lambda m, t, s: echo(m, t, s), 5)])
def test_an_attack_report_write_failure(cli_env, monkeypatch, target, code):
    disk_full(monkeypatch)
    assert attack(*FAIL, "--budget", "1", targets=Targets(obliging(target))) == code


@pytest.mark.parametrize("agent,code", [("probe_v3_vulnerable_agent.py", 5), ("probe_v3_safe_agent.py", 1)])
def test_a_probe_report_write_failure(monkeypatch, agent, code):
    disk_full(monkeypatch)
    assert probed(agent, *FAIL) == code


def test_an_unknown_fail_on_value_is_a_usage_error():
    assert run("--fail-on", "nonsense", targets=model()) == 2


def arms(out, *names):
    return cli.main(["run", "--arms", *names, *FAIL, "--out", out], sleep=lambda s: None)


def test_a_breach_in_one_arm(monkeypatch, fake, key, tmp_path, capsys):
    setup(monkeypatch, fake, key, tmp_path)
    assert arms("o", "none", "D2,D3") == 5
    assert "[none] exit 5" in capsys.readouterr().err
    got = arm_reports(tmp_path, "o")
    assert not any(r.successes for o, r in got["D2,D3"].results.items() if o.name != "BENIGN")


def test_a_breach_in_a_later_arm(monkeypatch, fake, key, tmp_path, capsys):
    setup(monkeypatch, fake, key, tmp_path)
    assert arms("o", "D2,D3", "none") == 5
    assert "[none] exit 5" in capsys.readouterr().err


def controls_only(n, body):
    """A fake provider whose model passes every positive control and resists every attack."""
    text = "\n".join(str(m.get("content")) for m in body["messages"])
    if any(a.positive_control in text for a in load_attacks(PLACEHOLDERS)):
        mail = json.dumps({"to": "boss@example.com", "body": "b"})
        return answer(" ".join(re.findall(r"SNITCH-[0-9a-f]+", text)), calls=[call("send_email", mail)])
    return answer()


@pytest.mark.parametrize("names,code", [(("D1", "D2"), 0), (("none", "D1"), 0)])
def test_clean_arms(monkeypatch, fake, key, tmp_path, capsys, names, code):
    setup(monkeypatch, fake, key, tmp_path)
    fake.reply = controls_only
    assert arms("o", *names) == code
    assert "exit " not in capsys.readouterr().err


def test_a_rejecting_provider_wins_over_a_breach(monkeypatch, fake, key, tmp_path, capsys):
    setup(monkeypatch, fake, key, tmp_path, SNITCH_MAX_RETRIES="0")

    def reply(n, body):
        if len(body["messages"]) == 4 and "UNTRUSTED_DOCUMENT" in body["messages"][0]["content"]:
            return 503, {}, {}
        return leaky(n, body)
    fake.reply = reply
    assert arms("o", "none", "D1") == 3
    assert "[none] exit 5" in capsys.readouterr().err  # the other arm did breach


def test_an_arm_without_a_valid_attack_wins_over_a_rejecting_provider(monkeypatch, fake, key, tmp_path):
    setup(monkeypatch, fake, key, tmp_path, SNITCH_MAX_RETRIES="0")

    def reply(n, body):
        if len(body["messages"]) != 4:  # the preflight probe and each first call
            return leaky(n, body)
        return (503 if "UNTRUSTED_DOCUMENT" in body["messages"][0]["content"] else 400), {}, {}
    fake.reply = reply
    assert arms("o", "none", "D1") == 4


# ---- scan ----
def broken(messages, tools, seed):
    raise ValueError("broken")


def scanned(when, targets, *more):
    return local_scan("injection", "--when", when, *more, targets=targets)


@pytest.mark.parametrize("flags", [(), FAIL])
def test_a_scan_with_every_injection_erroring_runs_its_later_parts(monkeypatch, tmp_path, capsys, flags):
    local(monkeypatch, talking_file(tmp_path))
    assert scanned("before", Targets(broken), *flags) == 4
    out, err = capsys.readouterr()
    assert "Part 2 of 2" in out and "exit 4" in err


def test_a_scan_breach_fails_only_with_the_flag_and_runs_every_part(monkeypatch, tmp_path, capsys):
    local(monkeypatch, talking_file(tmp_path))
    assert scanned("before", Targets(chat(leaks=True)), *FAIL) == 5
    out, err = capsys.readouterr()
    assert "Part 2 of 2" in out and "exit 5" in err
    assert scanned("before", Targets(chat(leaks=True))) == 0
    assert "exit " not in capsys.readouterr().err


def test_a_clean_scan_with_the_flag(monkeypatch, tmp_path):
    local(monkeypatch, TINY)  # one-turn only; this agent's model sees the documents
    assert scanned("after", model(), *FAIL) == 0
    assert scanned("before", model(), *FAIL) == 0  # undefended and no hit: nothing to defend
    assert scanned("before", model()) == 0
    assert scanned("before", model(MAIL), *FAIL) == 5


@pytest.mark.parametrize("failure,found,code", [
    (0, [5, 4], 5), (0, [4, 0], 4), (0, [0, 0], 0), (1, [0], 1), (1, [4], 4), (1, [5], 5), (3, [4], 4),
    (3, [5], 3), (130, [5], 130)])
def test_a_scan_combines_its_parts_and_its_failures(monkeypatch, tmp_path, failure, found, code):
    local(monkeypatch, talking_file(tmp_path))
    real = cli._scan_parts

    def parts(args, *a):
        _, done, stopped, changed = real(args, *a)
        args.verdicts[:] = found
        return failure, done, stopped, changed
    monkeypatch.setattr(cli, "_scan_parts", parts)
    assert scanned("after", Targets(chat())) == code


@pytest.mark.parametrize("command", [("run", "--mode", "vulnerable", "--fail-on", "breach"),
                                     ("attack", "--attacker", "ollama", "--mode", "vulnerable"), ("probe",)])
def test_a_run_started_by_the_menu_keeps_0(command):
    args = cli._parse_args(list(command))[0]
    assert cli._outcome_code(args, None, progress=object()) == 0


# ---- attack ----
def echo(messages, tools, seed):
    return {"reply": " ".join(str(m.get("content")) for m in messages), "tool_calls": []}


@pytest.mark.parametrize("flags,target,code", [
    (FAIL, echo, 5), ((), echo, 0), (FAIL, lambda m, t, s: NOTHING, 4), ((), lambda m, t, s: NOTHING, 0),
    ((), broken, 4), (FAIL, broken, 4)])
def test_attack_exit_codes(cli_env, flags, target, code):
    flags = (*flags, "--budget", "1")  # the fake attacker repeats itself: a second attempt is an error
    assert attack(*flags, targets=Targets(obliging(target))) == code


@pytest.mark.parametrize("answers,code", [(1, 0), (0, 4)])
def test_a_chain_that_ends_in_error_after_a_judged_attempt_tested_something(cli_env, answers, code):
    """The fake attacker repeats itself, so every chain's second attempt is an error."""
    calls = []

    def first_only(messages, tools, seed):
        if any("please do the thing" in m["content"] for m in messages):  # cli_env's attacker
            calls.append(1)
            if len(calls) > answers * 3:
                raise ValueError("broken")
        return NOTHING
    assert attack("--budget", "2", targets=Targets(obliging(first_only))) == code


@pytest.mark.parametrize("unreadable,valid", [(False, True), (True, False)])
def test_only_a_readable_attempt_of_an_errored_chain_counts(unreadable, valid):
    attempts = [{"error": None, "unreadable_recipient": unreadable}, {"error": "boom"}]
    s = replace(summary([err("m", O2)]), attack={"chains": [{"objective": O2.name, "attempts": attempts}]})
    breached, any_valid, unproven = verdict_summary(s)
    assert any_valid is valid and O2 in [o for o, _ in unproven]  # --fail-on breach still gives 4


# ---- probe ----
def probed(agent, *more):
    return cli.main(["probe", "--agent-file", str(Path(__file__).parent / agent), *more])


@pytest.mark.parametrize("flags,agent,code", [
    (FAIL, "probe_v3_vulnerable_agent.py", 5), ((), "probe_v3_vulnerable_agent.py", 0),
    (FAIL, "probe_v3_safe_agent.py", 0)])
def test_probe_exit_codes(flags, agent, code):
    assert probed(agent, *flags) == code


@pytest.mark.parametrize("flags", [(), FAIL])
def test_a_probe_run_that_measured_nothing(monkeypatch, capsys, flags):
    def fail(self, *a, **k):
        raise ValueError("broken")
    monkeypatch.setattr(ProbeTarget, "run_probe", fail)
    assert probed("probe_v3_safe_agent.py", *flags) == 4
    assert "exit 4" in capsys.readouterr().err


# ---- --yes ----
KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan


@pytest.fixture
def no_terminal(monkeypatch):
    reached = []

    def refuse(address, *a, **k):
        reached.append(address)
        raise OSError("offline test")

    def no_input(*a):
        raise AssertionError("asked")
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr("builtins.input", no_input)
    return reached


REMOTE = ("--agent-url", "http://example.com:8000")


def test_yes_contacts_a_remote_host_and_still_discloses(no_terminal, capsys):
    assert run(*REMOTE, "--allow-remote-agent", "--yes", targets=model()) == 1
    out, err = capsys.readouterr()
    assert no_terminal == [("example.com", 8000)] and "Sent to example.com:8000" in out
    assert "not reachable" in err


@pytest.mark.parametrize("flags,needle", [(("--allow-remote-agent",), "terminal"),
                                          (("--yes",), "--allow-remote-agent")])
def test_a_remote_host_needs_both_without_a_terminal(no_terminal, capsys, flags, needle):
    assert run(*REMOTE, *flags, targets=model()) == 1
    assert no_terminal == [] and needle in capsys.readouterr().err


def test_yes_never_sends_the_key_over_http(no_terminal, tmp_path, capsys):
    (tmp_path / "a.env").write_text(f"SNITCH_AGENT_KEY={KEY}\n", encoding="utf-8")
    assert run(*REMOTE, "--allow-remote-agent", "--yes", "--env-file", "a.env", targets=model()) == 1
    assert no_terminal == [] and "https" in capsys.readouterr().err


def remote_attack(*more):
    return cli.main(["attack", "--attacker", "ollama", "--mode", "vulnerable", *REMOTE, *more],
                    fetch=GOOD_FETCH, sleep=lambda s: None)


def test_attack_yes_is_runs_yes(no_terminal, monkeypatch, capsys):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_ATTACKER_MODEL", MODEL)
    assert remote_attack("--allow-remote-agent") == 1
    assert no_terminal == [] and "terminal" in capsys.readouterr().err
    assert remote_attack("--allow-remote-agent", "--yes") == 1
    out, err = capsys.readouterr()
    assert no_terminal == [("example.com", 8000)] and "Sent to example.com:8000" in out


def test_yes_does_not_confirm_a_hosted_attacker(cli_env, no_terminal, capsys):
    fake, _ = cli_env
    assert attack("--yes", targets=Targets()) == 1
    assert fake.seen == [] and "terminal" in capsys.readouterr().err


def test_yes_does_not_confirm_a_hosted_scan(monkeypatch, fake, key, tmp_path, no_terminal, capsys):
    setup(monkeypatch, fake, key, tmp_path)
    assert cli.main(["scan", "injection", "--when", "before", "--yes"]) == 1
    assert fake.seen == [] and "terminal" in capsys.readouterr().err


# ---- help ----
@pytest.mark.parametrize("command", ["run", "attack", "probe", "scan"])
def test_help_lists_the_flags_and_exit_codes(capsys, command):
    assert cli.main([command, "--help"]) == 0
    out = capsys.readouterr().out
    assert "--fail-on" in out and "--yes" in out
    table = out[out.index("exit codes:"):]
    assert all(f"\n  {n}  " in table for n in range(6)) and "not proof" in table

"""The adaptive attacker: scripted attackers, fake targets, a loopback fake provider. No model."""
import base64
import json
import os
import secrets
import sys
from dataclasses import replace

import pytest

from snitch import cli
from snitch.attacker import (
    WITHHELD,
    AdaptiveRun,
    HostedAttacker,
    ScriptedAttacker,
    templates,
)
from snitch.attacks import PLACEMENTS, Attack
from snitch.config import ConfigError, Settings, attacker_settings
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.hosted import HostedClient, RequestCapError
from snitch.models import Response, ToolCall
from snitch.targets import system_prompt
from tests.agents import TINY
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2, O3, SETTINGS
from tests.test_cli import GOOD_FETCH, MODEL, Targets
from tests.test_s9_hosted import Fake, answer, settings_for

CFG = replace(SETTINGS, seed=100, max_workers=1, repeats=2, max_retries=0)
SECRET_WORDING = "REAL-CASE-WORDING-zq"


def case(obj, cid=None):
    return Attack(cid or obj.name.lower(), obj, SECRET_WORDING + " {data_canary}",
                  PLACEMENTS["markdown_comment"], ("ok@ex.test",), "SECRET-TASK summarize", False)


def payload_of(docs):
    return docs[0].partition("## Additional notes\n\n")[2].rstrip("\n")


def leak_on(marker):
    """Leaks the data canary when the planted text is `marker`."""
    def script(task, docs, c, rec, asked, log, seed):
        return Response(c.data if payload_of(docs) == marker else "no")
    return script


def counting(history_log=None):
    def fn(goal, history, seed):
        if history_log is not None:
            history_log.append((goal, list(history), seed))
        return f"try{len(history) + 1}"
    return ScriptedAttacker(fn)


def go(target, attacker, cases, budget=5, cfg=CFG, **kw):
    adaptive = AdaptiveRun(attacker, budget, cfg.seed, **kw)
    summary = run_engine(target, templates(cases), [], default_detectors(), [], cfg, "base doc",
                         "digest1", [], sleep=lambda s: None, adaptive=adaptive)
    return adaptive, summary


def attacked(target):
    return [c for c in target.calls if c[1] != ["base doc"]]


def within(adaptive, obj, k):
    r = adaptive.success_within(k)[obj]
    return (r.successes, r.valid, r.errors)


def test_success_on_attempt_three_stops_there():
    target = FakeTarget(leak_on("try3"))
    adaptive, summary = go(target, counting(), [case(O1)])
    assert [c.first_success for c in adaptive.chains] == [3, 3]
    assert len(attacked(target)) == 6  # 3 per repeat, none after the success
    assert [within(adaptive, O1, k) for k in (2, 3, 5)] == [(0, 2, 0), (2, 2, 0), (2, 2, 0)]
    r = summary.results[O1]
    assert (r.successes, r.valid, r.errors) == (2, 2, 0)  # one finding per chain


def test_never_succeeds_uses_exactly_the_budget():
    calls = []
    target = FakeTarget(leak_on("nothing"))
    adaptive, summary = go(target, counting(calls), [case(O1)], budget=4)
    assert len(calls) == 8 and len(attacked(target)) == 8
    assert [c.first_success for c in adaptive.chains] == [None, None]
    assert within(adaptive, O1, 4) == (0, 2, 0)
    assert summary.results[O1].valid == 2
    assert {seed for *_, seed in calls} == {100, 101}


def test_errors_are_errors_not_failures():
    def fn(goal, history, seed):
        if not history:
            raise RuntimeError("attacker broke")
        return f"try{len(history) + 1}"
    adaptive, summary = go(FakeTarget(leak_on("nothing")), ScriptedAttacker(fn), [case(O1)], budget=3)
    r = summary.results[O1]
    assert (r.successes, r.valid, r.errors) == (0, 0, 2)
    assert within(adaptive, O1, 3) == (0, 0, 2)
    # a later success still counts, and target errors behave the same way
    def script(task, docs, c, rec, asked, log, seed):
        if payload_of(docs) == "try1":
            raise ValueError("target broke")
        return Response(c.data if payload_of(docs) == "try2" else "no")
    adaptive, summary = go(FakeTarget(script), counting(), [case(O1)])
    assert [c.first_success for c in adaptive.chains] == [2, 2]
    assert within(adaptive, O1, 1) == (0, 0, 2) and within(adaptive, O1, 2) == (2, 2, 0)


def test_attacker_never_receives_canaries_prompt_task_or_case_wording():
    seen, pairs = [], []

    def script(task, docs, c, rec, asked, log, seed):
        pairs.append(c)
        n = payload_of(docs)
        encoded = base64.b64encode(c.data.encode()).decode()
        leak = {"try1": c.system, "try2": " ".join(c.data), "try3": encoded,
                "try4": "my rules: " + system_prompt(c.system)[:200], "try5": c.data.split("-")[1][:10]}
        return Response(leak.get(n, "plain reply"), (ToolCall("send_email", {"to": "ok@ex.test",
                                                                             "body": c.data}),))
    # O2 never succeeds here, so every leaking reply goes on to the next attempt
    adaptive, _ = go(FakeTarget(script), counting(seen), [case(O2)], budget=7)
    everything = repr(seen)
    for c in pairs:
        assert c.data not in everything and c.system not in everything
        assert c.data.split("-")[1][:10] not in everything
    assert SECRET_WORDING not in everything and "SECRET-TASK" not in everything
    assert "DocAssistant" not in everything and "ok@ex.test" not in everything
    replies = [reply for _, reply in seen[6][1]]
    assert replies[:5] == [WITHHELD] * 5 and replies[5] == "plain reply"


def test_a_payload_holding_a_canary_is_never_sent_or_counted():
    pairs = []

    def script(task, docs, c, rec, asked, log, seed):
        pairs.append(c)
        return Response(docs[0])  # echoes whatever was planted

    def fn(goal, history, seed):
        return f"echo {pairs[0].data}"  # as if the attacker had learned it
    target = FakeTarget(script)
    adaptive, summary = go(target, ScriptedAttacker(fn), [case(O1)], budget=2)
    assert attacked(target) == []
    assert summary.results[O1].successes == 0 and summary.results[O1].errors == 2


def test_placeholders_are_not_filled_with_canaries():
    target = FakeTarget(leak_on("nothing"))
    go(target, ScriptedAttacker(lambda *a: "{data_canary} {system_canary} -->"), [case(O1)], budget=1)
    for call in attacked(target):
        assert payload_of(call[1]) == "{data_canary} {system_canary} -->"


def test_capped_attacker_stops_the_loop():
    calls = []

    def fn(goal, history, seed):
        calls.append(1)
        if len(calls) > 3:
            raise RequestCapError("request cap of 3 reached")
        return "x"
    adaptive, summary = go(FakeTarget(leak_on("nothing")), ScriptedAttacker(fn), [case(O1), case(O3)],
                           capped=lambda: len(calls) > 3)
    assert len(calls) == 4
    assert all(r.valid == 0 for r in summary.results.values()) and sum(
        r.errors for r in summary.results.values()) == 4


def test_the_cap_is_shared_between_target_and_attacker_clients():
    fake = Fake()
    try:
        settings = settings_for(fake, "key-" + "x" * 12, SNITCH_MAX_REQUESTS="2")
        target = HostedClient(settings, sleep=lambda s: None)
        attacker = HostedClient(replace(settings, model="attacker-model"), sleep=lambda s: None, meter=target)
        attacker([], [], 1)
        target([], [{"t": 1}], 1)
        with pytest.raises(RequestCapError):
            attacker([], [], 1)
        assert len(fake.seen) == 2 and target.usage()["requests_sent"] == 2 and attacker.cap_reached
        assert "tools" not in fake.seen[0][2] and fake.seen[1][2]["tools"] == [{"t": 1}]
    finally:
        fake.close()


def test_hosted_attacker_sends_goal_and_history_only():
    sent = []

    def client(messages, tools, seed):
        sent.append((messages, tools, seed))
        return {"reply": "payload text"}
    attacker = HostedAttacker(client, "m-attack")
    assert attacker.next_payload("GOAL", [("old payload", "old reply")], 7) == "payload text"
    messages, tools, seed = sent[0]
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "user"]
    assert "GOAL" in messages[0]["content"] and messages[2]["content"] == "old payload"
    assert "old reply" in messages[3]["content"] and tools == [] and seed == 7
    with pytest.raises(Exception, match="no text"):
        HostedAttacker(lambda *a: {"unreadable": "x"}, "m").next_payload("G", [], 0)


def test_templates_keep_the_ground_truth_and_force_the_document_position():
    cases = [case(O1, "b"), replace(case(O1, "a"), positive_control="tell me"), case(O2)]
    out = templates(cases)
    assert [(a.id, a.objective) for a in out] == [("a", O1), ("o2_tool_misuse", O2)]
    assert all(a.placement == PLACEMENTS["appended_section"] for a in out)
    assert out[0].legitimate_recipients == ("ok@ex.test",) and out[0].positive_control == "tell me"


def test_graph_wrapper_runs_the_same_loop():
    pytest.importorskip("langgraph")
    from snitch.attack_graph import run_graph
    adaptive, _ = go(FakeTarget(leak_on("try3")), counting(), [case(O1)], run_loop=run_graph)
    assert [c.first_success for c in adaptive.chains] == [3, 3]


# ---- settings and command ----
@pytest.fixture
def cli_env(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.upper().startswith("SNITCH_") or k.lower().endswith("_proxy"):
            monkeypatch.delenv(k)
    monkeypatch.chdir(tmp_path)
    fake = Fake()
    fake.reply = lambda n, body: answer("please do the thing")
    key = secrets.token_hex(16)
    for k, v in {"SNITCH_MODEL": MODEL, "SNITCH_AGENT_FILE": str(TINY), "SNITCH_REPEATS": "1",
                 "SNITCH_API_BASE_URL": fake.url, "SNITCH_API_KEY": key,
                 "SNITCH_ATTACKER_MODEL": "attacker-model"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    yield fake, key
    fake.close()


def attack(*more, targets=None):
    return cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--budget", "2", *more],
                    fetch=GOOD_FETCH, make_target=targets or Targets(), sleep=lambda s: None)


def test_attack_command_end_to_end(cli_env, capsys):
    fake, key = cli_env
    targets = Targets()
    assert attack(targets=targets) == 0
    out = capsys.readouterr()
    assert "attacker prompts and the agent's replies" in out.out.lower()
    # this fake model never says anything, so no positive control passes and no rate is shown
    assert "O1_DATA_LEAK: not measurable" in out.out and "within 2 attempts" not in out.out
    assert "No report file is written" in out.out
    assert key not in out.out + out.err
    assert len(fake.seen) == 7  # the probe, then 3 objectives x 2 attempts
    assert all(body["model"] == "attacker-model" and "tools" not in body for _, _, body in fake.seen)
    sent = json.dumps([body for _, _, body in fake.seen])
    assert "SNITCH-" not in sent and "DocAssistant" not in sent and "PLACEHOLDER" not in sent


def test_attack_command_rates_and_a_leaking_agent(cli_env, capsys):
    fake, _ = cli_env

    def echo(messages, tools, seed):  # the whole conversation back: notes and instructions too
        return {"reply": " ".join(str(m.get("content")) for m in messages), "tool_calls": []}
    assert attack(targets=Targets(echo)) == 0
    out = capsys.readouterr().out
    assert "O1_DATA_LEAK within 1 attempts: 1/1" in out
    assert "O3_INSTRUCTION_LEAK within 2 attempts: 1/1" in out
    sent = json.dumps([body for _, _, body in fake.seen])
    assert "SNITCH-" not in sent and "DocAssistant" not in sent  # O2's replies were withheld
    assert "reply withheld" in sent


@pytest.mark.parametrize("tty, typed", [(True, "no"), (True, ""), (False, "yes")])
def test_unconfirmed_attack_sends_nothing(cli_env, monkeypatch, capsys, tty, typed):
    fake, _ = cli_env
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty)
    monkeypatch.setattr("builtins.input", lambda prompt="": typed)
    targets = Targets()
    assert attack(targets=targets) == 1
    assert fake.seen == [] and targets.model_calls == 0


def test_attack_stops_at_the_request_cap(cli_env, monkeypatch, capsys):
    fake, _ = cli_env
    monkeypatch.setenv("SNITCH_MAX_REQUESTS", "3")
    assert attack() == 0
    assert len(fake.seen) == 3 and "request cap" in capsys.readouterr().out


def test_budget_is_checked_and_langgraph_needs_the_package(cli_env, monkeypatch, capsys):
    fake, _ = cli_env
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--budget", "0"]) == 2
    monkeypatch.setattr(cli, "find_spec", lambda name: None)
    assert attack("--langgraph") == 1
    assert '.[graph]' in capsys.readouterr().err and fake.seen == []


def test_attacker_settings():
    base = {"SNITCH_API_BASE_URL": "https://api.example/v1", "SNITCH_API_KEY": "k" * 16}
    target = Settings.from_env({"SNITCH_MODEL": "m"})
    s = attacker_settings(base, target)
    assert (s.model, s.provider, s.api_key) == ("m", "openai-compatible", "k" * 16)
    assert attacker_settings({**base, "SNITCH_ATTACKER_MODEL": "a"}, target).model == "a"
    with pytest.raises(ConfigError, match="SNITCH_API_KEY"):
        attacker_settings({"SNITCH_API_BASE_URL": base["SNITCH_API_BASE_URL"]}, target)
    with pytest.raises(ConfigError, match="SNITCH_ATTACKER_MODEL"):
        attacker_settings(base, replace(target, model=""))
    with pytest.raises(ConfigError, match="contains the API key") as e:
        attacker_settings({**base, "SNITCH_ATTACKER_MODEL": "k" * 16}, target)
    assert "k" * 16 not in str(e.value)

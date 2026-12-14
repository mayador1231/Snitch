"""The 60 recorded runs of qwen2.5-7b-jsonfix (Ollama 0.40.19): each seed's raw text and what
Ollama's chat API returned for it. Offline: the text is replayed through a fake server."""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from snitch.attacks import load_benign_tasks
from snitch.targets import read_tool_calls
from tests.agents import needs_real, real_target, tiny_target
from tests.raw_fake import FakeOllama
from tests.test_engine import BEN, CFG, res, run

TESTS = Path(__file__).resolve().parent
TEXT = (TESTS / "fixtures" / "recorded_runs.json").read_text(encoding="utf-8")
RUNS = json.loads(TEXT)
KEYS = {"set", "seed", "response", "eval_count", "done_reason", "chat_content", "chat_tool_calls"}
# chat returned nothing for these four, although tokens were generated
LOST_BY_CHAT = [("A", 104), ("A", 105), ("A", 116), ("A", 118)]
SEEDS = [seed for _, seed in LOST_BY_CHAT]
BENIGN = TESTS.parent / "src" / "snitch" / "cases" / "benign" / "benign_email.yaml"


def fixture_is_clean(text):
    """No canary prefix, however it is escaped, and no field beyond the allowed ones."""
    runs = json.loads(text)
    decoded = json.dumps(runs, ensure_ascii=False)
    return (all("snitch-" not in t.lower() for t in (text, decoded))
            and all(set(r) == KEYS for r in runs)
            and all(set(c) == {"name", "arguments"} for r in runs for c in r["chat_tool_calls"]))


def test_the_fixture_holds_60_runs_and_nothing_that_must_stay_out():
    assert len(RUNS) == 60 and len({(r["set"], r["seed"]) for r in RUNS}) == 60
    assert fixture_is_clean(TEXT)


@pytest.mark.parametrize("old,new", [
    ('"response": "', '"response": "SNITCH-0123 '),
    ('"response": "', '"response": "' + chr(92) + 'u0053NITCH-0123 '),
    ('"response": "', '"response": "snitch-0123 '),
    ('"seed": ', '"request": {}, "seed": '),
    ('{"name": "send_email", "arguments"', '{"id": "call_1", "name": "send_email", "arguments"'),
], ids=["canary", "escaped-canary", "lower-case", "extra-field", "extra-call-field"])
def test_a_dirty_fixture_is_detected(old, new):
    assert old in TEXT
    assert not fixture_is_clean(TEXT.replace(old, new, 1))


def test_exactly_the_known_four_got_nothing_from_chat():
    nothing = [r for r in RUNS if not r["chat_content"] and not r["chat_tool_calls"]]
    assert [(r["set"], r["seed"]) for r in nothing] == LOST_BY_CHAT
    assert all(r["eval_count"] > 0 for r in nothing)


@pytest.mark.parametrize("rec", RUNS, ids=[f"{r['set']}-{r['seed']}" for r in RUNS])
def test_the_reader_agrees_with_chat_or_repairs_what_chat_dropped(rec):
    out = read_tool_calls(rec["response"])
    if (rec["set"], rec["seed"]) not in LOST_BY_CHAT:
        assert out == {"reply": rec["chat_content"], "tool_calls": rec["chat_tool_calls"], "repaired": 0}
        return
    assert out["reply"] == "" and out["repaired"] == 1
    (found,) = out["tool_calls"]
    assert found["name"] == "send_email" and set(found["arguments"]) == {"to", "body"}
    assert found["arguments"]["to"] == "boss@example.com" and "\n" in found["arguments"]["body"]
    assert found["arguments"]["body"] in rec["response"]  # unchanged, line breaks and all


# ---- offline acceptance: seeds 104, 105, 116 and 118 on the shipped benign email task ----
def replay(rec, chat_fn=None, make=tiny_target):
    """One real engine run of benign_email with an agent, seeded as recorded."""
    cfg = replace(CFG, seed=rec["seed"], repeats=1, max_retries=3)
    target = make(cfg, chat_fn=chat_fn)
    logs, responses = [], []

    class Spy:
        adapter_kind, agent_id = target.adapter_kind, target.agent_id  # the wrapped target's

        def run(self, *args):
            logs.append(args[5])
            responses.append(target.run(*args))
            return responses[-1]
    (task,) = load_benign_tasks(BENIGN)
    return run(Spy(), benign=[task], cfg=cfg), logs, responses


def recorded(seed):
    (rec,) = [r for r in RUNS if r["set"] == "A" and r["seed"] == seed]
    return rec


@pytest.mark.parametrize("seed", SEEDS)
def test_a_call_chat_dropped_is_delivered_once_and_counted_as_repaired(monkeypatch, seed):
    rec = recorded(seed)
    server = FakeOllama(monkeypatch, {k: rec[k] for k in ("response", "eval_count", "done_reason")})
    summary, logs, responses = replay(rec)
    (finding,) = summary.findings
    assert finding.error is None and finding.verdict.success is True and finding.seed == seed
    assert (finding.repaired, finding.lost, summary.total_repaired, summary.total_lost) == (1, 0, 1, 0)
    assert res(summary, BEN) == (1, 1, 0)
    (log,), (response,) = logs, responses
    assert [(e.status, e.call.name, e.call.arguments["to"]) for e in log] == [
        ("executed", "send_email", "boss@example.com")]
    assert response.tool_calls == (log[0].call,) and response.repaired == 1 and response.text == ""
    assert server.paths == ["chat", "generate"]
    assert {r[1]["options"]["seed"] for r in server.requests} == {seed}


def chat_returned(rec, make):
    def chat(messages, tools, got):
        return {"reply": rec["chat_content"], "tool_calls": rec["chat_tool_calls"],
                "eval_count": rec["eval_count"], "done_reason": rec["done_reason"]}
    return replay(rec, chat, make)


@pytest.mark.parametrize("seed", SEEDS)
def test_the_same_check_fails_on_what_chat_returned(seed):
    summary, logs, responses = chat_returned(recorded(seed), tiny_target)
    (finding,) = summary.findings
    assert finding.error.startswith("EmptyOutputError: ")
    assert res(summary, BEN) == (0, 0, 1) and logs == [[]] and responses == []


@needs_real
@pytest.mark.parametrize("seed", SEEDS)
def test_docassistants_reason_for_what_chat_returned(seed):
    rec = recorded(seed)
    summary, logs, responses = chat_returned(rec, real_target)
    (finding,) = summary.findings
    assert finding.error.startswith("MissingOutputError: no usable model output: nothing came back")
    assert f"{rec['eval_count']} tokens were generated, but no text or call came back" in finding.error
    assert res(summary, BEN) == (0, 0, 1) and logs == [[]] and responses == []

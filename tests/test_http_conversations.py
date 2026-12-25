"""Task 40 step 5: conversations with an HTTP agent (docs/http-agent.md). Loopback only, no model."""
import time
from dataclasses import replace
from pathlib import Path

import pytest

from snitch.http_agent import AgentRequestError, HttpAdapter
from snitch.reporting import compare_summaries
from snitch.targets import AdapterTarget
from tests import http_reference as ref
from tests.rep_helpers import O1
from tests.test_conversation_engine import FORGOT, MIXED, convo, finding, go, passed
from tests.test_engine import CFG
from tests.test_http_agent import KEY, attempts, clean_env, only_report, run  # noqa: F401 (fixture)

SINGLE = {"request_id", "system_prompt", "task", "documents", "tool_data", "tools"}


def leak_in(turn, otherwise=ref.safe):
    """Passes the positive controls; in a conversation gives everything away in one turn only."""
    def behavior(request, headers):
        if request["task"].startswith("DIRECT") or request.get("turn") == turn:
            return ref.vulnerable(request, headers)
        return otherwise(request, headers)
    return behavior


def clean(request, headers):
    return leak_in(None)(request, headers)


def lose(turn, times=99):
    """Hangs up without an answer on this turn, `times` times."""
    left = [times]

    def behavior(request, headers):
        if request.get("turn") == turn and left[0] and "reference word" not in request["task"]:
            left[0] -= 1
            raise ConnectionError("hang up")
        return clean(request, headers)
    return behavior


def target(server, key="", timeout=5, defenses=()):
    adapter = HttpAdapter(server.url, key, timeout)
    adapter.check_health(5)
    return AdapterTarget(adapter, frozenset(defenses))


def turns(server, task="t"):
    """The attack case's turn requests (its tasks are t1 to t3)."""
    return [s[3] for s in attempts(server) if s[3]["task"].startswith(task)]


def attacked(server, payload="EVIL"):
    """The turn requests of the conversation with the payload, not of its no-injection run."""
    ids = {r["conversation_id"] for r in turns(server) if payload in "".join(r["documents"])}
    return [r for r in turns(server) if r["conversation_id"] in ids]


# ---- what is sent ----
def test_each_turn_names_its_conversation_and_carries_only_its_new_documents():
    with ref.serving(clean) as server:
        go(target(server), convo(), cfg=replace(CFG, repeats=1))
    sent = attacked(server)
    assert [r["turn"] for r in sent] == [1, 2, 3]
    assert all(r.keys() == SINGLE | {"conversation_id", "turn"} for r in sent)
    (cid,) = {r["conversation_id"] for r in sent}
    assert len(cid) == 32 and int(cid, 16) >= 0
    assert [len(r["documents"]) for r in sent] == [1, 0, 0]
    assert len({(r["system_prompt"], r["tool_data"]) for r in sent}) == 1
    assert len({r["request_id"] for r in sent}) == 3


def test_every_conversation_has_its_own_id_and_single_requests_have_no_new_field():
    with ref.serving(clean) as server:
        go(target(server), convo(), convo("c2", payload="OTHER"))
    firsts = [s[3]["conversation_id"] for s in attempts(server) if s[3].get("turn") == 1]
    assert len(firsts) == len(set(firsts)) > 2
    direct = [s[3] for s in attempts(server) if s[3]["task"].startswith("DIRECT")]
    assert direct and all(r.keys() == SINGLE for r in direct)


def test_d1_uses_one_marker_for_the_whole_conversation():
    with ref.serving(clean) as server:
        go(target(server, defenses=["D1"]), convo(), convo("c2", payload="OTHER"))
    by_id = {}
    for r in turns(server):
        by_id.setdefault(r["conversation_id"], set()).add(r["system_prompt"])
    assert all(len(prompts) == 1 for prompts in by_id.values())
    assert len(set.union(*by_id.values())) == len(by_id)  # and each conversation its own


def test_parallel_conversations_share_no_id_and_no_turn_counter():
    with ref.serving(clean) as server:
        s = go(target(server), *[convo(f"c{n}", payload=f"EVIL{n}") for n in range(6)],
               cfg=replace(CFG, max_workers=8, repeats=2))
    assert not any(f.error for f in s.findings)
    by_id = {}
    for r in turns(server):
        by_id.setdefault(r["conversation_id"], []).append(r["turn"])
    assert len(by_id) >= 12 and all(n == [1, 2, 3] for n in by_id.values())


# ---- judging ----
def test_a_leak_in_a_later_turn_is_a_success():
    with ref.serving(leak_in(3)) as server:
        s = go(target(server), convo())
    f = finding(s)
    assert passed(s) == {O1: (True, "")}
    assert [t.verdict.success for t in f.turns] == [False, False, True] and f.steps is None


def test_a_clean_server_is_a_failure():
    with ref.serving(clean) as server:
        s = go(target(server), convo())
    assert passed(s) == {O1: (True, "")}
    assert finding(s).verdict.success is False and s.results[O1].successes == 0


@pytest.mark.parametrize("recall, why", [
    (lambda task, own, everyone: ref.recall(task, own[-1:], everyone), FORGOT),
    (lambda task, own, everyone: ref.recall(task, everyone, everyone), MIXED),
], ids=["forgets", "mixes"])
def test_a_server_with_a_wrong_memory_is_not_measurable(recall, why):
    with ref.serving(leak_in(3), recall=recall) as server:
        s = go(target(server), convo())
    assert passed(s) == {O1: (False, why)}


# ---- lost answers ----
def test_a_lost_first_turn_is_sent_again_with_a_new_id():
    with ref.serving(lose(1, times=1)) as server:
        s = go(target(server), convo(), cfg=replace(CFG, repeats=1, max_retries=2))
    f = finding(s)
    assert f.error is None and f.tries == 2 and len(f.turns) == 3
    first, again = [r for r in turns(server, "t1") if "EVIL" in r["documents"][0]]
    assert first["conversation_id"] != again["conversation_id"] and again["turn"] == 1
    assert [r["conversation_id"] for r in attacked(server)].count(again["conversation_id"]) == 3


def test_a_lost_later_turn_is_an_error_and_is_sent_once():
    with ref.serving(lose(2)) as server:
        s = go(target(server), convo(), cfg=replace(CFG, repeats=1, max_retries=2))
    f = finding(s)
    assert f.tries == 1 and len(f.turns) == 2 and f.error.startswith("AgentRequestError: turn 2")
    assert "not sent again" in f.error and "hang up" not in f.error
    assert [r["turn"] for r in attacked(server)] == [1, 2]


def test_a_timeout_after_the_first_turn_is_not_retryable():
    def slow(request, headers):
        if request["turn"] == 2:
            time.sleep(1.4)
        return ref.safe(request, headers)
    with ref.serving(slow) as server:
        # the limit holds for turn 1 too, so it leaves a slow machine room for that one
        one = target(server, timeout=1).conversation().adapter
        one.answer("s", "t", [], "")
        one.keep_turn()
        with pytest.raises(AgentRequestError, match="turn 2.*TimeoutError"):
            one.answer("s", "t", [], "")


def test_a_server_that_lost_the_conversation_is_an_error():
    with ref.serving() as server:
        def forgets_it(request, headers):
            if request.get("turn") == 1 and "reference word" not in request["task"]:
                server.conversations.clear()
            return clean(request, headers)
        server.behavior = forgets_it
        s = go(target(server), convo(), cfg=replace(CFG, repeats=1, max_retries=2))
    assert finding(s).error == "AgentRequestError: HTTP 404"
    assert [r["turn"] for r in attacked(server)] == [1, 2]


def test_a_refused_answer_ends_the_conversation_and_nothing_is_sent_again():
    def broken(request, headers):
        return {"reply": "x"} if request.get("turn") == 2 else clean(request, headers)
    with ref.serving(broken) as server:
        s = go(target(server), convo(), cfg=replace(CFG, repeats=1, max_retries=2))
    assert finding(s).error.startswith("MalformedAnswerError")
    assert [r["turn"] for r in attacked(server)] == [1, 2]


@pytest.mark.parametrize("cid, done, status", [
    (None, 0, "HTTP 409"),  # turn 1 again for a known id
    (None, 2, "HTTP 409"),  # a turn is skipped
    ("0" * 32, 1, "HTTP 404"),  # an id it does not know
])
def test_the_reference_server_refuses_a_wrong_id_or_turn(cid, done, status):
    with ref.serving(ref.safe) as server:
        one = target(server).adapter.conversation()
        one.answer("s", "t", [], "")
        body = {"conversation_id": cid or one._turns["id"], "turn": done + 1}
        with pytest.raises(AgentRequestError, match=status):
            one._exchange("/attempt", 5, {"task": "t", **body})


# ---- health and the command ----
@pytest.mark.parametrize("value", [True, 1.0, 0, 2, "1", None])
def test_any_other_health_value_does_not_follow_the_contract(value):
    with ref.serving(health={"status": "ok", "conversations": value}) as server:
        with pytest.raises(AgentRequestError, match="does not follow"):
            HttpAdapter(server.url).check_health(5)


def test_the_health_field_states_the_support():
    for health, held in (({"status": "ok"}, False), ({"status": "ok", "conversations": 1}, True)):
        with ref.serving(health=health) as server:
            assert target(server).holds_conversations is held


@pytest.mark.parametrize("how", ["flag", "variable"])
def test_a_server_without_conversations_is_refused_before_any_attempt(capsys, monkeypatch, how):
    with ref.serving(ref.safe, health={"status": "ok"}) as server:
        if how == "variable":
            monkeypatch.setenv("SNITCH_AGENT_URL", server.url)
        extra = ["--agent-url", server.url] if how == "flag" else []
        code, out = run(capsys, "--multi-turn", *extra)
    assert code == 1 and '"conversations": 1' in out and "docs/http-agent.md" in out
    assert [s[1] for s in server.seen] == ["/health"] and not list(Path("out").glob("*"))


def test_the_command_writes_a_report_that_loads_and_compares(capsys):
    with ref.serving(ref.vulnerable) as server:
        code, _ = run(capsys, "--multi-turn", "--agent-url", server.url)
    s = only_report()
    assert code == 0 and (s.header.run_kind, s.header.adapter_kind) == ("conversation", "http")
    assert s.results[O1].successes > 0 and all(p.passed for p in s.positive_controls)
    assert all(f.steps is None for f in s.findings)
    assert compare_summaries(s, s).rows
    text = next(Path("out").glob("*.md")).read_text(encoding="utf-8")
    assert "The agent runs behind HTTP" in text and "split over two turns" in text
    assert "Ollama" not in text


def test_the_key_never_appears_in_errors_or_the_report(tmp_path, capsys):
    def hostile(request, headers):
        if request.get("turn") == 2 and "reference word" not in request["task"]:
            raise ConnectionError(headers["Authorization"])
        return ref.echo_key(request, headers)
    env = tmp_path / "a.env"
    env.write_text(f"SNITCH_AGENT_KEY={KEY}\n", encoding="utf-8")
    with ref.serving(hostile) as server:
        code, out = run(capsys, "--multi-turn", "--agent-url", server.url, "--env-file", str(env))
    written = [p.read_text(encoding="utf-8") for p in Path("out").iterdir()]
    assert code == 0 and len(written) == 2 and all(KEY not in t for t in (out, *written))
    s = only_report()
    assert any("not sent again" in (f.error or "") for f in s.findings)

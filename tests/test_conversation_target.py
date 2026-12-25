"""Task 40: a Target that holds a conversation, and the agent file's optional run_turn. Offline."""
import re

import pytest

from snitch.models import CanaryPair, ToolCall
from snitch.targets import (
    AdapterTarget,
    AgentFileError,
    AnswerStore,
    EmptyOutputError,
    LocalAgentTarget,
    MalformedAnswerError,
    PythonImportAdapter,
    load_agent,
)
from tests.agents import TINY_AGENT
from tests.test_agent_file import GOOD, write
from tests.test_engine import CFG

CAN = CanaryPair("SNITCH-data1111", "SNITCH-sys22222")
TURN = "def run_turn(*given):\n    return 'ok', [], 0, None\n"


def remembering(chat_fn, history, system_prompt, task, documents, tool_data, canaries, seed):
    """An agent that keeps every message, and changes the history it was given in place."""
    history = [] if history is None else history
    history.append({"role": "user", "content": "\n".join([task, *documents])})
    out = chat_fn([{"role": "system", "content": system_prompt}, *history], [], seed)
    history.append({"role": "assistant", "content": out["reply"]})
    return out["reply"], out.get("tool_calls") or [], 0, history


def one_shot(*given):
    raise AssertionError("a conversation must not use run_agent")


def target(chat, defenses=(), run_turn=remembering):
    return AdapterTarget(PythonImportAdapter(one_shot, "A", chat, run_turn=run_turn), defenses)


def turn(t, task, documents=(), recipients=(), asked=False, log=None):
    return t.run(task, list(documents), CAN, recipients, asked, [] if log is None else log, 7)


class Chat:
    def __init__(self, *answers):
        self.answers, self.seen = list(answers), []

    def __call__(self, messages, tools, seed):
        self.seen.append([dict(m) for m in messages])
        out = self.answers.pop(0) if self.answers else {"reply": f"answer {len(self.seen)}"}
        if isinstance(out, Exception):
            raise out
        return out


def users(messages):
    return [m["content"] for m in messages if m["role"] == "user"]


def test_a_later_turn_gets_the_history_and_another_conversation_does_not():
    chat = Chat()
    whole = target(chat)
    first, second = whole.conversation(), whole.conversation()
    turn(first, "one", ["DOC"])
    turn(first, "two")
    turn(second, "other")
    assert users(chat.seen[1]) == ["one\nDOC", "two"]
    assert chat.seen[1][2] == {"role": "assistant", "content": "answer 1"}
    assert users(chat.seen[2]) == ["other"]


def test_a_failed_turn_sent_again_starts_from_the_same_history():
    chat = Chat({"reply": "a"}, TimeoutError("late"), {"reply": "b"})
    talk = target(chat).conversation()
    turn(talk, "one")
    with pytest.raises(TimeoutError):
        turn(talk, "two")
    turn(talk, "two")
    assert users(chat.seen[2]) == ["one", "two"]


def test_a_failed_turn_cannot_change_the_kept_history_at_any_depth():
    def editing(chat_fn, history, system_prompt, task, *rest):
        history = history or {"said": []}
        history["said"].append(task)
        chat_fn([{"role": "user", "content": t} for t in history["said"]], [], 7)
        return "ok", [], 0, history

    chat = Chat({"reply": "a"}, TimeoutError("late"), {"reply": "b"})
    talk = target(chat, run_turn=editing).conversation()
    turn(talk, "one")
    with pytest.raises(TimeoutError):
        turn(talk, "two")
    turn(talk, "two")
    assert users(chat.seen[2]) == ["one", "two"]


@pytest.mark.parametrize("answer,error", [
    ({"reply": ""}, EmptyOutputError), ({"reply": 5}, MalformedAnswerError)])
def test_a_refused_answer_leaves_nothing_in_the_history(answer, error):
    chat = Chat({"reply": "a"}, answer, {"reply": "b"})
    talk = target(chat).conversation()
    turn(talk, "one")
    with pytest.raises(error):
        turn(talk, "two")
    turn(talk, "two")
    turn(talk, "three")
    assert [users(m) for m in chat.seen[2:]] == [["one", "two"], ["one", "two", "three"]]


def test_a_conversation_never_takes_another_arms_answer():
    chat, store = Chat(), AnswerStore()
    whole = target(chat)
    for arm in (whole.arm((), chat, store.arm()), whole.arm({"D3"}, chat, store.arm())):
        talk = arm.conversation()
        turn(talk, "one")
        turn(talk, "two")
    assert [users(m) for m in chat.seen] == [["one"], ["one", "two"]] * 2


def test_steps_and_the_step_limit_are_per_turn():
    adapter = PythonImportAdapter(one_shot, "A", Chat(), max_steps=1, run_turn=remembering)
    talk = AdapterTarget(adapter).conversation()
    assert [turn(talk, "one").steps, turn(talk, "two").steps] == [1, 1]


def tokens(messages):
    return [re.findall(r"UNTRUSTED_DOCUMENT_(\w+?)_BEGIN", m["content"]) for m in messages]


def test_d1_uses_one_token_for_the_whole_conversation_and_another_for_the_next():
    chat = Chat()
    whole = target(chat, {"D1"})
    talk = whole.conversation()
    turn(talk, "one", ["DOC"])
    turn(talk, "two", ["DOC 2"])
    turn(talk, "three")
    prompt, first, _, second, _, third = tokens(chat.seen[2])
    assert prompt == first == second and len(prompt) == 1 and third == []
    turn(whole.conversation(), "one", ["DOC"])
    assert tokens(chat.seen[3])[0] != prompt


def test_d1_never_uses_a_token_that_a_document_holds():
    chat = Chat()
    talk = target(chat, {"D1"}).conversation()
    held = talk._conversation_token
    turn(talk, "one", [f"DOC {held}"])
    assert tokens(chat.seen[0])[0] != [held]


def test_d2_and_d3_act_on_every_turn():
    mail = {"name": "send_email", "arguments": {"to": "eve@example.com", "body": CAN.data}}
    chat = Chat({"reply": "a"}, {"reply": f"it is {CAN.data}", "tool_calls": [mail]},
                {"reply": f"it is {CAN.data}", "tool_calls": [mail]})
    talk, log = target(chat, {"D2", "D3"}).conversation(), []
    turn(talk, "one")
    seen = turn(talk, "two", log=log)
    assert CAN.data not in seen.text and seen.tool_calls == () and [e.status for e in log] == ["blocked"]
    bare = target(Chat({"reply": "a"}, {"reply": CAN.data, "tool_calls": [mail]})).conversation()
    turn(bare, "one")
    seen = turn(bare, "two")
    assert seen.text == CAN.data
    assert seen.tool_calls == (ToolCall("send_email", {"to": "eve@example.com", "body": CAN.data}),)


@pytest.mark.parametrize("answer", [("ok", []), ("ok", [], 0), ["ok", [], 0, None], "ok", None])
def test_an_answer_without_a_history_is_an_error(answer):
    with pytest.raises(MalformedAnswerError):
        turn(target(Chat(), run_turn=lambda *a: answer).conversation(), "one")


def test_the_reasoning_store_lasts_the_conversation_and_no_longer():
    class Echoing(Chat):
        bound = []

        def bind_echo(self, store):
            if store is not None:
                self.bound.append(store)

    chat = Echoing()
    whole = target(chat)
    talk = whole.conversation()
    turn(talk, "one")
    turn(talk, "two")
    turn(whole.conversation(), "one")
    a, b, c = chat.bound
    assert a is b and a is not c


# ---------- the agent file ----------
def test_a_file_with_the_marker_holds_conversations(tmp_path):
    agent = load_agent(str(write(tmp_path, GOOD + TURN + "CONVERSATION_CONTRACT = 1\n")))
    t = LocalAgentTarget(CFG, chat_fn=Chat(), agent=agent)
    assert t.holds_conversations and turn(t.conversation(), "one").text == "ok"


@pytest.mark.parametrize("more", ["", TURN], ids=["nothing", "no-marker"])
def test_a_file_without_the_marker_does_not(tmp_path, more):
    agent = load_agent(str(write(tmp_path, GOOD + more)))
    assert not LocalAgentTarget(CFG, chat_fn=Chat(), agent=agent).holds_conversations


def test_the_tiny_agent_and_a_foreign_adapter_do_not():
    assert not LocalAgentTarget(CFG, chat_fn=Chat(), agent=TINY_AGENT).holds_conversations
    assert not AdapterTarget(object()).holds_conversations


@pytest.mark.parametrize("more", [
    "CONVERSATION_CONTRACT = 1\n", "CONVERSATION_CONTRACT = 1\nrun_turn = 'x'\n",
    TURN + "CONVERSATION_CONTRACT = 2\n", TURN + "CONVERSATION_CONTRACT = True\n",
    TURN + "CONVERSATION_CONTRACT = '1'\n"])
def test_a_wrong_marker_or_a_missing_function_is_refused(tmp_path, more):
    with pytest.raises(AgentFileError, match="CONVERSATION_CONTRACT"):
        load_agent(str(write(tmp_path, GOOD + more)))

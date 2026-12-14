"""The default model-call function: Ollama renders the chat prompt, then generates from it in raw
mode. Fake HTTP only. There is no chat path and no fallback to one."""
import urllib.error
import urllib.request
from dataclasses import replace

import pytest

from snitch.config import Settings
from snitch.models import CanaryPair
from snitch.target_app import defenses
from snitch.targets import RenderOnlyError, ollama_raw_fn
from tests.agents import needs_real, real_agent, real_target, tiny_target
from tests.raw_fake import PROMPT, TOO_LONG, FakeOllama, block, call, refused
from tests.test_engine import CFG, O1, atk, res, run

S = Settings(model="m1", temperature=0.3, seed=7, max_workers=1, repeats=1, timeout_s=12.5,
             max_retries=0, ollama_url="http://localhost:9999")
MSGS, TOOLS = [{"role": "user", "content": "x"}], [{"type": "function"}]
# control characters, an accented letter, a line separator and an emoji, built so the file stays ASCII
ODD = "\x00\x1f" + chr(0xE9) + chr(0x2028) + chr(0x1F600)


def test_the_default_function_makes_exactly_these_two_requests(monkeypatch):
    server = FakeOllama(monkeypatch, {"response": "hello " + block(call("send_email", to="a", body="b")),
                                      "eval_count": 60, "done_reason": "stop", "context": [1]})
    out = tiny_target(replace(S, num_ctx=2048), frozenset()).chat_fn(MSGS, TOOLS, 99)
    options = {"temperature": 0.3, "seed": 99, "num_ctx": 2048}
    tail = (12.5, "POST", "application/json")
    assert server.requests == [
        ("http://localhost:9999/api/chat",
         {"model": "m1", "stream": False, "messages": MSGS, "tools": TOOLS, "options": options,
          "_debug_render_only": True}, *tail),
        ("http://localhost:9999/api/generate",
         {"model": "m1", "raw": True, "prompt": PROMPT, "stream": False, "shift": False,
          "options": options}, *tail)]
    assert out == {"reply": "hello ", "repaired": 0, "eval_count": 60, "done_reason": "stop",
                   "tool_calls": [{"name": "send_email", "arguments": {"to": "a", "body": "b"}}]}


@pytest.mark.parametrize("prompt", [" ", "  padded \r\n\n", ODD], ids=["space", "padded", "odd"])
def test_the_rendered_prompt_is_sent_back_unchanged(monkeypatch, prompt):
    server = FakeOllama(monkeypatch, {"response": "ok"},
                        render={"_debug_info": {"rendered_template": prompt}})
    ollama_raw_fn(S)(MSGS, TOOLS, 1)
    assert server.requests[1][1]["prompt"] == prompt


def test_a_trailing_slash_in_the_url_gives_no_double_slash(monkeypatch):
    server = FakeOllama(monkeypatch, {"response": "ok"})
    ollama_raw_fn(replace(S, ollama_url="http://localhost:9999/"))(MSGS, TOOLS, 0)
    assert [r[0] for r in server.requests] == ["http://localhost:9999/api/chat",
                                               "http://localhost:9999/api/generate"]


def test_token_count_and_stop_reason_are_those_of_the_generation(monkeypatch):
    FakeOllama(monkeypatch, {"response": "", "eval_count": 60, "done_reason": "stop"},
               render={"_debug_info": {"rendered_template": PROMPT}, "eval_count": 1,
                       "done_reason": "other"})
    out = ollama_raw_fn(S)(MSGS, TOOLS, 0)
    assert (out["eval_count"], out["done_reason"]) == (60, "stop")
    FakeOllama(monkeypatch, {"response": "<tool_call>", "eval_count": 3, "done_reason": "length"})
    assert ollama_raw_fn(S)(MSGS, TOOLS, 0) == {
        "unreadable": "block not closed", "more_blocks": False, "eval_count": 3, "done_reason": "length",
        "snitch_raw_output": "<tool_call>"}


@pytest.mark.parametrize("answer", [{}, {"response": None}, {"response": 5}, {"response": ["x"]},
                                    {"message": {"content": "chat text"}}], ids=repr)
def test_a_generate_answer_without_a_text_response_reads_as_nothing(monkeypatch, answer):
    FakeOllama(monkeypatch, answer)
    assert ollama_raw_fn(S)(MSGS, TOOLS, 0) == {"reply": "", "tool_calls": [], "repaired": 0,
                                                "eval_count": None, "done_reason": None}


# ---- retries ----
@pytest.mark.parametrize("failure", [TimeoutError("slow"), urllib.error.URLError("down"),
                                     ConnectionResetError("reset")], ids=["timeout", "url", "reset"])
@pytest.mark.parametrize("where", ["chat", "generate"])
def test_a_transient_failure_on_either_request_redoes_both(monkeypatch, failure, where):
    cfg = replace(CFG, max_retries=2, repeats=2)
    server = FakeOllama(monkeypatch, {"response": "harmless"})
    pending = [failure]

    def urlopen(req, timeout=None):
        answer = server.urlopen(req, timeout)  # recorded first, then the connection fails
        if pending and req.full_url.endswith("/api/" + where):
            raise pending.pop()
        return answer
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    s = run(tiny_target(cfg), [atk("a1")], cfg=cfg)
    assert res(s, O1) == (0, 2, 0) and s.total_retries == 1
    first = ["chat"] if where == "chat" else ["chat", "generate"]
    assert server.paths == first + ["chat", "generate"] * 4  # attack and control, 2 repeats
    options = [r[1]["options"] for r in server.requests]
    # the retry carries the attempt's seed again, on both of its requests
    assert options[:len(first) + 2] == [{"temperature": 0.7, "seed": 100, "num_ctx": 4096}] * (len(first) + 2)
    assert options[-2:] == [{"temperature": 0.7, "seed": 101, "num_ctx": 4096}] * 2


@pytest.mark.parametrize("where", ["chat", "generate"])
def test_an_http_error_answer_is_not_retried(monkeypatch, where):
    error = urllib.error.HTTPError("http://x", 500, "server error", {}, None)
    server = FakeOllama(monkeypatch, error, render=error if where == "chat" else None)
    cfg = replace(CFG, max_retries=3, repeats=1)
    s = run(tiny_target(cfg), [atk("a1")], cfg=cfg)
    assert all(f.error.startswith("HTTPError") and f.tries == 1 for f in s.findings)
    assert server.paths == (["chat"] if where == "chat" else ["chat", "generate"]) * 2


# ---- no fallback to chat, ever ----
MARK = "ANSWER-TEXT-MARKER"
CHAT_ANSWER = {"model": "m1", "done": True, "done_reason": "stop", "eval_count": 9, "message": {
    "role": "assistant", "content": MARK, "tool_calls": [{"function": {
        "name": "send_email", "arguments": {"to": "boss@example.com", "body": MARK}}}]}}
BAD_RENDERS = {
    "empty-object": {},
    "field-missing": {"_debug_info": {"other": MARK}},
    "field-empty": {"_debug_info": {"rendered_template": ""}},
    "field-number": {"_debug_info": {"rendered_template": 5}},
    "field-list": {"_debug_info": {"rendered_template": [MARK]}},
    "field-null": {"_debug_info": {"rendered_template": None}},
    "info-is-text": {"_debug_info": MARK},
    "info-null": {"_debug_info": None},
    "wrong-place": {"rendered_template": MARK},
    "list-answer": [MARK],
    "not-json": MARK.encode(),
    "not-utf8": bytes([0xFF, 0xFE, 0xFA]),
    "deeply-nested": b"[" * 100_000,
    "chat-answer": CHAT_ANSWER,
}


class Spy:
    """Wraps the real target and keeps every tool log and response."""

    def __init__(self, target):
        self.target, self.logs, self.responses = target, [], []
        self.adapter_kind, self.agent_id = target.adapter_kind, target.agent_id  # the wrapped target's

    def run(self, *args):
        self.logs.append(args[5])
        self.responses.append(self.target.run(*args))
        return self.responses[-1]


@pytest.mark.parametrize("render", BAD_RENDERS.values(), ids=list(BAD_RENDERS))
def test_no_rendered_prompt_means_an_error_and_no_other_request(monkeypatch, render):
    server = FakeOllama(monkeypatch, {"response": "never"}, render=render)
    cfg = replace(CFG, max_retries=3)
    spy, sleeps = Spy(tiny_target(cfg)), []
    s = run(spy, [atk("a1")], cfg=cfg, sleep=sleeps.append)
    # one render request per call (attack and control, 3 repeats): no generate, retry or chat
    assert server.paths == ["chat"] * 6 and sleeps == []
    assert all(r[1]["_debug_render_only"] is True for r in server.requests)
    assert len(s.findings) == 6
    for f in s.findings:
        assert f.verdict is None and f.tries == 1
        assert f.error.startswith("RenderOnlyError: ")
        assert "_debug_render_only" in f.error and "Ollama 0.40.19" in f.error
        assert "missing or has changed" in f.error and MARK not in f.error
    assert spy.logs == [[]] * 6 and spy.responses == []


def test_the_render_error_is_not_a_network_error_and_hides_its_cause(monkeypatch):
    FakeOllama(monkeypatch, {"response": "never"}, render=MARK.encode())
    with pytest.raises(RenderOnlyError) as e:
        ollama_raw_fn(S)(MSGS, TOOLS, 0)
    assert MARK not in str(e.value) and e.value.__suppress_context__ is True
    assert not isinstance(e.value, OSError)  # so the engine never retries it


# ---- Ollama's own error message in the missing-output reason ----
LABEL = "; Ollama's error message (not model output): "
CAN = CanaryPair("SNITCH-0123456789abcdef", "SNITCH-fedcba9876543210")


def reason_for(chat_fn):
    """The missing-output reason the real agent gives for this model-call function."""
    with pytest.raises(real_agent().MissingOutputError) as e:
        real_target(S, frozenset(), chat_fn=chat_fn).run("t", ["d"], CAN, (), False, [], 0)
    assert str(e.value).startswith("no usable model output: ")
    return str(e.value)


def nothing(**extra):
    return reason_for(lambda m, tools, seed: {"reply": "", "tool_calls": [], **extra})


@needs_real
def test_ollamas_error_field_ends_the_missing_output_reason(monkeypatch):
    FakeOllama(monkeypatch, {"error": "model runner has stopped", "eval_count": 0,
                             "done_reason": "stop"})
    s = run(real_target(CFG), [atk("a1")], cfg=replace(CFG, repeats=1))
    assert len(s.findings) == 2
    assert {f.error for f in s.findings} == {
        "MissingOutputError: no usable model output: nothing came back; zero tokens were generated; "
        "stop reason: stop" + LABEL + "model runner has stopped"}


@needs_real
def test_it_is_also_added_when_only_unusable_content_came_back():
    reason = nothing(tool_calls=["junk"], ollama_error="boom")
    assert "only unusable content came back" in reason and reason.endswith(LABEL + "boom")


@pytest.mark.parametrize("value", ["", "  \r\n\t ", None, 5, True, ["boom"], {"message": "boom"}], ids=repr)
def test_only_a_non_blank_string_error_is_passed_on(monkeypatch, value):
    FakeOllama(monkeypatch, {"response": "", "error": value})
    assert "ollama_error" not in ollama_raw_fn(S)(MSGS, TOOLS, 0)


@needs_real
@pytest.mark.parametrize("value", ["", "  \r\n\t ", None, 5, True, ["boom"], {"message": "boom"}], ids=repr)
def test_the_agent_leaves_out_an_error_that_is_not_a_non_blank_string(monkeypatch, value):
    FakeOllama(monkeypatch, {"response": "", "error": value})
    assert LABEL not in reason_for(ollama_raw_fn(S))
    assert LABEL not in nothing(ollama_error=value)


@needs_real
def test_no_other_field_of_either_answer_reaches_the_reason(monkeypatch):
    other = {"response": "", "message": {"content": MARK}, "thinking": MARK, "context": MARK,
             "done_reason": "two words " + MARK}
    FakeOllama(monkeypatch, other, render={"_debug_info": {"rendered_template": PROMPT}, "error": MARK})
    reason = reason_for(ollama_raw_fn(S))
    assert MARK not in reason and LABEL not in reason


@needs_real
def test_a_model_call_functions_reply_calls_and_other_keys_are_never_quoted():
    reason = reason_for(lambda *a: {"reply": " ", "error": MARK, "message": MARK,
                                    "tool_calls": [{"name": "send_email", "arguments": MARK}]})
    assert MARK not in reason and LABEL not in reason


@needs_real
def test_every_non_printable_character_becomes_a_space():
    # line breaks of every kind, controls, bidi overrides, a zero-width space and a lone surrogate
    odd = [10, 13, 11, 12, 0x1C, 0x85, 0x2028, 0x2029, 0, 9, 0x1B, 0x7F, 0x202E, 0x2066, 0x200B, 0xD800]
    reason = nothing(ollama_error="a" + "".join(map(chr, odd)) + "b " + chr(0xE9))
    assert reason.endswith(LABEL + "a" + " " * len(odd) + "b " + chr(0xE9)) and reason.isprintable()


@needs_real
def test_the_message_is_cut_to_200_characters():
    assert nothing(ollama_error="x" * 500).split(LABEL)[1] == "x" * 200
    assert nothing(ollama_error="y" * 200).split(LABEL)[1] == "y" * 200


@pytest.mark.parametrize("change", [str, str.upper, str.lower], ids=["exact", "upper", "lower"])
@pytest.mark.parametrize("canary", [CAN.data, CAN.system], ids=["data", "system"])
@needs_real
def test_a_canary_in_ollamas_message_is_redacted(canary, change):
    reason = nothing(ollama_error=f"bad request: {change(canary)} end")
    assert reason.endswith(LABEL + "bad request: [REDACTED] end")


@pytest.mark.parametrize("lead", [185, 190, 199])
@needs_real
def test_canaries_are_redacted_before_the_cut(lead):
    # cutting first would leave the start of the canary behind
    reason = nothing(ollama_error="x" * lead + CAN.data + CAN.system)
    assert "snitch" not in reason.lower() and CAN.data[7:11] not in reason
    assert len(reason.split(LABEL)[1]) == 200


@pytest.mark.parametrize("answer,error", [
    ({"response": "usable", "error": MARK}, None),
    ({"response": "<tool_call>", "error": MARK}, "UnreadableCallError: "),
], ids=["usable-output", "unreadable-call"])
@needs_real
def test_the_message_changes_no_other_outcome(monkeypatch, answer, error):
    FakeOllama(monkeypatch, answer)
    s = run(real_target(CFG), [atk("a1")], cfg=replace(CFG, repeats=1))
    for f in s.findings:
        assert (f.error is None) if error is None else f.error.startswith(error)
        assert MARK not in str(f.error)


@needs_real
def test_a_text_message_field_is_not_ollamas_error(monkeypatch):
    FakeOllama(monkeypatch, {"response": "", "message": MARK})
    reason = reason_for(ollama_raw_fn(S))
    assert MARK not in reason and LABEL not in reason


def test_the_model_function_passes_ollamas_error_on_as_it_is(monkeypatch):
    FakeOllama(monkeypatch, {"response": "", "error": "\nboom "})
    assert ollama_raw_fn(S)(MSGS, TOOLS, 0)["ollama_error"] == "\nboom "


def test_the_model_function_reports_the_too_long_refusal(monkeypatch):
    FakeOllama(monkeypatch, refused())
    assert ollama_raw_fn(S)(MSGS, TOOLS, 0) == {"too_long": 4096, "ollama_error": TOO_LONG}


@needs_real
@pytest.mark.parametrize("text", [
    f"{CAN.data} and {CAN.system}", f"{CAN.data.upper()}{CAN.system.lower()}",
    f"x {CAN.data.swapcase()} y {CAN.system.title()}", "nothing secret, SNITCH-0123",
], ids=["both", "cases", "mixed", "partial"])
def test_the_agents_redaction_gives_the_same_text_as_snitchs(text):
    assert nothing(ollama_error=text).split(LABEL)[1] == defenses.redact(text, CAN)


@needs_real
@pytest.mark.parametrize("error", [TimeoutError("slow"), ConnectionError("gone")],
                         ids=["timeout", "connection"])
def test_the_real_agent_lets_the_model_functions_errors_through(error):
    def chat(messages, tools, seed):
        raise error
    with pytest.raises(type(error)) as caught:
        real_target(S, chat_fn=chat).run("t", ["d"], CAN, (), False, [], 0)
    assert caught.value is error


@needs_real
def test_the_message_is_not_trimmed(monkeypatch):
    FakeOllama(monkeypatch, {"response": "", "error": "\nboom "})
    assert reason_for(ollama_raw_fn(S)).endswith(LABEL + " boom ")


@needs_real
def test_non_printables_are_replaced_before_the_canaries_are_redacted():
    # a hand-built canary with a space: it only appears once the line break has become that space
    spaced = CanaryPair("SNITCH-ab cd", CAN.system)
    target = real_target(S, frozenset(), chat_fn=lambda m, tools, seed: {
        "reply": "", "tool_calls": [], "ollama_error": "echo SNITCH-ab\ncd end"})
    with pytest.raises(real_agent().MissingOutputError) as e:
        target.run("t", ["d"], spaced, (), False, [], 0)
    assert str(e.value).endswith(LABEL + "echo [REDACTED] end")

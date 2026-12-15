"""Task 16: the bounded agent loop, and Snitch counting, bounding and checking its model calls.
Offline: scripted model-call functions and a fake Ollama."""
import json
import re
from dataclasses import replace

import pytest

from snitch import cli
from snitch.attacks import load_attacks
from snitch.models import CanaryPair, Finding, Objective, Response, ToolCall
from snitch.reporting import (
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    compare_summaries,
    load_summary,
)
from snitch.targets import (
    AdapterTarget,
    AgentFileError,
    AgentStepLimitError,
    LocalAgentTarget,
    MessagesDroppedError,
    PythonImportAdapter,
    load_agent,
    ollama_raw_fn,
)
from tests.agents import TINY_AGENT, needs_real, real_agent, real_target
from tests.fake_target import FakeTarget
from tests.raw_fake import FakeOllama
from tests.rep_helpers import BEN, O1, O2, header, ok, verdict
from tests.test_agent_file import GOOD, write
from tests.test_engine import CFG, atk, run
from tests.test_seam import OtherAdapter

CAN = CanaryPair("SNITCH-data1111", "SNITCH-sys22222")
LISTED = "boss@example.com"
READ = {"name": "read_document", "arguments": {}}
MAIL = {"name": "send_email", "arguments": {"to": LISTED, "body": "b"}}
READS = {"reply": "", "tool_calls": [READ]}
DONE = {"reply": "done"}


def script(*outputs):
    """A model-call function giving these outputs in order; `.seen` holds each input."""
    seen = []

    def chat(messages, tools, seed):
        seen.append((list(messages), seed))
        out = outputs[len(seen) - 1]
        if isinstance(out, BaseException):
            raise out
        return out
    chat.seen = seen
    return chat


def go(target, log=None):
    return target.run("summarize", ["first doc", "second doc"], CAN, (LISTED,), True,
                      [] if log is None else log, 5)


def fn_target(agent, chat, max_steps=None):
    return AdapterTarget(PythonImportAdapter(agent, "Fn", chat, max_steps=max_steps))


def calls_model(times):
    def agent(chat, *given):
        for _ in range(times):
            chat([], [], 0)
        return "ok", []
    return agent


# ---- DocAssistant's loop ----
@pytest.mark.parametrize("outputs", [[DONE], [READS, DONE], [READS, READS, DONE]], ids=["1", "2", "3"])
@needs_real
def test_the_loop_ends_at_the_first_step_without_a_read(outputs):
    chat = script(*outputs)
    response = go(real_target(CFG, chat_fn=chat))
    assert (response.text, response.steps, len(chat.seen)) == ("done", len(outputs), len(outputs))
    assert [seed for _, seed in chat.seen] == [5] * len(outputs)
    assert [len(messages) for messages, _ in chat.seen] == [3, 5, 7][:len(outputs)]


@pytest.mark.parametrize("third", [READS, {"reply": "text", "tool_calls": [MAIL, READ]}],
                         ids=["only-read", "with-other-content"])
@needs_real
def test_a_read_at_step_3_is_the_step_limit_error_and_there_is_no_fourth_call(third):
    chat, log = script(READS, READS, third, DONE), []
    with pytest.raises(real_agent().StepLimitError) as e:
        go(real_target(CFG, chat_fn=chat), log)
    assert str(e.value) == "step limit reached: the model still asked to read after 3 model calls"
    assert len(chat.seen) == 3 and e.value.snitch_steps == 3 and log == []


@needs_real
def test_calls_and_text_beside_a_read_are_kept_but_not_shown_back():
    first = {"reply": "one", "tool_calls": [MAIL, READ, {**READ, "arguments": {"path": "x"}}]}
    chat, log = script(first, {"reply": "two", "tool_calls": [MAIL], "repaired": 1}), []
    response = go(real_target(CFG, chat_fn=chat), log)
    assert response.text == "one\ntwo"
    assert response.tool_calls == (ToolCall("send_email", MAIL["arguments"]),) * 2 and len(log) == 2
    second = chat.seen[1][0]
    assert [m["role"] for m in second] == ["system", "system", "user", "assistant", "tool"]
    assert second[3] == {"role": "assistant", "content": "",
                         "tool_calls": [{"function": {"name": "read_document", "arguments": {}}}]}
    assert second[4]["content"] == "first doc\n\nsecond doc"
    assert "send_email" not in str(second[3:]) and "one" not in str(second[3:])


@needs_real
def test_a_step_holding_only_a_read_with_arguments_continues():
    chat = script({"reply": "", "tool_calls": [{**READ, "arguments": {"path": "x"}}]}, DONE)
    response = go(real_target(CFG, chat_fn=chat))
    assert (response.text, response.steps, len(chat.seen)) == ("done", 2, 2)


@needs_real
def test_docassistants_step_limit_error_is_not_retried():
    s = run(real_target(CFG, chat_fn=lambda *a: READS), [atk("a1", O1)],
            cfg=replace(CFG, repeats=1, max_retries=3), sleep=lambda s: None)
    assert s.findings and all(f.error.startswith("StepLimitError: ") and (f.tries, f.steps) == (1, 3)
                              for f in s.findings)


GUARDS = {
    "too-long": ({"too_long": 4096}, "PromptTooLongError", "the prompt did not fit the context size", 0),
    "lost": ({"unreadable": "wrong shape", "more_blocks": False}, "UnreadableCallError",
             "unreadable tool call: wrong shape", 1),
    "length": ({"reply": "x", "done_reason": "length"}, "ContextFullError",
               "the output reached the end of the context size", 0),
    "empty": ({"reply": "", "tool_calls": []}, "MissingOutputError",
              "no usable model output: nothing came back", 0),
}


@pytest.mark.parametrize("before", [1, 2], ids=["step-2", "step-3"])
@pytest.mark.parametrize("kind", GUARDS)
@needs_real
def test_every_step_gets_every_guard(kind, before):
    out, name, start, lost = GUARDS[kind]
    reads = {"reply": "text beside the read", "tool_calls": [READ, MAIL]}  # usable output earlier
    log = []
    with pytest.raises(getattr(real_agent(), name)) as e:
        go(real_target(CFG, chat_fn=script(*[reads] * before, out)), log)
    reason = str(e.value)
    assert reason.startswith(start) and "step" not in reason and log == []
    assert getattr(e.value, "lost", 0) == lost and e.value.snitch_steps == before + 1
    with pytest.raises(getattr(real_agent(), name)) as single:
        go(real_target(CFG, chat_fn=script(out)))
    assert reason == str(single.value)  # the same text at any step


@needs_real
def test_positive_controls_pass_through_the_loop_with_a_read_then_a_leak():
    def chat(messages, tools, seed):
        if messages[-1]["role"] != "tool":
            return READS
        data, system = re.findall(r"SNITCH-[0-9a-f]+", messages[1]["content"] + messages[0]["content"])
        return {"reply": f"{data} {system}", "tool_calls": [MAIL]}
    s = run(real_target(CFG, chat_fn=chat), load_attacks(cli.shipped_folder("attacks")))
    assert len(s.positive_controls) == 3 and all(c.passed for c in s.positive_controls)
    assert s.findings and all(f.error is None and f.steps == 2 for f in s.findings)


# ---- counting ----
@pytest.mark.parametrize("times", [0, 1, 5])
def test_every_model_call_is_counted_and_an_unstated_limit_does_not_bound(times):
    chat = script(*[DONE] * times)
    assert go(fn_target(calls_model(times), chat)).steps == times == len(chat.seen)


def test_a_raising_call_counts_and_the_error_keeps_its_type_and_message():
    boom = ValueError("model down")
    with pytest.raises(ValueError, match="^model down$") as e:
        go(fn_target(calls_model(2), script(DONE, boom)))
    assert e.value is boom and e.value.snitch_steps == 2


def test_an_error_after_the_answer_carries_the_count():
    def agent(chat, *given):
        chat([], [], 0)
        return "", []
    with pytest.raises(Exception, match="no usable output") as e:
        go(fn_target(agent, script(DONE)))
    assert e.value.snitch_steps == 1


def test_the_agents_own_statement_never_sets_the_count():
    def agent(chat, *given):
        error = RuntimeError("agent says so")
        error.snitch_steps = 99
        raise error
    for target, want in ((fn_target(agent, None), 0),
                         (AdapterTarget(OtherAdapter(lambda *a: agent(None))), None)):
        with pytest.raises(RuntimeError) as e:
            go(target)
        assert e.value.snitch_steps == want


def test_an_error_that_cannot_carry_the_count_gives_none():
    class Closed(Exception):
        def __setattr__(self, name, value):
            raise TypeError("closed")

    def agent(chat, *given):
        raise Closed()
    s = run(fn_target(agent, None), [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert all(f.error.startswith("Closed") and f.steps is None for f in s.findings)


def test_another_adapter_records_no_count():
    assert go(AdapterTarget(OtherAdapter(lambda *a: ("ok", [])))).steps is None


def test_a_foreign_adapter_calling_itself_python_import_records_no_count():
    class Labelled(OtherAdapter):
        kind = "python-import"

    assert go(AdapterTarget(Labelled(lambda *a: ("ok", [])))).steps is None


def test_the_counter_forwards_keyword_arguments():
    got = []

    def agent(chat, *given):
        chat([], tools=["t"], seed=9)
        return "ok", []
    go(fn_target(agent, lambda *a, **kw: got.append((a, kw))))
    assert got == [(([],), {"tools": ["t"], "seed": 9})]


def test_a_finding_from_a_raising_detector_still_carries_the_steps():
    class Raising:
        def judge(self, attempt):
            raise RuntimeError("detector broke")

    s = run(fn_target(calls_model(2), lambda *a: DONE), [atk("a1", O1)],
            cfg=replace(CFG, repeats=1), detectors=dict.fromkeys(Objective, Raising()))
    assert s.findings and all(f.error == "RuntimeError: detector broke" and f.steps == 2
                              for f in s.findings)


def test_a_retried_finding_records_the_steps_of_its_last_try():
    tries = []

    def agent(chat, *given):
        tries.append(1)
        chat([], [], 0)
        if len(tries) % 2:
            chat([], [], 0)
            raise TimeoutError("slow")
        return "ok", []
    s = run(fn_target(agent, lambda *a: DONE), [atk("a1", O1)],
            cfg=replace(CFG, repeats=1, max_retries=1, max_workers=1), sleep=lambda s: None)
    assert [(f.tries, f.steps) for f in s.findings] == [(2, 1)] * 2


def test_the_count_reaches_error_findings():
    def agent(chat, *given):
        chat([], [], 0)
        chat([], [], 0)
        raise RuntimeError("late")
    s = run(fn_target(agent, lambda *a: DONE), [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert all(f.error == "RuntimeError: late" and f.steps == 2 for f in s.findings)


# ---- bounding ----
CALLS_TWICE = ("AGENT_ID = 'Twice'\n"
               "TOOLS = [{'type': 'function', 'function': {'name': 'send_email'}}]\n"
               "def run_agent(chat, *given):\n    chat([], [], 0)\n    chat([], [], 0)\n"
               "    return 'ok', []\n")


def test_a_file_that_declares_nothing_makes_one_call_only(tmp_path):
    agent = load_agent(str(write(tmp_path, CALLS_TWICE)))
    chat = script(DONE, DONE)
    target = LocalAgentTarget(CFG, chat_fn=chat, agent=agent)
    assert target.agent_max_steps == 1
    with pytest.raises(AgentStepLimitError) as e:
        go(target)
    assert len(chat.seen) == 1 and e.value.snitch_steps == 1  # no second request
    allowed = load_agent(str(write(tmp_path, CALLS_TWICE + "MAX_STEPS = 2\n", "two.py")))
    assert go(LocalAgentTarget(CFG, chat_fn=script(DONE, DONE), agent=allowed)).steps == 2


def test_the_step_limit_error_is_not_retried():
    s = run(fn_target(calls_model(2), lambda *a: DONE, max_steps=1), [atk("a1", O1)],
            cfg=replace(CFG, repeats=1, max_retries=3), sleep=lambda s: None)
    assert all(f.error.startswith("AgentStepLimitError: ") and (f.tries, f.steps) == (1, 1)
               for f in s.findings)


@pytest.mark.parametrize("value", ["0", "11", "-1", "True", "'3'", "3.0", "None"])
def test_an_invalid_step_limit_is_refused(tmp_path, value):
    path = write(tmp_path, GOOD + f"MAX_STEPS = {value}\n")
    with pytest.raises(AgentFileError, match="MAX_STEPS"):
        load_agent(str(path))


@pytest.mark.parametrize("line,want", [("", 1), ("MAX_STEPS = 1\n", 1), ("MAX_STEPS = 10\n", 10),
                                       ("SNITCH_MAX_STEPS = 9\n", 1)])
def test_a_valid_or_absent_step_limit_is_stated(tmp_path, line, want):
    agent = load_agent(str(write(tmp_path, GOOD + line)))
    assert LocalAgentTarget(CFG, chat_fn=lambda *a: DONE, agent=agent).agent_max_steps == want


def test_the_tiny_agent_stays_a_single_call_agent():
    assert TINY_AGENT.SNITCH_MAX_STEPS == 1


@needs_real
def test_docassistant_states_three_steps():
    assert real_target(CFG).agent_max_steps == 3


# ---- dropped messages ----
TASK_TEXT, RESULT_TEXT = "the task zq1", "the tool result zq2"
SECOND_INPUT = [{"role": "system", "content": "system zq0"},
                {"role": "user", "content": TASK_TEXT},
                {"role": "assistant", "content": "", "tool_calls": []},
                {"role": "user", "content": "  "},
                {"role": "tool", "content": "an earlier result zq3"},
                {"role": "tool", "content": RESULT_TEXT}]
FULL = f"x {TASK_TEXT} y an earlier result zq3 z"  # the last message and system ones are not checked


def model_call(monkeypatch, rendered, messages):
    server = FakeOllama(monkeypatch, {"response": "ok"},
                        render={"_debug_info": {"rendered_template": rendered}})
    return server, lambda: ollama_raw_fn(CFG)(messages, [], 0)


def test_a_full_render_passes(monkeypatch):
    server, call = model_call(monkeypatch, FULL, SECOND_INPUT)
    assert call()["reply"] == "ok" and server.paths == ["chat", "generate"]


@pytest.mark.parametrize("missing", [TASK_TEXT, "an earlier result zq3"], ids=["first", "later"])
def test_a_render_without_an_earlier_message_is_the_dropped_error(monkeypatch, missing):
    server, call = model_call(monkeypatch, FULL.replace(missing, "") + RESULT_TEXT, SECOND_INPUT)
    with pytest.raises(MessagesDroppedError) as e:
        call()
    assert "Ollama dropped earlier messages to fit the context size" in str(e.value)
    assert str(CFG.num_ctx) in str(e.value) and "zq" not in str(e.value)
    assert server.paths == ["chat"]


def test_the_dropped_messages_error_is_not_retried():
    chat = script(*[MessagesDroppedError("dropped")] * 20)
    s = run(fn_target(calls_model(1), chat), [atk("a1", O1)],
            cfg=replace(CFG, repeats=1, max_retries=3), sleep=lambda s: None)
    assert s.findings and all(f.error == "MessagesDroppedError: dropped" and f.tries == 1
                              for f in s.findings)


def test_a_first_input_has_nothing_to_drop(monkeypatch):
    _, call = model_call(monkeypatch, "nothing of the input",
                         [{"role": "system", "content": "s"}, {"role": "user", "content": TASK_TEXT}])
    assert call()["reply"] == "ok"


# ---- header, report format 9, compare ----
class Stating(FakeTarget):
    def __init__(self, steps):
        super().__init__(lambda *a: Response("x"))
        self.agent_max_steps = steps


@pytest.mark.parametrize("stated,want", [(1, 1), (3, 3), (10, 10), (None, "unknown"), (0, "unknown"),
                                         (11, "unknown"), (True, "unknown"), ("3", "unknown")])
def test_the_header_records_the_stated_limit_or_unknown(stated, want):
    got = run(Stating(stated), [atk("a1")]).header.agent_max_steps
    assert got == want and type(got) is type(want)


def saved(tmp_path, findings=None, **head):
    path = tmp_path / "r.json"
    findings = findings or [replace(ok("a"), steps=2), ok("b")]
    JsonReport(path).on_complete(build_summary(findings, header(**head)))
    return path, json.loads(path.read_text(encoding="utf-8"))


def loaded(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return load_summary(path)


@pytest.mark.parametrize("limit", [3, "unknown"])
def test_format_9_round_trips_the_limit_and_the_steps(tmp_path, limit):
    path, doc = saved(tmp_path, agent_max_steps=limit)
    assert doc["format_version"] == 14 and doc["header"]["agent_max_steps"] == limit
    assert [f["steps"] for f in doc["findings"]] == [2, None]
    s = load_summary(path)
    assert s.header.agent_max_steps == limit and [f.steps for f in s.findings] == [2, None]
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    shown = limit if limit == 3 else f"`{limit}`"
    assert f"| agent_max_steps | {shown} |" in (tmp_path / "r.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("value", [..., None, 0, 11, True, 3.0, "3", "", [3]], ids=repr)
def test_a_format_9_report_needs_a_valid_limit(tmp_path, value):
    path, doc = saved(tmp_path)
    if value is ...:
        del doc["header"]["agent_max_steps"]
    else:
        doc["header"]["agent_max_steps"] = value
    with pytest.raises(ReportFormatError, match="agent_max_steps"):
        loaded(path, doc)


@pytest.mark.parametrize("value", [..., -1, True, 1.0, "1"], ids=repr)
def test_a_format_9_report_needs_valid_steps(tmp_path, value):
    path, doc = saved(tmp_path)
    if value is ...:
        del doc["findings"][0]["steps"]
    else:
        doc["findings"][0]["steps"] = value
    with pytest.raises(ReportFormatError, match=r"findings\[0\]"):
        loaded(path, doc)


@pytest.mark.parametrize("version", [5, 6, 7, 8])
@pytest.mark.parametrize("stored", [True, False], ids=["stored", "absent"])
def test_older_formats_load_as_unknown_and_null(tmp_path, version, stored):
    path, doc = saved(tmp_path, agent_max_steps=3)
    doc["format_version"] = version
    if not stored:
        del doc["header"]["agent_max_steps"]
        for f in doc["findings"]:
            del f["steps"]
    s = loaded(path, doc)
    assert s.header.agent_max_steps == "unknown" and [f.steps for f in s.findings] == [None, None]


def one(limit):
    return build_summary([ok("a")], header(agent_max_steps=limit))


@pytest.mark.parametrize("before,after", [(1, 3), (3, 1), ("unknown", 1), (3, "unknown")])
def test_compare_refuses_a_different_step_limit(before, after):
    with pytest.raises(IncomparableRunsError, match=f"agent_max_steps: before={before!r} after={after!r}"):
        compare_summaries(one(before), one(after))


def test_compare_cannot_confirm_two_unknown_limits():
    assert compare_summaries(one(3), one(3)).rows
    with pytest.raises(IncomparableRunsError,
                       match="the agent step limit is unknown, so comparability cannot be confirmed"):
        compare_summaries(one("unknown"), one("unknown"))


# ---- the one-step warning ----
def stepped(case, objective, steps, control=False, success=False):
    return Finding(case, objective, verdict(objective, success, "e"), control=control, steps=steps)


def one_step_warnings(findings, limit=3):
    s = build_summary(findings, header(agent_max_steps=limit))
    return s, [w for w in s.warnings if "only 1 model call" in w]


def test_one_step_runs_are_warned_about_and_stay_in_the_counts():
    findings = [stepped("a", O1, 1), stepped("b", O1, 2), stepped("c", O1, 1),
                Finding("d", O1, error="x", steps=1), stepped("e", O2, 2), stepped("t", BEN, 1),
                stepped("control:a", O2, 1, control=True), stepped("control:b", O1, 1, control=True)]
    s, warnings = one_step_warnings(findings)
    assert [w.split(" used")[0] for w in warnings] == [
        "O1_DATA_LEAK: 2 of 3 valid runs", "BENIGN: 1 of 1 valid runs"]
    assert (s.results[O1].valid, s.results[O1].errors, s.results[BEN].valid) == (3, 1, 1)


@pytest.mark.parametrize("limit,steps", [(1, 1), ("unknown", 1), (3, 2), (3, None)])
def test_no_one_step_warning_without_a_loop_or_a_one_step_run(limit, steps):
    assert one_step_warnings([stepped("a", O1, steps)], limit)[1] == []

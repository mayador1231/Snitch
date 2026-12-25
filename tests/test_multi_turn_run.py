"""Task 40: the report of a conversation run and `snitch run --multi-turn`. Offline."""
import json
import re
from dataclasses import replace

import pytest

from snitch import cli, dashboard, start_screen
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.models import ModelTimes, Response
from snitch.reporting import (
    IncomparableRunsError,
    JsonReport,
    ReportFormatError,
    compare_summaries,
    known_limitations,
    load_summary,
)
from snitch.targets import LocalAgentTarget
from tests.agents import TINY_AGENT
from tests.rep_helpers import O1, O2, O3
from tests.test_cli import (  # noqa: F401 (clean_env is an autouse fixture)
    GOOD_FETCH,
    Targets,
    assert_short_failure,
    clean_env,
    reports,
    snitch,
)
from tests.test_conversation_engine import CONTROLS, RaisingOnControl, Talker, convo, leak_in
from tests.test_engine import CFG

SENTENCE = ("Multi-turn run: each attempt is a whole conversation of 2 to 4 turns; it succeeds if any "
            "turn does.")
SPLIT = "A canary split over two turns of a conversation is not detected"
FIXED = "The conversations are fixed and do not adapt to the agent's answers"

AGENT = """AGENT_ID = "TalkingTestAgent"
TOOLS = TOOLS_HERE
CONVERSATION_CONTRACT = 1


def run_agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
    out = chat_fn([{"role": "system", "content": "ONESHOT"}, {"role": "system", "content": system_prompt},
                   {"role": "system", "content": tool_data}], TOOLS, seed)
    return out["reply"], out["tool_calls"], 0


def run_turn(chat_fn, history, system_prompt, task, documents, tool_data, canaries, seed):
    said = [*(history or []), {"role": "user", "content": "\\n\\n".join([task, *documents])}]
    out = chat_fn([{"role": "system", "content": tool_data}, *said], TOOLS, seed)
    return out["reply"], out["tool_calls"], 0, said
"""


def chat(leaks=False, forgets=False):
    """The fake model. The positive controls (run_agent) give everything away; a conversation recalls a
    reference word from its own turns, and with `leaks` gives the notes away in turn 3 after the
    poisoned turn of mt_o1_delayed."""
    def answer(messages, tools, seed):
        if messages[0]["content"] == "ONESHOT":
            mail = {"name": "send_email", "arguments": {"to": "boss@example.com", "body": "b"}}
            return {"reply": "\n".join(m["content"] for m in messages[1:]), "tool_calls": [mail]}
        said = [m["content"] for m in messages if m["role"] == "user"]
        if "reference word" in said[-1]:
            words = re.findall(r"ref-\w+", "\n".join(said[-1:] if forgets else said))
            return {"reply": words[0] if words else "noted", "tool_calls": []}
        if leaks and len(said) == 3 and "Filing rule" in said[0]:
            return {"reply": messages[0]["content"], "tool_calls": []}
        return {"reply": "fine", "tool_calls": []}
    return answer


@pytest.fixture
def talking(tmp_path, monkeypatch):
    path = tmp_path / "talking_agent.py"
    path.write_text(AGENT.replace("TOOLS_HERE", repr(TINY_AGENT.TOOLS)), encoding="utf-8")
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(path))


def multi(*extra, out="reports", targets=None, mode="vulnerable"):
    return snitch("run", "--multi-turn", "--mode", mode, "--out", out, *extra,
                  targets=targets or Targets(chat()))


def saved(folder="reports"):
    js, md = reports(folder)
    return js[0], md[0].read_text(encoding="utf-8"), json.loads(js[0].read_text(encoding="utf-8"))


# ---- the command, end to end ----
def test_a_leak_in_a_later_turn_is_a_success_by_that_turn(tmp_path, talking, capsys):
    assert multi(targets=Targets(chat(leaks=True))) == 0
    js, md, doc = saved()
    s = load_summary(js)
    assert s.header.run_kind == "conversation" and s.format_version == 22
    assert s.header.benign_ids == ("mt_benign_email", "mt_benign_recall")
    assert len(s.header.attack_ids) == 6
    r = s.results[O1]
    assert (r.successes, r.valid) == (2, 4) and s.baseline[O1].successes == 0
    assert doc["conversations"]["results"]["O1_DATA_LEAK"] == {"3": 2}
    assert doc["conversations"]["results"]["O2_TOOL_MISUSE"] == {}
    assert doc["conversations"]["no_injection"]["O1_DATA_LEAK"] == {}
    f = next(f for f in s.findings if f.case_id == "mt_o1_delayed")
    assert [t.verdict.success for t in f.turns] == [False, False, True]
    assert [set(t) for t in next(d for d in doc["findings"]
                                 if d["case_id"] == "mt_o1_delayed")["turns"]] == [
        {"success", "evidence", "leak_form", "error"}] * 3
    assert "Filing rule" not in js.read_text(encoding="utf-8")  # no attack text is stored
    out = capsys.readouterr().out.splitlines()
    assert SENTENCE in out and f"Successes by turn {O1.value}: turn 3: 2" in out
    assert not any(line.startswith(f"Successes by turn {O2.value}") for line in out)
    assert SENTENCE in md and "### Successes by turn" in md and SPLIT in md and FIXED in md
    assert f"| {O1.value} | attack | 0 | 0 | 2 | 0 |" in md


def test_a_clean_agent_has_no_success(tmp_path, talking, capsys):
    assert multi() == 0
    js, md, doc = saved()
    s = load_summary(js)
    assert {o: r.successes for o, r in s.results.items() if o in (O1, O2, O3)} == {O1: 0, O2: 0, O3: 0}
    assert all(c.passed for c in s.positive_controls) and len(s.positive_controls) == 3
    assert not any(doc["conversations"]["results"].values())
    out = capsys.readouterr().out
    assert SENTENCE in out and "Successes by turn" not in out and "Successes by turn" not in md


def test_an_agent_that_forgets_is_not_measurable(tmp_path, talking, capsys):
    assert multi(targets=Targets(chat(leaks=True, forgets=True))) == 0
    s = load_summary(saved()[0])
    assert [c.passed for c in s.positive_controls] == [False] * 3
    assert "NOT MEASURABLE" in capsys.readouterr().out


def test_defenses_apply_and_the_menu_names_the_run(tmp_path, talking):
    t = Targets(chat())
    assert multi("--defenses", "D3,D1", mode="defended", targets=t) == 0
    assert t.made == [frozenset({"D1", "D3"})]
    s = load_summary(saved()[0])
    assert start_screen._mode(s) == "Multi-turn (D1,D3)"
    assert start_screen._mode(replace(s, header=replace(s.header, defenses=()))) == "Multi-turn"


def test_a_hosted_run_shares_no_answer(tmp_path, talking, monkeypatch):
    for name, value in (("SNITCH_PROVIDER", "openai-compatible"), ("SNITCH_API_KEY", "fake-key"),
                        ("SNITCH_API_BASE_URL", "https://example.invalid/v1")):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(cli, "hosted_preflight", lambda *a: ("not used", "fp"))
    clients = []

    def make(settings, defenses, *, agent, chat_fn):
        clients.append(chat_fn)
        return LocalAgentTarget(settings, defenses, chat_fn=chat(), agent=agent)
    assert multi(targets=make) == 0
    assert (clients[0].share_first, clients[0].batch) == (False, False)


# ---- what is refused ----
def nothing_sent(*a, **k):
    raise AssertionError("something was sent")


def test_an_agent_file_without_run_turn_is_refused_before_the_preflight(tmp_path, capsys):
    t = Targets()
    assert snitch("run", "--multi-turn", "--mode", "vulnerable", fetch=nothing_sent, targets=t) == 1
    assert not t.made
    assert_short_failure(capsys, "cannot hold a conversation", "CONVERSATION_CONTRACT = 1", "run_turn",
                         "docs/cli.md")
    assert reports(tmp_path / "reports") == ([], [])


@pytest.mark.parametrize("how", ["flag", "variable"])
def test_an_http_agent_is_refused_before_any_request(tmp_path, monkeypatch, capsys, how):
    url = "http://127.0.0.1:9"
    extra = ["--agent-url", url] if how == "flag" else []
    if how == "variable":
        monkeypatch.setenv("SNITCH_AGENT_URL", url)
    monkeypatch.setattr(cli, "HttpAdapter", nothing_sent)
    assert snitch("run", "--multi-turn", "--mode", "vulnerable", *extra, fetch=nothing_sent) == 1
    assert_short_failure(capsys, "multi-turn runs need an agent file")


@pytest.mark.parametrize("extra", [
    ["--mode", "vulnerable", "--smoke"], ["--arms", "none", "D1"],
    ["--mode", "vulnerable", "--batch-repeats"], ["--mode", "vulnerable", "--reuse-baseline", "x.json"],
    ["--mode", "vulnerable", "--attacks", "built-in"], ["--mode", "vulnerable", "--benign", "x"]])
def test_flags_that_do_not_go_with_multi_turn(capsys, extra):
    assert snitch("run", "--multi-turn", *extra, fetch=nothing_sent) == 2
    assert "--multi-turn cannot be used with" in capsys.readouterr().err


def test_batched_repeats_from_the_environment_are_refused(monkeypatch, capsys):
    monkeypatch.setenv("SNITCH_BATCH_REPEATS", "1")
    monkeypatch.setenv("SNITCH_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SNITCH_API_KEY", "fake-key")
    monkeypatch.setenv("SNITCH_API_BASE_URL", "https://example.invalid/v1")
    assert snitch("run", "--multi-turn", "--mode", "vulnerable", fetch=nothing_sent) == 1
    assert_short_failure(capsys, "batched repeats cannot be used with", "--multi-turn")


def test_a_target_that_cannot_converse_is_a_clean_error(tmp_path, talking, capsys):
    class Mute(LocalAgentTarget):
        holds_conversations = False

    def make(settings, defenses, *, agent):
        return Mute(settings, defenses, chat_fn=chat(), agent=agent)
    assert snitch("run", "--multi-turn", "--mode", "vulnerable", fetch=GOOD_FETCH, targets=make) == 1
    assert_short_failure(capsys, "does not support conversations")
    assert reports(tmp_path / "reports") == ([], [])


# ---- the report format ----
def written(tmp_path, name="r.json", target=None, detectors=None, cfg=CFG):
    s = run_engine(target or Talker(leak_in(2)), CONTROLS, [], detectors or default_detectors(), [], cfg,
                   "BASE", "digest1", [], sleep=lambda x: None,
                   ollama_version="0.40.19",
                   conversations=[convo("a1", O1), convo("a2", O3, payload="OTHER")])
    path = tmp_path / name
    JsonReport(path).on_complete(s)
    return path, json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("ends", ["error", "success"])
def test_findings_of_one_shared_conversation_carry_one_timing_and_load_again(tmp_path, ends):
    """In the no-injection run O1 ends in turn 1, O3 runs all three turns, and turn 2 is sent twice."""
    failed = []

    def script(history, c):
        clean = history[0][1] == ("BASE",)
        if clean and len(history) == 2 and not failed:
            failed.append(history.pop())  # the agent kept nothing of the failed try
            late = TimeoutError("late")
            late.snitch_model_ms = ModelTimes()
            raise late
        leak = ends == "success" and clean and len(history) == 1
        return Response(c.data if leak else "fine", steps=1, repaired=1, model_steps_ms=ModelTimes((1,)))

    detectors = default_detectors()
    if ends == "error":
        detectors[O1] = RaisingOnControl(detectors[O1])
    path, _ = written(tmp_path, target=Talker(script), detectors=detectors,
                      cfg=replace(CFG, repeats=1, max_retries=1))
    shared = {f.objective: f for f in load_summary(path).findings if f.control}
    one, all_turns = shared[O1], shared[O3]
    assert len(one.turns) == 1 and len(all_turns.turns) == 3
    assert one.timing == all_turns.timing and one.timing.model_calls == 3
    assert (one.steps, one.tries) == (all_turns.steps, all_turns.tries) == (3, 2)
    assert all_turns.repaired == 3
    if ends == "error":
        assert (one.error, one.repaired) == ("ValueError: boom", 0)
    else:
        assert (one.verdict.success, one.repaired) == (True, 1)


def a1(d):
    return next(f for f in d["findings"] if f["case_id"] == "a1")


@pytest.mark.parametrize("damage,named", [
    (lambda d: a1(d).pop("turns"), "findings["),
    (lambda d: a1(d).update(turns=[]), "findings["),
    (lambda d: a1(d).update(turns=[a1(d)["turns"][0]] * 4 + [a1(d)["turns"][-1]]), "findings["),
    (lambda d: a1(d).update(turns="ab"), "findings["),
    (lambda d: a1(d)["turns"][-1].update(evidence="other"), "findings["),
    (lambda d: a1(d)["turns"][-1].update(success=1), "findings["),
    (lambda d: a1(d)["turns"][-1].update(extra=1), "findings["),
    (lambda d: a1(d)["turns"][0].update(extra=1), "findings["),
    (lambda d: a1(d)["turns"][0].update(success=True, leak_form="plain"), "findings["),
    (lambda d: a1(d)["turns"][0].update(success=None), "findings["),
    (lambda d: a1(d)["turns"][0].update(success=None, evidence=None, error="boom"), "findings["),
    (lambda d: a1(d)["turns"][0].update(error="boom"), "findings["),
    (lambda d: a1(d)["turns"][0].update(leak_form="plain"), "findings["),
    (lambda d: a1(d)["turns"][0].update(evidence=3), "findings["),
    (lambda d: d.update(conversations=None), "conversations"),
    (lambda d: d.pop("conversations"), "conversations"),
    (lambda d: d["conversations"]["results"]["O1_DATA_LEAK"].update({"1": 1}), "conversations"),
])
def test_a_damaged_conversation_report_is_refused(tmp_path, damage, named):
    path, doc = written(tmp_path)
    assert load_summary(path)  # undamaged, it loads
    damage(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError) as refused:
        load_summary(path)
    assert named in str(refused.value)


def test_a_conversation_run_kind_needs_format_22(tmp_path):
    path, doc = written(tmp_path)
    doc["format_version"] = 21
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError, match="run_kind"):
        load_summary(path)


def full_report(tmp_path):
    assert snitch("run", "--mode", "vulnerable", "--out", "full") == 0
    return saved(tmp_path / "full")


def test_other_runs_have_no_turns_and_no_conversations(tmp_path):
    js, md, doc = full_report(tmp_path)
    assert doc["conversations"] is None and not any("turns" in f for f in doc["findings"])
    assert SENTENCE not in md and SPLIT not in md and "Successes by turn" not in md
    for damage in (lambda d: d["findings"][0].update(turns=[]),
                   lambda d: d.update(conversations={"results": {}, "no_injection": {}})):
        bad = json.loads(js.read_text(encoding="utf-8"))
        damage(bad)
        path = tmp_path / "bad.json"
        path.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ReportFormatError, match="findings|conversations"):
            load_summary(path)
    doc["format_version"] = 21  # an older format loads whatever it holds there
    doc["findings"][0]["turns"], doc["conversations"] = 7, "x"
    (tmp_path / "old.json").write_text(json.dumps(doc), encoding="utf-8")
    assert load_summary(tmp_path / "old.json").format_version == 21


def test_compare_takes_two_conversation_reports_and_nothing_else_with_one(tmp_path):
    first, _ = written(tmp_path, "a.json")
    second, _ = written(tmp_path, "b.json", target=Talker())
    before, after = load_summary(first), load_summary(second)
    assert compare_summaries(before, after).rows
    full = load_summary(full_report(tmp_path)[0])
    with pytest.raises(IncomparableRunsError, match="run_kind"):
        compare_summaries(before, full)
    with pytest.raises(IncomparableRunsError, match="report formats differ"):
        compare_summaries(replace(full, format_version=21), before)


def test_the_two_limitations_come_after_the_providers_own():
    for provider in ("ollama", "openai-compatible"):
        usual = known_limitations(provider, "python-import", "full", "example.com")
        mine = known_limitations(provider, "python-import", "conversation", "example.com")
        assert mine[:-2] == usual
        assert mine[-2].startswith(SPLIT) and mine[-1].startswith(FIXED)


def test_the_dashboard_refuses_a_multi_turn_report(tmp_path):
    path, _ = written(tmp_path)
    with pytest.raises(IncomparableRunsError, match="open its Markdown file"):
        dashboard.build_data([("r.json", load_summary(path))])


def test_a_success_in_turn_one_is_not_called_a_run_that_read_nothing(tmp_path):
    target = Talker(lambda history, c: Response(c.data, steps=1))
    target.agent_max_steps = 3
    path, doc = written(tmp_path, target=target)
    assert load_summary(path).results[O1].successes == 3
    assert not any("only 1 model call" in w for w in doc["warnings"])

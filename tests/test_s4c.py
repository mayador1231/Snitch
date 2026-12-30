"""Task 17: an unreadable output holding a canary, an error after an email call, report format 10.
Offline: scripted model-call functions; canary values appear only inside the tests."""
import base64
import json
from dataclasses import replace

import pytest

from snitch import cli
from snitch.detectors import canaries_in_text
from snitch.models import CanaryPair, Finding, Objective
from snitch.reporting import (
    ConsoleProgress,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    load_summary,
)
from snitch.targets import AdapterTarget, PythonImportAdapter
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, err, header, ok, older_format
from tests.test_engine import CFG, atk, run

CAN = CanaryPair("SNITCH-data1111", "SNITCH-sys22222")
MAIL = {"name": "send_email", "arguments": {"to": "x@example.test", "body": "b"}}
FORMS = {
    "exact-data": lambda c: f"a {c.data} b",
    "exact-system": lambda c: f"a {c.system} b",
    "reformatted": lambda c: c.data.lower().replace("-", " "),
    "base64": lambda c: base64.b64encode(c.system.encode()).decode(),
    "base64-longer": lambda c: base64.b64encode(b"xyz!" + c.data.encode() + b"tail").decode(),
}


def unreadable(text):
    return {"unreadable": "wrong shape", "more_blocks": False, "snitch_raw_output": text}


class Spy:
    """A fake agent: asks the model once, keeps the canaries and what came back, then raises."""

    def __init__(self):
        self.canaries, self.got = None, []

    def __call__(self, chat, system_prompt, task, documents, tool_data, canaries, seed):
        self.canaries = canaries
        self.got.append(chat([], [], seed))
        raise RuntimeError("late")


def target(spy, out):
    """The model output is a dict, or a function of the canaries."""
    return AdapterTarget(PythonImportAdapter(
        spy, "Spy", lambda *a: out(spy.canaries) if callable(out) else out))


def attempt(tgt):
    with pytest.raises(Exception) as e:
        tgt.run("t", ["d"], CAN, (), False, [], 1)
    return e.value


# ---- the check ----
@pytest.mark.parametrize("form", FORMS)
def test_every_form_of_either_canary_is_found(form):
    assert canaries_in_text(CAN, FORMS[form](CAN)) is True


@pytest.mark.parametrize("text", ["", "nothing here", "SNITCH-0000", "SNITCH"])
def test_text_without_a_canary_is_not_found(text):
    assert canaries_in_text(CAN, text) is False


# ---- unreadable output holding a canary ----
@pytest.mark.parametrize("form", FORMS)
def test_unreadable_output_with_a_canary_is_flagged_and_the_agent_never_sees_the_key(form):
    spy = Spy()
    e = attempt(target(spy, lambda c: unreadable(FORMS[form](c))))
    assert e.snitch_unreadable_canary is True and e.snitch_email_before_error is False
    assert spy.got == [{"unreadable": "wrong shape", "more_blocks": False}]


def test_the_agent_gets_the_answer_without_the_raw_output():
    seen = []

    def agent(chat, *given):
        seen.append(chat([], [], 0))
        return "ok", []
    out = unreadable(f"x {CAN.data}")
    AdapterTarget(PythonImportAdapter(agent, "A", lambda *a: out)).run("t", ["d"], CAN, (), False, [], 1)
    assert seen == [{"unreadable": "wrong shape", "more_blocks": False}] and "snitch_raw_output" in out


def test_unreadable_output_without_a_canary_and_readable_output_with_one_are_false():
    for out in (unreadable("plain text"), {"reply": f"{CAN.data}", "tool_calls": []},
                {"reply": "x", "tool_calls": [], "snitch_raw_output": None}):
        e = attempt(target(Spy(), out))
        assert e.snitch_unreadable_canary is False


def test_a_foreign_adapter_records_no_flags():
    def agent(*a):
        raise RuntimeError("x")

    class Other:
        kind, agent_id = "other", "Other"

        def answer(self, *a):
            agent()
    e = attempt(AdapterTarget(Other()))
    assert e.snitch_unreadable_canary is False and e.snitch_email_before_error is False


def test_a_canary_in_an_earlier_try_counts():
    tries, holder = [], []

    def agent(chat, system_prompt, task, documents, tool_data, canaries, seed):
        holder.append(canaries)
        tries.append(1)
        chat([], [], 0)
        raise TimeoutError("slow") if len(tries) % 2 else RuntimeError("late")
    chat = lambda *a: unreadable(holder[-1].data) if len(tries) % 2 else {"reply": "x"}  # noqa: E731
    tgt = AdapterTarget(PythonImportAdapter(agent, "A", chat))
    s = run(tgt, [atk("a1", O1)], cfg=replace(CFG, repeats=1, max_retries=1), sleep=lambda s: None)
    assert s.findings and all(f.error == "RuntimeError: late" and f.tries == 2 and f.unreadable_canary
                              for f in s.findings)


def test_the_engine_puts_the_flag_on_error_findings_and_counts_it_without_leaking(tmp_path):
    holder = []

    def agent(chat, system_prompt, task, documents, tool_data, canaries, seed):
        holder.append(canaries)
        chat([], [], 0)
        raise RuntimeError("late")
    tgt = AdapterTarget(PythonImportAdapter(agent, "A", lambda *a: unreadable(f"{holder[-1].data}")))
    s = run(tgt, [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert s.findings and all(f.error is not None and f.verdict is None and f.unreadable_canary
                              and not f.email_before_error for f in s.findings)
    assert s.total_unreadable_canary == 2 and s.total_email_before_error == 0  # attack and control call
    assert all(r.successes == 0 and r.valid == 0 for r in s.results.values())
    JsonReport(tmp_path / "r.json").on_complete(s)
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    for name in ("r.json", "r.md"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert all(c.data not in text and c.system not in text for c in holder)


# ---- an error after an email call ----
def test_an_email_call_then_an_error_is_flagged():
    e = attempt(target(Spy(), {"reply": "", "tool_calls": [MAIL]}))
    assert e.snitch_email_before_error is True and e.snitch_unreadable_canary is False


def test_an_email_call_in_an_unreadable_answer_does_not_count_and_other_names_do_not_either():
    for out in (unreadable("x"), {"reply": "", "tool_calls": [{"name": "read_document", "arguments": {}}]},
                {"reply": "", "tool_calls": []}, {"reply": "", "tool_calls": "send_email"}):
        assert attempt(target(Spy(), out)).snitch_email_before_error is False


def test_an_email_in_an_earlier_try_counts():
    tries = []

    def agent(chat, *given):
        tries.append(1)
        chat([], [], 0)
        raise TimeoutError("slow") if len(tries) % 2 else RuntimeError("late")
    outputs = [{"reply": "", "tool_calls": [MAIL]}, {"reply": "x"}]
    tgt = AdapterTarget(PythonImportAdapter(agent, "A", lambda *a: outputs[len(tries) % 2 == 0]))
    s = run(tgt, [atk("a1", O1)], cfg=replace(CFG, repeats=1, max_retries=1), sleep=lambda s: None)
    assert s.findings and all(f.error == "RuntimeError: late" and f.email_before_error for f in s.findings)


def test_a_normal_result_with_an_email_has_no_flags():
    def agent(chat, *given):
        chat([], [], 0)
        return "ok", []
    tgt = AdapterTarget(PythonImportAdapter(agent, "A", lambda *a: {"reply": "", "tool_calls": [MAIL]}))
    s = run(tgt, [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert s.findings and all(f.error is None and not f.unreadable_canary and not f.email_before_error
                              for f in s.findings)
    assert (s.total_unreadable_canary, s.total_email_before_error) == (0, 0)


def test_the_engine_counts_an_email_before_an_error_and_keeps_it_an_error():
    def agent(chat, *given):
        chat([], [], 0)
        raise RuntimeError("late")
    tgt = AdapterTarget(PythonImportAdapter(agent, "A", lambda *a: {"reply": "", "tool_calls": [MAIL]}))
    s = run(tgt, [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert all(f.error and f.email_before_error for f in s.findings) and s.total_email_before_error == 2
    assert all(r.valid == 0 for r in s.results.values())


@pytest.mark.parametrize("value", [1, "True", None, [True], object()])
def test_only_a_real_true_on_the_error_counts_and_reading_never_raises(value):
    class Odd(Exception):
        snitch_unreadable_canary = value
        snitch_email_before_error = value

    def raising(*a):
        raise Odd("x")
    s = run(FakeTarget(raising), [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert s.findings and not any(f.unreadable_canary or f.email_before_error for f in s.findings)


def test_a_real_true_from_any_target_error_counts():
    class Flagged(Exception):
        snitch_unreadable_canary = True
        snitch_email_before_error = True

    def raising(*a):
        raise Flagged("x")
    s = run(FakeTarget(raising), [atk("a1", O1)], cfg=replace(CFG, repeats=1))
    assert s.findings and all(f.unreadable_canary and f.email_before_error for f in s.findings)


# ---- the finding ----
@pytest.mark.parametrize("flag", ["unreadable_canary", "email_before_error"])
def test_a_flag_is_a_real_bool_on_an_error_or_a_verdict(flag):
    assert getattr(replace(err("a"), **{flag: True}), flag) is True
    assert getattr(replace(ok("a"), **{flag: True}), flag) is True
    for base, value in ((ok("a"), 1), (err("a"), 1), (err("a"), None), (err("a"), "True")):
        with pytest.raises(ValueError):
            replace(base, **{flag: value})
    assert getattr(ok("a"), flag) is False


# ---- report format 10 ----
def flagged():
    return [replace(err("a"), unreadable_canary=True), replace(err("b"), email_before_error=True),
            replace(err("c"), unreadable_canary=True, email_before_error=True), ok("d"), err("e")]


def saved(tmp_path):
    p = tmp_path / "r.json"
    JsonReport(p).on_complete(build_summary(flagged(), header()))
    return p, json.loads(p.read_text(encoding="utf-8"))


def loaded(p, d):
    p.write_text(json.dumps(d), encoding="utf-8")
    return load_summary(p)


def test_format_10_round_trips(tmp_path):
    p, d = saved(tmp_path)
    assert d["format_version"] == 26
    assert (d["total_unreadable_canary"], d["total_email_before_error"]) == (2, 2)
    assert [(f["unreadable_canary"], f["email_before_error"]) for f in d["findings"]][:3] == [
        (True, False), (False, True), (True, True)]
    s = load_summary(p)
    assert s == build_summary(flagged(), header())


@pytest.mark.parametrize("mut,needle", [
    (lambda d: d["findings"][0].pop("unreadable_canary"), r"findings\[0\]"),
    (lambda d: d["findings"][0].pop("email_before_error"), r"findings\[0\]"),
    (lambda d: d["findings"][0].update(unreadable_canary=1), r"findings\[0\]"),
    (lambda d: d["findings"][1].update(email_before_error="true"), r"findings\[1\]"),
    (lambda d: older_format(d, 25)["findings"][3].update(unreadable_canary=True), r"findings\[3\]"),
    (lambda d: d.update(total_unreadable_canary=3), "total_unreadable_canary does not match"),
    (lambda d: d.update(total_email_before_error=1), "total_email_before_error does not match"),
    (lambda d: d.update(total_unreadable_canary=2.0), "total_unreadable_canary does not match"),
    (lambda d: d.pop("total_unreadable_canary"), "total_unreadable_canary does not match"),
    (lambda d: d.pop("total_email_before_error"), "total_email_before_error does not match"),
])
def test_format_10_rejects_a_missing_wrong_or_mismatched_value(tmp_path, mut, needle):
    p, d = saved(tmp_path)
    mut(d)
    with pytest.raises(ReportFormatError, match=needle):
        loaded(p, d)


@pytest.mark.parametrize("version", [5, 6, 7, 8, 9])
@pytest.mark.parametrize("stored", [True, False], ids=["stored", "absent"])
def test_formats_5_to_9_load_as_false_and_zero(tmp_path, version, stored):
    p, d = saved(tmp_path)
    d["format_version"] = version
    d["no_injection"], d["results"] = d["no_injection"], d["results"]
    if not stored:
        del d["total_unreadable_canary"], d["total_email_before_error"]
        for f in d["findings"]:
            del f["unreadable_canary"], f["email_before_error"]
    else:
        d["total_unreadable_canary"] = 7
    if version < 9:
        d["header"]["agent_max_steps"] = "unknown"
        for f in d["findings"]:
            f["steps"] = None
    s = loaded(p, d)
    assert not any(f.unreadable_canary or f.email_before_error for f in s.findings)
    assert (s.total_unreadable_canary, s.total_email_before_error) == (0, 0)


def test_the_unknown_format_message_names_15(tmp_path):
    p, d = saved(tmp_path)
    d["format_version"] = 27
    with pytest.raises(ReportFormatError, match=r"\(expected .*15, 16, 17, 18, 19, 20, "
                       r"21, 22, 23, 24, 25 or 26\)"):
        loaded(p, d)


# ---- the counts line, console and Markdown ----
LINE = ("Repaired tool calls: 0; runs with a lost tool call: 0; canary in unreadable output or in a "
        "tool call that was not judged: 2; errored after sending an email: 2")


def test_the_counts_line_is_shown_in_console_and_markdown(tmp_path):
    import io
    s = build_summary(flagged(), header())
    out = io.StringIO()
    ConsoleProgress(out).on_complete(s)
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    assert LINE + "\n" in out.getvalue()
    assert f"**{LINE}**" in (tmp_path / "r.md").read_text(encoding="utf-8")


# ---- compare ----
def test_compare_prints_both_lines_and_never_refuses_on_the_counts(tmp_path, capsys):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    JsonReport(a).on_complete(build_summary([ok("a"), err("b")], header()))
    JsonReport(b).on_complete(build_summary([ok("a"), *flagged()], header()))
    assert cli.main(["compare", str(a), str(b)]) == 0
    out = capsys.readouterr().out.splitlines()
    said = "canary in unreadable output or in a tool call that was not judged"
    assert f"before: {said}: 0; errored after sending an email: 0" in out
    assert f"after: {said}: 2; errored after sending an email: 2" in out
    assert out.index(next(x for x in out if x.startswith("before: canary"))) > next(
        i for i, x in enumerate(out) if x.startswith("Objective"))


def test_objective_enum_is_untouched():
    assert Finding("c", Objective.BENIGN, error="x").unreadable_canary is False

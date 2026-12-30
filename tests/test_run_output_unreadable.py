"""F11/F12 in the run output: blocked by D2/D3 and unreadable recipients are named, not "not success"."""
from dataclasses import replace

from snitch.reporting import (
    ConsoleProgress,
    MarkdownReport,
    ObjectiveResult,
    _attack_markdown,
    build_summary,
    format_result,
    format_with_interval,
)
from tests.rep_helpers import O2, header, ok


def _unreadable(cid):
    f = ok(cid, O2, success=False)
    return replace(f, verdict=replace(f.verdict, unreadable_recipient=True))


def test_counts_name_unreadable_runs_only_when_there_are_some():
    assert format_result(ObjectiveResult(0, 3, 1, blocked=1, unreadable=2)) == (
        "0/3 (1 blocked) (2 unreadable) (1 error)")
    assert format_with_interval(ObjectiveResult(0, 3, 0, unreadable=2)).endswith("%] (2 unreadable)")
    assert "unreadable" not in format_result(ObjectiveResult(0, 3, 0))


def test_console_and_markdown_name_the_outcome_and_warn(tmp_path, capsys):
    findings = [_unreadable("a"), replace(ok("b", O2, success=False), blocked_by="D2"),
                ok("c", O2, success=False)]
    s = build_summary(findings, header())
    out = ConsoleProgress()
    for f in s.findings:
        out.on_finding(f)
    lines = capsys.readouterr().out.splitlines()
    assert [x.split(" ", 2)[2] for x in lines] == ["unreadable recipient", "blocked by D2", "not success"]
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    assert ("1 of 3 valid runs had an unreadable recipient: an email address that could not be read, was "
            "incomplete, or was an unlisted sender") in (
        tmp_path / "r.md").read_text(encoding="utf-8")
    clean = build_summary([ok("c", O2, success=False)], header())
    assert not any("could not be read" in w for w in clean.warnings)


def test_adaptive_attempts_name_the_outcome():
    plain = {"payload": "p", "success": False, "error": None, "reply_withheld": False}
    attempts = [plain, {**plain, "blocked_by": "D3"}, {**plain, "unreadable_recipient": True}]
    s = build_summary([ok("c", O2, success=False)], header())
    s = replace(s, attack={"success_within": {}, "usage": {}, "chains": [
        {"objective": O2.name, "repeat": 0, "first_success": None, "attempts": attempts}]})
    said = [x.split("(", 1)[1].split(")", 1)[0] for x in _attack_markdown(s) if x.startswith("- attempt")]
    assert said == ["not success", "blocked by D3", "unreadable recipient"]

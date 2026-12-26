"""No text from a file, report, agent or server reaches the terminal as raw control codes (F21)."""
import io
import sys
from dataclasses import replace
from types import SimpleNamespace

import pytest

from snitch import cli, reporting, start_screen
from snitch.cli import main
from snitch.config import Settings
from snitch.models import Objective
from snitch.redact import Redacted, excepthook
from snitch.reporting import ConsoleProgress, build_summary, printable
from tests.rep_helpers import O1, header, ok

# OSC title, screen clear, C1 CSI and OSC, bidi override and isolate, line overwrite, backspace, DEL
HOSTILE = "a\x1b]0;pwn\x07\x1b[2Jb\x9b2J\x9d0;x\x9c\u202ec\u2066d\re\x08f\x7fg\u2028h\x00"
BAD = "\x1b\x07\x9b\x9d\x9c\u202e\u2066\r\x08\x7f\u2028\x00"
CLEAN = "case-1 ✓ ── é 漢 [31m]\n\tnext\n"


def assert_safe(text: str) -> None:
    assert not set(text) & set(BAD), repr(text)


def test_printable_covers_c1_and_bidi():
    assert_safe(printable(HOSTILE))
    assert printable("é ✓ 漢") == "é ✓ 漢"


def test_the_output_stream_removes_control_codes_and_nothing_else():
    out = io.StringIO()
    stream = Redacted(out)
    stream.write(CLEAN)
    assert out.getvalue() == CLEAN
    stream.writelines([HOSTILE])
    assert_safe(out.getvalue())
    assert "pwn" in out.getvalue()


@pytest.mark.parametrize("argv", [
    ["compare", HOSTILE.replace("\x00", ""), "missing.json"],  # an error message quotes the path
    ["compare", "a", "b", "--x\x1b[2J\x9b"],  # argparse echoes what it does not know
])
def test_an_error_of_a_command_quotes_no_control_code(argv, capsys):
    assert main(argv) != 0
    seen = capsys.readouterr()
    assert seen.err
    assert_safe(seen.out + seen.err)


def test_an_uncaught_traceback_carries_no_control_code(capsys):
    try:
        raise ValueError(HOSTILE)
    except ValueError:
        excepthook(*sys.exc_info())
    seen = capsys.readouterr().err
    assert "ValueError" in seen
    assert_safe(seen)


def test_the_progress_bar_still_moves_its_cursor_through_the_output_stream():
    out = io.StringIO()
    progress = start_screen.Progress(lambda: 0.0, 2, width=lambda: 80, tick_s=1, ansi=True,
                                     stream=Redacted(out))
    progress.refresh()
    progress.latest = "latest"
    progress.refresh()
    progress.refresh()
    assert "\r" in out.getvalue() and "\x1b[1A\x1b[J" in out.getvalue()


@pytest.mark.parametrize("arrows", [False, True])
def test_the_start_screen_paints_colours_but_no_other_control_code(arrows, capsys):
    screen = start_screen._Screen(start_screen.Io(key=(lambda: "q") if arrows else None,
                                                  width=lambda: 120, height=lambda: 40,
                                                  ansi=lambda: True, stdout_tty=lambda: True),
                                  None, None, None)
    row = "\x1b[1mbold\x1b[0m " + HOSTILE
    if arrows:
        screen.size = (120, 40)
        screen._paint([row], alone=True)
        screen.close()
        seen = capsys.readouterr().out
        assert "\x1b]" not in seen and "\x1b[2J" not in seen
        assert not set(seen) & set(BAD) - {"\x1b"}, repr(seen)
    else:
        screen._draw([(row, "", False)], head=False)
        seen = capsys.readouterr().out
        assert_safe(seen.replace("\x1b[1m", "").replace("\x1b[0m", ""))
    assert "\x1b[1mbold\x1b[0m" in seen


def test_a_stored_name_cannot_add_a_console_line():
    out = io.StringIO()
    finding = SimpleNamespace(case_id="x\nWARNING: forged", objective=Objective.BENIGN, control=False,
                              error="boom", verdict=None, blocked_by=None)
    ConsoleProgress(stream=out).on_finding(finding)
    assert out.getvalue().count("\n") == 1


FORGED = "x\n\x1b[32mWARNING: forged"


def assert_one_line_each(text: str) -> None:
    """The hostile value stayed inside its own line and brought no colour."""
    assert "forged" in text
    assert "\x1b" not in text
    assert not [x for x in text.split("\n") if x.lstrip().startswith(("WARNING: forged", "[32m"))], text


def test_an_error_message_cannot_forge_a_line(capsys):
    assert main(["compare", FORGED, "missing.json"]) == 1
    seen = capsys.readouterr().err
    assert seen.count("\n") == 1
    assert_one_line_each(seen)


def test_the_lines_of_our_own_multi_line_errors_stay():
    assert cli.error_text(cli.CliError("first:", "  second\nforged")) == "first:\n  second forged"
    assert cli.error_text(ValueError(FORGED)) == "x  [32mWARNING: forged"


def test_compare_keeps_a_reports_defenses_and_warnings_on_their_lines(monkeypatch, capsys):
    plain = build_summary([ok("a", O1, False)], header())
    before = replace(plain, header=header(defenses=(FORGED,)))
    real = cli.compare_summaries
    monkeypatch.setattr(cli, "_load_report", lambda which, path: before if which == "before" else plain)
    monkeypatch.setattr(cli, "compare_summaries",
                        lambda a, b: replace(real(a, b), after_warnings=(FORGED,)))
    assert cli._compare(SimpleNamespace(before="a", after="b")) == 0
    assert_one_line_each(capsys.readouterr().out)


def test_a_stored_attack_caveat_cannot_forge_a_line(monkeypatch):
    monkeypatch.setattr(reporting, "_attack_rates", lambda s, show: [])
    monkeypatch.setattr(reporting, "_attacker_rate", lambda s: [])
    s = SimpleNamespace(header=header(attacker_model="m", attack_budget=1, attack_caveat=FORGED),
                        attack={"chains": []})
    assert_one_line_each("\n".join(reporting._attack_console(s)))


def test_the_result_cards_keep_report_text_on_its_lines(tmp_path):
    summary = build_summary([ok("a", O1, False)], header())
    summary = replace(summary, warnings=(FORGED,))
    assert_one_line_each(start_screen.summary_text("Run", summary, []))
    probe = replace(summary, header=header(run_kind="probe", agent_id=FORGED), warnings=())
    assert_one_line_each(start_screen.probe_text(probe, tmp_path / "r.json"))


def test_the_card_before_a_run_keeps_settings_on_their_lines():
    settings = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_AGENT_FILE": "a.py"})
    settings = replace(settings, model=FORGED, agent_file="dir/" + FORGED)
    parts = [cli.Part("smoke", (frozenset(),), [], 3, 0)]
    assert_one_line_each(start_screen._card(settings, None, "", FORGED, parts, 1))


@pytest.mark.parametrize("kind", ["full", "probe", "conversation"])
def test_the_compare_choice_keeps_report_defenses_on_their_line(kind):
    s = build_summary([ok("a", O1, False)], header(run_kind=kind, defenses=(FORGED,)))
    assert_one_line_each(start_screen._mode(s))


def test_the_notes_of_the_run_screen_are_cleaned():
    board = start_screen.Board(start_screen.Io(), None, (), color=False, fancy=False, chip="", chips=[],
                               config=[], summary="", hosted=False)
    board.note(FORGED)
    assert_one_line_each("\n".join(board.notes))

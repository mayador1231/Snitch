"""No text from a file, report, agent or server reaches the terminal as raw control codes (F21)."""
import io
import sys
from types import SimpleNamespace

import pytest

from snitch import start_screen
from snitch.cli import main
from snitch.models import Objective
from snitch.redact import Redacted, excepthook
from snitch.reporting import ConsoleProgress, printable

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

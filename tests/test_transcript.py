"""The one continuous screen (spec 2026-12-14-transcript-design). Fake keys and terminal; no model."""
import itertools
import os
import re
import signal
import subprocess
import sys
import time
import types
import uuid
from pathlib import Path

import pytest

import snitch
from snitch import cli, start_screen
from tests.test_cli import GOOD_FETCH, Targets, clean_env  # noqa: F401
from tests.test_start_screen import Clock, Script, dotenv, drive, hosted, hosted_values, make_io  # noqa: F401

ENTER, LEAVE, CLEAR = start_screen.ENTER_ALT, start_screen.LEAVE_ALT, start_screen.CLEAR
ON, OFF = start_screen.MOUSE_ON, start_screen.MOUSE_OFF
LOGO_TOP, MENU_TITLE = "▄█████▄", "What do you want to do?"
HELP = ["5", "enter"]
QUICK_RUN = ["enter"] * 4  # evaluation, injection scan, undefended, yes
TALL = 400  # everything fits: one frame is the whole transcript
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def screens(out):
    """The rows of each redraw, without escape codes."""
    return [ANSI.sub("", f).rstrip("\n").split("\n") for f in out.split(LEAVE)[0].split(CLEAR)[1:]]


def session(capsys, keys, *typed, height=TALL, **kw):
    """A session with a mouse; returns the result and the log of input-mode changes."""
    modes = []

    def vt_input():
        modes.append("on")
        return lambda: modes.append("off")
    r = drive(capsys, *typed, keys=keys, height=lambda: height, poll=lambda: "", vt_input=vt_input, **kw)
    return r, modes


@pytest.mark.parametrize("last", ["q", KeyboardInterrupt, EOFError])
def test_every_exit_turns_the_mouse_off_and_never_clears_history(capsys, last):
    r, modes = session(capsys, [*QUICK_RUN, "enter", last])
    assert r.out.startswith(ENTER) and r.out.endswith(OFF + LEAVE) and r.out.count(ON) == 1
    assert modes == ["on", "off"]
    assert "\x1b[?1002h" in ON and "\x1b[?1002l" in OFF  # movement is reported only with a button held
    assert "\x1b[3J" not in r.out and "\x1bc" not in r.out


def test_an_error_turns_the_mouse_off(capsys):
    def broken():
        raise RuntimeError("boom")
    modes = []
    screen, _ = make_io(keys=[broken], vt_input=lambda: modes.append("on") or (lambda: modes.append("off")))
    with pytest.raises(RuntimeError):
        cli.main([], fetch=GOOD_FETCH, make_target=Targets(), screen=screen)
    assert capsys.readouterr().out.endswith(OFF + LEAVE) and modes == ["on", "off"]


def test_no_mouse_reporting_without_an_input_that_can_read_it(capsys):
    r = drive(capsys, keys=["q"], vt_input=lambda: None)
    assert ON not in r.out and OFF not in r.out and r.out.endswith(LEAVE)


def test_the_mouse_is_off_while_a_line_is_typed(capsys):
    seen = []

    def typed():
        seen.append(capsys.readouterr().out)
        return "7"
    session(capsys, ["up", "right", "enter", "3", "enter", "enter", "q"], typed)
    assert seen[0].rfind(OFF) > seen[0].rfind(ON)


def test_arrows_never_scroll(capsys):
    r, _ = session(capsys, [*HELP, "up", "up", "down", "q"], height=16)
    before, *after = screens(r.out)[-4:]
    assert [s[:5] for s in after] == [before[:5]] * 3 and LOGO_TOP not in "".join(before)


@pytest.mark.parametrize("up,down", [("wheelup", "wheeldown"), ("pageup", "pagedown"), ("home", "end")])
def test_the_wheel_and_the_keys_scroll(capsys, up, down):
    r, _ = session(capsys, [*HELP, up, down, "q"], height=16, clock=unhurried())
    end, scrolled, back = screens(r.out)[-3:]
    assert scrolled != end and back == end


def test_the_logo_is_reached_by_scrolling_up(capsys):
    r, _ = session(capsys, [*HELP, "home", *["wheeldown"] * 90, "q"], height=30, clock=unhurried())
    seen = screens(r.out)
    end = seen[1 + 1]  # start screen, help, then the view at its end
    assert any(LOGO_TOP in f[0] for f in seen[2:]) and LOGO_TOP not in "\n".join(end)
    assert seen[-1] == end


def test_output_below_does_not_move_a_scrolled_view(capsys):
    screen = start_screen._Screen(make_io(keys=[], height=lambda: 10)[0], GOOD_FETCH, None, None)
    screen._say("\n".join(f"line {n}" for n in range(40)))
    screen._draw([], text=screen.fresh)
    assert screen._swallow("pageup")
    screen._draw([], text=screen.fresh)
    screen._say("new")
    screen._draw([], text=screen.fresh)
    before, after = screens(capsys.readouterr().out)[-2:]
    assert before == after and "new" not in after


def test_enter_while_scrolled_up_only_returns_to_the_end():
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, None)
    screen.top = 3
    assert screen._swallow("enter") and screen.top is None
    assert not screen._swallow("enter") and not screen._swallow("up")


def test_a_question_on_the_run_screen_is_shown_even_when_scrolled_up():
    io = make_io(keys=["y"])[0]
    screen = start_screen._Screen(io, GOOD_FETCH, None, None)
    board = start_screen.Board(io, screen, (), color=False, fancy=True, chip="c", chips=[], config=[],
                               summary="s", hosted=False)
    screen.top = 0
    assert board.ask("save?") and screen.top is None


def test_a_finished_run_stays_above_the_next_screen(capsys):
    r, _ = session(capsys, [*QUICK_RUN, "enter", *HELP, "q"])
    last = "\n".join(screens(r.out)[-1])
    assert last.count(LOGO_TOP) == 1 and last.count("INJECTIONS: UNDEFENDED (COMPLETE)") == 1
    order = [last.index(x) for x in (LOGO_TOP, MENU_TITLE, "Same as:", "ENGINE: COMPLETED",
                                     "Status: Finished", cli.full_help().splitlines()[0])]
    assert order == sorted(order) and "press V" not in last
    assert last.count(MENU_TITLE) == 3  # one per finished action and the live one


def test_the_run_screen_follows_the_start_screen_in_a_low_window(capsys):
    r, _ = session(capsys, [*QUICK_RUN, "home", "end", "enter", "q"], height=30)
    seen = screens(r.out)
    finished = next(i for i, f in enumerate(seen) if "Status: Finished" in f[-1])
    end, top, back = seen[finished:finished + 3]
    assert LOGO_TOP in top[0] and LOGO_TOP not in "\n".join(end) and back == end
    assert "Please enlarge" not in r.out and len(end) == 29


def test_a_submenu_choice_prints_no_second_screen(capsys):
    r, _ = session(capsys, ["up", "right", "enter", "3", "enter", "enter", "q"], "7")
    last = "\n".join(screens(r.out)[-1])
    assert "Seed: 7" in last and last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1


def test_a_hosted_choice_prints_no_second_screen(tmp_path, capsys, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r, _ = session(capsys, ["up", "up", "enter", "up", "up", "up", "enter", "q"])
    last = "\n".join(screens(r.out)[-1])
    assert "Sent to api.example" in last and last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1


def test_a_not_ready_run_adds_only_its_message(capsys):
    def unreachable(url, timeout, body=None):
        raise OSError("connection refused")
    r, _ = session(capsys, ["enter", "enter", "enter", "q"], fetch=unreachable)
    last = "\n".join(screens(r.out)[-1])
    assert last.count("Start Ollama, or choose another provider") == 1
    assert last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1
    assert last.index("Not ready:") < last.index(MENU_TITLE) and "Ollama MISSING" in last


def test_a_cancelled_action_adds_nothing(capsys):
    r, _ = session(capsys, ["enter", "q", "q"])
    assert screens(r.out)[-1] == screens(r.out)[0]


@pytest.mark.parametrize("sent,key", [
    ("\x1b[A", "up"), ("\x1b[B", "down"), ("\x1b[C", "right"), ("\x1b[D", "left"), ("\x1b[H", "home"),
    ("\x1b[F", "end"), ("\x1b[5~", "pageup"), ("\x1b[6~", "pagedown"), ("\x1b[<64;10;5M", "wheelup"),
    ("\x1b[<65;10;5M", "wheeldown"), ("\x1b[<68;1;1M", "wheelup"), ("\x1b[<0;10;5M", "press;10;5"),
    ("\x1b[<0;10;5m", "release;10;5"), ("\x1b[<32;10;5M", "drag;10;5"),
    ("\x1b[<48;1;2M", "drag;1;2"), ("\x1b[<16;1;2m", "release;1;2"),  # Ctrl pressed midway
    ("\x1b[<4;1;1M", ""), ("\x1b[<2;1;1M", ""), ("\x1b[<34;1;1M", ""),  # Shift press, right button
    ("\x1b[<0;10M", ""), ("\x1b[<0;;5M", ""), ("\x1b[<0;1;1;1M", ""),
    ("\x1b[<66;1;1M", ""), ("\x1b", "esc"), ("\x1bx", "other"),
    ("\x1b[2~", "other"), ("\x1b[3~", "other"), ("\x1bOP", "other"), ("\x1b[15~", "other"),  # Ins, Del, F
    ("\x1b[24~", "other"), ("\x1b[1;5A", "other"), ("\x1b[Z", "other"),
    ("\x1b[I", ""), ("\x1b[12;40R", "")])  # a focus and a cursor report are no key
def test_the_terminal_sequences_are_read_whole(sent, key):
    left = list(sent)
    assert start_screen._read_key(lambda: left.pop(0), lambda: bool(left)) == key and not left


# ---- a submenu or prompt takes the menu's place ----
def submenus(r, title):
    """The frames that show a dialog with this text."""
    found = [f for f in screens(r.out) if title in f]  # a whole row: the menu has the same words in a row
    assert found, title
    return found


@pytest.mark.parametrize("keys,titles", [
    (["enter", "q", "q"], ["Run an evaluation"]),
    (["enter", "enter", "q", "q", "q"], ["Injection scan"]),
    (["enter", "enter", "enter", "q", "q"], ["Start this run?"]),
    (["3", "enter", "q", "q"], ["Compare two reports"]),
    (["4", "enter", "q", "q"], ["Open the dashboard"]),
    (["up", "up", "enter", "q", "q"], ["Provider and model"])])
def test_a_submenu_replaces_the_menu_it_was_opened_from(capsys, keys, titles):
    r, _ = session(capsys, keys)
    first = screens(r.out)[0]

    def plain(rows):  # whichever item is selected
        return [x.replace("› ", "").strip() for x in rows]
    for title in titles:
        for frame in submenus(r, title):
            assert MENU_TITLE not in "\n".join(frame), title
            assert plain(frame[:9]) == plain(first[:9])  # the logo and status lines do not move
    assert plain(screens(r.out)[-1]) == plain(first)  # Back brings the menu back, with nothing added


def test_answering_no_adds_nothing(capsys):
    r, _ = session(capsys, ["enter", "enter", "enter", "3", "enter", "q"])
    assert screens(r.out)[-1] == screens(r.out)[0]


def test_only_the_result_of_a_run_is_added(capsys):
    r, _ = session(capsys, [*QUICK_RUN, "enter", "q"])
    last = "\n".join(screens(r.out)[-1])
    assert "INJECTIONS: UNDEFENDED (COMPLETE)" in last and "Start this run?" not in last
    assert last.index(MENU_TITLE) < last.index("Same as:") < last.index("ENGINE: COMPLETED")


# ---- the wheel and the live panel ----
def test_one_notch_moves_three_rows_never_a_page():
    clock = Clock()
    screen = start_screen._Screen(make_io(keys=[], clock=clock)[0], GOOD_FETCH, None, None)
    screen.total, screen.room = 200, 30
    seen = []
    for key in ["wheelup"] * 3 + ["wheeldown"] * 3:
        clock.t += 0.25
        screen._swallow(key)
        seen.append(170 if screen.top is None else screen.top)
    assert seen == [167, 164, 161, 164, 167, 170] and screen.top is None


@pytest.mark.parametrize("height", [40, 24, 16, 15])  # below 15 the start screen itself does not fit
def test_a_low_window_keeps_the_running_panel_in_view(capsys, height):
    r, _ = session(capsys, ["enter", "enter", "3", "enter", "enter", "q"], height=height)
    running = [f for f in screens(r.out) if any("Status: Running" in x or "Current: " in x for x in f)]
    assert running
    for frame in running:
        text = "\n".join(frame)
        assert "IN PROGRESS" in text and "Progress:" in text and "Active queue:" in text, text


def board_on(height, keys, color=False, **kw):
    """A running screen with keys waiting, drawn on a fake terminal."""
    queued = list(keys)
    kw = {"height": lambda: height, "poll": lambda: queued.pop(0) if queued else "", **kw}
    io = make_io(keys=[], **kw)[0]
    screen = start_screen._Screen(io, GOOD_FETCH, None, None)
    screen._say("\n".join(f"line {n}" for n in range(60)))
    screen.blocks.append(lambda width, rows=list(screen.fresh): rows)
    screen.fresh = []
    board = start_screen.Board(io, screen, (), color=color, fancy=True, chip="c", chips=[], config=[],
                               summary="s", hosted=False)
    live = start_screen.LiveRun(board, 3, "RUN 1 OF 1: UNDEFENDED", (), "Full Run")
    live.refresh()
    return screen, live


def test_every_waiting_notch_is_painted_on_its_own(capsys):
    screen, live = board_on(20, ["wheelup"] * 4)
    capsys.readouterr()
    assert live._keys()
    tops = [f[0] for f in screens(capsys.readouterr().out)]
    assert len(tops) == 4 and len(set(tops)) == 4


def test_scrolling_down_returns_to_the_panel_in_a_window_below_its_size(capsys):
    screen, live = board_on(9, [])
    screen.io.clock = unhurried()  # only the wheel reads it from here: the panel keeps its own
    end = screens(capsys.readouterr().out)[-1]
    assert "IN PROGRESS" in end[0]
    for key in ("wheelup", "wheeldown"):
        screen._swallow(key)
    live.refresh()
    assert screen.top is None and screens(capsys.readouterr().out)[-1] == end
    screen._swallow("wheeldown")  # what is under the panel is reachable
    live.refresh()
    assert screens(capsys.readouterr().out)[-1] != end
    screen._swallow("end")
    assert screen.top is None


def test_wheeling_down_past_the_live_end_stops_on_it():
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, None)
    screen.total, screen.room, screen.follow, screen.top = 200, 30, 100, 99
    assert screen._swallow("wheeldown") and screen.top is None  # not three rows below the panel


# ---- selecting and copying ----
LIT, UNLIT = "\x1b[7m", "\x1b[27m"


def test_wide_and_combining_characters_take_the_cells_the_terminal_draws():
    row = "אָ│漢Ａz"  # alef with a vowel mark, box line, CJK, fullwidth A
    assert [start_screen.views.cells(c) for c in row] == [1, 0, 1, 2, 2, 1]
    for first, end, text in [(0, 1, "אָ"), (1, 2, "│"), (2, 3, "漢"), (3, 4, "漢"), (4, 5, "Ａ"),
                             (5, 6, "Ａ"), (6, 7, "z"), (0, 80, row)]:
        painted, copied = start_screen._marked(row, 80, first, end)
        assert copied == text and painted == row.replace(text, f"{LIT}{text}{UNLIT}")


def test_a_colour_reset_does_not_end_the_highlight_and_codes_are_never_copied():
    row = "\x1b[1mab\x1b[0mcd" + " " * 6
    painted, text = start_screen._marked(row, 80, 1, 3)
    assert painted == f"\x1b[1ma{LIT}b\x1b[0m{LIT}c{UNLIT}d" + " " * 6 and text == "bc"
    assert start_screen._marked(row, 80, 0, 80)[1].rstrip() == "abcd"


def test_an_over_wide_row_is_cut_and_a_fitting_row_is_untouched():
    assert start_screen._marked("ab漢cd", 3) == ("ab", "")
    assert start_screen._marked("\x1b[1mabc\x1b[0m", 2) == ("\x1b[1mab\x1b[0m", "")
    fitting = "\x1b[38;2;1;2;3mאָ漢\x1b[0m  "
    assert start_screen._marked(fitting, 5) == (fitting, "")


def test_control_characters_are_never_copied():
    assert start_screen._marked("a\x07b\x1bc\rd\te", 80, 0, 80)[1] == "abcde"


def press(x, y):
    return f"press;{x};{y}"


def drag(x, y):
    return f"drag;{x};{y}"


def release(x, y):
    return f"release;{x};{y}"


def select(a, b):
    return [press(*a), drag(*b), release(*b)]


def unhurried():
    """A clock with a long pause between any two looks, so every wheel report is a notch of its own."""
    return itertools.count().__next__


def calm():
    """A keyboard that is found empty before every key, so no press counts as queued too long."""
    return itertools.cycle([False, True]).__next__


def into(copied):
    return lambda text: copied.append(text) or True


def selecting(rows, height=10, width=80, **kw):
    """A screen showing exactly these rows, read once, with what it copies and its clock."""
    copied, clock = [], Clock()
    kw = {"height": lambda: height, "width": lambda: width, "copy": into(copied), "clock": clock, **kw}
    screen = start_screen._Screen(make_io(keys=[], **kw)[0], GOOD_FETCH, None, None)
    screen.blocks.append(lambda width: [])
    screen._say("\n".join(rows))
    screen._draw([], text=screen.fresh)
    screen._idle()
    return screen, copied, clock


def feed(screen, *keys):
    for key in keys:
        assert screen._swallow(key)
        screen._repaint()


def copy_now(screen):
    """Ctrl+C with a highlight, and the reader's next look."""
    assert screen._interrupt()
    screen._idle()


NUMBERED = [f"row {n:02d}" for n in range(40)]


@pytest.mark.parametrize("a,b", [((1, 1), (4, 3)), ((4, 3), (1, 1))])
def test_a_drag_over_three_rows_copies_exactly_what_is_shown(capsys, a, b):
    copied = []
    r, _ = session(capsys, [*select(a, b), KeyboardInterrupt, "q"], pending=calm(), copy=into(copied))
    first, last = screens(r.out)[0], screens(r.out)[-1]
    text = "\n".join([first[0].rstrip(), first[1].rstrip(), first[2][:4].rstrip()])
    assert copied == [text] and "\x1b" not in text and LIT in r.out
    assert last[-1] == f"Copied {len(text) - 2} characters, 3 lines"
    assert last[:-1] == first  # the note is on the spare row; no other text moved
    assert f"\x1b[{TALL};1H" in r.out


def test_a_click_copies_nothing_and_changes_nothing(capsys):
    copied = []
    r, _ = session(capsys, [press(3, 2), release(3, 2), "q"], pending=calm(), copy=into(copied))
    assert copied == [] and "Copied" not in r.out and LIT not in r.out
    assert screens(r.out)[-1] == screens(r.out)[0]


def test_a_colour_run_screen_row_is_copied_without_codes_or_padding(capsys):
    copied = []
    screen, _ = board_on(100, [], color=True, copy=into(copied))
    shown = screens(capsys.readouterr().out)[-1]
    at = next(n for n, x in enumerate(shown) if "IN PROGRESS" in x)
    screen._idle()
    feed(screen, *select((1, at + 1), (120, at + 1)))
    copy_now(screen)
    assert copied == [shown[at].rstrip()] and "\x1b" not in copied[0]


def test_resting_at_the_bottom_edge_scrolls_and_copies_more_than_a_window():
    screen, copied, clock = selecting(NUMBERED)
    screen.io.nap = lambda s: setattr(clock, "t", clock.t + s)
    screen.io.key = Script(press(1, 3), drag(8, 10), release(8, 10), KeyboardInterrupt, "x")
    screen.top = 0
    screen._repaint()
    waits = iter([True, True, *[False] * 60])  # the timer has its turn before the release
    screen.io.pending = lambda: next(waits, True)
    assert screen._key() == "x"
    lines = copied[0].split("\n")
    assert len(lines) > 9 and lines == NUMBERED[2:2 + len(lines)]


@pytest.mark.parametrize("start,edge,step", [(3, 10, 1), (8, 1, -1)])
def test_the_timer_scrolls_both_ways(start, edge, step):
    screen, copied, clock = selecting(NUMBERED)
    screen.top = 15
    screen._repaint()
    feed(screen, press(1, start), drag(2, edge))
    screen._idle()
    assert screen.top == 15  # not before the pointer has rested there
    for _ in range(5):
        clock.t += 0.3
        screen._idle()
    assert screen.top == 15 + 5 * step
    feed(screen, release(2, edge))
    copy_now(screen)
    assert len(copied[0].split("\n")) > 5
    clock.t += 1
    screen._idle()
    assert screen.top == 15 + 5 * step  # the button is up: no more scrolling


def test_the_top_row_scrolls_only_when_the_pointer_arrives_there():
    screen, _, clock = selecting(NUMBERED)
    screen.top = 15
    screen._repaint()
    feed(screen, press(1, 1), drag(5, 1))
    clock.t += 1
    screen._idle()
    assert screen.top == 15
    feed(screen, drag(5, 4), drag(5, 1))  # arrives from below, and leaves before 0.3 s
    clock.t += 0.2
    screen._idle()
    feed(screen, drag(5, 2))
    clock.t += 1
    screen._idle()
    assert screen.top == 15
    feed(screen, drag(5, 1))
    clock.t += 0.3
    screen._idle()
    assert screen.top == 14


def test_new_output_from_a_run_does_not_move_the_text_under_a_selection(capsys):
    copied = []
    screen, live = board_on(100, [], copy=into(copied))
    before = screens(capsys.readouterr().out)[-1]
    at = next(n for n, x in enumerate(before) if "Active queue" in x)
    screen._idle()
    feed(screen, press(1, at + 1))
    live.objective, live.case = "O1", "a-new-case"
    live.refresh()
    feed(screen, drag(120, at + 1), release(120, at + 1))
    live.refresh()
    frozen = screens(capsys.readouterr().out)[-1]
    assert copied == [] and frozen == before
    copy_now(screen)
    assert copied == [before[at].rstrip()]
    live.refresh()
    after = screens(capsys.readouterr().out)[-1]
    assert "a-new-case" in "\n".join(after) and screen.top is None
    screen.live = []
    live.case = "another-case"  # control: with nothing selected the refresh changes the frame
    live.refresh()
    assert "another-case" in "\n".join(screens(capsys.readouterr().out)[-1])


def test_esc_clears_the_highlight_and_stays_in_the_menu(capsys):
    r, _ = session(capsys, [*select((1, 1), (5, 1)), "esc", "down", "esc"], pending=calm(), copy=into([]))
    assert r.code == 0 and "› 2" in "\n".join(screens(r.out)[-1])
    assert LIT not in r.out.split(CLEAR)[-1]


def test_enter_only_clears_the_highlight(capsys):
    r, _ = session(capsys, [*select((1, 1), (5, 1)), "enter", "q"], pending=calm(), copy=into([]))
    last = "\n".join(screens(r.out)[-1])
    assert MENU_TITLE in last and "Which run?" not in r.out and "Copied" not in last


def test_any_other_key_clears_and_does_its_work(capsys):
    r, _ = session(capsys, [*select((1, 1), (5, 1)), "4", "q"], pending=calm(), copy=into([]))
    last = "\n".join(screens(r.out)[-1])
    assert "› 4" in last and "Copied" not in last


def finished_board(keys, **kw):
    screen, live = board_on(100, [], **kw)
    screen.io.key = Script(*keys)
    return screen, live.board


def test_on_a_finished_run_enter_clears_first_and_then_leaves(capsys):
    copied = []
    screen, board = finished_board([*select((1, 3), (9, 3)), "enter", "enter"],
                                   pending=calm(), copy=into(copied))
    board.wait()
    assert copied == [] and screen.io.key.left == []


def test_a_drag_begun_before_the_run_ended_still_copies(capsys):
    copied, flushed = [], []
    screen, board = finished_board([drag(9, 3), release(9, 3), KeyboardInterrupt, "enter", "enter"],
                                   copy=into(copied), flush=lambda: flushed.append(1))
    screen._idle()
    feed(screen, press(1, 3))
    board.wait()
    assert len(copied) == 1 and flushed == []


def test_the_wheel_keeps_the_highlight_on_its_text_and_paging_clears_it(capsys):
    screen, _, _ = selecting(NUMBERED)
    feed(screen, *select((1, 5), (6, 5)))
    before = screens(capsys.readouterr().out)[-1]
    feed(screen, "wheelup")
    out = capsys.readouterr().out
    assert screen.mark and f"{LIT}row 35{UNLIT}" in out
    assert screens(out)[-1] != before
    feed(screen, "pageup")
    out = capsys.readouterr().out
    assert screen.mark is None and LIT not in out and screens(out)[-1][0] < before[0]


def test_a_resize_and_a_question_clear_the_highlight():
    size = [10]
    screen, _, _ = selecting(NUMBERED, height=10)
    screen.io.height = lambda: size[0]
    feed(screen, *select((1, 2), (5, 2)))
    size[0] = 12
    screen._draw([], text=screen.fresh)
    assert screen.mark is None
    feed_after_idle(screen, *select((1, 2), (5, 2)))
    screen.status = start_screen.Status(["a"] * 7, "", True, True)
    screen.io.ask = lambda prompt: ""
    screen._ask("? ")
    assert screen.mark is None


def feed_after_idle(screen, *keys):
    screen._idle()
    feed(screen, *keys)


def test_a_question_on_the_run_screen_and_ctrl_c_clear_the_highlight():
    screen, live = board_on(100, [], copy=into([]))
    feed_after_idle(screen, *select((1, 3), (9, 3)))
    live.board.io.key = Script("y")
    assert live.board.ask("save?") and screen.mark is None
    feed_after_idle(screen, *select((1, 3), (9, 3)))
    live.control.stop.set()
    ticks = iter([False, True])
    live._halt.wait = lambda s: next(ticks)
    live._ticker()
    assert screen.mark is None


def test_a_press_queued_before_the_frame_was_read_is_ignored():
    screen, copied, _ = selecting(NUMBERED)
    screen._draw([], text=screen.fresh)  # nobody has looked for input since
    feed(screen, *select((1, 2), (5, 2)))
    assert screen.mark is None and copied == []
    feed_after_idle(screen, *select((1, 2), (5, 2)))
    assert screen.mark and copied == []


def test_a_clipboard_that_cannot_be_written_is_said_in_one_line(monkeypatch, capsys):
    if sys.platform == "linux":  # CI has no clipboard tool: say one was found, so every system says the same
        from snitch import posix_terminal
        monkeypatch.setattr(posix_terminal, "clipboard_command", lambda: ["xclip"])
    r, _ = session(capsys, [*select((1, 1), (5, 1)), KeyboardInterrupt, "down", "q"], pending=calm(),
                   copy=lambda text: False)
    assert "Could not copy: the clipboard is not available" in r.out and r.code == 0
    assert "Traceback" not in r.out + r.err and "› 2" in "\n".join(screens(r.out)[-1])


SHORT = "Could not copy: the clipboard is not available"


NO_SESSION = "Could not copy: no graphical session here (for example over SSH)"


@pytest.mark.parametrize("platform, tool, display, said", [
    ("linux", None, "DISPLAY", "Could not copy: clipboard not available (Linux needs xclip or wl-clipboard)"),
    ("linux", None, "WAYLAND_DISPLAY",
     "Could not copy: clipboard not available (Linux needs xclip or wl-clipboard)"),
    ("linux", None, None, NO_SESSION),
    ("linux", ["xclip"], "DISPLAY", SHORT),  # a tool that was found and failed
    ("darwin", None, None, SHORT),
    ("win32", None, None, SHORT),
])
def test_only_linux_without_a_clipboard_tool_names_one(monkeypatch, platform, tool, display, said):
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    if display:
        monkeypatch.setenv(display, ":0")
    screen, _, _ = selecting(NUMBERED, copy=lambda text: False)
    feed_after_idle(screen, *select((1, 1), (5, 1)))
    fake = types.SimpleNamespace(clipboard_command=lambda: tool)
    monkeypatch.setattr(snitch, "posix_terminal", fake, raising=False)
    monkeypatch.setattr(sys, "platform", platform)
    screen._copy()
    assert screen.copied == said and len(said) <= 79  # an 80-column row is cut at 79


def everything(screen):
    feed_after_idle(screen, *select((1, 1), (120, 100)))
    copy_now(screen)


@pytest.mark.parametrize("hidden", [True, False])  # False: the control, so this test can fail
def test_a_masked_key_never_reaches_the_clipboard(hidden):
    key = "key-" + uuid.uuid4().hex
    keys = [key] if hidden else []
    screen, copied, _ = selecting([], height=100, width=120)
    screen._say(f"said {key}", keys)
    screen._draw([], text=screen.fresh)
    everything(screen)
    run, live = board_on(100, [], copy=into(copied))
    live.board.keys = keys
    live.board.note(f"noted {key}")
    live.refresh()
    everything(run)
    assert len(copied) == 2
    for text, word in zip(copied, ("said", "noted"), strict=True):
        assert f"{word} {'(hidden)' if hidden else key}" in text and (key in text) is not hidden


# Run in its own process: it moves to a new, private window station, which has a clipboard of its own.
# The user's clipboard is never opened; without a station of its own the script stops first.
PRIVATE_CLIPBOARD = r"""
import ctypes, sys
from ctypes import wintypes as w
from snitch import start_screen
u, k = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
u.CreateWindowStationW.restype = w.HANDLE
u.CreateWindowStationW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID]
u.SetProcessWindowStation.argtypes = [w.HANDLE]
station = u.CreateWindowStationW(None, 0, 0x37F, None)
if not station or not u.SetProcessWindowStation(station):
    sys.exit(3)
text = "\u05e9\u05b8\u05dc \u2502 \u6f22 \U0001f600\nx"
assert start_screen._to_clipboard("first") and start_screen._to_clipboard(text)
u.OpenClipboard.argtypes = [w.HWND]
u.GetClipboardData.argtypes, u.GetClipboardData.restype = [w.UINT], w.HANDLE
k.GlobalLock.argtypes, k.GlobalLock.restype = [w.HGLOBAL], w.LPVOID
assert u.OpenClipboard(None)
got = ctypes.wstring_at(k.GlobalLock(u.GetClipboardData(13)))
u.CloseClipboard()
assert got == text.replace("\n", "\r\n"), ascii(got)
"""


@pytest.mark.skipif(os.name != "nt", reason="the Windows clipboard")
def test_the_windows_clipboard_gets_the_text_whole():
    env = {**os.environ, "PYTHONPATH": str(Path(start_screen.__file__).parents[1])}
    r = subprocess.run([sys.executable, "-c", PRIVATE_CLIPBOARD], env=env, capture_output=True, text=True,
                       timeout=60)
    if r.returncode == 3:
        pytest.skip("no private window station: the user's clipboard is not a test")
    assert r.returncode == 0, r.stderr


def ticks(live, count):
    """start() with the ticker's clock replaced: `count` turns at once, then it ends."""
    turns = iter([False] * count + [True])
    live._halt.wait = lambda s: next(turns)
    live.start()
    live._thread.join()


def test_a_live_run_reads_the_drag_and_ignores_a_press_queued_before_it_looked():
    copied = []
    one = select((1, 3), (9, 3))
    screen, live = board_on(100, [*one, "", *one], copy=into(copied))
    screen._idle()  # start() must take this back
    ticks(live, 1)
    assert screen.mark is None
    live._keys()
    assert screen.mark and copied == []


def test_a_finished_run_scrolls_under_a_held_button():
    copied, clock = [], Clock()
    screen, live = board_on(20, [], copy=into(copied), clock=clock)
    screen.io.nap = lambda s: setattr(clock, "t", clock.t + s)
    screen.io.key = Script(press(1, 3), drag(8, 20), release(8, 20), KeyboardInterrupt, "enter", "enter")
    waits = iter([True, True, *[False] * 60])
    screen.io.pending = lambda: next(waits, True)
    screen.top = 0
    live.board.wait()
    lines = copied[0].split("\n")
    assert lines[0] == "line 2" and len(lines) > 19


def test_the_highlight_grows_as_the_timer_scrolls_under_a_held_button(capsys):
    screen, _, clock = selecting(NUMBERED)
    screen.top = 15
    screen._repaint()
    feed(screen, press(1, 3), drag(2, 10))
    capsys.readouterr()
    clock.t += 0.3
    screen._idle()
    assert f"{LIT}ro{UNLIT}w 24" in capsys.readouterr().out  # the row the scroll brought in


def test_a_finished_action_clears_the_highlight():
    screen, _, _ = selecting(NUMBERED)
    feed(screen, *select((1, 2), (5, 2)))
    screen.start = lambda: []
    screen._finish()  # as after an action that failed, with no key pressed
    assert screen.mark is None


def test_a_key_that_means_nothing_clears_the_highlight_and_noise_does_not():
    screen, _, _ = selecting(NUMBERED)
    assert not screen._swallow("other")  # nothing selected: as before
    feed(screen, *select((1, 2), (5, 2)))
    assert not screen._swallow("") and screen.mark
    top = screen.top
    assert screen._swallow("other") and screen.mark is None and screen.top == top


# ---- Ctrl+C copies the highlight ----
def ctrl_c(times=1, then=""):
    """A key answer: the real signal, as the console sends it, then what the reader gets next."""
    def press_it():
        for _ in range(times):
            signal.raise_signal(signal.SIGINT)
        return then
    return press_it


def once_idle():
    """The keyboard is found empty once, at the start, so the first press counts."""
    waits = iter([False])
    return lambda: next(waits, True)


SEL = select((1, 1), (5, 1))


def test_release_copies_nothing_and_keeps_the_highlight(capsys):
    screen, copied, _ = selecting(NUMBERED)
    capsys.readouterr()
    feed(screen, *select((1, 2), (5, 2)))
    assert copied == [] and screen.mark and screen.copied == ""
    assert LIT in capsys.readouterr().out.split(CLEAR)[-1]


@pytest.mark.parametrize("before", [[], QUICK_RUN], ids=["menu", "finished-run"])
@pytest.mark.parametrize("key", [ctrl_c(), KeyboardInterrupt], ids=["signal", "x03"])
def test_ctrl_c_copies_once_and_stays_open(capsys, before, key):
    copied, seen = [], []

    def after():
        seen.append(capsys.readouterr().out)
        return "down" if not before else "v"
    r, _ = session(capsys, [*before, *SEL, key, after, "q", "q"], pending=calm(), copy=into(copied))
    last = seen[0].split(CLEAR)[-1]
    assert len(copied) == 1 and "Copied 5 characters, 1 line" in last and LIT not in last and r.code == 0


@pytest.mark.parametrize("key", [ctrl_c(), KeyboardInterrupt], ids=["signal", "x03"])
def test_a_second_ctrl_c_quits(capsys, key):
    copied = []
    r, _ = session(capsys, [*SEL, key, key, "never read"], pending=calm(), copy=into(copied))
    assert len(copied) == 1 and r.code == 0 and r.out.endswith(OFF + LEAVE)


def test_ctrl_c_without_a_highlight_quits_and_copies_nothing(capsys):
    copied = []
    r, _ = session(capsys, [ctrl_c(), "never read"], copy=into(copied))
    assert copied == [] and r.out.endswith(OFF + LEAVE)


def test_a_second_signal_before_the_copy_quits(capsys):
    copied = []
    r, _ = session(capsys, [*SEL, ctrl_c(times=2), "never read"], pending=once_idle(), copy=into(copied))
    assert copied == [] and r.out.endswith(OFF + LEAVE)


def test_ctrl_c_in_a_nap_is_copied_while_the_reader_waits(capsys):
    copied, naps = [], []
    screen, _, _ = selecting(NUMBERED, copy=into(copied))
    feed(screen, *select((1, 2), (5, 2)))

    def nap(seconds):
        naps.append(seconds)
        assert screen._interrupt()
        screen.io.pending = lambda: True
    screen.io.nap, screen.io.pending, screen.io.key = nap, lambda: False, Script("x")
    assert screen._key() == "x" and len(copied) == 1 and screen.mark is None


@pytest.mark.parametrize("key,then", [(KeyboardInterrupt, "esc"), (ctrl_c(then="esc"), None),
                                      (ctrl_c(then="enter"), None), (ctrl_c(then="other"), None)])
def test_a_key_queued_behind_ctrl_c_is_swallowed(capsys, key, then):
    copied = []
    keys = [*SEL, key, *([then] if then else []), "down", "q"]
    r, _ = session(capsys, keys, pending=once_idle(), copy=into(copied))
    assert len(copied) == 1 and "\u203a 2" in "\n".join(screens(r.out)[-1])


def test_a_flag_left_over_never_copies_a_later_drag():
    screen, copied, _ = selecting(NUMBERED)
    feed(screen, *select((1, 2), (5, 2)))
    assert screen._interrupt()
    screen._unmark()  # the highlight went another way
    feed_after_idle(screen, *select((1, 3), (5, 3)))
    screen._idle()
    assert copied == [] and screen.mark
    screen._unmark()
    screen.interrupted = True  # as when the signal lands just as the highlight goes
    feed_after_idle(screen, *select((1, 3), (5, 3)))
    screen._idle()
    assert copied == [] and screen.mark


def test_a_click_is_no_highlight_for_ctrl_c():
    screen, _, _ = selecting(NUMBERED)
    feed(screen, press(1, 2))
    assert not screen._interrupt()


def test_the_next_key_clears_the_note_in_a_live_run(capsys):
    screen, live = board_on(100, ["x"], copy=into([]))
    feed_after_idle(screen, *select((1, 3), (9, 3)))
    copy_now(screen)
    assert screen.copied
    capsys.readouterr()
    assert live._keys() and screen.copied == ""


def test_ctrl_c_on_a_finished_run_without_a_highlight_leaves():
    _, board = finished_board([KeyboardInterrupt])
    with pytest.raises(KeyboardInterrupt):
        board.wait()


@pytest.mark.parametrize("how", ["signal", "x03"])
@pytest.mark.parametrize("presses", [1, 2])
@pytest.mark.parametrize("run", [["enter"] * 4, ["2", "enter", "enter"]], ids=["scan", "smoke"])
def test_ctrl_c_in_a_live_run_copies_first_and_stops_only_then(tmp_path, capsys, monkeypatch, how,
                                                              presses, run):
    made, copied, typed, seen = [], [], [], []
    init = start_screen._Screen.__init__
    monkeypatch.setattr(start_screen._Screen, "__init__",
                        lambda self, *a: made.append(self) or init(self, *a))
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(kbhit=lambda: True))
    monkeypatch.setattr(start_screen, "_is_windows", lambda: True)

    def read_key():
        raise KeyboardInterrupt
    monkeypatch.setattr(start_screen, "_read_key", read_key)

    def poll():
        if typed:
            typed.pop()
            return start_screen._poll_key()
        return ""

    def send():
        typed.append(1) if how == "x03" else signal.raise_signal(signal.SIGINT)

    def until(done):
        for _ in range(500):
            if done():
                return
            time.sleep(0.01)

    calls = []

    def chat(messages, tools, seed):
        calls.append(1)
        late = 10 if run[0] == "enter" else 12  # late: some attempts finished
        if len(calls) == late and not seen:
            screen = made[0]
            screen.mark, screen.held = [(0, 0), (0, 3)], screen.size
            send()
            until(lambda: copied and screen.mark is None)
            time.sleep(0.2)
            seen.append(screen.mark)
            if presses == 2:
                send()
                time.sleep(1.0)
        return {"reply": "nothing", "tool_calls": []}
    before = signal.getsignal(signal.SIGINT)
    r = drive(capsys, keys=[*run, "q"], targets=Targets(chat), poll=poll, copy=into(copied))
    names = [p.name for p in (tmp_path / "reports").glob("*")]
    assert seen == [None] and len(copied) == 1 and names
    assert any(n.endswith("-incomplete.md") for n in names) is (presses == 2)
    assert ("ENGINE: STOPPED" in ANSI.sub("", r.out)) is (presses == 2)
    assert signal.getsignal(signal.SIGINT) is before


@pytest.mark.parametrize("last", ["q", "boom"])
def test_the_ctrl_c_handler_is_taken_down_again(capsys, last):
    before, during = signal.getsignal(signal.SIGINT), []

    def key():
        during.append(signal.getsignal(signal.SIGINT))
        if last == "boom":
            raise RuntimeError(last)
        return last
    screen, _ = make_io(keys=[key])
    try:
        cli.main([], fetch=GOOD_FETCH, make_target=Targets(), screen=screen)
    except RuntimeError:
        assert last == "boom"
    assert during[0] is not before and signal.getsignal(signal.SIGINT) is before


def test_the_typed_menu_installs_no_handler(capsys):
    before, during = signal.getsignal(signal.SIGINT), []
    drive(capsys, lambda: during.append(signal.getsignal(signal.SIGINT)) or "q")
    assert during == [before]


# ---- smooth scrolling ----
def test_the_wheel_moves_three_rows_after_a_pause_and_one_in_a_stream():
    clock = Clock()
    screen = start_screen._Screen(make_io(keys=[], clock=clock)[0], GOOD_FETCH, None, None)
    screen.total, screen.room, seen = 200, 30, []
    for pause in (0.25, 0.03, 0.05, 0.09, 0.11, 0.02):
        clock.t += pause
        screen._swallow("wheelup")
        seen.append(screen.top)
    assert seen == [167, 166, 165, 164, 161, 160]


def test_every_reader_waits_at_most_20_ms():
    naps = []
    screen, live = board_on(100, [], nap=naps.append, clock=Clock())
    steps = []
    live._halt.wait = lambda s: steps.append(s) or True
    live._ticker()
    for read in (screen._key, live.board.wait):
        waits = iter([False, True])
        screen.io.pending, screen.io.key = lambda w=waits: next(w), Script("q")
        read()
    assert len(naps) == 2 and len(steps) == 1 and max(naps + steps) <= 0.02


def test_every_frame_is_one_synchronized_update(capsys):
    r, _ = session(capsys, [*HELP, "home", "end", "q"], height=16)
    frames = r.out.split(LEAVE)[0].split(CLEAR)[1:]
    assert CLEAR.startswith("\x1b[?2026h") and LEAVE.startswith("\x1b[?2026l") and len(frames) > 3
    for frame in frames:
        assert frame.count("\x1b[?2026l") == 1 and "\x1b[?2026h" not in frame
        assert frame.endswith(("\x1b[?2026l", "\x1b[?2026l" + ON, "\x1b[?2026l" + OFF))


def card_change(seed_typed):
    """To the card, "Change seed and repeats", type a seed, keep the repeats."""
    return [*QUICK_RUN[:3], "2", "enter", "3", "enter", "1", "enter"], seed_typed


@pytest.mark.parametrize("low", [60, *range(12, 34, 3)])
def test_a_rejected_value_is_said_on_the_card_and_never_takes_its_rows(capsys, low):
    height = [60]

    def typed():
        height[0] = low
        return "planted-abc"
    keys, typed = card_change(typed)
    r = drive(capsys, typed, keys=[*keys, "q"], height=lambda: height[0], poll=lambda: "",
              vt_input=lambda: None)
    shown = [f for f in screens(r.out) if any("Yes, start the run" in x for x in f)]
    assert shown and all(any("Duration" in x for x in f) for f in shown)  # no Yes without rows of the card
    assert "planted-abc" not in r.out
    if low >= 18:
        assert "Not changed: SNITCH_SEED" in "\n".join(shown[-1])


def test_a_rejected_value_from_the_status_line_is_said_and_only_the_latest_stands(capsys):
    to_seed = ["up", "right", "enter"]  # the status line's Seed item
    bad_seed = [*to_seed, "3", "enter", "1", "enter"]
    bad_repeats = ["enter", "1", "enter", "3", "enter"]  # the chevron stays on Seed
    r, _ = session(capsys, [*bad_seed, "q"], "planted-abc")
    assert "Not changed: SNITCH_SEED" in "\n".join(screens(r.out)[-1]) and "planted-abc" not in r.out
    r, _ = session(capsys, [*bad_seed, *bad_repeats, "q"], "planted-abc", "planted-xyz")
    last = "\n".join(screens(r.out)[-1])
    assert last.count("Not changed: ") == 1 and "SNITCH_REPEATS" in last and "SNITCH_SEED" not in last
    assert "planted-" not in r.out
    r, _ = session(capsys, [*bad_seed, "enter", "1", "enter", "1", "enter", "q"], "planted-abc")  # then kept
    assert "Not changed" not in "\n".join(screens(r.out)[-1])

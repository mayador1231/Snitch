"""The one continuous screen (spec 2026-12-14-transcript-design). Fake keys and terminal; no model."""
import re

import pytest

from snitch import cli, start_screen
from tests.test_cli import GOOD_FETCH, Targets, clean_env  # noqa: F401
from tests.test_start_screen import dotenv, drive, hosted, hosted_values, make_io  # noqa: F401

ENTER, LEAVE, CLEAR = start_screen.ENTER_ALT, start_screen.LEAVE_ALT, start_screen.CLEAR
ON, OFF = start_screen.MOUSE_ON, start_screen.MOUSE_OFF
LOGO_TOP, MENU_TITLE = "▄█████▄", "What do you want to do?"
HELP = ["5", "enter"]
SMOKE_RUN = ["enter", "enter", "enter", "enter"]  # evaluation, smoke check, shipped cases, yes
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
    r, modes = session(capsys, [*SMOKE_RUN, "enter", last])
    assert r.out.startswith(ENTER) and r.out.endswith(OFF + LEAVE) and r.out.count(ON) == 1
    assert modes == ["on", "off"]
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
        return ""
    session(capsys, ["enter", "enter", "2", "enter", "q", "q"], typed)
    assert seen[0].rfind(OFF) > seen[0].rfind(ON)


def test_arrows_never_scroll(capsys):
    r, _ = session(capsys, [*HELP, "up", "up", "down", "q"], height=16)
    before, *after = screens(r.out)[-4:]
    assert [s[:5] for s in after] == [before[:5]] * 3 and LOGO_TOP not in "".join(before)


@pytest.mark.parametrize("up,down", [("wheelup", "wheeldown"), ("pageup", "pagedown"), ("home", "end")])
def test_the_wheel_and_the_keys_scroll(capsys, up, down):
    r, _ = session(capsys, [*HELP, up, down, "q"], height=16)
    end, scrolled, back = screens(r.out)[-3:]
    assert scrolled != end and back == end


def test_the_logo_is_reached_by_scrolling_up(capsys):
    r, _ = session(capsys, [*HELP, "home", *["wheeldown"] * 70, "q"], height=30)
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
    r, _ = session(capsys, [*SMOKE_RUN, "enter", *HELP, "q"])
    last = "\n".join(screens(r.out)[-1])
    assert last.count(LOGO_TOP) == 1 and last.count("SMOKE CHECK (COMPLETE)") == 1
    order = [last.index(x) for x in (LOGO_TOP, MENU_TITLE, "Same as:", "ENGINE: COMPLETED",
                                     "Status: Finished", cli.full_help().splitlines()[0])]
    assert order == sorted(order) and "press V" not in last
    assert last.count(MENU_TITLE) == 3  # one per finished action and the live one


def test_the_run_screen_follows_the_start_screen_in_a_low_window(capsys):
    r, _ = session(capsys, [*SMOKE_RUN, "home", "end", "enter", "q"], height=30)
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
    ("\x1b[<65;10;5M", "wheeldown"), ("\x1b[<68;1;1M", "wheelup"), ("\x1b[<0;10;5M", ""),
    ("\x1b[<0;10;5m", ""), ("\x1b[<66;1;1M", ""), ("\x1b", "q"), ("\x1bx", "")])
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
    (["enter", "2", "enter", "q", "q", "q"], ["Which run?"]),
    (["enter", "enter", "enter", "q", "q"], ["Attack cases", "Start this run?"]),
    (["2", "enter", "q", "q"], ["Compare two reports"]),
    (["3", "enter", "q", "q"], ["Open the dashboard"]),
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


def test_a_prompt_replaces_the_menu_and_only_the_latest_error_stands(capsys):
    seen = []

    def give(answer):
        def typed():
            seen.append(screens(capsys.readouterr().out)[-1])
            return answer
        return typed
    r, _ = session(capsys, ["enter", "enter", "2", "enter", "q", "q"],
                   give("first-bad"), give("second-bad"), give(""))
    first, second, third = map("\n".join, seen)
    assert all(MENU_TITLE not in x for x in (first, second, third))
    assert "first-bad" in second and "second-bad" in third and "first-bad" not in third
    assert "bad" not in "\n".join(screens(r.out)[-1])  # nothing of the dialog is kept


def test_answering_no_adds_nothing(capsys):
    r, _ = session(capsys, ["enter", "enter", "enter", "2", "enter", "q"])
    assert screens(r.out)[-1] == screens(r.out)[0]


def test_only_the_result_of_a_run_is_added(tmp_path, capsys):
    cases = tmp_path / "my-cases"
    cases.mkdir()
    for f in cli.shipped_folder("attacks").glob("*.yaml"):
        (cases / f.name).write_bytes(f.read_bytes())
    r, _ = session(capsys, ["enter", "enter", "2", "enter", "enter", "enter", "q"], str(cases))
    last = "\n".join(screens(r.out)[-1])
    assert "SMOKE CHECK (COMPLETE)" in last and "Using " not in last and "Start this run?" not in last
    assert last.index(MENU_TITLE) < last.index("Same as:") < last.index("ENGINE: COMPLETED")


def test_a_dialog_message_never_takes_the_cards_rows(capsys):
    height = [40]

    def typed():
        height[0] = 7
        return str(cli.shipped_folder("attacks"))
    keys = ["enter", "enter", "2", "enter", "enter", "q"]
    r = drive(capsys, typed, keys=keys, height=lambda: height[0], poll=lambda: "", vt_input=lambda: None)
    shown = [f for f in screens(r.out) if any("Yes, start the run" in x for x in f)]
    assert all("Using " not in "\n".join(f) for f in shown)
    assert all(any("Duration" in x for x in f) for f in shown)  # no Yes without rows of the card


# ---- the wheel and the live panel ----
def test_one_notch_moves_three_rows_never_a_page():
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, None)
    screen.total, screen.room = 200, 30
    seen = []
    for key in ["wheelup"] * 3 + ["wheeldown"] * 3:
        screen._swallow(key)
        seen.append(170 if screen.top is None else screen.top)
    assert seen == [167, 164, 161, 164, 167, 170] and screen.top is None


@pytest.mark.parametrize("height", [40, 24, 16, 15])  # below 15 the start screen itself does not fit
def test_a_low_window_keeps_the_running_panel_in_view(capsys, height):
    r, _ = session(capsys, ["enter", "2", "enter", "3", "enter", "enter", "enter", "q"], height=height)
    running = [f for f in screens(r.out) if any("Status: Running" in x or "Current: " in x for x in f)]
    assert running
    for frame in running:
        text = "\n".join(frame)
        assert "IN PROGRESS" in text and "Progress:" in text and "Active queue:" in text, text


def board_on(height, keys):
    """A running screen with keys waiting, drawn on a fake terminal."""
    queued = list(keys)
    io = make_io(keys=[], height=lambda: height, poll=lambda: queued.pop(0) if queued else "")[0]
    screen = start_screen._Screen(io, GOOD_FETCH, None, None)
    screen._say("\n".join(f"line {n}" for n in range(60)))
    screen.blocks.append(lambda width, rows=list(screen.fresh): rows)
    screen.fresh = []
    board = start_screen.Board(io, screen, (), color=False, fancy=True, chip="c", chips=[], config=[],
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

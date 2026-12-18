"""What stays in the terminal and what is drawn again. Fake keys and terminal; no model."""
import pytest

from snitch import cli, start_screen
from tests.terminal import frames
from tests.test_cli import GOOD_FETCH, clean_env  # noqa: F401
from tests.test_start_screen import dotenv, drive, hosted, hosted_values, make_io  # noqa: F401

LOGO_TOP, MENU_TITLE = "▄█████▄", "What do you want to do?"
HELP = ["5", "enter"]
SMOKE_RUN = ["enter", "enter", "enter", "enter"]  # evaluation, smoke check, shipped cases, yes
TALL = 400


def screens(out):
    """The rows of scrollback and screen together, after each write."""
    return [f.rstrip("\n").split("\n") for f in frames(out)]


def session(capsys, keys, *typed, height=TALL, **kw):
    return drive(capsys, *typed, keys=keys, height=lambda: height, poll=lambda: "", **kw)


def test_a_finished_run_stays_above_the_next_screen(capsys):
    r = session(capsys, [*SMOKE_RUN, "enter", *HELP, "q"])
    last = "\n".join(screens(r.out)[-1])
    assert last.count(LOGO_TOP) == 1 and last.count("SMOKE CHECK (COMPLETE)") == 1
    order = [last.index(x) for x in (LOGO_TOP, MENU_TITLE, "Same as:", "ENGINE: COMPLETED",
                                     "Status: Finished", cli.full_help().splitlines()[0])]
    assert order == sorted(order) and "press V" not in last
    assert last.count(MENU_TITLE) == 3  # one per finished action and the live one


def test_a_submenu_choice_prints_no_second_screen(capsys):
    r = session(capsys, ["up", "right", "enter", "3", "enter", "enter", "q"], "7")
    last = "\n".join(screens(r.out)[-1])
    assert "Seed: 7" in last and last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1


def test_a_hosted_choice_is_printed_once_above_the_menu(tmp_path, capsys, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r = session(capsys, ["up", "up", "enter", "up", "up", "up", "enter", "q"])
    last = "\n".join(screens(r.out)[-1])
    assert last.count("Sent to api.example") == 1 and last.index("Sent to") < last.index(MENU_TITLE)
    assert last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1


def test_a_not_ready_run_adds_only_its_message(capsys):
    def unreachable(url, timeout, body=None):
        raise OSError("connection refused")
    r = session(capsys, ["enter", "enter", "enter", "q"], fetch=unreachable)
    last = "\n".join(screens(r.out)[-1])
    assert last.count("Start Ollama, or choose another provider") == 1
    assert last.count(MENU_TITLE) == 1 and last.count(LOGO_TOP) == 1
    assert last.index("Not ready:") < last.index(MENU_TITLE) and "Ollama MISSING" in last


def test_a_cancelled_action_adds_nothing(capsys):
    r = session(capsys, ["enter", "q", "q"])
    assert screens(r.out)[-1] == screens(r.out)[0]


@pytest.mark.parametrize("sent,key", [
    ("\x1b[A", "up"), ("\x1b[B", "down"), ("\x1b[C", "right"), ("\x1b[D", "left"), ("\x1b[H", "home"),
    ("\x1b[F", "end"), ("\x1b[5~", "pageup"), ("\x1b[6~", "pagedown"), ("\x1b[<64;10;5M", ""),
    ("\x1b", "q"), ("\x1bx", "")])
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
    r = session(capsys, keys)
    first = screens(r.out)[0]

    def plain(rows):  # whichever item is selected
        return [x.replace("› ", "").strip() for x in rows]
    for title in titles:
        for frame in submenus(r, title):
            assert MENU_TITLE not in "\n".join(frame), title
            assert plain(frame[:9]) == plain(first[:9])  # the logo and status lines do not move
    assert plain(screens(r.out)[-1]) == plain(first)  # Back brings the menu back, with nothing added


def test_a_prompt_replaces_the_menu_and_only_the_latest_error_stands(capsys):
    seen, written = [], []

    def give(answer):
        def typed():
            written.append(capsys.readouterr().out)
            seen.append("\n".join(screens("".join(written))[-1]))
            return answer
        return typed
    r = session(capsys, ["enter", "enter", "2", "enter", "q", "q"],
                give("first-bad"), give("second-bad"), give(""))
    first, second, third = seen
    assert all(MENU_TITLE not in x for x in seen)
    assert "first-bad" in second and "second-bad" in third and "first-bad" not in third
    last = "\n".join(screens("".join(written) + r.out)[-1])
    assert "bad" not in last  # nothing of the dialog is kept


def test_answering_no_adds_nothing(capsys):
    r = session(capsys, ["enter", "enter", "enter", "2", "enter", "q"])
    assert screens(r.out)[-1] == screens(r.out)[0]


def test_only_the_result_of_a_run_is_added(tmp_path, capsys):
    cases = tmp_path / "my-cases"
    cases.mkdir()
    for f in cli.shipped_folder("attacks").glob("*.yaml"):
        (cases / f.name).write_bytes(f.read_bytes())
    r = session(capsys, ["enter", "enter", "2", "enter", "enter", "enter", "q"], str(cases))
    last = "\n".join(screens(r.out)[-1])
    assert "SMOKE CHECK (COMPLETE)" in last and "Using " not in last and "Start this run?" not in last
    assert last.index(MENU_TITLE) < last.index("Same as:") < last.index("ENGINE: COMPLETED")


def test_a_dialog_message_never_takes_the_cards_rows(capsys):
    height = [40]

    def typed():
        height[0] = 7
        return str(cli.shipped_folder("attacks"))
    keys = ["enter", "enter", "2", "enter", "enter", "q"]
    r = drive(capsys, typed, keys=keys, height=lambda: height[0], poll=lambda: "")
    shown = [f for f in screens(r.out) if any("Yes, start the run" in x for x in f)]
    assert all(any("Duration" in x for x in f) for f in shown)  # no Yes without rows of the card


# ---- the live panel ----
FULL_DEFENDED = ["enter", "2", "enter", "3", "enter", "enter", "enter", "q"]


@pytest.mark.parametrize("height", [40, 24, 16])
def test_a_low_window_keeps_the_running_panel_in_view(capsys, height):
    r = session(capsys, FULL_DEFENDED, height=height)
    running = [f for f in screens(r.out) if any("Status: Running" in x for x in f)]
    assert running
    for frame in running:
        text = "\n".join(frame)
        assert "IN PROGRESS" in text and "Progress:" in text and "Active queue:" in text, text


@pytest.mark.parametrize("height,fits", [(40, True), (7, False)])
def test_a_window_below_the_running_panel_says_so(capsys, height, fits):
    io = make_io(keys=[], height=lambda: height)[0]
    screen = start_screen._Screen(io, GOOD_FETCH, None, None)
    board = start_screen.Board(io, screen, (), color=False, fancy=True, chip="c", chips=[], config=[],
                               summary="s", hosted=False)
    start_screen.LiveRun(board, 3, "RUN 1 OF 1: UNDEFENDED", (), "Full Run").refresh()
    out = capsys.readouterr().out
    assert ("IN PROGRESS" in out) == fits and (start_screen.ENLARGE in out) != fits

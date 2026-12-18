"""Native terminal scrollback: finished text is printed once, only a small live area is redrawn."""
import re

import pytest

from snitch import cli, run_screen, start_screen
from tests.terminal import RESTORE, frames, snapshots, ups
from tests.test_cli import GOOD_FETCH, clean_env, entry, fetch_of
from tests.test_start_screen import HTargets, dotenv, drive, hosted, hosted_values, make_io  # noqa: F401

assert clean_env  # the autouse fixture: SNITCH_* cleared, model and agent set, cwd = tmp_path, no network

# alternate screen, and every mouse reporting mode
FORBIDDEN = re.compile(r"\x1b\[\?(47|1047|1049|9|1000|1002|1003|1005|1006|1007|1015)[hl]")
LOGO_TOP = "▄█████▄"
SMOKE_RUN = ["enter", "enter", "enter", "enter"]  # run, smoke check, shipped cases, yes
RUN = ["enter", "2", "enter", "enter", "enter"]  # full run, undefended, shipped cases: the card
FINISHED ="[V] Verbose Log | [Enter] Back | Status: Finished"


def scrollback(out):
    """What stays in the terminal once the screen is closed."""
    return snapshots(out)[-1]


@pytest.mark.parametrize("keys", [["q"], ["down", "up", "5", "enter", "q"], [*SMOKE_RUN, "enter", "q"]])
def test_no_alternate_screen_and_no_mouse(capsys, keys):
    r = drive(capsys, keys=keys)
    assert not FORBIDDEN.search(r.out) and "\x1b[H" not in r.out and "\x1b[3J" not in r.out
    assert not hasattr(start_screen.Io(), "vt_input")  # the console input mode is never changed


@pytest.mark.parametrize("keys", [["q"], ["6", "enter"], [KeyboardInterrupt], [EOFError], [],
                                  ["enter", KeyboardInterrupt], [*SMOKE_RUN[:3], KeyboardInterrupt]])
def test_every_exit_leaves_the_header_and_no_live_area(capsys, keys):
    r = drive(capsys, keys=keys)
    assert r.code == 0 and r.err == "" and r.out.endswith(RESTORE)
    left = scrollback(r.out)
    assert left.count(LOGO_TOP) == 1 and "What do you want to do?" not in left


def test_an_error_leaves_no_live_area(capsys):
    def broken():
        raise RuntimeError("boom")
    screen, _ = make_io(keys=[broken])
    with pytest.raises(RuntimeError):
        cli.main([], fetch=GOOD_FETCH, make_target=HTargets(), screen=screen)
    out = capsys.readouterr().out
    assert out.endswith(RESTORE) and "What do you want to do?" not in scrollback(out)


def test_moving_redraws_only_the_live_area(capsys):
    r = drive(capsys, keys=["down"] * 20 + ["q"])
    assert r.out.count(LOGO_TOP) == 1  # the header is written once
    assert max(ups(r.out)) < 40
    assert all(f.count("What do you want to do?") == 1 for f in frames(r.out))


def test_a_finished_run_is_printed_once_and_stays(capsys):
    r = drive(capsys, keys=[*SMOKE_RUN, "enter", "q"])
    left = scrollback(r.out)
    for needle in ("Same as:", "SMOKE CHECK (COMPLETE)", "ENGINE: COMPLETED"):
        assert left.count(needle) == 1, needle
    assert "Report saved:" in left
    assert "[Enter] Back" not in left and "IN PROGRESS" not in left
    assert FINISHED in frames(r.out)[-3]  # control: the finished screen did offer Enter


def test_a_help_longer_than_the_window_stays_whole(capsys):
    r = drive(capsys, keys=["5", "enter", "q"], height=lambda: 18)
    left = scrollback(r.out)
    assert left.count("usage: snitch run") == 1 and "Please enlarge the window" not in left
    assert max(ups(r.out)) < 18


@pytest.mark.parametrize("height", [3, 8, 12])
def test_a_tiny_window_says_so_and_does_not_spam(capsys, height):
    r = drive(capsys, keys=["down"] * 20 + ["q"], height=lambda: height)
    assert "Please enlarge the window"[:10] in r.out
    assert all(n < height for n in ups(r.out))
    assert scrollback(r.out).count("Please") == 0


def test_a_window_of_one_line_does_not_crash(capsys):
    r = drive(capsys, keys=["down", "enter", "q"], height=lambda: 1)
    assert r.code == 0 and ups(r.out) == []


@pytest.mark.parametrize("height", [16, 20, 30])
def test_a_run_in_a_low_window_never_moves_above_it(capsys, height):
    keys = [*RUN[:3], "3", "enter", "enter", "enter", "v", "v", "enter", "q"]  # both runs
    r = drive(capsys, keys=keys, height=lambda: height)
    assert r.targets.made and all(n < height for n in ups(r.out))


def test_a_card_longer_than_the_window_is_printed_once_above_the_answer(capsys):
    r = drive(capsys, keys=[*RUN, "down", "up", "down", "enter", "q"], height=lambda: 16)
    left = scrollback(r.out)
    assert left.count("Start this run?") == 1 and left.count("Duration") == 1 and r.targets.made == []
    asked = next(f for f in frames(r.out) if "Yes, start the run" in f)
    assert asked.index("Start this run?") < asked.index("Yes, start the run")


def test_a_card_that_fits_closes_on_no(capsys):
    r = drive(capsys, keys=[*RUN, "2", "enter", "q"])
    assert "Start this run?" in r.out and "Start this run?" not in scrollback(r.out)


def test_a_long_verbose_log_of_a_finished_run_is_printed_once(capsys):
    r = drive(capsys, keys=[*SMOKE_RUN, "v", "q", "v", "q", "enter", "q"], height=lambda: 16)
    assert scrollback(r.out).count("Verbose log: V or q closes it") == 1
    assert r.targets.made  # control: the run happened


def test_a_narrowed_window_goes_up_over_the_wrapped_rows(capsys):
    width = [120]
    screen = start_screen._Screen(make_io(keys=[], width=lambda: width[0])[0], GOOD_FETCH, None, None)
    screen.size = (120, 40)
    screen._paint(["x" * 100, "y" * 10])
    width[0] = 40  # 100 cells now take 3 rows
    screen._paint(["z"])
    assert ups(capsys.readouterr().out) == [4]


def test_a_typed_line_is_erased_with_the_live_area(capsys):
    r = drive(capsys, "7", keys=["up", "right", "enter", "3", "enter", "enter", "q"])
    last = frames(r.out)[-1]
    assert "Seed: 7" in last and last.count("What do you want to do?") == 1
    assert last.count("Env:") == 1


@pytest.mark.parametrize("height", [8, 9, 10, 12, 14, 16])
def test_a_shrunk_window_never_parts_the_card_from_the_yes(capsys, height):
    now = [40]

    def shrink():
        now[0] = height
        return "down"
    r = drive(capsys, keys=[*RUN, shrink, "up", "q", "q"], height=lambda: now[0])
    seen = [f.split("\n")[-(height - 1):] for f in frames(r.out) if "Yes, start the run" in f]
    assert len(seen) > 1 and r.targets.made == []
    for window in seen[1:]:  # after the shrink: the end of the card is in view above the answer
        yes = next(i for i, row in enumerate(window) if "Yes, start the run" in row)
        above = "\n".join(window[:yes])
        assert yes >= 3 and "Duration" in above, window


def test_ctrl_z_at_a_prompt_leaves_nothing_of_the_live_area(capsys):
    def ctrl_z():
        print("Attack cases folder (Enter = Back): ^Z")  # what the console echoes
        raise EOFError
    r = drive(capsys, ctrl_z, keys=[*RUN[:3], "enter", "2", "enter"])
    assert r.ask.prompts and r.code == 0 and "Provider:" not in scrollback(r.out)


def test_wide_characters_are_cut_before_they_wrap():
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, None)
    (row,) = screen._rows_of([("漢" * 30, "漢" * 30, False)], 40)
    assert run_screen.cells(re.sub("\x1b\\[[0-9;]*m", "", row)) <= 39


# ---- a status menu's answer (bug report: the hosted notice was printed above the status lines) ----
HOSTED_PICK = ["up", "up", "enter", "up", "up", "up", "enter"]  # status line, Provider menu, Hosted entry
NOTICE = ("Sent to api.example", "You are responsible for the provider")
ONCE = (*NOTICE, "Hosted: hosted-model at api.example", "Hosted: configured, not contacted",
        "Provider: Hosted", "What do you want to do?", LOGO_TOP)


@pytest.mark.parametrize("keys", [
    HOSTED_PICK,
    [*HOSTED_PICK, *HOSTED_PICK[2:]],  # chosen again
    [*HOSTED_PICK, "right", "left", "down", "down", "up", "up"],  # along the status items and back
    [*HOSTED_PICK, "down", "down", "enter", "q"],  # the Run submenu and back
    [*HOSTED_PICK, "enter", "q"],  # the Provider menu and back
    [*HOSTED_PICK, "right", "enter", "q"]])  # the Model item's menu and back
def test_the_hosted_notice_is_live_and_shown_once(tmp_path, capsys, hosted, keys):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, keys=[*keys, "q"])
    last = frames(r.out)[-1]
    for needle in ONCE:
        assert last.count(needle) == 1, needle
    assert last.index("Provider: Hosted") < last.index(NOTICE[0]) < last.index("What do you want")
    left = scrollback(r.out)
    assert not any(x in left for x in (*NOTICE, "Provider:", "What do you want"))  # erased, not appended
    for frame in frames(r.out):
        # not the entry string itself: the Provider submenu lists it as a choice
        assert all(frame.count(x) <= 1 for x in (*NOTICE, "Provider: Hosted", LOGO_TOP)), frame


def test_switching_back_to_a_local_model_takes_the_notice_away(tmp_path, capsys, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values(SNITCH_PROVIDER="ollama"))
    r = drive(capsys, keys=[*HOSTED_PICK, "enter", "enter", "q"])  # the first entry is a local model
    last = frames(r.out)[-1]
    assert "Provider: Ollama" in last and last.count("What do you want") == 1
    assert not any(x in last or x in scrollback(r.out) for x in NOTICE)


def test_the_notice_goes_into_the_transcript_once_with_the_action(tmp_path, capsys, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, keys=[*HOSTED_PICK, "down", "down", "down", "down", "down", "down", "enter", "q"],
              height=lambda: 60)  # Help
    left = scrollback(r.out)
    assert left.count("usage: snitch run") == 1
    for needle in NOTICE:
        assert left.count(needle) == 1 and frames(r.out)[-1].count(needle) == 1, needle


@pytest.mark.parametrize("height", [18, 20, 22])
def test_a_notice_too_tall_for_the_window_is_printed_once(tmp_path, capsys, hosted, height):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, keys=[*HOSTED_PICK, "down", "up", "enter", "q", "q"], height=lambda: height)
    assert max(ups(r.out)) < height
    for frame in frames(r.out):
        assert all(frame.count(x) <= 1 for x in NOTICE), frame


def test_a_submenu_too_tall_for_the_notice_hides_it_and_appends_nothing(tmp_path, capsys, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    fetch = fetch_of({"models": [entry(f"model-{n}:1b") for n in range(12)]})
    r = drive(capsys, keys=[*HOSTED_PICK, "enter", "q", "q"], fetch=fetch, height=lambda: 26)
    opened = next(f for f in reversed(frames(r.out)) if "Provider and model" in f)
    assert not any(x in opened for x in NOTICE) and "model-11" in opened  # the menu is whole
    assert not any(x in scrollback(r.out) for x in NOTICE)  # nothing was appended
    assert all(frames(r.out)[-1].count(x) == 1 for x in NOTICE)  # back with the main menu

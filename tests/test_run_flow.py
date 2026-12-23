"""Run flow and dashboard entry (spec Task 28), with the fakes of test_start_screen."""
import io
import os
import re
import sys
from dataclasses import replace

import pytest

from snitch import cli, start_screen
from snitch.reporting import load_summary
from tests.test_cli import GOOD_FETCH, clean_env, reports
from tests.test_start_screen import (
    SMOKE,
    HTargets,
    Script,
    dotenv,
    drive,
    hosted,  # noqa: F401 - fixture
    hosted_values,
    make_io,
)

assert clean_env  # the autouse fixture: SNITCH_* cleared, model and agent set, cwd = tmp_path, no network

# typed menus: run an evaluation, full run, which run, shipped cases
FULL = ("1", "2")
UNDEFENDED, DEFENDED, BOTH = (*FULL, "1", "1"), (*FULL, "2", "1"), (*FULL, "3", "1")
YES, NO = "1", "2"


def saved(folder):
    """The session's reports, oldest first."""
    return [load_summary(p) for p in sorted((folder / "reports").glob("*.json"), key=os.path.getmtime)]


def views(folder):
    return sorted((folder / "reports").glob("snitch-view-*.html"))


def final_bar(out):
    return re.findall(r"\[[#-]{10}\] (\d+)/(\d+) - (\d+)%", out)[-1]


# ---- the mode menu and the pair ----
def test_the_modes_are_a_menu(capsys):
    r = drive(capsys, *FULL, "5", "4", "q")
    entries = ("Undefended", "Defended", "Undefended + Defended", "Choose defenses", "Back")
    for needle in (f"{n}  {e}" for n, e in enumerate(entries, 1)):
        assert needle in r.out, needle
    assert not any("Mode (" in p for p in r.ask.prompts)


def test_both_runs_share_one_confirmation_and_the_same_settings(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_REPEATS="2", SNITCH_SEED="7")
    r = drive(capsys, *BOTH, YES, "q")
    first, second = saved(tmp_path)
    assert (first.header.defenses, second.header.defenses) == ((), ("D1", "D2", "D3"))
    for name in ("seed", "repeats", "case_fingerprint", "attack_ids", "benign_ids"):
        assert getattr(first.header, name) == getattr(second.header, name), name
    assert r.out.count("Start this run?") == 1
    n = int(re.search(r"Calls +(\d+) attempts \(2 runs of (\d+)\)", r.out)[2])
    assert f"Calls      {2 * n} attempts (2 runs of {n})" in r.out
    assert "Run 1 of 2: Undefended" in r.out and "Run 2 of 2: Defended" in r.out


def test_a_failed_first_run_stops_the_second(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli.JsonReport, "on_complete", lambda self, s: (_ for _ in ()).throw(OSError("full")))
    r = drive(capsys, *BOTH, YES, "q")
    assert len(r.targets.made) == 1
    assert "Second run not started: the first run did not complete." in r.out


def test_a_stopped_first_run_stops_the_second(tmp_path, capsys):
    class Stopping(HTargets):
        def __call__(self, *a, **k):
            super().__call__(*a, **k)
            raise KeyboardInterrupt
    r = drive(capsys, *BOTH, YES, "q", targets=Stopping())
    assert len(r.targets.made) == 1 and reports(tmp_path / "reports") == ([], [])
    assert "Second run not started: the first run did not complete." in r.out


def test_a_reached_request_limit_stops_the_second_and_says_why(tmp_path, capsys, monkeypatch, hosted):  # noqa: F811
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values(SNITCH_MAX_REQUESTS="5"))
    fake = cli.HostedClient
    monkeypatch.setattr(fake, "usage", lambda self: {
        "requests_sent": 5, "request_cap": 5, "cap_reached": True, "models_seen": [],
        "system_fingerprints_seen": []})
    r = drive(capsys, *BOTH, YES, "q")
    assert len(r.targets.made) == 1
    assert "Second run not started: the first run reached the request limit (5 requests)." in r.out
    assert "WARNING: the request cap of 5 was reached" in r.out


def test_changed_cases_stop_the_second(tmp_path, capsys):
    mine = tmp_path / "mine"
    mine.mkdir()
    for src in cli.shipped_folder("attacks").glob("*.yaml"):
        (mine / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    class Editing(HTargets):
        def __call__(self, *a, **k):
            victim = next(mine.glob("*.yaml"))
            victim.write_text(victim.read_text(encoding="utf-8").replace("<<PLACEHOLDER", "<<CHANGED"),
                              encoding="utf-8")
            return super().__call__(*a, **k)
    r = drive(capsys, *FULL, "3", "2", str(mine), YES, "q", targets=Editing())
    assert len(r.targets.made) == 1
    assert "Second run not started: the attack cases changed during the first run." in r.out


def test_chosen_defenses_are_ticked_in_a_menu(tmp_path, capsys):
    r = drive(capsys, *FULL, "4", "1", "2", "3", "4", "2", "4", "1", YES, "q")
    assert "Choose at least one defense." in r.out
    assert saved(tmp_path)[0].header.defenses == ("D2",)
    assert "[x] D1  Spotlighting" in r.out and "[ ] D1  Spotlighting" in r.out


# ---- the confirmation ----
def test_the_hosted_card_warns_before_a_yes_no_menu(tmp_path, capsys, monkeypatch, hosted):  # noqa: F811
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values(SNITCH_MAX_REQUESTS="321"))
    r = drive(capsys, *SMOKE, NO, "q")
    card = r.out[r.out.index("Start this run?"):r.out.index("Not started.")]
    order = ["Provider   Hosted (OpenAI-compatible)", "Host       api.example", "Model      hosted-model",
             "(runs with your rights and can read the key)", "Run        Smoke check, no defenses",
             "Seed       0", "Repeats    1", "Cases      3, shipped examples", "Calls", "Limit      321",
             "Duration", "Content is sent to an external provider", "You are responsible for the provider",
             "1  Yes, start the run", "2  No, cancel"]
    assert [card.index(x) for x in order] == sorted(card.index(x) for x in order)
    assert "Same as:" not in r.out and hosted == [] and r.targets.made == []


def test_the_local_card_has_no_host_limit_or_external_notice(capsys):
    r = drive(capsys, *SMOKE, NO, "q")
    assert "Provider   Local (Ollama)" in r.out and "Calls" in r.out
    for needle in ("Host ", "Limit", "external provider"):
        assert needle not in r.out, needle


def test_yes_is_selected_and_typed_ahead_keys_are_dropped(capsys):
    ahead = []  # typed while nothing was asked

    def last_choice():
        ahead.append("q")  # pressed before the card is there; it would answer No
        return "enter"
    asked = Script("enter", "enter", last_choice, "enter", "q")  # run, smoke check, shipped, yes, quit
    r = drive(capsys, key=lambda: ahead.pop() if ahead else asked(), ansi=lambda: True, flush=ahead.clear)
    assert len(r.targets.made) == 1


# ---- attack cases ----
def test_a_folder_without_yaml_names_the_subfolders_that_have_it(tmp_path, capsys):
    (tmp_path / "cases" / "a").mkdir(parents=True)
    (tmp_path / "cases" / "a" / "x.yaml").write_text("{}", encoding="utf-8")
    (tmp_path / "cases" / "b").mkdir()
    (tmp_path / "empty").mkdir()
    r = drive(capsys, *FULL, "1", "2", "cases", "empty", "", "3", "q")
    assert "No .yaml files in cases. These subfolders have them: a. Type one of those paths." in r.out
    assert "No .yaml files in empty or its subfolders." in r.out


def test_a_used_folder_is_offered_again(tmp_path, capsys):
    mine = tmp_path / "mine"
    mine.mkdir()
    for src in cli.shipped_folder("attacks").glob("*.yaml"):
        (mine / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    r = drive(capsys, *FULL, "1", "2", str(mine), NO, *FULL, "1", "2", NO, "q")
    assert "2  Recent: mine (3 cases)" in r.out
    assert r.out.count(f"Cases      3 from {mine}") == 2


# ---- progress and summary ----
def test_the_bar_counts_every_call_on_the_card(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_REPEATS="2")
    r = drive(capsys, *UNDEFENDED, YES, "q", ansi=lambda: True)
    total = re.search(r"Calls +(\d+) attempts", r.out)[1]
    assert final_bar(r.out) == (total, total, "100")
    assert "latest: " in r.out


def test_the_end_shows_a_table_and_warnings_but_no_attempts(tmp_path, capsys):
    r = drive(capsys, *UNDEFENDED, YES, "q")
    s = saved(tmp_path)[0]
    after = r.out[r.out.index("Undefended: completed"):]
    assert re.search(r"Objective +Successes +Not successes +Errors", after)
    for objective, result in s.results.items():
        row = rf"{objective.value} +{result.successes} +{result.valid - result.successes} +{result.errors}\n"
        assert re.search(row, after), objective
    (js,), _ = reports(tmp_path / "reports")
    assert f"Report: {js.resolve()}" in after
    assert "Slowest attempts" not in r.out and "Run settings" not in r.out
    for warning in s.warnings:
        assert f"WARNING: {warning}" in after


def test_a_failed_control_stays_on_the_summary(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(start_screen, "control_state", lambda s, o: ("not measurable", "the reason"))
    r = drive(capsys, *UNDEFENDED, YES, "q")
    assert "NOT MEASURABLE: the reason" in r.out


def test_the_bar_line_and_time_left():
    clock = [0.0]
    p = start_screen.Progress(lambda: clock[0], 74, width=lambda: 120, tick_s=60, ansi=False)
    assert p.bar_line() == "[----------] 0/74 - 0% - elapsed 0s - estimating time left"
    p.done, clock[0] = 53, 226.0
    assert p.bar_line() == "[#######---] 53/74 - 71% - elapsed 3m46s - about 1m29s left"
    p.done = 74
    assert p.bar_line().startswith("[##########] 74/74 - 100%")


# ---- the alternate screen and its viewer ----
ENTER, LEAVE, CLEAR = start_screen.ENTER_ALT, start_screen.LEAVE_ALT, start_screen.CLEAR
LOGO_TOP = "▄█████▄"
# menu line by number, then Enter; the four choices up to the confirmation card
RUN = ("enter", "2", "enter", "enter", "enter")
SHOW = ("5", "enter")


def frames(out):
    """Each redraw of the screen, without styling."""
    return [re.sub(r"\x1b\[(?:[012]m|2K|J|\?2026l)", "", f) for f in out.split(LEAVE)[0].split(CLEAR)[1:]]


@pytest.mark.parametrize("keys", [["q"], ["6", "enter"], [KeyboardInterrupt], [EOFError], []])
def test_every_exit_restores_the_terminal_and_prints_nothing_else(capsys, keys):
    r = drive(capsys, keys=keys)
    assert r.out.startswith(ENTER + CLEAR) and r.out.count(ENTER) == 1
    assert r.out.endswith(LEAVE) and r.out.count(LEAVE) == 1 and r.err == ""
    assert "\x1b[?1049h" in ENTER and "\x1b[?1049l" in LEAVE


def test_an_error_restores_the_terminal(capsys):
    def broken():
        raise RuntimeError("boom")
    screen, _ = make_io(keys=[broken])
    with pytest.raises(RuntimeError):
        cli.main([], fetch=GOOD_FETCH, make_target=HTargets(), screen=screen)
    out = capsys.readouterr().out
    assert out.startswith(ENTER) and out.endswith(LEAVE)


def test_a_changed_setting_redraws_the_status_in_place(capsys):
    r = drive(capsys, "7", keys=["up", "right", "enter", "3", "enter", "enter", "q"])
    seen = frames(r.out)
    assert "Seed: 0" in seen[0] and "Seed: 7" in seen[-1]
    assert all(f.count(LOGO_TOP) == 1 for f in seen)


def test_choosing_hosted_stays_on_the_menu(tmp_path, capsys, monkeypatch, hosted):  # noqa: F811
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, keys=["up", "up", "enter", "up", "up", "up", "enter", "q"])
    last = frames(r.out)[-1]
    assert "What do you want to do?" in last and "Sent to api.example" in last


def test_captured_output_never_holds_the_key(capsys):
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, None)
    with screen._captured(("planted-key",)):
        print("out planted-key")
        print("err planted-key", file=sys.stderr)
    assert len(screen.fresh) == 2 and "planted-key" not in "".join(screen.fresh)


def test_a_window_too_low_for_the_card_takes_no_yes(capsys):
    height = [40]

    def shrink():
        height[0] = 6
        return "enter"
    r = drive(capsys, keys=["enter", "2", "enter", "enter", shrink, "enter", "q"], height=lambda: height[0])
    assert r.targets.made == [] and "Please enlarge the window" in r.out


def test_errors_of_a_menu_run_stay_on_screen(capsys, monkeypatch):
    def fail(self, summary):
        raise OSError("disk full")
    monkeypatch.setattr(cli.MarkdownReport, "on_complete", fail)
    r = drive(capsys, keys=[*RUN, "enter", "q"])
    assert r.err == "" and "could not write" in frames(r.out)[-1]


def test_a_long_confirmation_is_read_by_scrolling_up(capsys):
    r = drive(capsys, keys=[*RUN, "pageup", "end", "2", "enter", "q"], height=lambda: 16)
    *_, opened, up, back, _moved, _menu = frames(r.out)
    assert "Duration" in opened and "Start this run?" not in opened and "Yes, start the run" in opened
    assert "Start this run?" in up and back == opened and r.targets.made == []


def test_the_dashboard_still_opens_the_browser(capsys, monkeypatch):
    drive(capsys, *UNDEFENDED, YES, "q")
    opened = []
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    drive(capsys, keys=["3", "enter", "enter", "enter", "q"])
    assert len(opened) == 1


def test_the_page_and_end_keys_are_read():
    for code, name in (("G", "home"), ("O", "end"), ("I", "pageup"), ("Q", "pagedown")):
        assert start_screen._read_key(iter(["\xe0", code]).__next__) == name


def test_help_says_how_to_scroll(capsys):
    r = drive(capsys, keys=["5", "enter", "q", "q"], height=lambda: 90)
    assert "PgUp/PgDn" in r.out and "Drag with the left button to highlight" in r.out
    assert "Ctrl+C copies the" in r.out and "Shift and drag is the terminal's own selection" in r.out


# ---- the dashboard ----
def no_browser(monkeypatch):
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: pytest.fail("a real browser"))


def test_latest_after_a_pair_is_the_comparison(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    r = drive(capsys, *BOTH, YES, "3", "1", "1", "q")
    assert len(views(tmp_path)) == 1 and "No comparison:" not in r.out
    before, after = re.search(r"Same as: snitch view (\S+\.json) (\S+\.json)", r.out).groups()
    assert load_summary(before).header.defenses == () and load_summary(after).header.defenses


@pytest.mark.parametrize("run", [UNDEFENDED, DEFENDED])
def test_latest_after_one_run_shows_it_alone(tmp_path, capsys, monkeypatch, run):
    no_browser(monkeypatch)
    assert cli.main(["run", "--mode", "vulnerable", "--out", "reports"], fetch=GOOD_FETCH,
                    make_target=HTargets(), sleep=lambda s: None) == 0  # an older one, not of this session
    r = drive(capsys, *run, YES, "3", "1", "1", "q")
    assert len(views(tmp_path)) == 1
    assert re.search(r"Same as: snitch view \S+\.json\n", r.out)


def test_latest_after_a_smoke_check_is_the_smoke_check_alone(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    r = drive(capsys, *DEFENDED, YES, *SMOKE, YES, "3", "1", "1", "q")
    (shown,) = re.findall(r"Same as: snitch view (.+)\n", r.out)
    assert load_summary(shown).header.run_kind == "smoke" and "No comparison:" not in r.out


def test_a_narrowed_window_leaves_no_old_bar_behind():
    width, out = [120], io.StringIO()
    p = start_screen.Progress(lambda: 0.0, 10, width=lambda: width[0], tick_s=60, ansi=True, stream=out)
    p.refresh()
    width[0] = 20  # the terminal wraps the 59 characters drawn onto 3 rows
    p.refresh()
    assert "\r\x1b[2A\x1b[J" in out.getvalue()


def test_two_of_a_kind_are_never_compared(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    r = drive(capsys, *UNDEFENDED, YES, *UNDEFENDED, YES, "3", "1", "1", "q")
    assert len(views(tmp_path)) == 1 and re.search(r"Same as: snitch view \S+\.json\n", r.out)


def test_reports_that_do_not_match_are_shown_alone_with_the_reason(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    seed = ("1", "3", "3", "5", "1")  # run an evaluation, seed and repeats: type seed 5, keep repeats
    r = drive(capsys, *UNDEFENDED, YES, *seed, "2", "2", "1", YES, "3", "1", "1", "q")
    assert len(views(tmp_path)) == 2
    assert re.search(r"No comparison: .*seed.*\. Showing each report on its own\.", r.out)


def test_without_a_run_the_newest_two_in_the_folder_are_paired(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    drive(capsys, *BOTH, YES, "q")
    r = drive(capsys, "3", "1", "1", "q")  # a new session
    assert "No run in this session: showing the newest from the reports folder." in r.out
    assert re.search(r"Same as: snitch view \S+\.json \S+\.json", r.out)


def test_latest_with_no_reports(tmp_path, capsys):
    r = drive(capsys, "3", "1", "1", "q")
    assert "No reports yet. Run an evaluation first." in r.out and not (tmp_path / "reports").exists()


def test_the_picker_is_a_table_without_paths(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    drive(capsys, *BOTH, YES, "q")
    (tmp_path / "reports" / "broken.json").write_text("{}", encoding="utf-8")
    r = drive(capsys, "3", "1", "2", "q", "q")
    table = r.out[r.out.index("Pick a report"):]
    table = table[:table.index("numbers jump")]
    assert re.search(r"Date and time +Mode +Model +Seed +Repeats", table)
    assert re.search(r"Local\n.*\d{4}-\d\d-\d\d \d\d:\d\d +(Undefended|Defended) ", table)
    assert "Hosted" not in table and ".json" not in table and str(tmp_path) not in table
    assert "1 unreadable file not listed." in table


def test_a_report_that_was_saved_is_named_even_if_the_other_failed(tmp_path, capsys, monkeypatch):
    def fail(self, summary):
        raise OSError("full")
    monkeypatch.setattr(cli.MarkdownReport, "on_complete", fail)
    r = drive(capsys, *UNDEFENDED, YES, "q")
    (js,) = (tmp_path / "reports").glob("*.json")
    assert "(see the message above) (exit status 1)." in r.out and f"Report: {js.resolve()}" in r.out


# ---- compare two reports ----
LATEST, PICK = ("2", "1"), ("2", "2")
SEED_5 = ("1", "3", "3", "5", "1")  # run an evaluation, seed and repeats: type seed 5, keep repeats


def make(tmp_path, capsys, *runs):
    """One report per run, oldest first, an hour apart so that "newest" never depends on the disk's clock."""
    paths = []
    for n, run in enumerate(runs):
        drive(capsys, *run, YES, "q")
        (new,) = set((tmp_path / "reports").glob("*.json")) - set(paths)
        os.utime(new, (1_700_000_000 + n * 3600,) * 2)
        paths.append(new)
    return paths


def compared(out):
    """The files of the printed compare command, or None when nothing was compared."""
    found = re.search(r"Same as: snitch compare (\S+) (\S+)\n", out)
    assert bool(found) == ("Before defenses:" in out)
    return found and tuple(os.path.basename(x.strip("'")) for x in found.groups())


def test_latest_pair_compares_the_newest_two_that_match(tmp_path, capsys):
    before, after, _ = make(tmp_path, capsys, UNDEFENDED, DEFENDED, (*SEED_5, "2", "2", "1"))
    r = drive(capsys, *LATEST, "q")  # the newest defended report has another seed: passed over
    assert compared(r.out) == (before.name, after.name)
    assert re.search(r"Before: \d{4}-\d\d-\d\d \d\d:\d\d Undefended, seed 0, repeats \d\n"
                     r"After: \d{4}-\d\d-\d\d \d\d:\d\d Defended, seed 0, repeats \d\n", r.out)


@pytest.mark.parametrize("runs,why", [
    ((), "No reports yet"),
    ((DEFENDED,), "No undefended report to compare."),
    ((UNDEFENDED,), "No defended report has the same seed, repeats and attack cases"),
    ((DEFENDED, (*SEED_5, "2", "1", "1")), "No defended report has the same seed, repeats and attack cases"),
])
def test_latest_pair_says_why_there_is_none(tmp_path, capsys, runs, why):
    make(tmp_path, capsys, *runs)
    r = drive(capsys, *LATEST, "q")
    assert why in r.out and compared(r.out) is None


def test_picking_the_wrong_way_round_offers_a_swap(tmp_path, capsys):
    before, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    r = drive(capsys, *PICK, "1", "2", "1", "q")  # newest first: row 1 is the defended one
    assert "Before is defended and After is undefended." in r.out and "1  Swap them" in r.out
    assert compared(r.out) == (before.name, after.name)
    assert compared(drive(capsys, *PICK, "1", "2", "2", "q").out) is None  # Back compares nothing


@pytest.mark.parametrize("run,word", [(UNDEFENDED, "undefended"), (DEFENDED, "defended")])
def test_two_picks_of_one_kind_are_refused(tmp_path, capsys, run, word):
    make(tmp_path, capsys, run, run)
    r = drive(capsys, *PICK, "2", "1", "q")
    assert f"Not compared: both reports are {word}." in r.out and compared(r.out) is None


def test_a_smoke_check_is_marked_and_cannot_be_chosen(tmp_path, capsys):
    before, after, _ = make(tmp_path, capsys, UNDEFENDED, DEFENDED, SMOKE)
    r = drive(capsys, *PICK, "1", "3", "1", "2", "q")  # the smoke check, then before; the smoke check again
    assert re.search(r"Smoke check, not comparable", r.out)
    assert r.out.count("A smoke check cannot be compared.") == 2  # once as Before, once as After
    assert compared(r.out) == (before.name, after.name)
    r = drive(capsys, *PICK, "3", "1", "q", "q")  # refused as After too
    assert r.out.count("A smoke check cannot be compared.") == 1 and compared(r.out) is None
    assert compared(drive(capsys, *LATEST, "q").out) == (before.name, after.name)


def test_the_before_choice_stays_above_the_second_table(tmp_path, capsys):
    make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    r = drive(capsys, *PICK, "2", "q", "q")
    after = r.out[r.out.index("After report"):]
    assert after.splitlines()[1].startswith("Before: ") and "Undefended, seed 0" in after.splitlines()[1]


@pytest.mark.parametrize("field,value,named", [
    ("seed", 7, "seed (0 and 7)"), ("repeats", 9, "repeats ("),
    ("case_fingerprint", "f" * 64, "and ffffffffffff)"),
    ("model", "other-model", "model ("), ("format_version", 12, "report format (18 and 12)"),
    ("num_ctx", 1, "num_ctx"),  # anything else `compare` refuses, in its own words
])
def test_each_mismatch_is_named(tmp_path, capsys, field, value, named):
    before, after = (load_summary(p) for p in make(tmp_path, capsys, UNDEFENDED, DEFENDED))
    assert start_screen._why_not_pair(before, after) is None
    changed = (replace(after, format_version=value) if field == "format_version"
               else replace(after, header=replace(after.header, **{field: value})))
    assert named in start_screen._why_not_pair(before, changed)


def test_a_mismatch_shows_no_number(tmp_path, capsys):
    make(tmp_path, capsys, UNDEFENDED, (*SEED_5, "2", "2", "1"))
    r = drive(capsys, *PICK, "2", "1", "q")
    assert "Not compared: these differ: seed (0 and 5)." in r.out and compared(r.out) is None


def altered(monkeypatch, path, **header):
    """The report at `path` loads with these header fields, as a hand-made file could hold them."""
    real = start_screen.load_summary
    monkeypatch.setattr(start_screen, "load_summary", lambda p: (
        replace(real(p), header=replace(real(p).header, **header)) if p.name == path.name else real(p)))


def test_text_from_a_report_cannot_steer_the_terminal(tmp_path, capsys, monkeypatch):
    _, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    altered(monkeypatch, after, defenses=("\x1b[31mD1",))
    r = drive(capsys, *PICK, "1", "q", "q")  # the altered report is Before, shown above the second table
    assert "Before: " in r.out and "\x1b" not in r.out


@pytest.mark.parametrize("field,value", [("repeats", 9), ("case_fingerprint", "f" * 64)])
def test_latest_pair_skips_a_defended_run_that_does_not_match(tmp_path, capsys, monkeypatch, field,
                                                             value):
    _, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    altered(monkeypatch, after, **{field: value})
    r = drive(capsys, *LATEST, "q")
    assert "No defended report has the same" in r.out and compared(r.out) is None


def test_only_smoke_checks_are_not_called_no_reports(tmp_path, capsys):
    make(tmp_path, capsys, SMOKE)
    r = drive(capsys, *LATEST, "q")
    assert "No undefended report to compare." in r.out and "No reports yet" not in r.out


# ---- a typed attack cases path (bug report: the env file's path was read as cases) ----
MODES = pytest.mark.parametrize("mode", ["1", "2"], ids=["undefended", "defended"])


def my_cases(tmp_path):
    mine = tmp_path / "mine"
    mine.mkdir()
    for src in cli.shipped_folder("attacks").glob("*.yaml"):
        (mine / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return mine


@MODES
def test_a_typed_folder_goes_straight_to_the_card(tmp_path, capsys, mode):
    mine = my_cases(tmp_path)
    r = drive(capsys, *FULL, mode, "2", str(mine), NO, "q")
    assert r.out.count(f"Cases      3 from {mine}") == 1
    assert len([p for p in r.ask.prompts if "Attack cases folder" in p]) == 1


@MODES
@pytest.mark.parametrize("name", [".env", "snitch-hosted.env", ".env.local", "PROD.ENV", ".Env.local"])
def test_an_env_file_typed_as_cases_is_named_and_never_read(tmp_path, capsys, monkeypatch, mode, name):
    loaded, load = [], start_screen.load_attacks
    monkeypatch.setattr(start_screen, "load_attacks", lambda p: loaded.append(str(p)) or load(p))
    mine = my_cases(tmp_path)
    env = tmp_path / "elsewhere" / name  # a .env in the working folder would be the project's own settings
    env.parent.mkdir()
    env.write_text("SNITCH_API_KEY: [key-do-not-print", encoding="utf-8")  # broken YAML: a parser quotes it
    r = drive(capsys, *FULL, mode, "2", str(env), str(mine), NO, "q")
    assert f"Cannot use {env}: it is an env file (settings), so it was not read." in r.out
    assert "Expected a folder of attack case .yaml files, or one such file." in r.out
    assert "key-do-not-print" not in r.out + r.err
    assert str(env) not in loaded and str(mine) in loaded
    assert f"Cases      3 from {mine}" in r.out  # asked again in place: no menu choice in between


def test_a_bad_path_asks_again_and_enter_goes_back(tmp_path, capsys):
    r = drive(capsys, *FULL, "1", "2", "nope", "nope2", "", "3", "q")
    assert f"Cannot use {tmp_path / 'nope'}: " in r.out and "path does not exist" in r.out
    prompts = [p for p in r.ask.prompts if "Attack cases folder" in p]
    assert prompts == ["Attack cases folder (Enter = Back): "] * 3
    assert r.out.count("Attack cases\n") == 2 and r.ask.left == []  # the menu: before, and after Back


def test_ctrl_c_at_the_path_prompt_leaves(capsys):
    r = drive(capsys, *FULL, "1", "2", "nope", KeyboardInterrupt, "never asked")
    assert r.ask.left == ["never asked"] and r.targets.made == []


def test_only_the_latest_path_error_stands_above_the_prompt(tmp_path, capsys):
    seen = []

    def snap(answer):
        def give():
            seen.append(capsys.readouterr().out.split("\x1b[H")[-1])
            return answer
        return give
    keys = ["enter", "2", "enter", "enter", "2", "enter", "q", "q"]  # full run, undefended, type a path
    drive(capsys, "first-bad", snap("second-bad"), snap(""), keys=keys)
    assert "first-bad" in seen[0]
    assert "second-bad" in seen[1] and "first-bad" not in seen[1]


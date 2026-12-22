"""Open the dashboard from the menu: one run, or two runs as a before/after dashboard."""
import re

from tests.test_run_flow import (  # noqa: F401  (clean_env: the autouse fixture)
    DEFENDED,
    SEED_5,
    UNDEFENDED,
    clean_env,
    drive,
    make,
    no_browser,
    views,
)

ONE_LATEST, ONE_PICK = ("3", "1", "1"), ("3", "1", "2")
TWO_LATEST, TWO_PICK = ("3", "2", "1"), ("3", "2", "2")


def viewed(out):
    found = re.search(r"Same as: snitch view (\S+\.json) (\S+\.json)\n", out)
    return found and tuple(x.strip("'").replace("\\", "/").rsplit("/", 1)[-1] for x in found.groups())


def test_the_dashboard_menu_offers_one_run_or_two(capsys):
    r = drive(capsys, "3", "q", "q")
    assert "1  One run" in r.out and "2  Compare two runs" in r.out and "4  Back" in r.out
    assert "3  A regular and an attack report" in r.out


def test_one_run_still_has_latest_and_pick(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    drive(capsys, *UNDEFENDED, "1", "q")
    r = drive(capsys, "3", "1", "q", "q")
    assert "1  Latest run" in r.out and "2  Pick another report" in r.out
    one = drive(capsys, *ONE_PICK, "1", "q")
    assert len(views(tmp_path)) == 1 and viewed(one.out) is None and "Same as: snitch view" in one.out


def test_two_runs_latest_pair_opens_the_before_after_dashboard(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    before, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    r = drive(capsys, *TWO_LATEST, "q")
    assert viewed(r.out) == (before.name, after.name)
    (page,) = views(tmp_path)
    assert '"label":"Before vs after"' in page.read_text(encoding="utf-8")


def test_two_runs_pick_two_takes_before_then_after(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    before, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    r = drive(capsys, *TWO_PICK, "2", "1", "q")  # newest first: row 2 is the undefended one
    assert viewed(r.out) == (before.name, after.name)


def test_two_runs_offers_a_swap_when_picked_the_wrong_way_round(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    before, after = make(tmp_path, capsys, UNDEFENDED, DEFENDED)
    r = drive(capsys, *TWO_PICK, "1", "2", "1", "q")
    assert viewed(r.out) == (before.name, after.name)


def test_two_runs_that_do_not_match_open_nothing_and_say_what_differs(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    make(tmp_path, capsys, UNDEFENDED, (*SEED_5, "2", "2", "1"))
    r = drive(capsys, *TWO_PICK, "2", "1", "q")
    assert "Not compared: these differ: seed (0 and 5)." in r.out
    assert viewed(r.out) is None and not views(tmp_path)


def test_two_runs_with_no_pair_say_why_and_open_nothing(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    make(tmp_path, capsys, UNDEFENDED)
    r = drive(capsys, *TWO_LATEST, "q")
    assert "No defended report has the same seed, repeats and attack cases" in r.out
    assert viewed(r.out) is None and not views(tmp_path)


def test_two_runs_of_a_kind_are_refused(tmp_path, capsys, monkeypatch):
    no_browser(monkeypatch)
    make(tmp_path, capsys, UNDEFENDED, UNDEFENDED)
    r = drive(capsys, *TWO_PICK, "1", "2", "q")
    assert "Not compared: both reports are undefended." in r.out and not views(tmp_path)

"""The `snitch` command typed in any folder (spec Task 26). Nothing is installed; no network."""
from importlib import resources
from importlib.metadata import entry_points
from pathlib import Path

import pytest

from snitch import __version__, cli
from tests.agents import TINY
from tests.test_cli import clean_env, reports
from tests.test_cli import snitch as run_cli
from tests.test_start_screen import dotenv, drive, hosted_values, status

assert clean_env  # the autouse fixture: SNITCH_* cleared, model and agent set, cwd = tmp_path, no network


def outside(*names):
    return (f"Not a Snitch project folder: no .env here. Missing: {', '.join(names)}. "
            "Nothing was created; cd to your project folder.")


def tree(folder):
    return {str(p.relative_to(folder)): p.read_bytes() for p in Path(folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts}


def test_the_installed_snitch_command_is_the_cli():
    (command,) = entry_points(group="console_scripts", name="snitch")
    assert command.value == "snitch.cli:main"


def test_version_is_printed_without_reading_or_contacting_anything(tmp_path, capsys, monkeypatch):
    (tmp_path / ".env").write_bytes(b"\xff not a setting\n")
    monkeypatch.setattr(cli, "read_env_file", lambda p: pytest.fail("a settings file was read"))
    assert cli.main(["--version"], fetch=lambda *a, **k: pytest.fail("contacted")) == 0
    assert capsys.readouterr() == (f"snitch {__version__}\n", "")


@pytest.mark.parametrize("unset,value,named", [
    (("SNITCH_MODEL", "SNITCH_AGENT_FILE"), None, (".env", "SNITCH_MODEL", "SNITCH_AGENT_FILE")),
    (("SNITCH_MODEL",), None, (".env", "SNITCH_MODEL")),
    (("SNITCH_AGENT_FILE",), None, (".env", "SNITCH_AGENT_FILE")),
    (("SNITCH_AGENT_FILE",), "  ", (".env", "SNITCH_AGENT_FILE")),
], ids=["neither", "no model", "no agent", "blank agent"])
def test_outside_a_project_it_says_what_is_missing(monkeypatch, unset, value, named):
    for name in unset:
        monkeypatch.delenv(name) if value is None else monkeypatch.setenv(name, value)
    s = status()
    assert s.hint == outside(*named) and not s.ready


def test_outside_a_project_a_run_is_refused_and_nothing_is_created(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    r = drive(capsys, "1", "4", "", "q")  # a run, help, quit
    assert f"Not ready: {outside('.env', 'SNITCH_MODEL', 'SNITCH_AGENT_FILE')}" in r.out
    assert r.code == 0 and r.targets.made == [] and list(tmp_path.iterdir()) == []


def test_outside_a_project_that_line_wins_over_a_hosted_refusal(capsys, monkeypatch):
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    monkeypatch.setenv("SNITCH_PROVIDER", "openai-compatible")
    key = hosted_values()["SNITCH_API_KEY"]
    monkeypatch.setenv("SNITCH_API_KEY", key)
    r = drive(capsys, "1", "q")
    assert key not in r.out + r.err
    assert f"Not ready: {outside('.env', 'SNITCH_AGENT_FILE')}" in r.out and "Not started" not in r.out


def test_a_dotenv_makes_it_a_project(tmp_path, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    dotenv(tmp_path, SNITCH_REPEATS="2")
    assert "Not a Snitch project folder" not in status().hint


def test_both_settings_from_the_environment_make_it_a_project():
    s = status()
    assert s.ready and "Not a Snitch project folder" not in s.hint


def test_a_run_from_another_folder_uses_the_shipped_cases_and_writes_only_there(tmp_path, monkeypatch):
    package = resources.files("snitch")
    before = tree(package)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    for kind in ("attacks", "benign"):  # read instead of the shipped cases, the broken file would fail
        (tmp_path / "cases" / kind).mkdir(parents=True)
        (tmp_path / "cases" / kind / "decoy.yaml").write_text(": not a case [", encoding="utf-8")
    assert run_cli("run", "--mode", "vulnerable", "--smoke") == 0
    assert [len(found) for found in reports(tmp_path / "reports")] == [1, 1]
    assert tree(package) == before

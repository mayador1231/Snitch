"""The CI path filter (.github/scripts/ci_groups.py)."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ci_groups", ROOT / ".github" / "scripts" / "ci_groups.py")
ci_groups = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_groups)

HOOK_FILES = ["tests/test_git_hook.py", "tests/test_hooks.py", "tests/test_repo_config.py"]


@pytest.mark.parametrize("path", [
    ".claude/settings.json", ".claude/hooks/x.py", ".github/workflows/ci.yml",
    ".github/scripts/ci_groups.py", "docs/spec/index.md", *HOOK_FILES, "tests/conftest.py",
    "CLAUDE.md", "docs/spec.md", "pyproject.toml",
])
def test_each_trigger_path_runs_the_git_hook_group(path):
    assert ci_groups.git_hook_needed(["src/snitch/cli.py", path])


def test_a_product_only_change_skips_the_git_hook_group():
    assert not ci_groups.git_hook_needed(["src/snitch/cli.py", "tests/test_cli.py", "README.md"])


@pytest.mark.parametrize("path", [".claude\\hooks\\x.py", "./CLAUDE.md", ".\\docs\\spec\\a.md"])
def test_windows_separators_and_leading_dot_slash_still_trigger(path):
    assert ci_groups.git_hook_needed([path])


@pytest.mark.parametrize("path", [
    "docs/spec-notes.md", "docs/specs/a.md", "src/CLAUDE.md", "x/.claude/a", "claude/a",
    "pyproject.toml.bak", "tests/test_hooks.py.orig", "naïve file.txt",
])
def test_look_alike_and_odd_paths_do_not_trigger(path):
    assert not ci_groups.git_hook_needed([path])


@pytest.mark.parametrize("paths", [None, []])
def test_an_unknown_or_empty_file_list_runs_everything(paths):
    assert ci_groups.git_hook_needed(paths)


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false",
                    *args], cwd=cwd, check=True, capture_output=True)


def commit(repo, name):
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(name, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-qm", name)


@pytest.fixture
def merged(tmp_path):
    """What CI checks out for a pull request: the merge of the head branch into the base."""
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path, "CLAUDE.md")
    git(tmp_path, "switch", "-qc", "topic")
    git(tmp_path, "mv", "CLAUDE.md", "moved.md")
    git(tmp_path, "commit", "-qm", "move")
    commit(tmp_path, "sp ace é.py")
    git(tmp_path, "switch", "-q", "main")
    commit(tmp_path, "base-only.py")
    git(tmp_path, "merge", "-q", "--no-ff", "topic", "-m", "merge")
    return tmp_path


def test_changed_paths_are_the_whole_pull_request_with_both_names_of_a_move(merged):
    assert sorted(ci_groups.changed_paths("pull_request", merged)) == ["CLAUDE.md", "moved.md", "sp ace é.py"]


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "", None])
def test_only_a_pull_request_is_filtered(merged, event):
    assert ci_groups.changed_paths(event, merged) is None


def test_a_checkout_that_is_not_a_merge_commit_gives_no_list(merged):
    commit(merged, "later.py")
    assert ci_groups.changed_paths("pull_request", merged) is None


def test_a_folder_without_git_history_gives_no_list(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert ci_groups.changed_paths("pull_request", tmp_path) is None


def test_missing_git_gives_no_list(merged, monkeypatch):
    def no_git(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(ci_groups.subprocess, "run", no_git)
    assert ci_groups.changed_paths("pull_request", merged) is None


@pytest.mark.parametrize("paths, groups", [
    (["src/a.py"], ["hooks-and-config", "product"]),
    (["CLAUDE.md"], ["git-hook", "hooks-and-config", "product"]),
    (None, ["git-hook", "hooks-and-config", "product"]),
])
def test_matrix_groups(paths, groups):
    assert [entry["group"] for entry in ci_groups.matrix(paths)["include"]] == groups


def test_the_product_group_is_everything_the_hook_groups_do_not_name():
    args = {e["group"]: e["args"].split() for e in ci_groups.matrix(None)["include"]}
    assert sorted(args["git-hook"] + args["hooks-and-config"]) == HOOK_FILES
    assert args["product"] == ["-n", "auto", *(f"--ignore={name}" for name in HOOK_FILES)]


def test_main_writes_the_matrix_as_a_job_output(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    ci_groups.main()
    name, _, value = output.read_text(encoding="utf-8").partition("=")
    assert name == "matrix" and value.endswith("\n")
    assert json.loads(value) == ci_groups.matrix(None)

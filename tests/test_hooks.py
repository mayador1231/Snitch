"""The two Claude Code hook scripts, run as subprocesses with real stdin JSON, as the harness
runs them."""

import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import string
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / ".claude" / "hooks"
RUFF_HOOK = HOOKS / "ruff_check.py"
GUARD = HOOKS / "guard_git_diff.py"
RUFF_NAME = "ruff.exe" if os.name == "nt" else "ruff"
VENV_RUFF = Path(".venv", "Scripts" if os.name == "nt" else "bin", RUFF_NAME)
# Locally the venv has ruff; CI has no .venv and has ruff on PATH.
REAL_RUFF = ROOT / VENV_RUFF if (ROOT / VENV_RUFF).is_file() else shutil.which("ruff")
BAD, CLEAN = b"import os\r\nx = 1\r\n", b"x = 1\n"
FIXING_CONFIG = (b"[tool.ruff]\nfix = true\nfix-only = true\nunsafe-fixes = true\n"
                 b'output-format = "json"\nextend-exclude = ["skipped"]\n')


def run_script(script, stdin, env=None, cwd=None):
    if not isinstance(stdin, bytes):
        stdin = json.dumps(stdin, ensure_ascii=False).encode("utf-8")
    result = subprocess.run([sys.executable, "-I", str(script)], input=stdin, capture_output=True,
                            env=env, cwd=cwd, timeout=60)
    assert b"Traceback" not in result.stderr, result.stderr.decode("utf-8", "replace")
    return result.returncode, result.stdout.decode("utf-8"), result.stderr.decode("utf-8")


# ---------- ruff hook ----------
@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "pyproject.toml").write_bytes(FIXING_CONFIG)
    return root


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def snapshot(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def ruff_hook(project, file_path, path_var=None, cwd=None, extra_env=None):
    assert REAL_RUFF, "ruff must be in .venv or on PATH"
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(project),
           "PATH": str(Path(REAL_RUFF).parent) if path_var is None else path_var, **(extra_env or {})}
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Edit",
               "tool_input": {"file_path": str(file_path)}}
    return run_script(RUFF_HOOK, payload, env=env, cwd=cwd or project)


@pytest.mark.parametrize("name", ["bad.py", "bad.pyi", "BAD.PY", "with space/it's bad.py", "-dash.py",
                                  "תיקייה/קובץ שגוי.py", "sub/[b]ad.py"])
def test_findings_exit_2_and_nothing_is_written(project, name):
    file = write(project / name, BAD)
    before = snapshot(project)
    code, out, err = ruff_hook(project, file)
    assert (code, out) == (2, "")
    assert "F401" in err and file.name in err
    # The whole tree: the file is byte-identical and no cache or report appeared.
    assert snapshot(project) == before
    assert not (project / ".ruff_cache").exists()


def test_relative_path_starting_with_a_dash_is_a_path(project):
    write(project / "--fix.py", BAD)
    code, _, err = ruff_hook(project, "--fix.py")
    assert code == 2 and "F401" in err
    assert (project / "--fix.py").read_bytes() == BAD


def test_brackets_are_not_expanded_to_another_file(project):
    """ruff on Windows expands globs, so `[a].py` would check the clean `a.py` instead."""
    write(project / "a.py", CLEAN)
    code, _, err = ruff_hook(project, write(project / "[a].py", BAD))
    assert code == 2 and "F401" in err


def test_clean_file_is_quiet(project):
    assert ruff_hook(project, write(project / "ok.py", CLEAN)) == (0, "", "")


def test_only_the_edited_file_is_checked(project):
    write(project / "other.py", BAD)
    assert ruff_hook(project, write(project / "ok.py", CLEAN)) == (0, "", "")


@pytest.mark.parametrize("name", ["notes.md", "data.yaml", "other.toml", "pyproject.toml", "nb.ipynb",
                                  "py", "x.pyc"])
def test_not_python_is_quiet_without_looking_for_ruff(project, tmp_path, name):
    """With no ruff to be found, a .py file is reported (see test_missing_ruff_is_reported), so
    silence here shows that the hook never tried to run it."""
    file = project / name if name == "pyproject.toml" else write(project / name, BAD)
    assert ruff_hook(project, file, path_var=str(tmp_path / "empty")) == (0, "", "")


@pytest.mark.parametrize("name", ["skipped/bad.py", ".venv/lib/bad.py"])
def test_excluded_is_quiet(project, name):
    assert ruff_hook(project, write(project / name, BAD)) == (0, "", "")


def test_outside_the_project_and_missing_files_are_quiet(project, tmp_path):
    outside = write(tmp_path / "outside.py", BAD)
    sibling = write(tmp_path / "project-other" / "bad.py", BAD)
    for path in (outside, sibling, project / ".." / "outside.py", project / "missing.py", project):
        assert ruff_hook(project, path) == (0, "", ""), path
    assert outside.read_bytes() == BAD


def test_output_file_variable_writes_nothing(project, tmp_path):
    file = write(project / "bad.py", BAD)
    report = tmp_path / "report.txt"
    code, _, err = ruff_hook(project, file, extra_env={"RUFF_OUTPUT_FILE": str(report)})
    assert code == 2 and "F401" in err and not report.exists()


def test_missing_ruff_is_reported(project, tmp_path):
    file = write(project / "ok.py", CLEAN)
    code, _, err = ruff_hook(project, file, path_var=str(tmp_path / "empty"))
    assert code == 2 and "ruff was not found" in err and "NOT checked" in err


@pytest.mark.parametrize("path_var", ["", "."])
def test_ruff_in_the_working_folder_is_not_used(project, path_var):
    shutil.copy2(REAL_RUFF, project / RUFF_NAME)
    code, _, err = ruff_hook(project, write(project / "ok.py", CLEAN), path_var=path_var)
    assert code == 2 and "ruff was not found" in err


def test_venv_ruff_is_found_without_path(project):
    (project / VENV_RUFF).parent.mkdir(parents=True)
    shutil.copy2(REAL_RUFF, project / VENV_RUFF)
    code, _, err = ruff_hook(project, write(project / "bad.py", BAD), path_var="")
    assert code == 2 and "F401" in err


def test_venv_ruff_wins_over_path_and_a_broken_one_is_reported(project):
    write(project / VENV_RUFF, b"not a program").chmod(0o755)
    code, _, err = ruff_hook(project, write(project / "ok.py", CLEAN))
    assert code == 2 and "NOT checked" in err


def test_ruff_failure_is_reported(project):
    (project / "pyproject.toml").write_bytes(b"[tool.ruff]\nno-such-setting = 1\n")
    code, _, err = ruff_hook(project, write(project / "ok.py", CLEAN))
    assert code == 2 and "NOT checked" in err and "no-such-setting" in err


@pytest.mark.parametrize("stdin", [
    b"", b"not json", b"\xff\xfe\x00", b"[]", b"null", b"{}", b'{"tool_input": null}',
    b'{"tool_input": []}', b'{"tool_input": {}}', b'{"tool_input": {"file_path": 3}}',
    b'{"tool_input": {"file_path": "a\\u0000.py"}}', b"[" * 100000,
])
def test_ruff_hook_bad_input_is_reported(stdin):
    code, out, err = run_script(RUFF_HOOK, stdin)
    assert (code, out) == (2, "") and "NOT checked" in err


def test_relative_path_is_relative_to_the_project_not_the_working_folder(project, tmp_path):
    write(project / "sub" / "bad.py", BAD)
    code, _, err = ruff_hook(project, "sub/bad.py", cwd=tmp_path)
    assert code == 2 and "F401" in err


def test_report_is_concise_and_relative_to_the_project(project, tmp_path):
    """The config asks for JSON, and the hook is started from another folder."""
    write(project / "sub" / "bad.py", BAD)
    _, _, err = ruff_hook(project, project / "sub" / "bad.py", cwd=tmp_path)
    assert re.search(r"^sub[\\/]bad\.py:1:8: F401 ", err, re.M), err


def link_folder(link, target):
    """A junction on Windows (needs no special rights), a symlink elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


@pytest.mark.parametrize("root_is_link", [True, False])
def test_project_reached_through_a_junction(project, tmp_path, root_is_link):
    link = tmp_path / "link"
    link_folder(link, project)
    write(project / "bad.py", BAD)
    root, file = (link, project / "bad.py") if root_is_link else (project, link / "bad.py")
    code, _, err = ruff_hook(root, file, cwd=tmp_path)
    assert code == 2 and "F401" in err


def test_without_the_project_variable_the_script_location_is_the_project(project, tmp_path):
    script = write(project / ".claude" / "hooks" / "ruff_check.py", RUFF_HOOK.read_bytes())
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    env["PATH"] = str(Path(REAL_RUFF).parent)
    payload = {"tool_input": {"file_path": str(write(project / "bad.py", BAD))}}
    code, _, err = run_script(script, payload, env=env, cwd=elsewhere)
    assert code == 2 and "F401" in err


@pytest.mark.skipif(os.name != "nt", reason="only Windows file names can hold a lone surrogate")
def test_lone_surrogate_in_a_path_is_reported(project, tmp_path):
    file = write(project / "bad\ud800.py", CLEAN)
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(project), "PATH": str(tmp_path / "empty")}
    # ensure_ascii keeps the surrogate as a JSON escape, so the input is valid UTF-8.
    stdin = json.dumps({"tool_input": {"file_path": str(file)}}).encode("ascii")
    code, _, err = run_script(RUFF_HOOK, stdin, env=env)
    assert code == 2 and "ruff was not found" in err and r"bad\ud800" in err


def load_script(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ruff_gets_less_time_than_the_hook(project, monkeypatch, capsysbinary):
    """Otherwise Claude Code would stop the hook before it could say the file was not checked."""
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    hook_timeout = settings["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"]
    module, seen = load_script(RUFF_HOOK), {}

    def slow_ruff(command, **kwargs):
        seen.update(kwargs)
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout"))

    payload = {"tool_input": {"file_path": str(write(project / "ok.py", CLEAN))}}
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project))
    monkeypatch.setenv("PATH", str(Path(REAL_RUFF).parent))
    monkeypatch.setattr(module.subprocess, "run", slow_ruff)
    monkeypatch.setattr(module.sys, "stdin",
                        io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
    with pytest.raises(subprocess.TimeoutExpired):
        module.main()
    assert 0 < seen["timeout"] <= hook_timeout - 5


# ---------- git diff guard ----------
# Written out here, not read from the script, so that any change to the script's copy shows.
PREFIX = ("git --no-pager --attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 "
          "-c core.fsmonitor=false -c diff.autoRefreshIndex=false "
          "-c filter.lfs.process= -c filter.lfs.clean= -c filter.lfs.required=false "
          "diff --no-ext-diff --no-textconv --ignore-submodules=dirty --submodule=short")
OPTIONS = ["--cached", "--staged", "--merge-base", "--stat", "--numstat", "--shortstat",
           "--name-only", "--name-status", "--summary", "--patch", "-p", "--check", "--no-color",
           "--word-diff", "--no-renames", "-w", "-b", "--ignore-all-space",
           "--ignore-space-change", "--no-ext-diff", "--no-textconv"]
ALLOWED_CHARACTERS = set(string.ascii_letters + string.digits + "_./~^@+,= -")


def guard_input(command, cwd=ROOT, **tool_input):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(cwd),
            "tool_input": {"command": command, **tool_input}}


def guard(command, cwd=ROOT, project=ROOT):
    return run_script(GUARD, guard_input(command, cwd),
                      env={**os.environ, "CLAUDE_PROJECT_DIR": str(project)})


def raw_guard(stdin):
    return run_script(GUARD, stdin, env={**os.environ, "CLAUDE_PROJECT_DIR": str(ROOT)})


def assert_blocked(result, context=None):
    code, out, err = result
    assert (code, out) == (2, ""), context
    assert err.startswith("git diff guard: blocked"), err


def test_guard_pins_prefix_and_options():
    module = load_script(GUARD)
    assert module.PREFIX == PREFIX
    assert module.OPTIONS == set(OPTIONS)
    assert module.CONTEXT_LINES.pattern == r"(-U|--unified=)[0-9]+"
    assert set(PREFIX) <= ALLOWED_CHARACTERS


SILENT_TAILS = [
    "", "main...HEAD", "--stat HEAD~1", "HEAD^ HEAD", "--cached -- src/snitch/engine.py",
    "main..HEAD -- tests/", "--name-only origin/main...HEAD", "@~3 --numstat --shortstat",
    "-- .env.example", "HEAD@1 -- .claude/settings.json ./src", " ".join(OPTIONS),
    "-U10 --unified=0", "a+b,c", " --stat  ",
]
# The tails of the commands run against real repositories further down.
REPO_TAILS = ["", "--stat HEAD", "--cached", "HEAD -- b.bin", "--check --word-diff"]
# Every tail that any test expects the guard to accept. "HEADx" is the control of the character
# test, "HEAD" is used by the LFS test.
ACCEPTED_TAILS = list(dict.fromkeys([*SILENT_TAILS, *OPTIONS, "HEADx", "HEAD", *REPO_TAILS]))


def prefixed(tail):
    return f"{PREFIX} {tail}" if tail else PREFIX


@pytest.mark.parametrize("tail", SILENT_TAILS)
def test_guard_accepts_silently(tail):
    """No output, so no decision and no rewrite: the normal permission flow applies."""
    assert guard(prefixed(tail)) == (0, "", "")


@pytest.mark.parametrize("tail", ACCEPTED_TAILS)
def test_guard_rejects_leading_whitespace_before_every_accepted_command(tail):
    command = prefixed(tail)
    assert guard(command) == (0, "", "")  # control: only the leading whitespace differs below
    for lead in (" ", "  ", "     ", "\t"):
        assert_blocked(guard(lead + command), repr(lead + command))


@pytest.mark.parametrize("option", OPTIONS)
def test_guard_accepts_each_option_alone(option):
    assert guard(f"{PREFIX} {option}") == (0, "", "")


@pytest.mark.parametrize("character", [c for c in map(chr, range(128)) if c not in ALLOWED_CHARACTERS]
                         + [" ", " ", "\u0085", "é", "ת", "／"])
def test_guard_rejects_each_other_character(character):
    # The command is fine without the character, so only the character can cause this.
    assert_blocked(guard(f"{PREFIX} HEAD{character}x"), repr(character))


def test_the_character_cases_are_otherwise_valid():
    assert guard(f"{PREFIX} HEADx") == (0, "", "")


@pytest.mark.parametrize("tail", [
    # Options that write, run programs, undo the prefix or are not on the list.
    "--output=x", "--output x", "--out=x", "--outp x", "-o x", "--no-index a b", "--no-ind a b",
    "--ext-diff", "--ext", "--textconv", "--textc", "--stat=100", "--st", "--exit-code",
    "--submodule=diff", "--submodule=log", "--submodule", "--ignore-submodules=none",
    "--ignore-submodules", "-R", "--binary", "-a", "--text", "-O x", "-U", "-U5x", "--unified=x",
    "--unified 5", "x--unified=5", "-wb", "-", "-- --output=x", "-- -x", "-- --", "-- --stat",
    "--help", "-h", "--attr-source=HEAD", "-c diff.external=x",
    # Paths that leave the repo.
    "/etc/passwd x", "/dev/null a", "//server/share a", "~ a", "~/x a", "~root/x a", ".. a",
    "../x a", "src/../../x a", "src/.. a", "-- .../x", "HEAD -- ..", "a=~/x", "x=y",
    # .env files in any spelling.
    ".env", "-- .env", "-- sub/.env", ".ENV README.md", "-- ./.env", ".env.local a", "-- .env.",
    "-- prod.env", "-- .env.example.bak", "-- .env/x", ".env.example .env",
])
def test_guard_blocks_tail(tail):
    assert_blocked(guard(f"{PREFIX} {tail}"), tail)


def prefix_with_one_word_removed():
    words = PREFIX.split()
    return [" ".join(words[:i] + words[i + 1:]) for i in range(len(words))]


@pytest.mark.parametrize("command", [
    "", " ", "git", "git diff", "git diff main...HEAD", "git status", "git log",
    "git --no-pager diff", "git -C . diff", "git -c diff.external=x diff",
    "git diff --no-ext-diff --no-textconv",
    *prefix_with_one_word_removed(),
    f" {PREFIX}", f" {PREFIX} --stat", PREFIX + "x", PREFIX + "--stat", PREFIX.replace(" ", "  ", 1),
    PREFIX.replace("git ", "git -C . ", 1), PREFIX.replace(" diff ", " -c a.b=c diff "),
    PREFIX.replace("=false", "=true", 1), PREFIX.replace("=dirty", "=none"),
    PREFIX.replace("=short", "=diff"), PREFIX.replace("process=", "process=x"),
    f"env {PREFIX}", f"FOO=1 {PREFIX}", f"x{PREFIX}", f"{PREFIX} && {PREFIX}",
])
def test_guard_blocks_anything_without_the_exact_prefix(command):
    result = guard(command)
    assert_blocked(result, command)
    assert PREFIX in result[2]  # the message lets the agent correct itself


def test_block_message_for_a_bad_tail_shows_the_prefix():
    assert PREFIX in guard(f"{PREFIX} --output=x")[2]


@pytest.mark.parametrize("stdin", [
    b"", b"not json", b"\xff\xfe", b"[]", b"null", b'"git diff"', b"{}", b'{"tool_input": null}',
    b'{"tool_input": "git diff"}', b'{"tool_input": {}}', b'{"tool_input": {"command": null}}',
    b'{"tool_input": {"command": ["git", "diff"]}}', b'{"command": "git diff"}', b"[" * 100000,
])
def test_guard_blocks_malformed_input(stdin):
    assert_blocked(raw_guard(stdin))


@pytest.mark.parametrize("cwd", [None, 3, ["x"], "", {}])
def test_guard_blocks_a_missing_or_non_text_cwd(cwd):
    payload = guard_input(PREFIX)
    assert raw_guard(payload) == (0, "", "")  # control: only cwd differs below
    payload["cwd"] = cwd
    assert_blocked(raw_guard(payload))
    del payload["cwd"]
    assert_blocked(raw_guard(payload))


def test_guard_stdin_must_be_valid_utf_8():
    """Valid but for one byte in a field the guard does not read: no lenient decoding."""
    good = json.dumps(guard_input(PREFIX, description="MARK")).encode()
    assert raw_guard(good) == (0, "", "")
    assert_blocked(raw_guard(good.replace(b"MARK", b"\xff")))


def test_guard_reads_utf_8_whatever_the_console_codepage_is(tmp_path):
    folder = tmp_path / "פרויקט"
    folder.mkdir()
    assert guard(PREFIX, cwd=folder, project=folder) == (0, "", "")


@pytest.fixture
def places(tmp_path):
    project = tmp_path / "project"
    for folder in (project / "sub", tmp_path / "project-other", tmp_path / "outside"):
        folder.mkdir(parents=True)
    link_folder(project / "way-out", tmp_path / "outside")
    link_folder(tmp_path / "way-in", project)
    return tmp_path, project


@pytest.mark.parametrize("cwd", ["project", "project/sub", "way-in", "way-in/sub"])
def test_guard_accepts_a_cwd_inside_the_project(places, cwd):
    base, project = places
    assert guard(PREFIX, cwd=base / cwd, project=project) == (0, "", "")
    assert guard(PREFIX, cwd=base / cwd, project=base / "way-in") == (0, "", "")


@pytest.mark.parametrize("cwd", [".", "project-other", "outside", "project/..", "project/way-out"])
def test_guard_blocks_a_cwd_outside_the_project(places, cwd):
    base, project = places
    assert_blocked(guard(PREFIX, cwd=base / cwd, project=project), cwd)


def test_guard_blocks_a_relative_cwd():
    payload = guard_input(PREFIX)
    payload["cwd"] = "."
    assert_blocked(run_script(GUARD, payload, cwd=ROOT,
                              env={**os.environ, "CLAUDE_PROJECT_DIR": str(ROOT)}))


@pytest.mark.parametrize("inside", [True, False])
def test_guard_without_the_project_variable_uses_the_script_location(places, inside):
    base, project = places
    script = write(project / ".claude" / "hooks" / "guard_git_diff.py", GUARD.read_bytes())
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    where = project if inside else base / "outside"
    result = run_script(script, guard_input(PREFIX, where), env=env, cwd=base / "outside")
    if inside:
        assert result == (0, "", "")
    else:
        assert_blocked(result)


# ---------- the prefix against real git ----------
def git_env(**extra):
    return {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, **extra}


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, env=git_env())


def run_in(repo, command, **extra):
    return subprocess.run(shlex.split(command), cwd=repo, capture_output=True, env=git_env(**extra),
                          check=True, timeout=60).stdout


def new_repo(path, *names):
    path.mkdir()
    git(path, "init", "-q")
    git(path, "config", "user.email", "t@example.com")
    git(path, "config", "user.name", "t")
    # A commit otherwise leaves a detached maintenance process writing in .git under the snapshots.
    git(path, "config", "maintenance.auto", "false")
    for name in names:
        write(path / name, b"one\n")
    git(path, "add", ".")
    git(path, "commit", "-qm", "1")
    return path


def test_new_repo_commit_starts_no_background_maintenance(tmp_path):
    repo = new_repo(tmp_path / "repo", "a.txt")

    def commit_trace(*config):
        return subprocess.run(["git", *config, "commit", "--allow-empty", "-qm", "2"], cwd=repo,
                              check=True, capture_output=True, env=git_env(GIT_TRACE="1"),
                              timeout=60).stderr

    assert b"maintenance run" not in commit_trace()
    # Positive control, kept in the foreground so it ends before the test does.
    assert b"maintenance run" in commit_trace("-c", "maintenance.auto=true", "-c",
                                              "maintenance.autoDetach=false", "-c", "gc.autoDetach=false")


class Marks:
    """Shell scripts that leave a file behind when git runs them."""

    def __init__(self, folder):
        self.folder = folder / "marks"
        self.folder.mkdir()

    def script(self, name, body=""):
        path = self.folder.parent / f"{name}.sh"
        mark = (self.folder / name).as_posix()
        path.write_bytes(f'#!/bin/sh\ntouch "{mark}"\n{body}\n'.encode())
        path.chmod(0o755)
        return path.as_posix()

    def seen(self):
        return {p.name for p in self.folder.iterdir()}

    def clear(self):
        for path in self.folder.iterdir():
            path.unlink()


def quoted(path):
    """git runs these config values through a shell, and the temp folder may contain spaces."""
    return f'"{path}"'


def hostile_repo(tmp_path):
    """A repo whose own config makes git run a marker script."""
    marks = Marks(tmp_path)
    # b.bin has its own diff driver; c.txt goes to the global external diff.
    repo = new_repo(tmp_path / "repo", "a.txt", "b.bin", "c.txt")
    write(repo / "b.bin", b"two\n")
    write(repo / "c.txt", b"two\n")
    write(repo / ".git" / "info" / "attributes", b"*.bin diff=evil\n")
    git(repo, "config", "diff.external", quoted(marks.script("external")))
    git(repo, "config", "diff.evil.command", quoted(marks.script("driver")))
    git(repo, "config", "diff.evil.textconv", quoted(marks.script("textconv", 'cat "$1"')))
    git(repo, "config", "core.fsmonitor", quoted(marks.script("fsmonitor")))
    git(repo, "config", "core.pager", quoted(marks.script("pager", "cat")))
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.write_bytes(Path(marks.script("hook")).read_bytes())
    hook.chmod(0o755)
    # Same content, new timestamp: a plain `git diff` rewrites the index for this.
    os.utime(repo / "a.txt", (1, 1))
    return repo, marks


def test_plain_git_diff_runs_programs_in_a_hostile_repo(tmp_path):
    """Positive control for the next test. The pager is configured too, but git only starts a
    pager when its output is a terminal, so it cannot fire here (or in Claude Code's Bash tool,
    which captures output)."""
    repo, marks = hostile_repo(tmp_path)
    index = (repo / ".git" / "index").read_bytes()
    run_in(repo, "git diff")
    assert marks.seen() == {"external", "driver", "fsmonitor", "hook"}
    assert (repo / ".git" / "index").read_bytes() != index
    # An external diff hides textconv, so it is shown separately.
    marks.clear()
    run_in(repo, "git diff --no-ext-diff")
    assert "textconv" in marks.seen()


@pytest.mark.parametrize("tail", REPO_TAILS)
def test_prefixed_command_runs_nothing_and_writes_nothing(tmp_path, tail):
    repo, marks = hostile_repo(tmp_path)
    command = f"{PREFIX} {tail}".strip()
    assert guard(command, cwd=repo, project=repo) == (0, "", "")
    before = snapshot(repo)
    run_in(repo, command)
    assert marks.seen() == set()
    assert snapshot(repo) == before


@pytest.mark.parametrize("attributes", [".gitattributes", ".git/info/attributes"])
@pytest.mark.parametrize("tail", ["", " HEAD"])
def test_system_lfs_filter(tmp_path, attributes, tail):
    configured = subprocess.run(["git", "config", "--get", "filter.lfs.process"], cwd=tmp_path,
                                capture_output=True, text=True, env=git_env())
    if "git-lfs" not in configured.stdout or not shutil.which("git-lfs"):
        pytest.skip("git-lfs is not configured on this machine")
    results = {}
    for label, command in (("plain", "git diff"), ("prefixed", PREFIX)):
        repo = new_repo(tmp_path / label, "a.txt")
        shutil.rmtree(repo / ".git" / "hooks")
        write(repo / attributes, b"*.txt filter=lfs\n")
        write(repo / "a.txt", b"changed\n")
        before = snapshot(repo)
        run_in(repo, command + tail)
        results[label] = sorted(set(snapshot(repo).items()) ^ set(before.items()))
    assert any(name.startswith(".git/hooks/") for name, _ in results["plain"])
    assert results["prefixed"] == []


def filtered_repo(tmp_path, name, attributes):
    marks = Marks(tmp_path)
    repo = new_repo(tmp_path / "repo", "a.txt")
    # Git for Windows sets filter.lfs.process, which git uses instead of `clean`, so the lfs
    # marker takes that place. It speaks no protocol, so the filter must not be required.
    kind = "process" if name == "lfs" else "clean"
    git(repo, "config", f"filter.{name}.{kind}", f'sh "{marks.script("filter", "cat")}"')
    git(repo, "config", f"filter.{name}.required", "false")
    write(repo / attributes, f"*.txt filter={name}\n".encode())
    write(repo / "a.txt", b"changed\n")
    marks.clear()
    return repo, marks


@pytest.mark.parametrize("name, attributes", [
    ("evil", ".gitattributes"),  # stopped by --attr-source
    ("lfs", ".gitattributes"),
    ("lfs", ".git/info/attributes"),  # stopped by the -c filter.lfs settings
])
def test_attribute_selected_filter_does_not_run(tmp_path, name, attributes):
    repo, marks = filtered_repo(tmp_path, name, attributes)
    run_in(repo, "git diff")
    assert marks.seen() == {"filter"}
    marks.clear()
    assert b"+changed" in run_in(repo, PREFIX)
    assert marks.seen() == set()


def test_known_limit_custom_filter_selected_by_info_attributes_still_runs(tmp_path):
    """--attr-source does not cover .git/info/attributes, and a filter can only be switched off
    by name. Both this file and the filter command are local to the clone."""
    repo, marks = filtered_repo(tmp_path, "evil", ".git/info/attributes")
    run_in(repo, PREFIX)
    assert marks.seen() == {"filter"}


def submodule_repo(tmp_path):
    inner = new_repo(tmp_path / "inner", "s.txt")
    repo = new_repo(tmp_path / "repo", "a.txt")
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner), "sub")
    git(repo, "commit", "-qm", "sub")
    git(repo / "sub", "config", "user.email", "t@example.com")
    git(repo / "sub", "config", "user.name", "t")
    return repo, repo / "sub"


@pytest.mark.parametrize("command, writes", [("git diff", True), (PREFIX, False)])
def test_submodule_index_is_not_rewritten(tmp_path, command, writes):
    repo, sub = submodule_repo(tmp_path)
    os.utime(sub / "s.txt", (1, 1))
    before = snapshot(repo)
    run_in(repo, command)
    changed = [k for k, v in snapshot(repo).items() if before.get(k) != v]
    assert changed == ([".git/modules/sub/index"] if writes else [])


@pytest.mark.parametrize("command, expected", [("git diff", {"external"}), (PREFIX, set())])
def test_submodule_external_diff_does_not_run(tmp_path, command, expected):
    repo, sub = submodule_repo(tmp_path)
    write(sub / "s.txt", b"two\n")
    git(sub, "commit", "-qam", "2")
    marks = Marks(tmp_path)
    git(repo, "config", "diff.submodule", "diff")
    git(sub, "config", "diff.external", quoted(marks.script("external")))
    output = run_in(repo, command)
    assert marks.seen() == expected
    if not expected:
        assert b"+Subproject commit" in output  # the change is still reported


def test_outside_a_repo_a_directory_diff_prints_env_so_that_cwd_is_blocked(tmp_path):
    folder = tmp_path / "plain"
    write(folder / "one" / ".env", b"KEY=fake-value-for-this-test\n")
    (folder / "two").mkdir()

    def outside(command):
        return subprocess.run(shlex.split(command), cwd=folder, capture_output=True,
                              env=git_env(GIT_CEILING_DIRECTORIES=str(tmp_path)), timeout=60)

    # Outside a repo git compares the folders themselves.
    assert b"fake-value-for-this-test" in outside("git diff one two").stdout
    # Today's git also refuses --attr-source there. The cwd rule does not depend on that.
    assert b"fake-value-for-this-test" not in outside(f"{PREFIX} one two").stdout
    assert_blocked(guard(f"{PREFIX} one two", cwd=folder, project=ROOT))

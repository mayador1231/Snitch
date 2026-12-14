"""The git add/commit/push hook (contract: docs/git-hook.md), run as a subprocess with real stdin
JSON against real temporary repositories."""

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from tests.test_hooks import HOOKS, ROOT, git, load_script, new_repo, run_script, write

HOOK = HOOKS / "git_command_hook.py"
SHELLS = ("Bash", "PowerShell")
SIBLING = "Snitch-vulnerable-agent"
OWN, OTHER_NAME = "mayador1231/Snitch", f"mayador1231/{SIBLING}"
SHA = "0123456789abcdef0123456789abcdef01234567"

_HOOK_MODULE = None
_DEFAULT_REDIRECT = None


def _get_hook_module():
    global _HOOK_MODULE, _DEFAULT_REDIRECT
    if _HOOK_MODULE is None:
        _HOOK_MODULE = load_script(HOOK)
        _DEFAULT_REDIRECT = _HOOK_MODULE.REDIRECT
    return _HOOK_MODULE


def decide(command, cwd, project=None, shell="Bash"):
    """The hook's decision, or None when it is silent."""
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": shell,
        "cwd": str(cwd),
        "tool_input": {"command": command},
    }
    return run_hook(payload, project or cwd)


def run_hook(stdin, project, cwd=None, path_first=None):
    if isinstance(stdin, bytes):
        env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR" and not k.startswith("GIT_")}
        if project is not None:
            env["CLAUDE_PROJECT_DIR"] = str(project)
        if path_first:
            env["PATH"] = path_first + os.pathsep + env["PATH"]
        code, out, err = run_script(HOOK, stdin, env=env, cwd=cwd)
        assert (code, err) == (0, ""), err
        if not out:
            return None
        answer = json.loads(out)["hookSpecificOutput"]
        assert answer["hookEventName"] == "PreToolUse" and answer["permissionDecisionReason"]
        return answer["permissionDecision"]

    mod = _get_hook_module()
    mod.REDIRECT = _DEFAULT_REDIRECT
    old_env = os.environ.copy()
    try:
        for key in [k for k in os.environ if k == "CLAUDE_PROJECT_DIR" or k.startswith("GIT_")]:
            del os.environ[key]
        if project is not None:
            os.environ["CLAUDE_PROJECT_DIR"] = str(project)
        if path_first:
            os.environ["PATH"] = path_first + os.pathsep + os.environ.get("PATH", "")
        try:
            res = mod.judge(stdin)
        except Exception:
            return "ask"
    finally:
        os.environ.clear()
        os.environ.update(old_env)

    if res is None:
        return None
    decision, reason = res
    assert decision and reason
    return decision


def make_repo(path, branch="task/x"):
    repo = new_repo(path, "a.py")
    for name in ("sub/b.py", ".gitignore", ".env.example", "sub/.env.example", "with space.py"):
        write(repo / name, b"one\n")
    git(repo, "checkout", "-qB", branch)
    # A push is judged against the GitHub repository of its folder.
    name = SIBLING if path.name == SIBLING else "Snitch"
    git(repo, "remote", "add", "origin", f"https://github.com/mayador1231/{name}.git")
    return repo


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    """Shared: the hook only reads."""
    return make_repo(tmp_path_factory.mktemp("hook") / "project")


def wrong(repo, commands, expected, shell):
    return [(c, got) for c in commands if (got := decide(c, repo, shell=shell)) != expected]


ALLOW = [
    "git add a.py",
    "git add a.py sub/b.py",
    "git add .gitignore",
    "git add .env.example",
    "git add sub/.env.example",
    'git add "with space.py"',
    "git add 'with space.py'",
    "git commit -m x",
    'git commit -m "feat: x (S3); y | z & <w> # *"',
    "git commit -m x -m 'body names .env and main'",
    'git commit -m "--no-verify"',
    "git push origin task/x",
    "git push -u origin task/x",
    "git add sub",
    "git add sub/",
    'git add "sub"',
    "git add a.py sub",
]
DENY = [
    "git add .env",
    "git add a.py .env",
    "git add sub/.ENV",
    "git add .env.local",
    "git add prod.env",
    "git add .env.example.bak",
    "git add .env/x",
    "git add .ENV.EXAMPLE",
    'git add ".env"',
    "git add '.env'",
    "git add -f a.py",
    "git add a.py --force",
    'git add "-f" a.py',
    "git commit --no-verify -m x",
    "git commit -m x --no-verify",
    "git commit -n -m x",
    "git commit -nm x",
    "git commit -an -m x",
    "git commit -m --no-verify",
    "git commit -F .env",
    "git commit --file .env",
    "git commit --file=.env",
    "git commit -F.env",
    "git commit -aF sub/.env",
    *(
        f"git push {a}"
        for a in (
            "--force origin task/x",
            "origin task/x --force",
            "-f origin task/x",
            "origin task/x -f",
            "-uf origin task/x",
            "--force-with-lease origin task/x",
            "--force-with-lease=task/x origin task/x",
            "origin +task/x",
            "origin task/x:task/x",
            "origin :task/x",
            "--delete origin task/x",
            "-d origin task/x",
            "--tags origin task/x",
            "origin task/x --follow-tags",
            "--all origin",
            "--mirror origin",
            "--prune origin task/x",
            "--no-verify origin task/x",
            "origin main",
            "origin MAIN",
            "origin master",
            "origin refs/heads/main",
            "-u origin main",
            "upstream task/x",
            "upstream",
        )
    ),
]
ASK = [
    # add
    "git add deleted.py",
    "git add sub/missing.py",
    "git add a.py missing.py",
    "git add a.py/",
    # a quote can also end a word in PowerShell
    'git "push"origin main',
    "git 'add'a.py",
    'git "commit"-n',
    'g""it "push"origin main',
    # other subcommands and shell syntax around an otherwise good commit or push
    "git merge -m commit",
    "git tag -m add",
    '"git" push origin task/x',
    "git pu''sh origin main",
    "git commit -m $(whoami)",
    "git commit -m *",
    "git commit -m ~",
    "git commit -m x>a.py",
    "git commit -m #x",
    'git commit -m "a\u201d --no-verify \u201cb"',
    "git commit -mn",
    "git commit -Cn",
    "git commit -cn",
    "git commit -tn",
    "git push --dry-run origin task/x",
    "git push -of origin task/x",
    'git add .env ""',
    'git commit -m "-m" "--no-verify"',
    'git commit "--no-verify" -m',
    "git add",
    "git add ..",
    "git add ./a.py",
    "git add sub/../a.py",
    "git add ../x",
    "git add /abs/a.py",
    "git add C:/a.py",
    "git add ./",
    "git add . sub",
    "git add -A sub",
    "git add --all sub",
    "git add -A -A",
    'git add "."',
    'git add "-A"',
    "git add a.py:x",
    'git add ":(top)a.py"',
    "git add *.py",
    'git add "*.py"',
    "git add 'a?.py'",
    'git add "[a].py"',
    'git add "ENV~1"',
    "git add -u",
    "git add -- a.py",
    "git add -p a.py",
    "git add a+b.py",
    "git add a=b",
    'git add ""',
    # commit
    "git commit",
    "git commit -m",
    "git commit -a",
    "git commit -a a.py -m x",
    "git commit -m x a.py",
    'git commit -m x "a.py"',
    "git commit --message=x",
    'git commit -m"x"',
    "git commit -mx",
    "git commit -F msg.txt",
    "git commit -F .env.example",
    'git commit -F ".env"',
    "git commit -C HEAD",
    "git commit --amend",
    "git commit --amend -m x",
    "git commit -m a=b",
    "git commit -m a:b",
    "git commit -m ''",
    "git commit --no-verif -m x",
    'git commit -m "$x"',
    'git commit -m "$(date)"',
    'git commit -m "a`b"',
    "git commit -m 'a''b'",
    # push
    "git push origin",
    "git push origin other",
    "git push origin Task/X",
    "git push origin HEAD",
    "git push -u origin",
    "git push origin task/x other",
    "git push origin task/x --quiet",
    "git push --set-upstream origin task/x",
    "git push -u -u origin task/x",
    'git push origin "task/x"',
    # not one simple git command
    "git push origin task/x || ls",
    "git push origin task/x |& cat",
    "git push origin task/x 2>&1",
    "git push origin task/x 2>/dev/null",
    "git push origin task/x &",
    "git push origin task/x > log",
    "git commit -m x\ngit push",
    "git commit -m x 2>&1",
    'git commit -m "x" -m "a\rb"',
    "git commit -m x\r",
    "git commit -m $(git rev-parse HEAD)",
    "git commit -m `date`",
    "git commit -m ${x}",
    "git push origin task/x\n",
    "git push origin task/x # done",
    "(git push origin task/x)",
    "git push origin $(git branch --show-current)",
    "git push origin @",
    "git push origin {task/x}",
    'git pu""sh origin task/x',
    "git 'push' origin task/x",
    "gi\\\nt push",
    "git pu\\\nsh",
    "git pu`sh origin task/x",
    "git pu^sh",
    "git pu“”sh --force",
    "git -C . push origin task/x",
    "git -c a=b commit -m x",
    "git --git-dir=.git add a.py",
    "git.exe push origin task/x",
    "Git push origin task/x",
    "env git push origin task/x",
    "git\tpush origin task/x",
    "git commit -m é",
    # related but not add/commit/push
    "git stash push",
    "git log --grep commit --output=x",
    "git diff --no-index add.py b.py",
    "git tag v2 -m add",
]
# Read-only commands and test runs are allowed now (the same commands were silent before).
SIMPLE_READ_ALLOW = [
    "git status",
    "git log",
    "git diff",
    "git branch -a",
    "git branch --merged",
    "ls",
    "git log --oneline padding",
    "pytest -q",
    "ruff check .",
    "gh pr view 5",
    "git log --grep commit",
    "git diff src/add.py",
]
SILENT = [
    "",
    "git fetch origin",
    "git config core.pushdefault x",
    "echo add commit push",
    "pip install x",
    "gh pr list",
    "gh issue create",
    "gh auth status",
    "echo through pr merge",
    "echo MARK",
    "git branch -D task/y",
    "git branch -m new",
    "git branch new",
    "git reset --hard",
    "git branch -d main",
    "git branch -d task/x",
    "cp a.py .claude/hooks/y.py",
    "sed -i x a.py",
    "cat > f",
    "python -c x",
    "cat a.py > b",
    "grep -r x .",
    "git status > f",
]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "expected, commands",
    [
        (
            "allow",
            ALLOW
            + SIMPLE_READ_ALLOW
            + [
                "git commit -a -m x",
                "git commit -am x",
                "git add -A",
                "git add .",
                "git add --all",
                'git commit -m "title\n\nbody"',
                "git push",
                "git commit --all -m x",
            ],
        ),
        ("deny", DENY),
        ("ask", ASK),
        (None, SILENT),
    ],
    ids=["allow", "deny", "ask", "silent"],
)
def test_decision(repo, shell, expected, commands):
    assert not wrong(repo, commands, expected, shell)


@pytest.mark.parametrize(
    "command, bash, powershell",
    [
        (r"git add sub\b.py", "ask", "allow"),
        (r"git add sub\.env", "ask", "deny"),
        (r"git add 'sub\b.py'", "allow", "allow"),
        (r"git add 'sub\.env'", "deny", "deny"),
        ('git commit -m "a!b"', "ask", "allow"),
        ("git commit -m 'a$b'", "allow", "ask"),
        ("git commit -m 'a`b'", "allow", "ask"),
        (r'git commit -m "a\b"', "allow", "allow"),  # a backslash before a letter stays literal in Bash
        (r'git commit -m "a\"b"', "ask", "ask"),
        (r'git commit -m "a\\b"', "ask", "allow"),
        (r'git commit -m "a\$b"', "ask", "ask"),
        (r'git commit -m "a b\"', "ask", "ask"),
        (r'git commit -m "a\!b"', "ask", "allow"),
        # Windows PowerShell 5.1 does not escape these for git.exe, so the message would split into
        # more arguments (here: --no-verify).
        ("""git commit -m 'a" --no-verify "b'""", "allow", "ask"),
        (r"""git commit -m 'a b\' -m ' --no-verify x'""", "allow", "ask"),
    ],
)
def test_shells_differ(repo, command, bash, powershell):
    assert decide(command, repo, shell="Bash") == bash
    assert decide(command, repo, shell="PowerShell") == powershell


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("branch", ["main", "master", "Main", "detached", "main with a tag"])
def test_protected_branch(tmp_path, shell, branch):
    """The same commands are in ALLOW on a task branch."""
    repo = make_repo(tmp_path / "project", "main" if " " in branch or branch == "detached" else branch)
    name = branch.split()[0]
    if branch == "detached":
        git(repo, "checkout", "-q", "--detach")
        name = "HEAD"
    elif branch == "main with a tag":
        git(repo, "tag", "main")  # `--abbrev-ref` would now say heads/main
        name = "heads/main"
    assert not wrong(repo, ["git add a.py", "git commit -m x"], "ask", shell)
    assert decide(f"git push origin {name}", repo, shell=shell) in ("ask", "deny")
    assert decide(f"git push -u origin {name}", repo, shell=shell) in ("ask", "deny")
    assert not wrong(repo, ["git add .env", "git commit -n", "git push -f"], "deny", shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_amend_is_denied_once_head_is_on_a_remote_tracking_branch(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    git(tmp_path, "init", "-q", "--bare", "origin.git")
    git(repo, "remote", "set-url", "origin", str(tmp_path / "origin.git"))
    amends = [
        "git commit --amend",
        "git commit --amend -m x",
        "git commit -m x --amend",
        "git commit --amend --no-edit",
        "git commit --amend -a",
    ]  # a flag after --amend
    assert not wrong(repo, amends, "ask", shell)
    git(repo, "push", "-q", "origin", "task/x")
    assert not wrong(repo, amends, "deny", shell)
    git(repo, "commit", "-qm", "2", "--allow-empty")  # a new, unpushed HEAD
    assert not wrong(repo, amends, "ask", shell)


@pytest.fixture(scope="module")
def places(tmp_path_factory):
    base = tmp_path_factory.mktemp("places")
    project = make_repo(base / "project")
    make_repo(project / "nested")
    make_repo(base / "other")
    (base / "plain").mkdir()
    return base


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "cwd, expected",
    [
        ("project", "allow"),
        ("project/sub", "allow"),
        ("project/nested", "ask"),
        ("other", "ask"),
        ("plain", "ask"),
        ("missing", "ask"),
    ],
)
def test_cwd_must_be_in_the_project_repository(places, shell, cwd, expected):
    got = decide("git commit -m x", places / cwd, project=places / "project", shell=shell)
    assert got == expected
    outside = decide("git push -f", places / cwd, project=places / "project", shell=shell)
    assert outside == ("deny" if expected == "allow" else "ask")


@pytest.mark.parametrize(
    "command, expected",
    [
        ("git push origin task/x", "allow"),
        ("git push --force origin task/x", "deny"),
        ("git push origin main", "deny"),
        ("git push origin", "ask"),
        ("git status", "allow"),
        ("echo hi", None),
        ("git add a.py && git status", "ask"),
    ],
)
def test_monitor_is_judged_like_bash(repo, command, expected):
    payload = {"tool_name": "Monitor", "cwd": str(repo), "tool_input": {"command": command}}
    got_monitor = run_hook(payload, repo, cwd=repo)
    assert got_monitor == expected
    if command == "git add a.py && git status":
        assert decide(command, repo) == "allow"
    else:
        assert decide(command, repo) == expected


def test_monitor_asks_when_the_two_shells_read_the_command_differently(repo):
    # Bash reads a quoted word ending in a backslash, PowerShell refuses it
    command = "git commit -m 'x" + chr(92) + "'"
    payload = {"tool_name": "Monitor", "cwd": str(repo), "tool_input": {"command": command}}
    assert run_hook(payload, repo, cwd=repo) == "ask"
    assert run_hook({**payload, "tool_name": "Bash"}, repo, cwd=repo) != "ask"  # only Monitor asks
    assert run_hook({**payload, "tool_input": {"command": "echo hi"}}, repo, cwd=repo) is None  # control


@pytest.mark.parametrize(
    "command, expected",
    [
        ("git status | grep x", "allow"),
        ("git status; git log -1", "allow"),
        ("git add a.py", "allow"),
        ("echo hi | cat", None),
        # the shells read these differently or Windows PowerShell 5.1 lacks &&: Monitor asks
        ("git status && git log -1", None),
        ("git commit -m x && ls", "ask"),
        ("cd {p} && git commit -m x", "ask"),
        ("cd {p}; git commit -m x", "allow"),
        ("git -C {p} commit -m x", "allow"),
        ("git -C {b} commit -m x", "ask"),
        ("git -C {s} commit -m x", "ask"),
        ("git commit -m 'a b\\' -m x", "ask"),
    ],
)
def test_monitor_chains_and_spellings(tmp_path, command, expected):
    repo = make_repo(tmp_path / "project")
    slash = repo.as_posix()
    command = command.format(p=slash, b=str(repo), s=f"/{slash[0].lower()}{slash[2:]}")
    payload = {"tool_name": "Monitor", "cwd": str(repo), "tool_input": {"command": command}}
    assert run_hook(payload, repo, cwd=repo) == expected


def test_monitor_without_a_command(repo):
    ws = {"tool_name": "Monitor", "cwd": str(repo), "tool_input": {"ws": {"url": "wss://x"}}}
    assert run_hook(ws, repo, cwd=repo) is None  # nothing to judge
    assert run_hook({**ws, "tool_input": {}}, repo, cwd=repo) == "ask"  # unknown shape: fail safe


def test_settings_matcher_covers_monitor():
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert set(settings["hooks"]["PreToolUse"][0]["matcher"].split("|")) == {"Bash", "PowerShell", "Monitor"}


@pytest.mark.parametrize("project", [None, "", ".", "other"])
def test_missing_or_wrong_project_variable_asks(places, project):
    value = str(places / project) if project == "other" else project
    payload = {
        "tool_name": "Bash",
        "cwd": str(places / "project"),
        "tool_input": {"command": "git commit -m x"},
    }
    assert run_hook(payload, value, cwd=places / "project") == "ask"
    assert run_hook(payload, places / "project") == "allow"  # control


@pytest.mark.parametrize(
    "stdin",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"null",
        b"{}",
        b'{"tool_input": null}',
        b'{"tool_name": "Bash", "tool_input": {}}',
        b'{"tool_name": "Bash", "tool_input": {"command": 3}}',
        b'{"tool_input": {"command": "git push"}}',
        b"[" * 100000,
    ],
)
def test_bad_input_asks(repo, stdin):
    assert run_hook(stdin, repo) == "ask"


@pytest.mark.parametrize(
    "change",
    [
        {"cwd": None},
        {"cwd": "."},
        {"cwd": 3},
        {"tool_name": "Other"},
        {"tool_name": None},
    ],
)
def test_bad_payload_field_asks(repo, change):
    payload = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "git commit -m x"}}
    assert run_hook(payload, repo, cwd=repo) == "allow"  # control
    assert run_hook({**payload, **change}, repo, cwd=repo) == "ask"


def test_git_in_the_working_folder_is_not_used(tmp_path):
    repo = make_repo(tmp_path / "project")
    write(repo / "git.exe", b"not a program")
    payload = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "git commit -m x"}}
    assert run_hook(payload, repo, cwd=repo) == "allow"


def test_git_timeout_asks_and_is_shorter_than_the_hook_timeout(repo, monkeypatch, capsys):
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    hook_timeout = settings["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"]
    module, seen = load_script(HOOK), []

    def slow_git(command, **kwargs):
        seen.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    payload = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "git commit -m x"}}
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(repo))
    monkeypatch.setattr(module.subprocess, "run", slow_git)
    monkeypatch.setattr(module.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
    module.main()
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    # At most two git calls (--amend, push), both inside the hook's own limit.
    assert seen and 0 < 2 * seen[0] < hook_timeout


# Every git add/commit/push command that the settings' CASES table listed under "ask" while the
# broad ask rules existed. None may run unprompted now, except where the contract allows it.
FORMERLY_ASK = [
    "git push origin HEAD:refs/heads/maintenance",
    "git push origin task/x:refs/heads/master-data",
    "git push",
    "git push origin",
    "git push -u origin",
    "git push origin @",
    "git push origin task/x",
    "git push -u origin task/maintenance",
    "git push origin task/header",
    "git push origin domain-fix",
    "git push origin task -uf",
    "git -C . push origin main",
    "git add -f .env",
    "git add .",
    "git commit -F .env",
    "git commit -m x",
    'git commit -m "docs: explain git push to main"',
    "git switch main && git commit -m x && git push origin",
    "git -C . push",
    "git -c a=b push",
    "git diff && git push",
    "git.exe push",
    "git.exe push origin main",
    "git.exe -C . push",
    "git.exe -C . push origin main",
]
# `git add .` is allowed on a clean tree now; `git push` stays ask here: this repository has no
# origin, and a push needs the GitHub origin of its folder.
NOW_ALLOWED = {"git commit -m x", 'git commit -m "docs: explain git push to main"', "git add ."}


@pytest.mark.parametrize("shell", SHELLS)
def test_formerly_asked_commands_do_not_run_unprompted(tmp_path, shell):
    repo = make_repo(tmp_path / "project", "task/other")
    git(repo, "remote", "remove", "origin")
    got = {c: decide(c, repo, shell=shell) for c in FORMERLY_ASK}
    assert {c for c, d in got.items() if d == "allow"} == NOW_ALLOWED
    assert all(d in ("allow", "ask", "deny") for d in got.values()), got
    git(repo, "checkout", "-qB", "main")
    assert all(decide(c, repo, shell=shell) in ("ask", "deny") for c in FORMERLY_ASK)


@pytest.mark.parametrize("command", ["git.exe push", "git.exe push origin task", "git.exe push origin main"])
def test_git_exe_push_in_powershell_has_the_hook_in_place_of_a_rule(tmp_path, command):
    """The settings have no PowerShell(git.exe push *) ask rule (docs/git-hook.md)."""
    repo = make_repo(tmp_path / "project", "task")
    assert decide(command, repo, shell="PowerShell") in ("ask", "deny")
    assert decide("git push origin task", repo, shell="PowerShell") == "allow"  # control


@pytest.mark.parametrize("command", [r"git add '..\a.py'", 'git add ".. /a.py"', "rooted"])
def test_path_that_leaves_the_folder_asks_even_when_the_file_exists(repo, command):
    if command == "rooted":  # \Users\...\a.py, without the drive
        command = f"git add '{os.path.splitdrive(repo / 'a.py')[1]}'"
    assert decide(command, repo / "sub", project=repo, shell="PowerShell") == "ask"
    assert decide("git add b.py", repo / "sub", project=repo, shell="PowerShell") == "allow"  # control


def test_env_example_behind_a_backslash_is_allowed(repo):
    assert decide(r"git add 'sub\.env.example'", repo, shell="PowerShell") == "allow"


def test_backslash_inside_the_word_git_is_still_related(repo):
    assert decide(r"g\it push origin main", repo, shell="Bash") == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_deleted_files_and_folders_ask(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    write(repo / "gone" / "c.py", b"one\n")
    git(repo, "add", "gone/c.py", "a.py")
    git(repo, "commit", "-qm", "2")
    assert decide("git add gone/c.py", repo, shell=shell) == "allow"  # control
    (repo / "gone" / "c.py").unlink()
    (repo / "gone").rmdir()
    assert not wrong(repo, ["git add gone/c.py", "git add gone", "git add gone/"], "ask", shell)


PUSHES = ["git push origin task/x", "git push -u origin task/x"]


@pytest.mark.parametrize(
    "key, value, expected",
    [
        ("push.default", "upstream", "ask"),
        ("push.default", "tracking", "ask"),
        ("push.default", "simple", "allow"),
        ("push.default", "current", "allow"),
        ("remote.origin.push", "refs/heads/task/x:refs/heads/main", "ask"),
        ("remote.other.push", "refs/heads/task/x:refs/heads/main", "allow"),
    ],
)
def test_config_that_can_redirect_a_push(tmp_path, key, value, expected):
    repo = make_repo(tmp_path / "project")
    assert not wrong(repo, PUSHES, "allow", "Bash")  # control: neither key is set
    git(repo, "config", key, value)
    assert not wrong(repo, PUSHES, expected, "Bash")
    assert decide("git push -f", repo) == "deny"


def run_main(monkeypatch, capsys, module, payload):
    monkeypatch.setattr(module.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
    module.main()
    return json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"]


def test_only_a_missing_config_key_is_not_an_error(repo, monkeypatch, capsys):
    module, real = load_script(HOOK), subprocess.run
    code = [1]

    def failing_config(command, **kwargs):
        if "config" in command:
            raise subprocess.CalledProcessError(code[0], command)
        return real(command, **kwargs)

    monkeypatch.setattr(module.subprocess, "run", failing_config)
    assert module.push_config(str(repo)) == {}  # exit code 1: no key is set
    code[0] = 128
    with pytest.raises(subprocess.CalledProcessError):
        module.push_config(str(repo))
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(repo))
    payload = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "git push origin task/x"}}
    assert run_main(monkeypatch, capsys, module, payload) == "ask"  # a real error asks
    code[0] = 1  # no origin url either: still ask, not a crash
    assert run_main(monkeypatch, capsys, module, payload) == "ask"


def test_branch_named_like_a_ref_asks_before_a_push(tmp_path):
    repo = make_repo(tmp_path / "project", "refs/x")
    assert decide("git push origin refs/x", repo) == "ask"
    assert decide("git commit -m x", repo) == "allow"  # control


def test_commit_n_in_a_repository_without_commits_asks(tmp_path):
    git(tmp_path, "init", "-q")
    assert decide("git commit -n", tmp_path) == "ask"


def test_relative_path_entry_is_not_searched_for_git(tmp_path):
    repo = make_repo(tmp_path / "project")
    write(repo / "git.exe", b"not a program")
    payload = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "git commit -m x"}}
    assert run_hook(payload, repo, cwd=repo, path_first=".") == "allow"


def test_keyboard_interrupt_asks(monkeypatch, capsys):
    module = load_script(HOOK)

    def interrupted(payload):
        raise KeyboardInterrupt

    monkeypatch.setattr(module, "judge", interrupted)
    try:
        assert run_main(monkeypatch, capsys, module, {}) == "ask"
    except KeyboardInterrupt:  # would otherwise stop the whole test run
        pytest.fail("the interrupt left the hook without an answer")


def test_invalid_utf_8_in_otherwise_valid_json_asks(repo):
    good = json.dumps(
        {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "echo MARK"}}
    ).encode()
    assert run_hook(good, repo) is None  # control
    assert run_hook(good.replace(b"MARK", b"\xff"), repo) == "ask"


@pytest.mark.parametrize("path", [".. /a.py", "... /a.py", " ../a.py"])
def test_dot_and_space_component_asks_even_if_it_counted_as_a_file(monkeypatch, path):
    """The real command asks anyway: Windows finds no file behind `.. `. This pins the check itself."""
    module = load_script(HOOK)
    monkeypatch.setattr(module.os.path, "isfile", lambda p: True)
    assert module.judge_add([("a.py", False)], "x", "x") == "allow"  # control
    assert module.judge_add([(path, True)], "x", "x") == "ask"


@pytest.fixture(scope="module")
def unmasked(tmp_path_factory):
    """The named files exist, so the regular-file rule cannot be what makes `git add` ask."""
    repo = make_repo(tmp_path_factory.mktemp("unmasked") / "project")
    for name in ("long~1.py", "-A"):
        write(repo / name, b"one\n")
    return repo


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "git commit -m x;whoami",
        "git commit -m x&whoami",
        "git commit -m x|sh",
        "git commit -m a+b",
        "git add 'long~1.py'",
        "git add 'a.py::$DATA'",
        "rooted",
        "drive",
        'git pu""sh',
        "git pu''sh",
    ],
)
def test_asks_for_its_own_reason(unmasked, command, shell):
    full = (unmasked / "a.py").as_posix()
    if command == "rooted":  # /Users/.../a.py
        command = f"git add '{os.path.splitdrive(full)[1]}'"
    elif command == "drive":  # C:/Users/.../a.py
        command = f"git add '{full}'"
    assert decide(command, unmasked, shell=shell) == "ask"
    assert decide("git add a.py", unmasked, shell=shell) == "allow"  # control


def test_the_last_push_default_wins(tmp_path):
    repo = make_repo(tmp_path / "project")
    git(repo, "config", "--add", "push.default", "simple")
    assert not wrong(repo, PUSHES, "allow", "Bash")  # control
    git(repo, "config", "--add", "push.default", "upstream")
    assert not wrong(repo, PUSHES, "ask", "Bash")


# ---------- switch, pull, checkout, restore, -C, cd, gh, directories ----------


@pytest.fixture(scope="module")
def two(tmp_path_factory):
    """The project, its sibling and an unrelated repository. Shared: the hook only reads."""
    base = tmp_path_factory.mktemp("two")
    for name in ("project", SIBLING, "other"):
        repo = make_repo(base / name)
        for branch in ("main", "task/y", "Feature-Z", "dir/leaf"):
            git(repo, "branch", "-f", branch)
        git(repo, "tag", "v1")
        git(repo, "update-ref", "refs/remotes/origin/far", "HEAD")
    (base / "plain").mkdir()
    return base


MOVE_ALLOW = [
    "git switch main",
    "git switch task/y",
    "git switch task/x",
    "git switch Feature-Z",
    "git switch -c task/new",
    "git switch -c fix_1.2-b",
    "git pull --ff-only origin",
    "git pull --ff-only origin main",
    "git pull --ff-only origin task/y",
    "git pull --ff-only origin feature/x-1.2",
    "git branch -d task/y",
    "git branch --delete Feature-Z",
    "git branch -d dir/leaf",
]
MOVE_DENY = [
    "git switch -f task/y",
    "git switch task/y --force",
    "git switch --discard-changes task/y",
    "git switch -C task/y",
    "git switch -Cnew",
    "git switch --force-create task/y",
    "git switch --force-create=task/y",
    "git switch -qf task/y",
    "git switch -fc new",
    "git switch -c new -f",
    'git switch "-f" task/y',
    "git checkout -f",
    "git checkout --force main",
    "git checkout --discard-changes main",
    "git checkout -qf main",
    "git checkout main -f",
    "git pull --force",
    "git pull -f",
    "git pull -qf origin",
    "git pull --ff-only --force origin",
]
MOVE_ASK = [
    "git switch",
    "git switch -",
    "git switch v1",
    "git switch far",
    "git switch origin/far",
    "git switch feature-z",
    "git switch task",
    "git switch dir",
    "git switch HEAD",
    "git switch nope",
    "git switch 'task/y'",
    "git switch -c main",
    "git switch -c Master",
    "git switch -c head",
    "git switch -c refs/heads/q",
    "git switch -c Refs/q",
    "git switch -c -q",
    "git switch -c .hid",
    "git switch -c heads/main",
    "git switch -c Heads/q",
    "git switch -c tags/v2",
    "git switch -c TAGS/q",
    "git switch -c remotes/origin/x",
    "git switch -c Remotes/q",
    "git switch -c new main",
    "git switch -c new -q",
    "git switch -q task/y",
    "git switch --create new",
    "git switch -cnew",
    "git switch -c a+b",
    "git switch -c 'new'",
    "git switch --detach main",
    "git switch main -- a.py",
    "git checkout main",
    "git checkout -b new",
    "git checkout -- a.py",
    "git checkout -- files",
    "git checkout .",
    "git restore a.py",
    "git restore --staged a.py",
    "git restore .",
    "git pull",
    "git pull origin",
    "git pull --ff-only upstream",
    "git pull --ff-only upstream main",
    "git pull --ff-only origin a:b",
    "git pull --ff-only origin main:x",
    "git pull --ff-only origin -x",
    "git pull --ff-only origin a b",
    "git pull --ff-only origin 'main'",
    "git pull --rebase origin main",
    "git pull --ff-only origin +main",
    "git pull --rebase origin",
    "git pull --no-ff origin",
    "git pull origin main",
    "git pull --ff-only --no-edit origin main",
    "git pull origin --ff-only main",
    "git pull origin --ff-only",
    "git pull --ff-only origin --rebase",
    'git pull --ff-only "origin"',
    "git.exe switch main",
    "git status && git checkout main",
    "git checkout -- f",
    "git checkout -- a.py sub",
    "git restore -- a.py",
    "git checkout HEAD -- a.py",
]
# `git branch -d` forms that are not allowed are not related to anything the hook watches: silent.
BRANCH_SILENT = [
    "git branch -d main",
    "git branch -d task/x",
    "git branch -d Task/X",
    "git branch -D task/y",
    "git branch -df task/y",
    "git branch -d -f task/y",
    "git branch --force -d task/y",
    "git branch -d task/y dir/leaf",
    "git branch -d",
    "git branch -m new",
    "git branch -M new",
    "git branch new",
    "git branch -d refs/heads/task/y",
    "git branch -d 'task/y'",
    "git branch -d -r x",
    "git branch -d HEAD",
    "git branch -d master",
    "git branch -d -- task/y",
]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "expected, commands",
    [("allow", MOVE_ALLOW), ("deny", MOVE_DENY), ("ask", MOVE_ASK)],
    ids=["allow", "deny", "ask"],
)
def test_switch_pull_checkout_restore(two, shell, expected, commands):
    assert not wrong(two / "project", commands, expected, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_branch_delete_forms_that_do_not_run_unprompted(two, shell):
    assert not wrong(two / "project", BRANCH_SILENT, None, shell)
    assert decide("git branch -d task/y", two / "project", shell=shell) == "allow"  # control


@pytest.mark.parametrize("shell", SHELLS)
def test_branch_delete_is_judged_in_a_repository_only(two, shell):
    # not a repository at all: git fails, and a git failure asks
    assert decide("git branch -d task/y", two / "plain", project=two / "project", shell=shell) == "ask"
    assert decide("git branch -d task/y", two / "other", project=two / "project", shell=shell) is None
    path = (two / SIBLING).as_posix()
    got = decide(f"git -C {path} branch -d task/y", two / "plain", project=two / "project", shell=shell)
    assert got == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_switching_by_sha_asks_and_main_may_switch_and_pull(tmp_path, shell):
    repo = make_repo(tmp_path / "project", "main")
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    assert decide(f"git switch {sha}", repo, shell=shell) == "ask"
    assert not wrong(
        repo,
        [
            "git switch main",
            "git switch -c task/new",
            "git pull --ff-only origin",
            "git pull --ff-only origin main",
        ],
        "allow",
        shell,
    )
    assert decide("git branch -d main", repo, shell=shell) is None  # main is never deleted


# Run from an unrelated folder: only the -C / cd path decides which repository is judged.
INNER_ALLOW = [
    "add a.py",
    "add sub",
    "commit -m x",
    "commit -m 'a .env b' -m main",
    "push origin task/x",
    "push -u origin task/x",
    "switch main",
    "switch task/y",
    "switch -c task/new",
    "pull --ff-only origin",
    "pull --ff-only origin main",
    "push",
    "add -A",
    "add .",
    "add --all",
    "commit -a -m x",
    "commit -am x",
    "branch -d task/y",
    'commit -m "title\n\nbody"',
    "status",
    "log --oneline -3",
    "diff",
    "branch --show-current",
    "--no-pager log",
]
INNER_DENY = [
    "push -f",
    "push origin main",
    "push origin +task/x",
    "push --tags",
    "push upstream",
    "push origin task/x:main",
    "switch -f main",
    "switch -C main",
    "pull --force",
    "add .env",
    "add -f a.py",
    "commit -n -m x",
    "commit -F .env",
]
INNER_ASK = [
    "push origin v1",
    "push origin task/y",
    "commit",
    "commit -a",
    "commit -a a.py -m x",
    "switch v1",
    "pull origin",
    "push origin",
    "push -u origin",
    "add -A sub",
    "add ./",
    "add -u",
    "pull --ff-only origin +main",
    "checkout main",
    "checkout -- a.py",
    "restore a.py",
]
INNER = [("allow", INNER_ALLOW), ("deny", INNER_DENY), ("ask", INNER_ASK)]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ["project", SIBLING])
@pytest.mark.parametrize("expected, inner", INNER, ids=["allow", "deny", "ask"])
def test_dash_c(two, shell, name, expected, inner):
    path = (two / name).as_posix()
    commands = [f"git -C {q}{path}{q} {c}" for c in inner for q in ("", "'", '"')]
    got = [
        (c, d)
        for c in commands
        if (d := decide(c, two / "plain", project=two / "project", shell=shell)) != expected
    ]
    assert not got


@pytest.mark.parametrize("name", ["project", SIBLING])
@pytest.mark.parametrize("expected, inner", INNER, ids=["allow", "deny", "ask"])
def test_cd_and_git(two, name, expected, inner):
    """cd, joined with && or ;, is judged like -C in both shells."""
    path = (two / name).as_posix()
    commands = [
        f"cd {q}{path}{q} {sep} git {c}" for c in inner for q in ("", "'", '"') for sep in ("&&", ";")
    ]
    for shell in SHELLS:
        got = [
            (c, d)
            for c in commands
            if (d := decide(c, two / "plain", project=two / "project", shell=shell)) != expected
        ]
        assert not got


def formatted(template, base):
    path = (base / "project").as_posix()
    return template.format(p=path, b=base.as_posix(), rooted=os.path.splitdrive(path)[1])


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "template",
    [
        "git -C {p} checkout main",
        "git -C {p} checkout -f",
        "git -C {p} restore a.py",
        "git -C {p} -C {p} push origin task/x",
        "git -C {p} -c a=b commit -m x",
        "git -c a=b -C {p} push origin task/x",
        "git -C {p} --git-dir=.git push origin task/x",
        "git -C . push origin task/x",
        "git -C ../project push origin task/x",
        "git -C {p}/sub add b.py",
        "git -C {p}/. add a.py",
        "git -C {p}/../project add a.py",
        "git -C {b}/other push origin task/x",
        "git -C {b}/other push -f",
        "git -C {b}/plain commit -m x",
        "git -C {b}/missing commit -m x",
        "git -C {rooted} commit -m x",
        "git -C {p} push origin",
        "git -C commit",
        "git -C {p} 'push' origin task/x",
        "git -C {p} merge -m commit",
        "git -C{p} commit -m x",
        "git.exe -C {p} commit -m x",
        "git -C '{p} ' commit -m x",
        'git "-C" {p} commit -m x',
    ],
)
def test_dash_c_forms_that_ask(two, shell, template):
    assert decide(formatted(template, two), two / "project", shell=shell) == "ask"


MERGE = f"gh pr merge 5 --squash --match-head-commit {SHA} --repo {OWN}"


@pytest.mark.parametrize(
    "template",
    [
        "cd {p} && git commit -m x || ls",
        "cd {p} && git commit -m x &",
        "cd {p} && git commit -m x > log",
        "cd {p} && git commit -m x\nls",
        "cd {p} | git commit -m x",
        "cd {p} || git commit -m x",
        "cd {b}/other && git push -f",
        "cd {p}/sub && git add b.py",
        "cd . && git commit -m x",
        "cd {p} && git -C {p} push origin task/x",
        "cd {p} && git checkout main",
        "cd {p} && git restore a.py",
        "cd -P {p} && git commit -m x",
        "cd {p} && cd {p} && git commit -m x",
        "cd {p} extra && git commit -m x",
        '"cd" {p} && git commit -m x',
        "cd {rooted} && git commit -m x",
        " cd {p} && git commit -m x",
        "cd {p} && git.exe commit -m x",
        "cd {p} && cd {p}; git commit -m x",
        "ls; cd {p} && git commit -m x",
        "cd {p}; cd {p}; git commit -m x",
    ],
)
@pytest.mark.parametrize("shell", SHELLS)
def test_other_chaining_asks(two, template, shell):
    assert decide(formatted(template, two), two / "project", shell=shell) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_dash_c_after_cd_is_not_allowed_even_for_a_read(two, shell):
    base = (two / "project").as_posix()
    assert decide(f"cd {base} && git status", two / "plain", project=two / "project", shell=shell) == "allow"
    for command in (f"cd {base} && git -C {base} status", f"cd {base}; git -C {base} log"):
        assert decide(command, two / "plain", project=two / "project", shell=shell) is None, command


@pytest.mark.parametrize(
    "template, bash, powershell",
    [
        ("git -C {w} commit -m x", "ask", "allow"),
        ("git -C '{w}' commit -m x", "allow", "allow"),
        ('git -C "{w}" commit -m x', "allow", "allow"),
        ("cd '{w}' && git commit -m x", "allow", "allow"),
        ("cd {w} && git commit -m x", "ask", "allow"),
        ('cd "{w}"; git commit -m x', "allow", "allow"),
    ],
)
def test_backslash_repo_path(two, template, bash, powershell):
    command = template.format(w=str(two / "project"))
    assert decide(command, two / "project", shell="Bash") == bash
    assert decide(command, two / "project", shell="PowerShell") == powershell


@pytest.mark.parametrize("shell", SHELLS)
def test_dash_c_and_cd_on_main(tmp_path, shell):
    make_repo(tmp_path / "project")
    side = make_repo(tmp_path / SIBLING, "main").as_posix()
    for form in (f"git -C {side}", f"cd {side} && git", f"cd {side}; git"):
        for tail, expected in (
            ("add a.py", "ask"),
            ("commit -m x", "ask"),
            ("push origin main", "deny"),
            ("add .env", "deny"),
        ):
            got = decide(f"{form} {tail}", tmp_path / "project", shell=shell)
            assert got == expected, (form, tail)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "name, expected", [("project", "allow"), (SIBLING, "allow"), ("other", "ask"), ("plain", "ask")]
)
def test_working_folder_must_be_one_of_the_two_repositories(two, shell, name, expected):
    assert decide("git commit -m x", two / name, project=two / "project", shell=shell) == expected


@pytest.mark.parametrize("shell", SHELLS)
def test_commit_with_several_messages(repo, tmp_path, shell):
    good = "git commit -m 'title' -m 'reads .env' -m 'merge to main'"
    assert decide(good, repo, shell=shell) == "allow"
    assert decide(f"{good} -a", repo, shell=shell) == "allow"
    assert not wrong(
        repo, [f"{good} --quiet", f"{good} a.py", f"{good} -a a.py", f"{good} -a --amend"], "ask", shell
    )
    assert decide(good, make_repo(tmp_path / "project", "main"), shell=shell) == "ask"


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    repo = make_repo(tmp_path_factory.mktemp("folders") / "project")
    for name in (
        "src/x.py",
        "tests/t.py",
        "docs/d.md",
        "docs/.env.example",
        "dirty/.env",
        "nested/a/b/.env",
        "local/.env.local",
        "tracked/.env",
        "gone/.env",
        "skipped/.env",
        "skipped/ok.py",
        "ignored/x.py",
    ):
        write(repo / name, b"one\n")
    git(repo, "add", "tracked/.env", "gone/.env")
    git(repo, "commit", "-qm", "2")
    write(repo / "tracked" / ".env", b"two\n")  # modified
    (repo / "gone" / ".env").unlink()  # git lists it as `remove`
    write(repo / "gone" / "keep.py", b"one\n")
    write(repo / ".gitignore", b"skipped/.env\nignored/\n")
    return repo


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "args, expected",
    [
        ("src", "allow"),
        ("src tests/ docs", "allow"),
        ("skipped", "allow"),
        ("a.py src", "allow"),
        ("dirty", "deny"),
        ("nested", "deny"),
        ("local", "deny"),
        ("tracked", "deny"),
        ("gone", "deny"),
        ("src dirty", "deny"),
        ("a.py nested/", "deny"),
        ("ignored", "ask"),
        ("missing", "ask"),
        ("src missing", "ask"),
        ("src/..", "ask"),
        ("-A src", "ask"),
        ("s*c", "ask"),
        ("/src", "ask"),
        # the tree has untracked and modified .env files: the whole-tree forms deny
        (".", "deny"),
        ("-A", "deny"),
        ("--all", "deny"),
        ("./", "ask"),
        (". src", "ask"),
        ("-u", "ask"),
    ],
)
def test_add_directory(folders, shell, args, expected):
    assert decide(f"git add {args}", folders, shell=shell) == expected
    path = folders.as_posix()
    away = folders.parent
    assert decide(f"git -C {path} add {args}", away, project=folders, shell=shell) == expected
    assert decide(f"cd {path} && git add {args}", away, project=folders, shell=shell) == expected
    assert decide(f"cd {path}; git add {args}", away, project=folders, shell=shell) == expected


@pytest.mark.parametrize("shell", SHELLS)
def test_add_absolute_directory_asks(folders, shell):
    assert decide(f"git add '{(folders / 'src').as_posix()}'", folders, shell=shell) == "ask"


def test_add_directory_that_leads_out_of_the_repository_asks(tmp_path):
    import _winapi

    repo = make_repo(tmp_path / "project")
    write(tmp_path / "outside" / "o.py", b"one\n")
    _winapi.CreateJunction(str(tmp_path / "outside"), str(repo / "out"))
    module = load_script(HOOK)
    assert module.judge_add([("sub", False)], str(repo), str(repo)) == "allow"  # control
    assert module.judge_add([("out", False)], str(repo), str(repo)) == "ask"
    assert decide("git add out", repo) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_add_through_a_junction_that_leaves_the_repository_asks(tmp_path, shell):
    import _winapi

    repo = make_repo(tmp_path / "project")
    write(tmp_path / "outside" / "secret.txt", b"one\n")
    write(repo / "docs" / "d.md", b"one\n")
    commands = ["git add sub", "git add sub/j/secret.txt", "git add a.py sub/j/secret.txt"]
    _winapi.CreateJunction(str(repo / "docs"), str(repo / "sub" / "j"))  # control: stays inside
    assert not wrong(repo, ["git add sub", "git add sub/j/d.md"], "allow", shell)
    os.rmdir(repo / "sub" / "j")  # removes the junction, not its target
    _winapi.CreateJunction(str(tmp_path / "outside"), str(repo / "sub" / "j"))
    assert not wrong(repo, commands, "ask", shell)


@pytest.mark.parametrize("target", ["project-next-door", "project"])
def test_add_folder_must_be_strictly_inside(tmp_path, monkeypatch, target):
    """A neighbour that shares the prefix, and the root itself. git is faked to list nothing,
    so only the folder check decides."""
    import _winapi

    repo = make_repo(tmp_path / "project")
    (tmp_path / "project-next-door").mkdir()
    _winapi.CreateJunction(str(tmp_path / target), str(repo / "j"))
    module = load_script(HOOK)
    monkeypatch.setattr(module, "git", lambda *args: "")
    assert module.judge_add([("sub", False)], str(repo), str(repo)) == "allow"  # control
    assert module.judge_add([("j", False)], str(repo), str(repo)) == "ask"


def test_add_in_a_repository_whose_top_is_reached_through_a_junction(tmp_path):
    """The top is resolved like the path, or every file would look as if it left the repository."""
    import _winapi

    repo = make_repo(tmp_path / "project")
    _winapi.CreateJunction(str(repo), str(tmp_path / "link"))
    module = load_script(HOOK)
    assert module.judge_add([("sub", False)], str(repo), str(tmp_path / "link")) == "allow"
    assert module.judge_add([("a.py", False)], str(repo), str(tmp_path / "link")) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_listed_paths_are_read_from_the_top_not_the_working_folder(tmp_path, shell):
    import _winapi

    repo = make_repo(tmp_path / "project")
    write(tmp_path / "outside" / "secret.txt", b"one\n")
    write(repo / "docs" / "d.md", b"one\n")
    link = repo / "sub" / "inner" / "j"
    link.parent.mkdir()
    for target, expected in ((repo / "docs", "allow"), (tmp_path / "outside", "ask")):  # control first
        _winapi.CreateJunction(str(target), str(link))
        assert decide("git add inner", repo / "sub", project=repo, shell=shell) == expected
        os.rmdir(link)  # removes the junction, not its target


def test_adding_only_files_makes_no_dry_run(repo, monkeypatch):
    module = load_script(HOOK)

    def no_git(*args):
        raise AssertionError(args)

    monkeypatch.setattr(module, "git", no_git)
    args = [("a.py", False), ("sub/b.py", False)]
    assert module.judge_add(args, str(repo), str(repo)) == "allow"


@pytest.mark.parametrize(
    "listing, expected",
    [
        ("add 'sub/b.py'", "allow"),
        ("warning: odd", "ask"),
        ("add 'sub/b.py'\nodd", "ask"),
    ],
)
def test_an_unknown_dry_run_line_asks(repo, monkeypatch, listing, expected):
    module = load_script(HOOK)
    monkeypatch.setattr(module, "git", lambda *args: listing)
    assert module.judge_add([("sub", False)], str(repo), str(repo)) == expected


@pytest.mark.parametrize("tail", [" ", ".", "/.", "/..", " /x"])
def test_exact_path_rejects_what_windows_would_rewrite(repo, tail):
    module = load_script(HOOK)
    assert module.exact_path(str(repo))  # control
    assert not module.exact_path(f"{repo}{tail}")


CREATE = f"gh pr create --head task/x --repo {OWN}"
GH_ALLOW = [
    "gh pr create",
    f"gh pr create --repo {OWN}",
    "gh pr create --head task/x",
    CREATE,
    f"{CREATE} --title 'feat: x (S5)' --body 'names .env and main' --base main --draft",
    "gh pr create --draft --repo MAYADOR1231/snitch --title x --head 'task/x'",
    MERGE,
    f"gh pr merge --repo {OWN} --match-head-commit {SHA.upper()} --squash 12",
    f"gh pr merge 5 --squash --match-head-commit {SHA} --repo {OTHER_NAME}",
    # --repo is optional for a merge; a body may span lines (here and as literal \n)
    f"gh pr merge 5 --squash --match-head-commit {SHA}",
    f"gh pr merge 5 --match-head-commit {SHA} --squash",
    f'{CREATE} --base main --title t --body "multi\nline"',
    f'{CREATE} --title t --body "multi\\nline"',
    f"{CREATE} --body 'a\nb'",
    f"{CREATE} --body 'a\n\nb\n'",
]
SUBSTITUTIONS = [
    "$(git rev-parse HEAD)",
    '"$(git rev-parse HEAD)"',
    "$(git rev-parse origin/task/x)",
    "$(git rev-parse task/x)",
    '"$(git rev-parse v1.2-b)"',
]
MERGE_BASE = "gh pr merge 5 --squash --match-head-commit"
# A command substitution is only ever the value of --match-head-commit, and only this one.
SUBSTITUTION_ASK = [
    f"{MERGE_BASE} $(git rev-parse --abbrev-ref HEAD)",
    f"{MERGE_BASE} $(git rev-parse -q HEAD)",
    f"{MERGE_BASE} $(git rev-parse HEAD~1)",
    f"{MERGE_BASE} $(git rev-parse HEAD^)",
    f"{MERGE_BASE} $(git rev-parse @{{u}})",
    f"{MERGE_BASE} $(git rev-parse HEAD:a.py)",
    f"{MERGE_BASE} $(git rev-parse HEAD..task/x)",
    f"{MERGE_BASE} $(git rev-parse -HEAD)",
    f"{MERGE_BASE} $(git rev-parse)",
    f"{MERGE_BASE} $(git rev-parse HEAD",
    f"{MERGE_BASE} $(git rev-parse HEAD)x",
    f'{MERGE_BASE} "$(git rev-parse HEAD)',
    f"{MERGE_BASE} $(git status)",
    f"{MERGE_BASE} $(date)",
    f"{MERGE_BASE} `git rev-parse HEAD`",
    f"{MERGE_BASE} ${{x}}",
    f"{MERGE_BASE} $x",
    f"{MERGE_BASE} $(git  rev-parse HEAD)",
    f"{MERGE_BASE} $(git rev-parse HEAD; ls)",
    f"{MERGE_BASE} $(git rev-parse HEAD) --admin",
    f"{MERGE_BASE} $(git rev-parse HEAD) --auto",
    "gh pr merge 5 --match-head-commit $(git rev-parse HEAD)",
    f"gh pr merge $(git rev-parse HEAD) --squash --match-head-commit {SHA}",
    f"{CREATE} --title $(git rev-parse HEAD)",
    f"{CREATE} --body $(git rev-parse HEAD)",
    f'{CREATE} --body "$(git rev-parse HEAD)"',
    "git commit -m $(git rev-parse HEAD)",
    'git commit -m "$(git rev-parse HEAD)"',
    "git push origin $(git rev-parse HEAD)",
    "git switch $(git rev-parse HEAD)",
    "git add $(git rev-parse HEAD)",
    "git commit --match-head-commit $(git rev-parse HEAD) -m x",
]
GH_ASK = [
    f"gh pr create --head main --repo {OWN}",
    f"gh pr create --head task/y --repo {OWN}",
    f"gh pr create --head Task/X --repo {OWN}",
    f"gh pr create --head task/x --repo {OTHER_NAME}",
    "gh pr create --head task/x --repo someone/Snitch",
    f"gh pr create --head task/x --repo github.com/{OWN}",
    *(
        f"{CREATE} {extra}"
        for extra in (
            "--base dev",
            "--body-file x",
            "--fill",
            "-t x",
            "--title=x",
            "--base=main",
            "--web",
            "-d",
            "--head task/x",
            "--draft --draft",
            "x",
            "'x'",
            "--title",
            "--title --admin",
            "--reviewer x",
            "--title x:y",
            "'--draft'",
            f"--repo {OWN}",
        )
    ),
    *(MERGE.replace(part, "") for part in (" 5", " --squash", f" --match-head-commit {SHA}")),
    *(
        f"{MERGE} {extra}"
        for extra in (
            "--admin",
            "--auto",
            "--delete-branch",
            "-d",
            "--squash",
            "6",
            "task/x",
            "--merge",
            "--rebase",
            "--body x",
            f"--repo {OWN}",
            "https://github.com/mayador1231/Snitch/pull/5",
        )
    ),
    MERGE.replace(" 5 ", " task/x "),
    MERGE.replace(" 5 ", " https://x/pull/5 "),
    MERGE.replace(" 5 ", " '5' "),
    MERGE.replace(SHA, SHA[:7]),
    MERGE.replace(SHA, SHA + "0"),
    MERGE.replace(SHA, "g" * 40),
    MERGE.replace(OWN, "mayador1231/other"),
    MERGE.replace("--squash", "--merge"),
    MERGE.replace("gh ", "gh.exe "),
    MERGE.replace("gh ", '"gh" '),
    MERGE.replace("gh ", "GH "),
    f"gh -R {OWN} pr create --head task/x",
    'gh pr "merge" 5 --admin',
    "gh pr merge",
    "gh pr merge 5 --admin",
    f"gh issue create --head task/x --repo {OWN} --title pr",
    'gh p"r" merge 5',
    f'gh pr "create" --head task/x --repo {OWN}',
    # a line break anywhere but in the body, or in a quoted word that is not a body, asks
    f'{CREATE} --title "a\nb"',
    f"{CREATE} --body x\n",
    f"{CREATE}\n--body x",
    f"{CREATE} --body 'a\rb'",
    f'{CREATE} --base "main\n"',
    f'{CREATE} --body "a\nb" --body "c"',
    f"{CREATE} --draft\n",
    f'{CREATE} --body "a\nb" --body-file x',
    f'gh pr merge 5 --squash --match-head-commit "{SHA}\n"',
    f'{MERGE} --title "a\nb"',
    # --admin, --auto and --delete-branch also without --repo
    f"gh pr merge 5 --squash --match-head-commit {SHA} --admin",
    f"gh pr merge 5 --squash --match-head-commit {SHA} --auto",
    f"gh pr merge 5 --squash --match-head-commit {SHA} --delete-branch",
    f"gh pr merge 5 --match-head-commit {SHA} --merge",
    f"gh pr merge 5 --match-head-commit {SHA} --rebase",
    f"gh pr merge 5 --squash --repo {OWN}",
    f"gh pr merge 5 --squash --match-head-commit {SHA} -d",
    "gh pr merge 5 --squash --match-head-commit '$(git rev-parse HEAD)'",
]
GH_SUBSTITUTED = [f"{MERGE_BASE} {s}" for s in SUBSTITUTIONS]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "expected, commands",
    [
        ("allow", GH_ALLOW + GH_SUBSTITUTED + [f"{c} --repo {OWN}" for c in GH_SUBSTITUTED]),
        ("ask", GH_ASK + SUBSTITUTION_ASK),
    ],
    ids=["allow", "ask"],
)
def test_gh_pr(two, shell, expected, commands):
    assert not wrong(two / "project", commands, expected, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_gh_pr_belongs_to_the_working_folder_repository(two, tmp_path, shell):
    def got(command, cwd, project=two / "project"):
        return decide(command, cwd, project=project, shell=shell)

    assert got(f"gh pr create --head task/x --repo {OTHER_NAME}", two / SIBLING) == "allow"
    assert got(CREATE, two / SIBLING) == "ask"
    for name in ("other", "plain"):
        assert got(CREATE, two / name) == "ask"
        assert got(MERGE, two / name) == "ask"
    repo = make_repo(tmp_path / "project", "main")
    assert got(CREATE.replace("task/x", "main"), repo, repo) == "ask"
    assert got(MERGE, repo, repo) == "allow"
    git(repo, "checkout", "-q", "--detach")
    assert got(CREATE.replace("task/x", "HEAD"), repo, repo) == "ask"


@pytest.mark.parametrize(
    "command",
    [
        "git commit --amend --amend -m x",
        "git commit --amend",
        "git push origin task/x",
        "git switch main",
        "git add a.py sub",
        "git pull --ff-only origin",
        CREATE,
        MERGE,
        "git push",
        "git add -A",
        "git add .",
        "git commit -a -m x",
        "git commit -am x",
        "git branch -d task/y",
        "git commit -a --amend -m x",
        "git pull --ff-only origin main",
        f"{MERGE_BASE} $(git rev-parse HEAD)",
        "git push origin task/x && git push origin task/x",
        "git commit -a -m x && git commit -a -m x",
        "git add -A; git add -A",
    ],
)
def test_at_most_two_git_calls(two, monkeypatch, capsys, command):
    module, real, seen = load_script(HOOK), subprocess.run, []

    def counted(args, **kwargs):
        seen.append(args)
        return real(args, **kwargs)

    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(two / "project"))
    monkeypatch.setattr(module.subprocess, "run", counted)
    payload = {"tool_name": "Bash", "cwd": str(two / "project"), "tool_input": {"command": command}}
    run_main(monkeypatch, capsys, module, payload)
    assert 1 <= len(seen) <= 2


# Each command that left the settings' "ask" bucket with the `git * push`, `git switch` and
# `git checkout` rules, and what the hook answers for it now.
LEFT_ASK = {
    "git -C . push origin main": "ask",
    'git commit -m "docs: explain git push to main"': "allow",
    "git switch -C main HEAD~5": "ask",
    "git switch -C main": "deny",
    "git switch task": "ask",
    "git checkout -b x": "ask",
    "git checkout -- file": "ask",
    "git switch main && git commit -m x && git push origin": "ask",
    "git -C . push": "ask",
    "git -c a=b push": "ask",
}


@pytest.mark.parametrize("shell", SHELLS)
def test_commands_that_left_the_ask_rules(two, shell):
    assert {c: decide(c, two / "project", shell=shell) for c in LEFT_ASK} == LEFT_ASK


# ---------- hook-fix-2: spellings, multi-line text, add -A, commit -a, bare push ----------
def spelled(path, shell):
    """(spellings that name the repository root, near misses) in one shell."""
    slash, back = path.as_posix(), str(path)
    bash = f"/{slash[0].lower()}{slash[2:]}"
    good = [slash, slash + "/", f"'{slash}'", f'"{slash}"', f"'{back}'", f'"{back}"']
    good.append(slash.lower())  # the drive letter and the folder name in any case
    bad = [f"{slash}/sub", f"{slash}/.", f"{slash}/../{path.name}", f"{slash}/..", f"{slash}.", f"'{slash} '"]
    if shell == "Bash":
        good += [bash, f"'{bash}'", f'"{bash}"', f"/{slash[0].upper()}{slash[2:]}"]
        bad += [back]  # bare backslashes are removed by Bash
    else:
        good += [back]
        bad += [bash, f"'{bash}'", f'"{bash}"']  # /d/x is a path on the current drive in PowerShell
    return good, bad


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ["project", SIBLING])
@pytest.mark.parametrize(
    "template, related",
    [
        ("git -C {p} commit -m x", True),
        ('git -C {p} commit -m "title\n\nbody"', True),
        ("git -C {p} add a.py", True),
        ("git -C {p} add -A", True),
        ("git -C {p} push", True),
        ("git -C {p} switch task/y", True),
        ("git -C {p} pull --ff-only origin main", True),
        ("git -C {p} commit -a -m x", True),
        ("git -C {p} status", False),
        ("git -C {p} log --oneline -3", False),
        ("cd {p} && git commit -m x", True),
        ("cd {p}; git commit -m x", True),
        ("cd {p} && git push -u origin task/x", True),
        ("cd {p}; git push -u origin task/x", True),
        ("cd {p}; git status | grep x", False),
        ("cd {p} && ls", False),
    ],
)
def test_repository_spellings(two, shell, name, template, related):
    """Every spelling of the root is judged alike; the near misses must not be allowed."""
    good, bad = spelled(two / name, shell)

    def got(p):
        return decide(template.format(p=p), two / "plain", project=two / "project", shell=shell)

    assert [(p, g) for p in good if (g := got(p)) != "allow"] == []
    assert [(p, g) for p in bad if (g := got(p)) != ("ask" if related else None)] == []


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        'git commit -m "title\n\nbody"',
        "git commit -m 'title\n\nbody'",
        'git commit -m "t\n- a\n- b\n" -m x',
        'git commit -am "title\n\nbody"',
        'git commit -a -m "title\n\nbody"',
    ],
)
def test_multi_line_commit_message_is_allowed(repo, shell, command):
    assert decide(command, repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "git commit -m x\ngit push",
        "git commit\n-m x",
        "git commit -m\nx",
        'git commit -m "a\n"\ngit push',
        "git commit -m 'a\rb'",
        'git commit -m "a\r\nb"',
        "git commit -m x\r\n",
        'git commit "a\nb" -m x',
        'git commit -F "a\nb"',
        'git commit --message "a\nb"',
        'git commit -m "a\nb" "c\nd"',
        'git add "a\nb.py"',
        'git push origin "task/x\n"',
        'git switch "task/y\n"',
        'git log --grep "a\nb"',
        'git -C "{p}\n" status',
        'git status | grep "a\nb"',
        "echo MARK\ngit commit -m x",
        'git commit -m "a\nb" 2>&1',
    ],
)
def test_a_line_break_anywhere_else_asks(repo, shell, command):
    command = command.format(p=repo.as_posix()) if "{p}" in command else command
    got = decide(command, repo, shell=shell)
    assert got in ("ask", None) and got != "allow", got
    assert decide('git commit -m "a\nb"', repo, shell=shell) == "allow"  # control


@pytest.mark.parametrize("shell", SHELLS)
def test_parsing_separators(repo, shell):
    allow = [
        "git status; git log -1",
        "git status&&git log -1",
        "git status ;git log -1",
        "git status | cat",
        "git status|cat",
        "git commit -m x",
    ]
    ask = [
        "git status || git log -1",
        "git status & git log -1",
        "git status |& cat",
        "(git status)",
        "git status; (git log)",
        "{ git status; }",
        "git status;",
        "; git status",
        "git status &&",
        "&& git status",
        "git status ;; git log",
        "git status | | cat",
        "git commit -m x ||ls",
    ]
    assert not wrong(repo, allow, "allow", shell)
    assert all(decide(c, repo, shell=shell) in ("ask", None) for c in ask)
    assert all(decide(c, repo, shell=shell) == "ask" for c in ask if "commit" in c)


# --- add -A / . with secret-like files ---
SECRETS = [".env", ".env.local", "prod.env", ".ENV", "sub/.env"]
ASK_NAMES = [
    "x.pem",
    "X.PEM",
    "x.key",
    "id_rsa",
    "id_rsa.pub",
    "ID_RSA",
    "credentials.json",
    "Credentials.JSON",
    "secret.txt",
    "secrets.yml",
    "token.txt",
    "tokens.json",
    "id_dsa",
    "id_ecdsa.pub",
    "id_ed25519",
    "a.p12",
    "b.PFX",
    "sub/deep/x.pem",
]
FINE_NAMES = [
    "notes.txt",
    "pem.txt",
    "key.txt",
    "monkey.py",
    "keys.py",
    "my_id.txt",
    "x.pem.txt",
    "secure.py",
]
WHOLE_TREE = ["git add -A", "git add --all", "git add ."]


@pytest.fixture
def tree(tmp_path):
    return make_repo(tmp_path / "project")


@pytest.mark.parametrize("shell", SHELLS)
def test_whole_tree_add_on_a_clean_tree(tree, shell):
    assert not wrong(tree, WHOLE_TREE, "allow", shell)
    for name in FINE_NAMES:
        write(tree / name, b"x\n")
    assert not wrong(tree, WHOLE_TREE, "allow", shell)  # near misses of the secret-like names
    git(tree, "checkout", "-qB", "main")
    assert not wrong(tree, WHOLE_TREE, "ask", shell)  # the protected-branch rule stays


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ASK_NAMES)
def test_whole_tree_add_asks_for_a_secret_like_file(tree, shell, name):
    assert not wrong(tree, WHOLE_TREE, "allow", shell)  # control: clean without it
    write(tree / name, b"x\n")
    assert not wrong(tree, WHOLE_TREE, "ask", shell)
    assert decide(f"git add {name}", tree, shell=shell) == "ask"  # an explicit add asks as well
    assert decide(f"git add '{name}'", tree, shell=shell) == "ask"
    assert decide("git add a.py", tree, shell=shell) == "allow"  # control


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", SECRETS)
def test_whole_tree_add_denies_a_dot_env_file(tree, shell, name):
    write(tree / name, b"x\n")
    assert not wrong(tree, WHOLE_TREE, "deny", shell)
    write(tree / "x.pem", b"x\n")  # a secret-like file beside it does not turn the deny into an ask
    assert not wrong(tree, WHOLE_TREE, "deny", shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_whole_tree_add_ignores_what_git_ignores(tree, shell):
    write(tree / ".gitignore", b".env\n*.pem\n")
    write(tree / ".env", b"x\n")
    write(tree / "x.pem", b"x\n")
    assert not wrong(tree, WHOLE_TREE, "allow", shell)  # git would not stage them


@pytest.mark.parametrize("shell", SHELLS)
def test_folder_add_asks_for_a_secret_like_file_in_it(tree, shell):
    assert decide("git add sub", tree, shell=shell) == "allow"  # control
    write(tree / "sub" / "id_rsa", b"x\n")
    assert decide("git add sub", tree, shell=shell) == "ask"
    write(tree / "sub" / ".env.local", b"x\n")
    assert decide("git add sub", tree, shell=shell) == "deny"


@pytest.mark.parametrize("shell", SHELLS)
def test_whole_tree_add_from_a_subfolder_judges_the_whole_tree(tree, shell):
    write(tree / "other" / "x.pem", b"x\n")
    assert decide("git add .", tree / "sub", project=tree, shell=shell) == "ask"
    assert decide("git add a.py", tree / "sub", project=tree, shell=shell) == "ask"  # a.py is not in sub


@pytest.mark.parametrize("shell", SHELLS)
def test_whole_tree_add_with_git_error_or_odd_output_asks(tree, shell, monkeypatch):
    module = load_script(HOOK)
    for output, expected in (
        ("add 'a.py'", "allow"),
        ("warning: odd", "ask"),
        ("add 'x.pem'", "ask"),
        ("add '.env'", "deny"),
        ("remove '.env'", "deny"),
        ('add "a\\tb.py"', "ask"),
        ("add 'a.py'\nodd", "ask"),
        ("", "allow"),
    ):
        monkeypatch.setattr(module, "git", lambda *args, output=output: output)
        assert module.judge_add([("-A", False)], str(tree), str(tree)) == expected, output
    monkeypatch.setattr(module, "git", lambda *args: (_ for _ in ()).throw(RuntimeError("git failed")))
    with pytest.raises(RuntimeError):  # main() turns it into ask
        module.judge_add([(".", False)], str(tree), str(tree))


# --- commit -a ---
@pytest.fixture
def tracked(tmp_path):
    repo = make_repo(tmp_path / "project")
    for name in ("token.txt", ".env", "ok.py"):
        write(repo / name, b"one\n")
    git(repo, "add", "-f", "token.txt", ".env", "ok.py")
    git(repo, "commit", "-qm", "2")
    return repo


COMMIT_ALL = [
    "git commit -a -m x",
    "git commit --all -m x",
    "git commit -am x",
    "git commit -m x -a",
    "git commit -m x --all",
    "git commit -a -m x -m y",
    'git commit -am "x y"',
]


@pytest.mark.parametrize("shell", SHELLS)
def test_commit_a_judges_the_changed_tracked_files(tracked, shell):
    assert not wrong(tracked, COMMIT_ALL, "allow", shell)  # nothing changed
    write(tracked / "a.py", b"two\n")
    write(tracked / "untracked.pem", b"x\n")  # untracked files are not committed by -a
    assert not wrong(tracked, COMMIT_ALL, "allow", shell)
    write(tracked / "token.txt", b"two\n")
    assert not wrong(tracked, COMMIT_ALL, "ask", shell)
    assert decide("git commit -m x", tracked, shell=shell) == "allow"  # without -a nothing is added
    write(tracked / ".env", b"two\n")
    assert not wrong(tracked, COMMIT_ALL, "deny", shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_commit_a_forms_that_ask_or_deny(tracked, shell):
    assert decide("git commit -a -m x", tracked, shell=shell) == "allow"  # control
    ask = [
        "git commit -a",
        "git commit --all",
        "git commit -a a.py -m x",
        "git commit -a -m",
        "git commit -a --amend -m x",
        "git commit -a --amend",
        "git commit -am",
        "git commit -am x a.py",
        "git commit -a -F msg.txt",
        "git commit -a -m x --amend",
        "git commit -amx",
        "git commit -a --quiet -m x",
    ]
    assert not wrong(tracked, ask, "ask", shell)
    deny = [
        "git commit -a --no-verify -m x",
        "git commit -an -m x",
        "git commit -anm x",
        "git commit -a -n -m x",
        "git commit -a -m x --no-verify",
        "git commit -am x --no-verify",
        "git commit -a -F .env",
    ]
    assert not wrong(tracked, deny, "deny", shell)
    # git quotes a non-ASCII name in its output ("tok\303\251n.txt"), which the name tests cannot read
    write(tracked / "tokén.txt", b"one\n")
    git(tracked, "add", "tokén.txt")
    git(tracked, "commit", "-qm", "3")
    write(tracked / "tokén.txt", b"two\n")
    assert not wrong(tracked, ["git commit -a -m x", "git commit -am x"], "ask", shell)
    git(tracked, "checkout", "-qB", "main")
    assert not wrong(tracked, ["git commit -a -m x", "git commit -am x"], "ask", shell)


def test_commit_a_makes_one_diff_and_only_when_otherwise_allowed(tracked, monkeypatch, capsys):
    module, real, seen = load_script(HOOK), subprocess.run, []

    def counted(args, **kwargs):
        seen.append(tuple(args[2:]))
        return real(args, **kwargs)

    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tracked))
    monkeypatch.setattr(module.subprocess, "run", counted)
    for command, diffs in (
        ("git commit -a -m x", 1),
        ("git commit -m x", 0),
        ("git commit -a", 0),
        ("git commit -a --no-verify -m x", 0),
        ("git commit -a a.py -m x", 0),
    ):
        seen.clear()
        payload = {"tool_name": "Bash", "cwd": str(tracked), "tool_input": {"command": command}}
        run_main(monkeypatch, capsys, module, payload)
        assert [a for a in seen if a[0] == "diff"] == [("diff", "--name-only")] * diffs, command


# --- git push without arguments, and the config checks of every push ---
GITHUB = "https://github.com/mayador1231/Snitch"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "key, value, bare, explicit",
    [
        (None, None, "allow", "allow"),
        ("push.default", "simple", "allow", "allow"),
        ("push.default", "current", "allow", "allow"),
        ("push.default", "upstream", "ask", "ask"),
        ("push.default", "tracking", "ask", "ask"),
        ("push.default", "matching", "ask", "allow"),
        ("push.default", "nothing", "ask", "allow"),
        ("remote.pushDefault", "origin", "allow", "allow"),
        ("remote.pushDefault", "other", "ask", "allow"),
        ("branch.task/x.pushRemote", "origin", "allow", "allow"),
        ("branch.task/x.pushRemote", "up", "ask", "allow"),
        ("branch.task/x.remote", "origin", "allow", "allow"),
        ("branch.task/x.remote", "up", "ask", "allow"),
        ("branch.task/x.merge", "refs/heads/task/x", "allow", "allow"),
        ("branch.task/x.merge", "refs/heads/main", "ask", "allow"),
        ("branch.task/x.merge", "refs/heads/y", "ask", "allow"),
        ("branch.other.merge", "refs/heads/main", "allow", "allow"),
        ("branch.other.remote", "up", "allow", "allow"),
        # settings that matter for every push
        ("remote.origin.pushurl", "https://example.com/x", "ask", "ask"),
        ("remote.origin.push", "refs/heads/task/x:refs/heads/main", "ask", "ask"),
        ("remote.origin.mirror", "true", "ask", "ask"),
        ("url.https://example.com/.insteadOf", "https://github.com/", "ask", "ask"),
        ("url.https://example.com/.pushInsteadOf", "https://github.com/", "ask", "ask"),
        ("remote.origin.url", "https://github.com/someone/Snitch.git", "ask", "ask"),
        ("remote.origin.url", "https://github.com/mayador1231/Snitch-vulnerable-agent.git", "ask", "ask"),
        ("remote.origin.url", "https://example.com/mayador1231/Snitch.git", "ask", "ask"),
        ("remote.origin.url", "https://github.com/mayador1231/Snitch.git.evil", "ask", "ask"),
        ("remote.origin.url", "https://github.com.evil.io/mayador1231/Snitch", "ask", "ask"),
        ("remote.origin.url", "../Snitch", "ask", "ask"),
        ("remote.origin.url", "https://github.com/mayador1231/Snitch", "allow", "allow"),
        ("remote.origin.url", "HTTPS://GITHUB.COM/MAYADOR1231/SNITCH.GIT/", "allow", "allow"),
        ("remote.origin.url", "git@github.com:mayador1231/Snitch.git", "allow", "allow"),
        ("remote.origin.url", "git@github.com:mayador1231/snitch", "allow", "allow"),
        ("remote.origin.url", "ssh://git@github.com/mayador1231/Snitch.git", "allow", "allow"),
        ("remote.origin.url", "ssh://git@github.com/mayador1231/Snitch", "allow", "allow"),
        ("remote.upstream.url", "https://example.com/x", "allow", "allow"),
        ("remote.upstream.pushurl", "https://example.com/x", "allow", "allow"),
    ],
)
def test_push_configuration(tmp_path, shell, key, value, bare, explicit):
    repo = make_repo(tmp_path / "project")
    assert decide("git push", repo, shell=shell) == "allow"  # control: clean
    if key:
        git(repo, "config", key, value)
    assert decide("git push", repo, shell=shell) == bare, (key, value)
    for command in ("git push origin task/x", "git push -u origin task/x"):
        assert decide(command, repo, shell=shell) == explicit, (key, value, command)
    assert decide("git push -f", repo, shell=shell) == "deny"
    assert decide("git push origin main", repo, shell=shell) == "deny"


@pytest.mark.parametrize("shell", SHELLS)
def test_push_needs_an_origin_url_and_a_single_one(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    git(repo, "config", "--add", "remote.origin.url", "https://github.com/mayador1231/Snitch.git")
    assert decide("git push", repo, shell=shell) == "ask"  # two urls
    git(repo, "config", "--unset-all", "remote.origin.url")
    assert decide("git push", repo, shell=shell) == "ask"  # none
    git(repo, "remote", "set-url", "origin", GITHUB)
    assert decide("git push", repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_sibling_push_is_judged_against_the_sibling_repository(two, shell):
    sib = (two / SIBLING).as_posix()
    run = {"cwd": two / "plain", "project": two / "project", "shell": shell}
    assert decide(f"git -C {sib} push", **run) == "allow"
    git(two / SIBLING, "remote", "set-url", "origin", f"{GITHUB}.git")  # the project's url on the sibling
    try:
        assert decide(f"git -C {sib} push", **run) == "ask"
        assert decide(f"git -C {sib} push origin task/x", **run) == "ask"
    finally:
        git(two / SIBLING, "remote", "set-url", "origin", f"{GITHUB}-vulnerable-agent.git")


@pytest.mark.parametrize("shell", SHELLS)
def test_bare_push_on_protected_or_odd_branches_asks(tmp_path, shell):
    for branch in ("main", "master", "refs/x"):
        repo = make_repo(tmp_path / branch.replace("/", "_"), branch)
        assert decide("git push", repo, shell=shell) == "ask", branch
    repo = make_repo(tmp_path / "det")
    git(repo, "checkout", "-q", "--detach")
    assert decide("git push", repo, shell=shell) == "ask"
    assert decide("git push origin HEAD", repo, shell=shell) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "git push -u",
        "git push --set-upstream",
        "git push --quiet",
        "git push -q",
        "git push --dry-run",
        "git push origin",
        "git push -u origin",
        "git push origin task/x extra",
        "git push upstream",
        "git push 'origin'",
        'git push ""',
        "git push --repo origin",
        "git push -o x",
    ],
)
def test_bare_push_near_misses(repo, shell, command):
    got = decide(command, repo, shell=shell)
    assert got in ("ask", "deny"), got
    assert decide("git push", repo, shell=shell) == "allow"  # control


# --- the pull, switch and branch checks above, plus checkout and restore never allowed ---
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "git checkout -- f",
        "git checkout -- a.py",
        "git checkout a.py",
        "git checkout HEAD~1",
        "git checkout -b n",
        "git checkout main",
        "git restore a.py",
        "git restore --staged a.py",
        "git restore .",
        "git reset --hard",
        "git switch -C task/y",
        "git switch -f task/y",
        "git switch --force task/y",
        "git branch -D task/y",
    ],
)
def test_destructive_commands_never_run_unprompted(two, shell, command):
    got = decide(command, two / "project", shell=shell)
    assert got in ("ask", "deny", None), got
    assert decide("git switch task/y", two / "project", shell=shell) == "allow"  # control


# ---------- read-only commands, readers, test runs, redirects ----------
@pytest.fixture(scope="module")
def dev(tmp_path_factory):
    """A project folder with tests, sources, secrets and a nested repository. Shared: read only."""
    repo = make_repo(tmp_path_factory.mktemp("dev") / "project")
    for name in (
        "tests/test_x.py",
        "src/x.py",
        ".claude/h.py",
        "pyproject.toml",
        ".env",
        "token.txt",
        "x.pem",
        "sub/.env.local",
        "sub/.git-like/x",
        "docs/d.md",
    ):
        write(repo / name, b"x = 1\n")
    make_repo(repo / "nested")
    return repo


GIT_READ_ALLOW = [
    "git status",
    "git status -s",
    "git log",
    "git log --oneline -5",
    "git log --grep commit",
    "git log --since=1.day",
    "git log -n 3 --stat",
    "git diff",
    "git diff --stat",
    "git diff src/add.py",
    "git diff HEAD",
    "git diff main...HEAD",
    "git show HEAD",
    "git show --stat",
    "git rev-parse HEAD",
    "git rev-parse --show-toplevel",
    "git --no-pager log",
    "git --no-pager diff",
    "git branch",
    "git branch -a",
    "git branch -r",
    "git branch -v",
    "git branch -vv",
    "git branch --show-current",
    "git branch --merged",
    "git branch --merged main",
    "git branch --no-merged",
    "git branch --no-merged main",
    "git branch --contains HEAD",
    "git log -- a.py",
    "git log '--format=%h'",
    "git diff --name-only",
    'git log --grep "a b"',
    "git diff main..HEAD",
    "git diff -- .",
    "git diff -- src/x.py",
    "git log -- docs/d.md",
    "git status -- sub",
    "git log --grep token",
    "git log --grep=token",
    "git log origin/task/x",
]
GIT_READ_SILENT = [  # unrelated to what the hook watches, so silent: the permission rules decide
    "git diff --output=x",
    "git diff --output x",
    "git log --output=x",
    "git log --out=x",
    "git show --outp=x",
    "git diff --no-index a b",
    "git diff --no-i a b",
    "git diff --ext-diff",
    "git diff --ext=x",
    "git -c core.pager=x status",
    "git --git-dir=x status",
    "git --git-dir x log",
    "git --work-tree=x status",
    "git log --git-dir=x",
    "git log --work-tree x",
    "git show HEAD:a.py",
    "git show :a.py",
    "git diff a:b",
    "git log 'x:y'",
    "git diff .env",
    "git log -- .env",
    "git show .env.local",
    "git diff sub/.env",
    "git branch --contains",
    "git branch --merged a b",
    "git branch -a -v",
    "git branch -u x",
    "git branch x",
    "git branch --set-upstream-to x",
    "git branch --unset-upstream",
    "git branch --edit-description",
    "git status > f",
    "git log | git status",
    "git.exe status",
    "git stash",
    "git fetch",
    "git remote -v",
    "git config -l",
    "git clean -n",
    "git gc",
    "git blame a.py",
    "git reflog",
    "git ls-files",
    # a quoted word is not a ref (the shell strips the quotes), and a ref word is a plain name
    "git branch --merged '-d'",
    "git branch --contains --delete",
    "git branch --no-merged '--force'",
    "git branch --merged 'a b'",
    # paths that leave the repository, or that are secrets
    "git diff -- /etc/passwd",
    "git diff /etc/passwd",
    "git diff -- ../../x",
    "git diff ../../x",
    "git log -- ../x",
    "git log ../x",
    "git diff -- a/../../x",
    "git diff -- C:/Users/x/secret.txt",
    "git diff -- x.pem",
    "git diff x.pem",
    "git log -- token.txt",
    "git diff -- .git/config",
    "git diff -- /d/other/x",
    "git show HEAD -- ../x",
    # globs and secret-like names, whether or not the file exists
    "git log -p '*.pem'",
    "git diff '*env*'",
    "git log -- 'sub/*.key'",
    "git log 'a?.py'",
    "git log -p '[a].py'",
    "git log -p id_rsa.pub",
    "git log -p missing/credentials.json",
    "git log .git/config",
    "git diff .git",
    "git log -p .netrc",
    "git diff -- missing/x.jks",
    "git diff -O x",
    "git diff -Ox",
    "git log --orderfile=x",
    "git log --orderf x",
    "git log --help",
    "git log --hel",
    "git log -h",
    "git show -h",
    "git log -hh",
    "git diff --textconv",
    "git log -p --textc",
    "git show --text",
]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "expected, commands", [("allow", GIT_READ_ALLOW), (None, GIT_READ_SILENT)], ids=["allow", "silent"]
)
def test_read_only_git(dev, shell, expected, commands):
    assert not wrong(dev, commands, expected, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_read_only_git_stops_at_another_repository_between(dev, shell):
    assert decide("git status", dev, shell=shell) == "allow"  # control
    assert decide("git status", dev / "sub", project=dev, shell=shell) == "allow"
    assert decide("git status", dev / "nested", project=dev, shell=shell) is None  # a .git between
    assert decide("git log", dev / "nested", project=dev, shell=shell) is None
    assert decide("git status", dev / "missing", project=dev, shell=shell) is None
    assert decide("git status", dev.parent, project=dev, shell=shell) is None  # outside both
    nested = (dev / "nested").as_posix()
    assert decide(f"git -C {nested} status", dev, shell=shell) is None  # -C names roots only


@pytest.mark.parametrize("shell", SHELLS)
def test_read_only_git_with_dash_c_in_each_spelling(two, shell):
    for name in ("project", SIBLING):
        good, bad = spelled(two / name, shell)
        run = {"cwd": two / "plain", "project": two / "project", "shell": shell}
        assert [p for p in good if decide(f"git -C {p} status", **run) != "allow"] == []
        assert [p for p in bad if decide(f"git -C {p} status", **run) is not None] == []


READ_ALLOW = [
    "cat a.py",
    "cat -n a.py sub/b.py",
    "cat .env.example",
    "cat sub/.env.example",
    "cat 'with space.py'",
    "cat docs/d.md",
    "cat ./a.py",
    "cat sub/b.py",
    "head a.py",
    "head -n 5 a.py",
    "head -5 a.py",
    "tail a.py",
    "tail -n 20 a.py",
    "tail -20 a.py",
    "tail -f a.py",
    "grep x a.py",
    "grep -n x a.py sub/b.py",
    "grep -inE x a.py",
    "grep -e x -e y a.py",
    "grep -A 2 -B 1 x a.py",
    "grep -C 3 x a.py",
    'grep "a b" a.py',
    "grep -c x a.py",
    "grep -lowqhH x a.py",
    "grep x",
    "grep -F x a.py",
    "grep -e '-x' a.py",
    "cat 'a.py'",
    "grep 'x y' a.py",
    "ls",
    "ls -la",
    "ls -1aAlhrtRS sub",
    "ls sub",
    "ls .",
    "ls ./sub",
    "ls -R src",
    "ls sub docs",
    "cat a.py 2>&1",
    "ls -la 2>&1",
    "cat a.py 2>&1 | head -5",
    "ls | head -3",
    "ls; ls sub",
    "ls && ls sub",
    "ls && cat a.py | grep x | head -2",
    "ls; cat a.py | tail -3 2>&1",
    "cat a.py | grep -n x | head -n 3",
    "git status 2>&1 | tail -3",
    "git log --oneline -5 | head -3",
    "git status | grep x",
    "git diff | head",
    "git status; git log --oneline -5 | head -3",
    "git status && git log -1 && git diff --stat",
    "gh run view 123 --log | grep error",
    "git branch --show-current | cat",
]
POWERSHELL_READ = [
    "Get-Content a.py",
    "gc a.py -Tail 5",
    "Get-Content a.py -TotalCount 5",
    "type a.py",
    "Get-ChildItem",
    "gci sub",
    "dir",
    "Get-ChildItem sub",
    "get-content a.py",
    "GC a.py",
    "Get-Content a.py | Select-Object -First 5",
    "Get-Content a.py | Select-Object -Last 5",
    "Get-Content a.py | Select-String x",
    "Get-Content a.py | Select-String -Pattern x -SimpleMatch -CaseSensitive",
    "Get-Content a.py | Select-String x -NotMatch",
    "git status | Select-String x",
    "ls | Select-Object -First 3",
    "git log --oneline | Select-Object -First 5",
    ".venv\\Scripts\\python -m pytest tests -q 2>&1 | Select-Object -Last 20",
    "pytest tests -q 2>&1 | Select-String error",
]
READ_DENY = [
    "cat .env",
    "cat sub/.env",
    "cat .env.local",
    "cat .ENV",
    "cat a.py .env",
    "head -n 3 .env",
    "tail .env",
    "grep x .env",
    "grep -n x sub/.env.bak",
    "ls .env",
    "cat ./.env",
    "cat sub/../.env",
    "cat '.env'",
    "cat a.py | grep x .env",
    "cat .env | head",
    "cat .env 2>&1",
    "git status; cat .env",
    "ls && cat .env",
    "ls .env.local",
    "cat prod.env",
    "cat x/.env/y",
    # the pattern given with -e is not a file, so the next word is one
    "grep -e x .env",
    "grep -e x -e y sub/.env",
]
POWERSHELL_DENY = [
    "Get-Content .env",
    "gc .env",
    "type sub\\.env",
    "Get-ChildItem .env",
    "Get-Content .env | Select-Object -First 1",
]
READ_SILENT = [
    "cat .git/config",
    "cat .git/HEAD",
    "ls .git",
    "cat sub/.git/x",
    "cat x.pem",
    "cat token.txt",
    "head x.pem",
    "grep x token.txt",
    "cat ../x",
    "cat ..",
    "cat sub/../a.py",
    "cat /etc/passwd",
    "cat C:/Windows/win.ini",
    "cat ~/x",
    "cat ~",
    "cat *.py",
    "cat a.p?",
    "cat [a].py",
    "cat a.py:x",
    "cat D:x",
    "cat -",
    "cat -A a.py",
    "cat --number a.py",
    "head -c 5 a.py",
    "head -n x a.py",
    "head -n +5 a.py",
    "tail -c 5 a.py",
    "grep '-r' x .",
    'grep "-R" x',
    "grep '--recursive' x .",
    "grep '-d' recurse x .",
    "grep '-f' a.py b.py",
    "cat '-A' a.py",
    "head '-c' 5 a.py",
    "ls '-d'",
    "ls '--all'",
    "grep -- x a.py",
    "head -n 3x a.py",
    "tail -n 3x a.py",
    "cat '-n' a.py",
    "head '-n' 5 a.py",
    "grep '-i' x a.py",
    "grep '-e' x a.py",
    "cat '-' a.py",
    "cat .netrc",
    "cat .npmrc",
    "cat .pgpass",
    "cat .htpasswd",
    "cat .git-credentials",
    "cat k.keystore",
    "cat k.jks",
    "cat k.ppk",
    "cat SUB/K.JKS",
    "grep -r x .",
    "grep -R x .",
    "grep --recursive x .",
    "grep -d recurse x .",
    "grep -f pats a.py",
    "grep --include=*.py x .",
    "grep -P x a.py",
    "grep -m 1 x a.py",
    "grep -e",
    "grep -A x y a.py",
    "ls -d",
    "ls --all",
    "ls -z",
    "ls ../",
    "ls *",
    "ls sub/..",
    "cat sub/..",
    "cat a.py.",
    "cat 'a.py '",
    "cat a.py > b.py",
    "cat < a.py",
    "cat a.py >> b",
    "ls 2> err",
    "ls 2>/dev/null",
    "ls 2>$null",
    "ls &> f",
    "cat a.py | tee b",
    "cat a.py | sh",
    "cat a.py | git status",
    "ls | Out-File f",
    "sed -i x a.py",
    "sed x a.py",
    "awk x a.py",
    "find . -name x",
    "xargs ls",
    "tee f",
    "cp a.py b",
    "mv a b",
    "rm a.py",
    "cat a.py &",
    "cat a.py || ls",
    "cat a.py\nls",
    "cat a.py 2>&1 2>&1",
    "cat 2>&1 a.py",
    "ls |& cat",
    "cat $(ls)",
    "cat `ls`",
    "cat ${x}",
    "cat a.py; sed -i x a.py",
    "ls; cp a.py b",
    "ls && rm a.py",
    "cat *",
    "cat C:a.py",
    "cat //server/share/x",
    "cat '\\\\server\\share\\x'",
    "ls -la -z",
    "Get-Content a.py",
    "gc a.py",
    "Get-ChildItem",
    "dir",
    "type a.py",  # PowerShell cmdlets: silent in Bash
]


def test_reader_lists_are_consistent():
    assert not set(READ_ALLOW) & set(READ_SILENT) and not set(READ_DENY) & set(READ_SILENT)


@pytest.mark.parametrize("shell", SHELLS)
def test_readers(dev, shell):
    assert not wrong(dev, READ_ALLOW, "allow", shell)
    assert not wrong(dev, READ_DENY, "deny", shell)
    silent = [c for c in READ_SILENT if shell == "Bash" or not c.startswith(("Get-", "gc ", "dir", "type "))]
    assert not wrong(dev, silent, None, shell)


def test_powershell_cmdlets(dev):
    assert not wrong(dev, POWERSHELL_READ, "allow", "PowerShell")
    assert not wrong(dev, POWERSHELL_DENY, "deny", "PowerShell")
    cmdlets = [c for c in POWERSHELL_READ if c.lower().startswith(("get-", "gc ", "dir", "gci", "type "))]
    assert not wrong(dev, cmdlets, None, "Bash")  # in Bash they are not readers
    near = [
        "Get-Content",
        "Select-Object -First 5",
        "Select-String x",
        "Get-Content a.py | Select-Object -Property x",
        "Get-Content a.py | Select-Object -First x",
        "Get-Content a.py -Wait",
        "Get-Content a.py -Path b",
        "Get-ChildItem -Recurse",
        "gci -r",
        "Get-Content a.py | Select-String x -Path b",
        "Get-Content *.py",
        "Get-Content ..\\x",
        "Get-Content a.py '-Wait'",
        "Get-Content '-Wait' a.py",
        "gc a.py '-Tail' 5",
        "Get-ChildItem '-Recurse'",
        "gci '-r'",
        "dir '-Force'",
        "Get-Content a.py | Select-String '-Pattern' x",
        "Get-Content a.py | Select-Object '-First' 5",
        "Get-Content a.py | Select-String x '-Path' b",
        "Get-Content a.py > b",
        "Get-Content a.py | Out-File b",
        "Get-Content a.py | Set-Content b",
        "Set-Content b x",
        "Remove-Item a.py",
        "Get-Content a.py; Remove-Item a.py",
        "ls | Select-Object -First 3 -Skip 1",
        "Get-Content .git\\config",
        "Get-Content token.txt",
        "Get-Content C:\\Windows\\win.ini",
        "Get-Content (Get-Item a.py)",
        "Get-Content $env:USERPROFILE",
        "Get-Content a.py | Invoke-Expression",
        "iex (gc a.py)",
    ]
    assert not wrong(dev, near, None, "PowerShell")


@pytest.mark.parametrize("shell", SHELLS)
def test_readers_outside_the_two_repositories_are_silent(dev, shell):
    for command in ("ls", "cat a.py", "grep x a.py", "git status", "ls sub"):
        assert decide(command, dev.parent, project=dev, shell=shell) is None, command
        assert decide(command, dev, project=dev, shell=shell) == "allow", command  # control


@pytest.mark.parametrize("shell", SHELLS)
def test_reader_paths_in_every_absolute_spelling(dev, shell):
    slash, back = (dev / "a.py").as_posix(), str(dev / "a.py")
    bash = f"/{slash[0].lower()}{slash[2:]}"
    allow = [
        f"cat {slash}",
        f"cat '{slash}'",
        f'cat "{slash}"',
        f"cat '{back}'",
        f"grep x {slash}",
        f"ls {dev.as_posix()}",
        f"ls '{dev}'",
    ]
    allow += [f"cat {bash}", f"cat '{bash}'"] if shell == "Bash" else [f"cat {back}"]
    silent = [
        f"cat {slash}/../a.py",
        f"cat {slash}x:y",
        f"cat {dev.parent.as_posix()}/x",
        f"cat {dev.parent}\\x".replace("\\", "/") + "/..",
        "cat /tmp/x",
    ]
    silent += [f"cat {bash}"] if shell == "PowerShell" else [f"cat {back}"]
    silent += [f"cat '{bash}'"] if shell == "PowerShell" else []
    assert not wrong(dev, allow, "allow", shell)
    assert not wrong(dev, silent, None, shell)


PYS = [
    ".venv/Scripts/python",
    ".venv/Scripts/python.exe",
    "./.venv/Scripts/python",
    "./.venv/Scripts/python.exe",
    "python",
]
PS_PYS = [
    ".venv\\Scripts\\python",
    ".venv\\Scripts\\python.exe",
    ".\\.venv\\Scripts\\python",
    ".\\.venv\\Scripts\\python.exe",
]
RUN_TEMPLATES = [
    "{py} -m pytest tests -q",
    "{py} -m pytest tests -q -k x 2>&1 | tail -20",
    '{py} -m pytest tests/test_x.py -q -k "push and not slow" 2>&1 | tail -20',
    "{py} -m pytest tests -x -v --tb=short",
    "{py} -m pytest tests --tb=no -q",
    "{py} -m pytest -q",
    "{py} -m pytest tests/test_x.py::TestA::test_b -q",
    "{py} -m pytest tests tests/test_x.py -q",
    "{py} -m pytest tests -q 2>&1 | grep x | head -5",
    "{py} -m pytest tests -q -k 'a or (b and not c.d-e)'",
    "{py} -m ruff check .",
    "{py} -m ruff check --fix .claude tests",
    "{py} -m ruff format --check src tests",
    "{py} -m ruff format --diff",
    "{py} -m ruff check",
    "{py} -m ruff check src 2>&1 | tail -20",
]
RUN_NEVER = [  # silent: not on the list, so the permission rules decide
    "{py} -m pytest -m slow",
    "{py} -m pytest -m 'not slow'",
    "{py} -m pytest -p x",
    "{py} -m pytest -c x.ini",
    "{py} -m pytest -o addopts=x",
    "{py} -m pytest --rootdir=x",
    "{py} -m pytest --rootdir x",
    "{py} -m pytest --basetemp x",
    "{py} -m pytest --basetemp=x",
    "{py} -m pytest tests/missing.py",
    "{py} -m pytest /etc",
    "{py} -m pytest C:/Windows",
    "{py} -m pytest ..",
    "{py} -m pytest *.py",
    "{py} -m pytest tests/test_x.py::a-b",
    "{py} -m pytest tests/test_x.py::",
    "{py} -m pytest -k 'a;b'",
    "{py} -m pytest -k ''",
    "{py} -m pytest -k -m",
    "{py} -m pytest -k",
    "{py} -m pytest -n 2",
    "{py} -m pytest --co",
    "{py} -m pytest -s",
    "{py} -m pytest --tb=weird",
    "{py} -m pytest --tb short",
    "{py} -m pytest tests -q -- x",
    "{py} -m pytest --pdb",
    "{py} -m pytest --junitxml=x",
    "{py} -m pytest --lf -q",
    "{py} -m pytest -qq",
    "{py} -m pytest -k 'a$b'",
    "{py} -m pytest -k 'a|b'",
    "{py} -m pytest .git",
    "{py} -m pytest token.txt",
    "{py} -m pytest --maxfail=1",
    "{py} -m pytest -W error",
    "{py} -m ruff check --config x",
    "{py} -m ruff check -o x",
    "{py} -m ruff check --select X .",
    "{py} -m ruff check --unsafe-fixes .",
    "{py} -m ruff format --stdin-filename x",
    "{py} -m ruff check --fix --unsafe-fixes",
    "{py} -m ruff",
    "{py} -m ruff clean",
    "{py} -m ruff server",
    "{py} -m ruff check ..",
    "{py} -m ruff check nowhere",
    "{py} -m ruff check --output-file x .",
    "{py} -m ruff format --config x",
    "{py} -m ruff check --fix --diff",
    "{py} -m ruff check --check .",
    "{py} -m ruff format --fix .",
    "{py} -m ruff check --isolated .",
    "{py} -c 'print(1)'",
    "{py} x.py",
    "{py} -m pip install x",
    "{py} -m http.server",
    "{py} -m pytest tests > out",
    "{py} -m pytest tests | tee x",
    "{py} -m pytest tests -q && ls",
    "{py} -m pytest tests; git status",
    "{py} -m pytest tests -q 2>/dev/null",
    "{py} -m pytest tests | sh",
    "{py} -m pytest tests | tail > f",
    "{py} -m pytest tests 2>&1 2>&1",
    "{py} -m pytest tests -q || ls",
    "{py} -m pytest tests &",
    "{py} -m pytest tests\nls",
    "{py} -m pytest tests -q | tail -20; ls",
    "ls | {py} -m pytest",
    "{py} -m pytest tests |& cat",
    "{py} -m pytest 'tests'; rm x",
    "{py} -m pytest -k x -m slow",
    "{py} -m pytest -q -k x -p no:cacheprovider",
]
OTHER_RUNNERS = [
    "pytest -q",
    "pytest tests -q 2>&1 | tail -20",
    "ruff check .",
    "ruff format --check .",
    ".venv/Scripts/ruff check .",
    ".venv/Scripts/ruff.exe format .",
    "./.venv/Scripts/ruff check src",
    "./.venv/Scripts/ruff.exe check --fix tests",
]
OTHER_NEVER = [
    "pytest -m slow",
    "pytest -p x",
    "ruff --config x",
    "ruff check --config x",
    "ruff check -o x",
    ".venv/Scripts/ruff check --select X",
    "ruff.exe check .",
    "py -m pytest",
    "python3 -m pytest",
    "python -m pytest\n",
    "pytest tests | python -c x",
    "/usr/bin/python -m pytest",
    "Python -m pytest",
    ".venv/bin/python -m pytest",
    "venv/Scripts/python -m pytest",
    "../.venv/Scripts/python -m pytest",
    ".venv//Scripts/python -m pytest",
    ".venv/Scripts/python.exe.bat -m pytest",
    "x/.venv/Scripts/python -m pytest",
    "'python' -m pytest",
    "python -m 'pytest'",
    "python -m pytest\t-q",
]


@pytest.mark.parametrize("shell", SHELLS)
def test_pytest_and_ruff_runs(dev, shell):
    pys = PYS + (PS_PYS if shell == "PowerShell" else [])
    assert not wrong(dev, [t.format(py=py) for py in pys for t in RUN_TEMPLATES], "allow", shell)
    assert not wrong(dev, OTHER_RUNNERS, "allow", shell)
    assert not wrong(dev, [t.format(py=py) for py in PYS[:2] + ["python"] for t in RUN_NEVER], None, shell)
    assert not wrong(dev, OTHER_NEVER, None, shell)
    if shell == "PowerShell":
        assert (
            decide(
                ".venv\\Scripts\\python -m pytest tests -q 2>&1 | Select-Object -Last 20", dev, shell=shell
            )
            == "allow"
        )
        assert not wrong(dev, [t.format(py=py) for py in PS_PYS for t in RUN_NEVER], None, shell)
    else:  # a backslash in Bash is not part of a path: not parsed, not judged
        assert not wrong(dev, [t.format(py=py) for py in PS_PYS[:2] for t in RUN_TEMPLATES], None, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_test_runs_need_the_repository_root_as_working_folder(dev, shell):
    command = "python -m pytest tests -q"
    assert decide(command, dev, shell=shell) == "allow"  # control
    for cwd in (dev / "sub", dev / "tests", dev.parent, dev / "nested"):
        assert decide(command, cwd, project=dev, shell=shell) is None, cwd
    assert decide("ruff check .", dev / "sub", project=dev, shell=shell) is None
    assert decide(f"cd {dev.as_posix()} && {command}", dev / "sub", project=dev, shell=shell) == "allow"
    chained = f"cd {dev.as_posix()}; ruff check . | tail -3"
    assert decide(chained, dev.parent, project=dev, shell=shell) == "allow"
    assert decide(f"cd {(dev / 'sub').as_posix()} && {command}", dev, project=dev, shell=shell) is None


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "pytest .env",
        "pytest tests .env.local",
        "ruff check .env",
        "ruff format sub/.env.local",
        "python -m pytest sub/.env.local::x",
    ],
)
def test_test_runs_naming_dot_env_are_denied(dev, shell, command):
    assert decide(command, dev, shell=shell) == "deny"
    assert decide("pytest tests", dev, shell=shell) == "allow"  # control


# --- redirects ---
@pytest.mark.parametrize("shell", SHELLS)
def test_only_the_exact_redirect_is_allowed_and_only_after_a_read_or_test(dev, shell):
    allow = [
        "ls 2>&1",
        "ls 2>&1 | head -3",
        "git status 2>&1",
        "git log -1 2>&1 | cat",
        "pytest -q 2>&1",
        "ruff check . 2>&1 | tail -3",
        "gh run view 5 --log 2>&1 | grep x",
        "cat a.py 2>&1; ls 2>&1",
    ]
    assert not wrong(dev, allow, "allow", shell)
    # a write command is never redirected, and every other redirect form is not parsed at all
    asks = [
        "git add a.py 2>&1",
        "git commit -m x 2>&1",
        "git push 2>&1",
        "git switch task/y 2>&1",
        f"{CREATE} 2>&1",
        "git add -A 2>&1",
        "git pull --ff-only origin main 2>&1",
    ]
    assert not wrong(dev, asks, "ask", shell)
    forms = [
        "git commit -m x > f",
        "git commit -m x >> f",
        "git commit -m x 2> f",
        "git commit -m x &> f",
        "git commit -m x < f",
        "git commit -m x 2>/dev/null",
        "git commit -m x 2>$null",
        "git commit -m x | tee f",
        "git commit -m x | Out-File f",
        "git push origin task/x 2>&1 | cat",
        "git commit -m x 2>&1 | cat",
        "git commit -m x 1>&2",
        "git commit -m x >&2",
        "git commit -m x 2>&1 2>&1",
    ]
    assert not wrong(dev, forms, "ask", shell)
    assert decide("git commit -m x", dev, shell=shell) == "allow"  # control


# --- gh read-only ---
GH_READ_ALLOW = [
    "gh pr view",
    "gh pr view 5",
    "gh pr view task/x",
    "gh pr view 5 --comments",
    "gh pr view 5 --json state",
    'gh pr view 5 --json "state,title"',
    f"gh pr view 5 --repo {OWN}",
    f"gh pr view --repo {OTHER_NAME}",
    "gh pr view 5 --repo mayador1231/snitch",
    "gh pr checks",
    "gh pr checks 5 --required",
    f"gh pr checks 5 --watch --repo {OWN}",
    "gh pr checks task/x",
    "gh run list",
    "gh run list --branch task/x --limit 5",
    "gh run list -L 3",
    "gh run list --workflow ci.yml --json status",
    'gh run list --workflow "CI build"',
    f"gh run list --repo {OWN}",
    "gh run view",
    "gh run view 123",
    "gh run view 123 --log | grep error",
    "gh run view 123 --log-failed | tail -50",
    "gh run view 123 --job 456 --verbose --exit-status",
    'gh run view 123 --json "status,conclusion"',
    "gh pr view 5 2>&1 | head -20",
    "gh run view 123 --log 2>&1 | grep -n error | head",
    "gh pr view 5 --json state | head -3",
]
GH_READ_SILENT = [
    "gh pr view 5 --web",
    "gh pr view 5 -w",
    "gh pr view 5 --jq .state",
    "gh pr view 5 -q x",
    "gh pr view 5 --template x",
    "gh pr view 5 -t x",
    "gh run list --jq x",
    "gh run view 5 --web",
    "gh pr view 5 --repo someone/else",
    "gh pr view 5 --repo mayador1231/Snitch-x",
    "gh pr view 5 6",
    "gh run list 5",
    "gh run view abc",
    "gh run view task/x",
    "gh run list --limit x",
    "gh pr view 5 --json 'a;b'",
    "gh pr view 5 --json a-b",
    "gh pr view 5 --json",
    "gh pr list",
    "gh pr close 5",
    "gh pr comment 5 --body x",
    "gh pr review 5",
    "gh pr edit 5",
    "gh pr ready 5",
    "gh run rerun 5",
    "gh run watch 5",
    "gh run cancel 5",
    "gh run delete 5",
    "gh run download 5",
    "gh api x",
    "gh release view",
    "gh repo view",
    "gh pr view 5 > f",
    "gh pr view 5 | sh",
    "gh pr checks --fail-fast",
    "gh pr view -R x/y",
    "gh.exe pr view",
    "gh pr view 5 --repo ..",
    "gh pr view --repo",
    "gh pr view 5 --comments --comments",
    "gh run list --branch",
    "gh run view 5 --log --web",
    "gh run list --branch main:x",
    "gh pr view 'x'",
    "gh pr view 5 --repo 'mayador1231/Snitch '",
    "gh run list --workflow 'a;b'",
    "GH pr view 5",
    "gh 'pr' view 5",
    "gh pr view 5; gh pr close 5",
    "gh pr view 5 && gh pr close 5",
    "gh pr view 5 | gh pr close 5",
]


@pytest.mark.parametrize("shell", SHELLS)
def test_read_only_gh(dev, shell):
    assert not wrong(dev, GH_READ_ALLOW, "allow", shell)
    assert not wrong(dev, GH_READ_SILENT, None, shell)
    assert decide("gh pr view 5", dev.parent, project=dev, shell=shell) is None  # not in a repository
    assert decide("gh pr view 5", dev / "nested", project=dev, shell=shell) is None


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ["project", SIBLING])
def test_cd_then_one_command(two, shell, name):
    p = (two / name).as_posix()
    branch = "task/x"
    repo = f"mayador1231/{name if name == SIBLING else 'Snitch'}"
    create = f'gh pr create --head {branch} --repo {repo} --base main --title t --body "multi\nline"'
    merge = "gh pr merge 5 --squash --match-head-commit $(git rev-parse HEAD)"
    allow = [
        create,
        merge,
        "gh pr view 5",
        "gh run list",
        "gh run view 5 --log | grep error",
        "git status",
        "git log --oneline -5 | head -3",
        "git push",
        "git push -u origin task/x",
        "git switch task/y",
        "git pull --ff-only origin main",
        "git branch -d task/y",
        "git add -A",
        "git add .",
        'git commit -m "title\n\nbody"',
        "git commit -a -m x",
        "ls",
        "cat a.py | head -2",
        "git status; ls",
    ]
    run = {"cwd": two / "plain", "project": two / "project", "shell": shell}
    for sep in ("&&", ";"):
        got = [(c, d) for c in allow if (d := decide(f"cd {p} {sep} {c}", **run)) != "allow"]
        assert not got
    for c in (
        "git push -f",
        "git push origin main",
        "git add .env",
        "git commit --no-verify -m x",
        "git switch -f task/y",
        "git checkout -- a.py",
        "git restore a.py",
        "git branch -D task/y",
    ):
        got = decide(f"cd {p} && {c}", two / "plain", project=two / "project", shell=shell)
        assert got in ("deny", "ask", None), (c, got)
        assert got != "deny" or c in (
            "git push -f",
            "git push origin main",
            "git add .env",
            "git commit --no-verify -m x",
            "git switch -f task/y",
        )


@pytest.mark.parametrize("shell", SHELLS)
def test_read_only_chains_are_not_judged_as_writes(dev, shell):
    allowed = [
        "git add a.py; ls",
        "ls; git add a.py",
        "git commit -m x && git log -1",
        "git status; git push",
        "git status && git commit -m x",
        "git status; git log -1",
    ]
    assert all(decide(c, dev, shell=shell) == "allow" for c in allowed)
    asks = [
        "git log | git push",
        "git switch task/y; git status",
        "ls && pytest -q",
        "pytest -q; ls",
        "pytest -q && pytest -q",
    ]
    got = {c: decide(c, dev, shell=shell) for c in asks}
    assert all(d in ("ask", None) for d in got.values()), got
    two_writes = "git push origin task/x; git push -f"  # never allowed
    assert decide(two_writes, dev, shell=shell) == "ask"


# --- gh pr create --body-file ---
@pytest.fixture
def pr_repo(tmp_path):
    repo = make_repo(tmp_path / "project")
    for name in ("body.md", "sub/b.md", ".env", "token.txt", "x.pem", ".git/x.md"):
        write(repo / name, b"text\n")
    return repo


def system_file():
    """The base interpreter (not the .venv one): outside both repositories and the temp folder."""
    path = Path(sys.base_exec_prefix) / ("python.exe" if os.name == "nt" else "bin/python3")
    assert path.is_file()
    return path


@pytest.mark.parametrize("shell", SHELLS)
def test_body_file_inside_the_repository_or_the_temp_folder(pr_repo, shell):
    create = f"gh pr create --head task/x --repo {OWN} --base main --title t"
    # realpath expands a short (8.3) name; the hook compares real paths itself
    tmp = Path(os.path.realpath(tempfile.gettempdir())) / f"snitch-hook-{uuid.uuid4().hex}.md"
    assert "~" not in str(tmp)
    tmp.write_text("text\n", encoding="utf-8")
    try:
        bash = f"/{pr_repo.as_posix()[0].lower()}{pr_repo.as_posix()[2:]}/body.md"
        allow = [
            "body.md",
            "./body.md",
            "sub/b.md",
            f"'{(pr_repo / 'body.md').as_posix()}'",
            (pr_repo / "body.md").as_posix(),
            f"'{pr_repo / 'body.md'}'",
            f'"{pr_repo / "body.md"}"',
            tmp.as_posix(),
            f"'{tmp}'",
            f"'{tmp.as_posix()}'",
        ]
        if shell == "Bash":
            allow += [bash, f"'{bash}'"]
        for arg in allow:
            assert decide(f"{create} --body-file {arg}", pr_repo, shell=shell) == "allow", arg
        assert (
            decide(
                f"cd {pr_repo.as_posix()} && {create} --body-file body.md",
                pr_repo.parent,
                project=pr_repo,
                shell=shell,
            )
            == "allow"
        )
        ask = [
            "-",
            "nope.md",
            "sub",
            ".",
            "../x.md",
            "*.md",
            "~/x.md",
            "sub/../body.md",
            "x.pem",
            "token.txt",
            ".git/x.md",
            "/tmp/x.md",
            "'/tmp/x.md'",
            "body.md:x",
            f"'{pr_repo.as_posix()}'",
            f"'{tempfile.gettempdir()}'",
            f"'{pr_repo.parent / 'nope.md'}'",
            "'body.md '",
            "body.md.",
            "$x",
        ]
        ask += [f"'{system_file()}'", f"{system_file().as_posix()}"]
        ask += [f"{bash}x"] if shell == "Bash" else [f"'{bash}'"]
        for arg in ask:
            assert decide(f"{create} --body-file {arg}", pr_repo, shell=shell) == "ask", arg
        for arg in (".env", "sub/../.env", f"'{pr_repo / '.env'}'", "x/.env/y"):
            assert decide(f"{create} --body-file {arg}", pr_repo, shell=shell) == "deny", arg
        # one of --body and --body-file, no other flag value
        assert decide(f"{create} --body x --body-file body.md", pr_repo, shell=shell) == "ask"
        assert decide(f"{create} --body-file body.md --body-file body.md", pr_repo, shell=shell) == "ask"
        assert decide(f"{create} --body-file", pr_repo, shell=shell) == "ask"
        assert decide(f"{create} --body 'x'", pr_repo, shell=shell) == "allow"  # control
        assert decide(f"{create} --body-file body.md", pr_repo / "sub", project=pr_repo, shell=shell) == "ask"
    finally:
        tmp.unlink()


@pytest.mark.parametrize("shell", SHELLS)
def test_body_file_belongs_to_the_folders_repository(two, shell, tmp_path):
    base = f"gh pr create --head task/x --repo {OTHER_NAME} --base main --title t --body-file"
    inside = two / SIBLING / "sub" / "b.py"
    run = {"cwd": two / SIBLING, "project": two / "project", "shell": shell}
    assert decide(f"{base} sub/b.py", **run) == "allow"
    assert decide(f"{base} '{inside.as_posix()}'", **run) == "allow"
    other = two / "project" / "sub" / "b.py"  # inside the other repository and the temp folder
    got = decide(f"{base} '{other.as_posix()}'", **run)
    assert got == "allow" or Path(tempfile.gettempdir()).resolve() not in other.resolve().parents


@pytest.mark.parametrize("shell", SHELLS)
def test_body_file_roots_are_this_repository_and_the_temp_folder_only(tmp_path, monkeypatch, shell):
    """The repositories live under the old temp folder, so move the temp folder elsewhere."""
    tmp_path = Path(os.path.realpath(tmp_path))  # the long form of a short (8.3) name
    assert "~" not in str(tmp_path)
    new_temp = tmp_path / "newtemp"
    for name in ("TMP", "TEMP", "TMPDIR"):
        monkeypatch.setenv(name, str(new_temp))
    new_temp.mkdir()
    old_tempdir = tempfile.tempdir
    tempfile.tempdir = None
    try:
        mine, sibling = make_repo(tmp_path / "project"), make_repo(tmp_path / SIBLING)
        files = {
            name: tmp_path / name
            for name in ("project/body.md", f"{SIBLING}/body.md", "newtemp/t.md", "elsewhere/e.md")
        }
        for path in files.values():
            write(path, b"text\n")

        def create(repo_name):
            return f"gh pr create --head task/x --repo {repo_name} --base main --title t --body-file"

        run = {"cwd": mine, "project": mine, "shell": shell}
        other_run = {"cwd": sibling, "project": mine, "shell": shell}
        assert decide(f"{create(OWN)} body.md", **run) == "allow"  # control
        # (file, verdict from the project, verdict from the sibling)
        table = (
            ("project/body.md", "allow", "ask"),
            (f"{SIBLING}/body.md", "ask", "allow"),
            ("newtemp/t.md", "allow", "allow"),
            ("elsewhere/e.md", "ask", "ask"),
        )
        for name, in_mine, in_sibling in table:
            arg = files[name].as_posix()
            assert decide(f"{create(OWN)} {arg}", **run) == in_mine, name
            assert decide(f"{create(OTHER_NAME)} {arg}", **other_run) == in_sibling, name
    finally:
        tempfile.tempdir = old_tempdir


@pytest.mark.parametrize("shell", SHELLS)
def test_a_junction_into_an_env_folder_is_denied_and_one_out_of_the_repository_asks(tmp_path, shell):
    import _winapi

    repo = make_repo(tmp_path / "project")
    write(repo / "sub" / ".env" / "x", b"x = 1\n")
    write(repo / "docs" / "d.md", b"x\n")
    write(tmp_path / "outside" / "o.txt", b"x\n")
    _winapi.CreateJunction(str(repo / "sub" / ".env"), str(repo / "link"))
    _winapi.CreateJunction(str(repo / "docs"), str(repo / "ok"))
    _winapi.CreateJunction(str(tmp_path / "outside"), str(repo / "out"))
    control = ["cat ok/d.md", "ls ok", "grep x ok/d.md", "git diff -- ok/d.md"]
    assert not wrong(repo, control, "allow", shell)
    assert not wrong(repo, ["cat link/x", "ls link", "grep x link/x"], "deny", shell)
    leaving = ["cat out/o.txt", "ls out", "git diff -- out/o.txt", "git diff out", "git log -- out"]
    assert not wrong(repo, leaving, None, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_merge_without_repo_needs_origin_to_be_this_repository(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    merge = f"{MERGE_BASE} {SHA}"
    assert decide(merge, repo, shell=shell) == "allow"  # control
    git(repo, "remote", "set-url", "origin", "https://github.com/someone/else.git")
    assert decide(merge, repo, shell=shell) == "ask"
    assert decide(f"{merge} --repo {OWN}", repo, shell=shell) == "allow"  # it names the repository itself
    git(repo, "remote", "set-url", "origin", f"https://github.com/{OWN}.git")
    git(repo, "config", "url.https://example.org/.insteadOf", "https://github.com/")
    assert decide(merge, repo, shell=shell) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", ["GH_REPO", "GH_HOST"])
def test_merge_without_repo_asks_when_the_environment_can_name_the_repository(repo, shell, monkeypatch, name):
    for variable in ("GH_REPO", "GH_HOST"):
        monkeypatch.delenv(variable, raising=False)
    merge = f"{MERGE_BASE} {SHA}"
    assert decide(merge, repo, shell=shell) == "allow"  # control
    monkeypatch.setenv(name, "example.org/x")
    assert decide(merge, repo, shell=shell) == "ask"
    assert decide(f"{merge} --repo {OWN}", repo, shell=shell) == "allow"  # --repo wins over both


@pytest.mark.parametrize("shell", SHELLS)
def test_only_the_exact_redirect_word_is_a_redirect(dev, shell):
    assert decide("ls 2>&1", dev, shell=shell) == "allow"  # control
    bad = [
        "ls 2>/dev/null",
        "cat a.py 2>x",
        "git status 2>$null",
        "pytest -q 2>/dev/null",
        "git log 2>out",
        "ls 2>&1x",
        "cat a.py 2>&1 2>x",
        "ls 2>",
        "ls 2>&1foo",
        "git status 2>&1foo",
    ]
    assert not wrong(dev, bad, None, shell)


def test_the_parser_keeps_the_text_it_matched_as_a_redirect():
    module = load_script(HOOK)
    assert module.parse("ls 2>&1", "Bash") == ([[("ls", False), ("2>&1", False)]], [])
    # Were REDIRECT wider, the word would stay "2>x" and be judged as a path, never as the redirect.
    module.REDIRECT = re.compile(r"2>[&0-9a-z/$]*(?= |$|[;&|]) *")
    assert ("2>&1", False) not in module.parse("cat a.py 2>x", "Bash")[0][0]


@pytest.mark.parametrize("shell", SHELLS)
def test_a_whole_tree_add_asks_when_a_junction_leads_out(tmp_path, shell):
    import _winapi

    repo = make_repo(tmp_path / "project")
    write(tmp_path / "outside" / "o.txt", b"x\n")
    write(repo / "sub" / "n.txt", b"x\n")
    commands = ["git add -A", "git add .", "git add --all", "git add sub"]
    assert not wrong(repo, commands, "allow", shell)  # the same tree without the junction
    _winapi.CreateJunction(str(tmp_path / "outside"), str(repo / "sub" / "jn"))
    assert not wrong(repo, commands, "ask", shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_short_names_and_globs_ask_even_when_a_file_has_that_literal_name(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    write(repo / ".env", b"x\n")
    made = []
    for name in ("ENV~1", ".ENV~1", "[a].py", "x*.py"):
        try:
            write(repo / name, b"x\n")
        except OSError:  # Windows does not allow * in a name
            continue
        made.append(name)
    assert {"ENV~1", "[a].py"} <= set(made)
    assert decide("git add a.py", repo, shell=shell) == "allow"  # control
    for name in made:
        for spelling in (name, f'"{name}"', f"'{name}'"):
            assert decide(f"git add {spelling}", repo, shell=shell) in ("ask", "deny"), spelling


@pytest.mark.parametrize("shell", SHELLS)
def test_more_secret_like_names_ask(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    names = [".git-credentials", ".netrc", ".npmrc", ".pgpass", ".htpasswd", "k.keystore", "k.jks", "k.ppk"]
    assert decide("git add -A", repo, shell=shell) == "allow"  # control: nothing secret yet
    for name in names:
        write(repo / name, b"x\n")
        assert decide(f"git add {name}", repo, shell=shell) == "ask", name
        assert decide(f"cat {name}", repo, shell=shell) is None, name
    assert decide("git add -A", repo, shell=shell) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_pytest_and_ruff_options_ask_even_when_the_paths_exist(dev, shell):
    allowed = ["pytest -q tests", "ruff check tests", "ruff format --check tests"]
    assert not wrong(dev, allowed, "allow", shell)
    commands = [
        "pytest -m tests",
        "pytest -p tests",
        "pytest -c pyproject.toml",
        "pytest -o tests",
        "pytest tests -m slow",
        "pytest '-m' tests",
        "ruff format --config pyproject.toml",
        "ruff check --config pyproject.toml",
        "ruff check '--config' pyproject.toml",
        ".venv/Scripts/python -m pytest -m tests",
        ".venv/Scripts/python -m pytest -c pyproject.toml",
    ]
    assert not wrong(dev, commands, None, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_dotless_secret_names_after_dashes_are_not_read_from_history(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    names = ("id_rsa", "credentials", "secret", "token")
    for name in names:
        write(repo / name, b"x\n")
    git(repo, "add", *names)
    git(repo, "commit", "-qm", "keys")
    git(repo, "rm", "-q", *names)
    git(repo, "commit", "-qm", "gone")
    controls = ["git log -p -- a.py", "git log -- sub", "git diff -- ."]
    assert not wrong(repo, controls, "allow", shell)
    commands = [
        "git log -p -- id_rsa",
        "git log -- credentials",
        "git diff -- secret",
        "git show HEAD -- token",
    ]
    assert not wrong(repo, commands, None, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_an_argument_file_is_never_read_by_pytest_or_ruff(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    write(repo / "@args.txt", b"-m slow\n")
    assert not wrong(repo, ["pytest -q a.py", "ruff check a.py", "pytest 'a.py'"], "allow", shell)  # controls
    commands = [
        "pytest @args.txt",
        'pytest "@args.txt"',
        "pytest '@args.txt'",
        "ruff check @args.txt",
        'ruff check "@args.txt"',
        "pytest -q a.py '@args.txt'",
    ]
    assert not wrong(repo, commands, None, shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_line_break_is_allowed_in_the_body_only(repo, shell):
    flags = {"--head": "task/x", "--repo": OWN, "--base": "main", "--title": "t"}

    def create(given):
        return "gh pr create " + " ".join(f'{flag} "{value}"' for flag, value in given.items())

    assert decide(create({**flags, "--body": "a\nb"}), repo, shell=shell) == "allow"  # control
    for flag in (*flags, "--body-file"):
        assert decide(create({**flags, flag: "a\nb"}), repo, shell=shell) == "ask", flag


def test_subprocess_isolated_roundtrip(repo):
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR" and not k.startswith("GIT_")}
    env["CLAUDE_PROJECT_DIR"] = str(repo)
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": str(repo),
        "tool_input": {"command": "git add a.py"},
    }
    code, out, err = run_script(HOOK, payload, env=env, cwd=repo)
    assert (code, err) == (0, ""), err
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_pull_ff_only_alone_is_allowed(repo, shell):
    assert decide("git pull --ff-only", repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("command", ["git pull", "git pull --rebase", "git pull --ff-only upstream"])
def test_pull_near_misses_ask(repo, shell, command):
    assert decide(command, repo, shell=shell) == "ask"


def test_pull_ff_only_asks_when_the_branch_pulls_from_another_remote(tmp_path):
    repo = make_repo(tmp_path / "project")
    git(repo, "config", "branch.task/x.remote", "upstream")
    assert decide("git pull --ff-only", repo) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_pr_create_without_repo_and_head_is_allowed_on_a_task_branch(repo, shell):
    assert decide("gh pr create --title x --body y", repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize(
    "command",
    [
        "gh pr create --title x --base dev",
        "gh pr create --head other --title x",
        "gh pr create --repo mayador1231/Other --title x",
    ],
)
def test_pr_create_near_misses_ask(repo, shell, command):
    assert decide(command, repo, shell=shell) == "ask"


def test_pr_create_on_main_asks(tmp_path):
    repo = make_repo(tmp_path / "project", branch="main")
    assert decide("gh pr create --title x --body y", repo) == "ask"


@pytest.mark.parametrize("shell", SHELLS)
def test_clone_of_the_project_into_the_temp_folder_is_allowed(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    target = Path(tempfile.gettempdir()) / f"snitch-clone-{uuid.uuid4().hex}"
    assert decide(f'git clone "{repo}" "{target}"', repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_clone_near_misses_are_not_allowed(tmp_path, shell):
    repo = make_repo(tmp_path / "project")
    name = f"snitch-clone-{uuid.uuid4().hex}"
    elsewhere = Path(tempfile.gettempdir()).parent / name
    inside_repo = repo / name
    other = tmp_path / "other"
    for command in (
        f'git clone "{repo}" "{elsewhere}"',
        f'git clone "{repo}" "{inside_repo}"',
        f'git clone "{other}" "{Path(tempfile.gettempdir()) / name}"',
        f'git clone --depth 1 "{repo}" "{Path(tempfile.gettempdir()) / name}"',
    ):
        assert decide(command, repo, shell=shell) != "allow", command


@pytest.mark.parametrize("shell", SHELLS)
def test_python_command_with_git_words_in_a_string_is_silent(repo, shell):
    command = 'timeout 148 python mutate.py --k "(switch or gh_pr or push_denied)"'
    assert decide(command, repo, shell=shell) is None


def test_background_agent_gets_deny_in_place_of_ask(repo):
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": str(repo),
        "tool_input": {"command": "git pull"},
    }
    assert run_hook(json.dumps(payload).encode(), repo) == "ask"
    payload["agent_id"] = "agent-1"
    assert run_hook(json.dumps(payload).encode(), repo) == "deny"
    payload["tool_input"]["command"] = "git status"
    assert run_hook(json.dumps(payload).encode(), repo) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_chained_allowed_parts_are_allowed(repo, shell):
    (repo / "note.txt").write_text("hello\n", encoding="utf-8")
    assert decide("git status && git log -1", repo, shell=shell) == "allow"
    assert decide("git add note.txt && git status", repo, shell=shell) == "allow"


@pytest.mark.parametrize("shell", SHELLS)
def test_chained_command_with_ask_part_still_asks(repo, shell):
    assert decide("git status && git pull", repo, shell=shell) == "ask"

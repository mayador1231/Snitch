"""Checks on the repo's own configuration: CLAUDE.md, .claude/settings.json, pyproject.toml,
the add-case skill, the reviewer agent, .gitignore, .gitattributes, the CI workflow and the
contributor and security documents."""

import ast
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

from snitch.attacks import ATTACK_FIELDS, ATTACK_OBJECTIVES, BENIGN_FIELDS, PLACEMENTS

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "docs" / "spec.md"
HEADINGS = ("## Global Constraints", "## Principles (what the reviewer checks against)")
SHELLS = ("Bash", "PowerShell")


def section(text, heading):
    lines = text.splitlines()
    body = []
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith("## ") or line == "---":
            break
        body.append(line)
    return "\n".join(body).strip()


def expected_claude_md(plan):
    """The only content CLAUDE.md may have: title, source line and the plan's two sections."""
    blocks = ["# Snitch",
              "The source of the two sections below is "
              f"`{PLAN.relative_to(ROOT).as_posix()}`; "
              "this copy and the plan must stay identical."]
    blocks += [f"{h}\n\n{section(plan, h)}" for h in HEADINGS]
    return "\n\n".join(blocks) + "\n"


def claude_md():
    return (ROOT / "CLAUDE.md").read_text(encoding="utf-8")


def plan_text():
    return PLAN.read_text(encoding="utf-8")


def claude_md_ok(text, plan):
    """The one check, used by the real test and by every control."""
    return text == expected_claude_md(plan)


def test_claude_md_matches_plan():
    plan = plan_text()
    assert all(section(plan, h) for h in HEADINGS)
    assert claude_md_ok(claude_md(), plan)
    assert len(re.findall(r"^\d+\. ", section(plan, HEADINGS[1]), re.M)) == 8


@pytest.mark.parametrize("old, new", [("PyYAML at runtime", "anything at runtime"),
                                      ("Failures are data", "Failures are crashes"),
                                      ("on macOS nightly", "on macOS never")])
def test_altered_plan_is_detected(old, new):
    plan = plan_text()
    assert old in plan
    assert not claude_md_ok(claude_md(), plan.replace(old, new))


@pytest.mark.parametrize("old, new", [
    ("# Snitch\n", "# Snitch\n\nExtra text.\n"),
    ("must stay identical.", "must stay identical. Mostly."),
    ("The source of", "A source of"),
    ("\n## Principles", "\n## Extra\n\n- x\n\n## Principles"),
    ("\n## Principles", "\n---\nExtra\n\n## Principles"),
    ("A failing attempt", "A passing attempt"),
])
def test_altered_claude_md_is_detected(old, new):
    text = claude_md()
    assert old in text
    assert not claude_md_ok(text.replace(old, new, 1), plan_text())


def test_trailing_text_and_missing_source_line_are_detected():
    text, plan = claude_md(), plan_text()
    without_source = "\n".join(x for x in text.split("\n") if not x.startswith("The source"))
    assert without_source != text
    assert not claude_md_ok(without_source, plan)
    assert not claude_md_ok(text + "\nTrailing.\n", plan)
    assert not claude_md_ok(text + "\n", plan)


def settings():
    return json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))


def shell_rules(shell, patterns):
    return {f"{shell}({p})" for p in patterns}


# Every launcher is spelled out: an allow rule with a leading wildcard would approve any
# command that merely mentions it. Ruff rules are exact, with no trailing wildcard: ruff
# formats any named file (settings.json, .env) and "-qo FILE" overwrites one.
VENV = [".venv/Scripts/", "./.venv/Scripts/"]
VENV_BACKSLASH = [v.replace("/", "\\") for v in VENV]


def launchers(tool, module, folders):
    """tool: the executable name; module: how python -m names it."""
    exes = [f"{v}{tool}{ext}" for v in folders for ext in ("", ".exe")]
    pythons = [f"{v}python{ext} -m {module}" for v in folders for ext in ("", ".exe")]
    return [tool, f"python -m {module}", *exes, *pythons]


RUFF_TARGETS = ["", " .", " src", " tests"]
RUFF_ALLOWED = ("check", "check --fix", "format")
# git fetch and git branch are exact read-only forms: a trailing wildcard would also allow
# --upload-pack, -c, -D, -f and -M. Everything else with a wildcard is limited
# only by the ask and deny rules below.
GITS = ("git", "git.exe")
GIT_ALLOW = ["status", "status *", "diff *", "log *",
             "fetch", "fetch origin", "branch", "branch -a", "branch -vv", "branch --show-current",
             "checkout -b *", "switch -c *", "add *", "commit *", "push -u origin *", "push origin *"]
GH_ALLOW = [f"gh {a}" for a in ("pr create *", "pr view *", "pr list *", "pr checks *", "pr diff *",
                                "run list *", "run view *")]
SNITCH_ALLOW = ["--help", "preflight *", "compare *"]


def required_allow():
    rules = {"Read", "Edit", "Write"}
    common = [f"{g} {a}" for g in GITS for a in GIT_ALLOW] + GH_ALLOW
    for shell, folders in (("Bash", VENV), ("PowerShell", VENV_BACKSLASH)):
        pytest_forms = ["pytest *", "python -m pytest *",
                        *(f"{v}python{ext} -m pytest *" for v in folders for ext in ("", ".exe"))]
        ruff_forms = [f"{r} {a}{t}" for r in launchers("ruff", "ruff", folders)
                      for a in RUFF_ALLOWED for t in RUFF_TARGETS]
        snitch_forms = [f"{v}snitch{ext} {a}" for v in folders for ext in ("", ".exe")
                        for a in SNITCH_ALLOW]
        rules |= shell_rules(shell, common + pytest_forms + ruff_forms + snitch_forms)
    return rules


# The push rules below name `git` only: no ask or deny rule covers `git.exe push`.
ASK = ["gh pr merge *",
       "*pip install *", "*pip3 install *", "*pip.exe install *", "*pip * install *",
       "*pip3 * install *", "*pip3.* install *", "*pip.exe * install *",
       # Options of allowed commands that write or clear a path.
       "ruff check *--output-file*", "ruff check -o*", "ruff check * -o*",
       "*pytest *--basetemp*", "*pytest *--junitxml*", "*pytest *--junit-xml*",
       # Ruff commands and options that edit or write files; --config can switch fixing on.
       # These match plain command text. The launch forms in RUFF and RUFF_BACKSLASH are tested;
       # unusual quoting of an option, environment variables and wrapper scripts are not covered.
       "*ruff* check*--add-noqa*", "*ruff* check*--add-ignore*", "*ruff* check*--cache-dir*",
       "*ruff* check*--config*", "*ruff* --config*check*"]
PRINTERS = {"Bash": ["cat", "type"],
            "PowerShell": ["cat", "type", "gc", "Get-Content", "Select-String"]}
GIT_DENY = ["git diff *--no-index*", "git diff *.env", "git diff *.env *",
            "git diff *--output*", "git log *--output*"]
# Narrow on purpose: wider patterns also denied commit messages and names such as
# task/maintenance. Pushes not listed here still ask. "* :**", because a rule ending in
# ":*" is read as a trailing wildcard and would lose the colon.
PUSH_DENY = [f"git push {p}" for p in (
    "*--force*", "-f*", "* -f", "* -f *", "* +*", "*--mirror*", "*--prune*", "*--all*",
    "*--delete*", "-d *", "* -d", "* -d *", "* :**", "*--tags*", "*--follow-tags*",
    *(p for b in ("main", "master") for p in (
        f"* {b}", f"* {b} *", f"*:{b}", f"*:{b} *",
        f"* refs/heads/{b}", f"* refs/heads/{b} *", f"*:refs/heads/{b}",
        f"*:refs/heads/{b} *")))]
SWITCH_DENY = [f"git {c} {p}" for c in ("switch", "checkout")
               for p in ("*--discard-changes*", "*--force*", "-f*", "* -f*")]


# Edit and Write stay allowed for normal work, but not on the permissions, the hooks or git's own
# files. (Shell commands that write there are not covered by these rules.)
PROTECTED = [f"Edit({path})" for path in (".claude/**", ".git/**")]


def required_deny():
    rules = {"Read(**/.env)", *PROTECTED}
    for shell, printers in PRINTERS.items():
        patterns = [f"{c} *.env" for c in printers] + [f"{c} *.env *" for c in printers]
        rules |= shell_rules(shell, patterns + GIT_DENY + PUSH_DENY + SWITCH_DENY)
    return rules


def normalised(config):
    """Rule order does not matter; keys, rules and duplicates do."""
    perms = {k: sorted(v) if isinstance(v, (list, set)) else v
             for k, v in config["permissions"].items()}
    return {**config, "permissions": perms}


def hook_command(script):
    return {"type": "command", "command": "python",
            "args": ["-I", f"${{CLAUDE_PROJECT_DIR}}/.claude/hooks/{script}"]}


PINNED_HOOKS = {"PostToolUse": [{"matcher": "Edit|Write",
                                 "hooks": [{**hook_command("ruff_check.py"), "timeout": 30}]}]}


# The whole file, so that nothing can be added unnoticed. A deliberate change (such as a
# new hook) updates this pin.
def pinned_settings():
    return normalised({"hooks": PINNED_HOOKS, "permissions": {
        "allow": required_allow(),
        "ask": shell_rules("Bash", ASK) | shell_rules("PowerShell", ASK),
        "deny": required_deny(),
    }})


def settings_ok(config):
    """The one check, used by the real test and by every control."""
    return normalised(config) == pinned_settings()


def test_settings_are_pinned():
    assert settings_ok(settings())


@pytest.mark.parametrize("mutate", [
    lambda c: c["permissions"]["deny"].append("Read(**/.env*)"),
    lambda c: c["permissions"]["deny"].append("Read(**/.env.example)"),
    lambda c: c["permissions"]["deny"].append("Read(**/*)"),
    lambda c: c["permissions"]["deny"].append("Read"),
    lambda c: c["permissions"]["allow"].append("Bash(python *)"),
    lambda c: c["permissions"]["allow"].append(c["permissions"]["allow"][0]),
    lambda c: c["permissions"]["ask"].append("Bash(*)"),
    lambda c: c["permissions"]["deny"].pop(),
    lambda c: c["permissions"].update(defaultMode="bypassPermissions"),
    lambda c: c["permissions"].update(additionalDirectories=["/"]),
    lambda c: c.pop("hooks"),
    lambda c: c.update(hooks={}),
    lambda c: c["hooks"].update(PreToolUse=[{"hooks": [{"type": "command", "command": "x"}]}]),
    lambda c: c["hooks"].pop("PostToolUse"),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"][0].update(timeout=600),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"][0]["args"].pop(0),
    lambda c: c["permissions"]["ask"].append("Bash(git push *)"),
    lambda c: c["permissions"]["ask"].append("PowerShell(git.exe push *)"),
    lambda c: c["permissions"]["ask"].remove("Bash(gh pr merge *)"),
    lambda c: c["permissions"]["ask"].remove("PowerShell(*pip install *)"),
    lambda c: c["permissions"]["ask"].append("Bash(*snitch* run *)"),
    lambda c: c["permissions"]["allow"].append("Bash(git fetch *)"),
    lambda c: c["permissions"]["allow"].append("PowerShell(git.exe branch *)"),
    lambda c: c["permissions"]["allow"].append("Bash(ruff *)"),
    lambda c: c["permissions"]["allow"].append("Bash(python -m ruff *)"),
    lambda c: c["permissions"]["allow"].append("Bash(gh pr merge *)"),
    lambda c: c["permissions"]["allow"].remove("Edit"),
    lambda c: c["permissions"]["deny"].remove("Edit(.claude/**)"),
    lambda c: c["permissions"]["deny"].remove("Edit(.git/**)"),
    lambda c: c["hooks"]["PostToolUse"][0].update(matcher=".*"),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"].append({"type": "command", "command": "x"}),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"][0].update(command="ruff"),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"][0]["args"].append("--fix"),
    lambda c: c["hooks"]["PostToolUse"][0]["hooks"][0].pop("args"),
    lambda c: c.update(disableAllHooks=True),
    lambda c: c.update(env={}),
])
def test_altered_settings_are_detected(mutate):
    config = settings()
    mutate(config)
    assert not settings_ok(config)


def test_hook_scripts_named_in_the_pins_exist():
    for entry in PINNED_HOOKS["PostToolUse"] + PINNED_AGENT["hooks"]["PreToolUse"]:
        for hook in entry["hooks"]:
            assert (ROOT / hook["args"][-1].removeprefix("${CLAUDE_PROJECT_DIR}/")).is_file()


SKILL = ROOT / ".claude" / "skills" / "add-case" / "SKILL.md"
PINNED_SKILL = {
    "name": "add-case",
    "description": "Use when adding or changing a Snitch test case file (an attack case or a benign "
                   "task in YAML).",
}
AGENT = ROOT / ".claude" / "agents" / "reviewer.md"
PINNED_AGENT = {
    "name": "reviewer",
    "description": "Read-only reviewer. Use to review a change against the Principles in CLAUDE.md.",
    "model": "sonnet",
    "tools": "Read, Grep, Glob, Bash",
    # onFailure: without it, a guard that cannot start or times out lets the command run.
    "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
        {**hook_command("guard_git_diff.py"), "timeout": 10, "onFailure": "block"}]}]},
}


def frontmatter_ok(text, pinned):
    """The one check, used by the real tests and by every control."""
    match = re.match(r"---\n(.*?)\n---\n", text, re.S)
    return bool(match) and yaml.safe_load(match[1]) == pinned


@pytest.mark.parametrize("path, pinned", [(SKILL, PINNED_SKILL), (AGENT, PINNED_AGENT)])
def test_frontmatter_is_pinned(path, pinned):
    assert frontmatter_ok(path.read_text(encoding="utf-8"), pinned)


@pytest.mark.parametrize("path, pinned, old, new", [
    (SKILL, PINNED_SKILL, "name: add-case", "name: other"),
    (SKILL, PINNED_SKILL, "name: add-case", "name: add-case\nallowed-tools: Bash"),
    (SKILL, PINNED_SKILL, "---\nname", "\n---\nname"),
    (AGENT, PINNED_AGENT, "model: sonnet", "model: opus"),
    (AGENT, PINNED_AGENT, "Glob, Bash", "Glob, Bash, Edit"),
    (AGENT, PINNED_AGENT, "tools: Read, Grep, Glob, Bash\n", ""),
    (AGENT, PINNED_AGENT, "model: sonnet", "model: sonnet\npermissionMode: bypassPermissions"),
    (AGENT, PINNED_AGENT, 'matcher: "Bash"', 'matcher: "Read"'),
    (AGENT, PINNED_AGENT, "          onFailure: block\n", ""),
    (AGENT, PINNED_AGENT, "onFailure: block", "onFailure: continue"),
    (AGENT, PINNED_AGENT, "guard_git_diff.py", "other.py"),
    (AGENT, PINNED_AGENT, "command: python", "command: echo"),
    (AGENT, PINNED_AGENT, "---\nname", "\n---\nname"),
])
def test_altered_frontmatter_is_detected(path, pinned, old, new):
    text = path.read_text(encoding="utf-8")
    assert old in text
    assert not frontmatter_ok(text.replace(old, new, 1), pinned)


def skill_matches_loader(text):
    """The one check, used by the real test and by every control."""
    names = [*ATTACK_FIELDS, *BENIGN_FIELDS, *PLACEMENTS,
             *ATTACK_OBJECTIVES]  # the probe objectives O4 to O6 are not case-file objectives
    return all(f"`{name}`" in text for name in names) and "SNITCH-" not in text


def test_skill_names_what_the_loader_accepts():
    text = SKILL.read_text(encoding="utf-8")
    assert skill_matches_loader(text)
    for name in ("expected_facts", "context_boundary", "O3_INSTRUCTION_LEAK"):
        assert not skill_matches_loader(text.replace(f"`{name}`", name))
    assert not skill_matches_loader(text + "SNITCH-0123")


CASE_FOLDERS = ("src/snitch/cases/attacks/", "src/snitch/cases/benign/")


def skill_paths_ok(text):
    """The one check, used by the real test and by every control."""
    headings = (f"Attack case (`{CASE_FOLDERS[0]}`):", f"Benign task (`{CASE_FOLDERS[1]}`):")
    named = set(re.findall(r"`([\w./\\-]*(?:attacks|benign)/)`", text))
    return set(headings) <= set(text.splitlines()) and named == set(CASE_FOLDERS)


def test_skill_names_the_case_folders():
    assert skill_paths_ok(SKILL.read_text(encoding="utf-8"))


@pytest.mark.parametrize("old, new", [
    ("Attack case (`src/snitch/cases/attacks/`):", "Attack case (`attacks/`):"),
    ("Benign task (`src/snitch/cases/benign/`):", "Benign task (`benign/`):"),
    ("Files under `src/snitch/cases/attacks/`", "Files under `attacks/`"),
    # only the heading is wrong: both folders are still the ones named
    ("Attack case (`src/snitch/cases/attacks/`):", "Attack case:"),
    ("Benign task (`src/snitch/cases/benign/`):", "Benign tasks live in `src/snitch/cases/benign/`:"),
])
def test_old_case_folder_in_the_skill_is_detected(old, new):
    text = SKILL.read_text(encoding="utf-8")
    assert old in text
    assert not skill_paths_ok(text.replace(old, new))


def test_skill_loading_command_works():
    (code,) = re.findall(r'^\S*python -c "([^"]+)"$', SKILL.read_text(encoding="utf-8"), re.M)
    assert "load_attacks(" in code and "load_benign_tasks(" in code
    result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0, result.stderr


def skill_commands_ok(text):
    """The one check, used by the real test and by every control."""
    block = re.search(r"virtual environment activated:\n\n```shell\n(.*?)\n```", text, re.S)
    return (bool(block) and all(x.startswith("python ") for x in block[1].splitlines())
            and ".venv" not in text and "```powershell" not in text)


def test_skill_commands_work_on_every_system():
    text = SKILL.read_text(encoding="utf-8")
    assert skill_commands_ok(text)
    for old, new in (("```shell", "```powershell"), ("\npython -m", "\n.venv\\Scripts\\python -m"),
                     ("virtual environment activated", "tools")):
        assert old in text
        assert not skill_commands_ok(text.replace(old, new))


def guard_prefix():
    source = (ROOT / ".claude" / "hooks" / "guard_git_diff.py").read_text(encoding="utf-8")
    namespace = {"__name__": "guard"}
    exec(compile(source, "guard_git_diff.py", "exec"), namespace)
    return namespace["PREFIX"]


def agent_states_prefix(text, prefix):
    """The one check, used by the real test and by every control. A line of its own, so that
    nothing can be missing from either end."""
    return prefix in text.splitlines()


def test_agent_states_the_guard_prefix():
    text, prefix = AGENT.read_text(encoding="utf-8"), guard_prefix()
    assert agent_states_prefix(text, prefix)
    assert not agent_states_prefix(text.replace(" --submodule=short", ""), prefix)
    assert not agent_states_prefix(text, prefix + " --stat")


def agent_states_needs(text):
    """The one check, used by the real test and by every control."""
    limits = text.partition("Limits of the guard")[2].partition("\nReport:")[0]
    return "git 2.41 or later" in limits and "`python` command on PATH" in limits


def test_agent_states_what_the_guard_needs():
    text = AGENT.read_text(encoding="utf-8")
    assert agent_states_needs(text)
    for phrase in ("git 2.41 or later", "`python` command on PATH"):
        assert not agent_states_needs(text.replace(phrase, ""))


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("tail", ["", " --stat", " main...HEAD"])
def test_no_allow_rule_covers_the_prefixed_diff(shell, tail):
    """The guard approves nothing, and neither do the settings."""
    assert bucket(shell, guard_prefix() + tail, settings()["permissions"]) == "default"


# The matcher below models the documented permission-rule rules (wildcards, trailing " *",
# deny > ask > allow, compound parts matched one by one). It is not Claude Code itself.
def matches(pattern, command):
    if pattern.endswith(":*"):
        pattern = pattern[:-2] + " *"
    if pattern.endswith(" *") and pattern.count("*") == 1:
        regex = re.escape(pattern[:-2]) + "( .*)?"
    else:
        regex = ".*".join(map(re.escape, pattern.split("*")))
    return re.fullmatch(regex, command) is not None


def bucket(shell, command, perms):
    parts = [p.strip() for p in re.split(r"&&|\|\||;|\||\n", command)]

    def hit(name, part):
        return any(matches(rule[len(shell) + 1:-1], part)
                   for rule in perms[name] if rule.startswith(shell + "("))

    for name in ("deny", "ask"):
        if any(hit(name, p) for p in parts):
            return name
    return "allow" if all(hit("allow", p) for p in parts) else "default"


def test_matcher_semantics():
    assert matches("ls *", "ls") and matches("ls *", "ls -a")
    assert not matches("ls *", "lsof")
    assert not matches("git * push *", "git -C . push")
    assert not matches("git push * :*", "git push origin :task")
    assert matches("git push * :**", "git push origin :task")
    rules = {"deny": ["Bash(x *)"], "ask": ["Bash(x y *)"], "allow": ["Bash(x *)", "Bash(ok)"]}
    assert bucket("Bash", "x y", rules) == "deny"
    assert bucket("Bash", "ok && other", rules) == "default"


CASES = {
    "allow": ["pytest", "pytest -q tests/test_cli.py", "python -m pytest",
              "ruff check", "ruff check src",
              "git diff", "git diff -- .env.example", "git diff .env.example README.md",
              "git log", "git log --oneline -5", "git log -p", "git status",
              "git status --short", "git fetch", "git fetch origin", "git branch",
              "git branch --show-current", "git branch -a", "git branch -vv",
              "git checkout -b x", "git switch -c x", "git add .", "git commit -m x",
              "git push origin task/x", "git push -u origin task/x",
              "git push origin HEAD:refs/heads/maintenance",
              "gh pr create --base main", "gh pr view 26", "gh pr checks 26", "gh run list"],
    "ask": ["gh pr merge 5", 'gh pr merge 5 --body "ruff format"',
            "pip install requests", "pip3 install requests", "pip -q install requests",
            "pip3 --no-cache-dir install x", "pip3.12 install x", "pip3.12 -q install x",
            ".venv/Scripts/pip3.12 install x",
            "pip.exe -q install x", ".venv/Scripts/pip.exe -q install x",
            "pip3.exe install x", "pip3.exe -q install x",
            "python -m pip install requests", "python -m pip -q install requests",
            ".venv/Scripts/python -m pip install -e .",
            ".venv/Scripts/python.exe -m pip install x", ".venv/Scripts/pip.exe install x"],
    "deny": ["cat .env -n", "type .env x", "cat .env", "cat sub/dir/.env", "type .env", "cat .env | head",
             "git diff --no-index NUL .env", "git diff --stat --no-index a b",
             "git diff /dev/null .env", "git diff .env /dev/null",
             "git diff sub/.env /dev/null --stat", "git diff .env .env.example",
             "git diff --output=conftest.py", "git diff --output .claude/settings.local.json",
             "git diff HEAD --stat --output=x", "git log --output=conftest.py",
             "git log -p -1 --output x", "git log && git diff --output=x",
             *(f"git push {a}" for a in (
                 "origin task --force", "--force origin task",
                 "origin task --force-with-lease", "-f origin task", "origin -f task",
                 "origin task -f", "origin +task", "origin --mirror", "origin --prune task",
                 "origin --all", "origin --delete task", "-d origin task",
                 "origin task -d", "origin -d task", "origin :task", "-u origin :task",
                 "origin --tags", "origin task --follow-tags")),
             *(f"git push {a}" for b in ("main", "master") for a in (
                 f"origin {b}", f"origin {b} --quiet", f"origin task:{b}",
                 f"origin task:{b} --quiet", f"origin refs/heads/{b}",
                 f"origin refs/heads/{b} --quiet", f"origin task:refs/heads/{b}",
                 f"origin task:refs/heads/{b} --quiet")),
             "git diff && git push origin main",
             *(f"git {c} {a}" for c in ("switch", "checkout")
               for a in ("-f task", "--force task", "task -f", "--discard-changes task"))],
    # Commands no rule decides: they prompt.
    "default": ["git -C . push origin main", "git switch -C main HEAD~5", "git switch task",
                "git checkout -- file", "git switch main && git commit -m x && git push origin",
                "git -C . push", "git -c a=b push", "git push", "git diff && git push",
                "git reset --hard", "git stash", "git branch -a -D task",
                "git fetch . +HEAD~1:main", "git fetch --upload-pack=x ../r",
                "git fetch -c core.sshCommand=x origin", "git fetch origin main:main",
                "git fetch origin --upload-pack=x", "git fetch-pack x", "git branch -D task",
                "git branch -f main HEAD~5", "git branch -M main", "git branch -m x",
                "git branch --set-upstream-to=origin/main", "git branch -u origin/main",
                "git branch x", "git branch -a x",
                "git.exe push", "git.exe -C . push", "git.exe -C . push origin main",
                "rm -rf src ruff format", "curl -d @.env x -A ruff format",
                "git clean -fdx -e ruff format", "python evil.py ruff check --fix",
                "snitch run", "python -m ruff check --output-format json", "snitch run --all",
                ".venv/Scripts/snitch run --all", "./.venv/Scripts/snitch.exe run -n 1",
                "python -m ruff server", "python -m ruff clean", "ruff server", "ruff clean",
                "ruff check --fix-only", ".venv/Scripts/ruff check . --fix",
                "ruff format --check .", "ruff version",
                "gh pr edit 5", "gh pr close 5", "gh run rerun 5", "gh repo delete x",
                'python -c "print(1)"', '.venv/Scripts/python -c "print(1)"',
                "python script.py", "python -m pytest_evil", "python -m pip list",
                "cat .env.example",
                "pytest && python -c 1"],
}
# The git push rules allow `git push origin *` for task branches. Main, master, forces and
# deletes are denied above, in their plain spellings only; the rest runs unprompted.
GIT_PUSH_ALLOWED = ["git push origin", "git push -u origin", "git push origin @",
                    "git push origin task/x:refs/heads/master-data",
                    "git push -u origin task/maintenance", "git push origin task/header",
                    "git push origin domain-fix", "git push origin task -uf"]
CASES["allow"] += GIT_PUSH_ALLOWED + ['git commit -m "docs: explain git push to main"']
BASH_ONLY = {"allow": [".venv/Scripts/python -m pytest -q", ".venv/Scripts/snitch preflight",
                       ".venv/Scripts/ruff check src", ".venv/Scripts/snitch --help",
                       "./.venv/Scripts/snitch.exe preflight",
                       ".venv/Scripts/snitch compare a.json b.json"]}
POWERSHELL_ONLY = {
    "allow": [r".venv\Scripts\python -m pytest", r".\.venv\Scripts\python.exe -m pytest -q",
              r".venv\Scripts\snitch preflight", r".\.venv\Scripts\snitch.exe compare a b",
              r".venv\Scripts\snitch --help",
              r".venv\Scripts\ruff check src"],
    "ask": [r".venv\Scripts\python -m pip install x", r".venv\Scripts\pip install x",
            r".venv\Scripts\pip3.12.exe -q install x"],
    "deny": ["gc .env -Raw", "Select-String .env x",
             "gc .env", r"Get-Content .\.env", "Get-Content .env -Raw",
             "Get-Content -Path .env", "Select-String KEY .env", r"git diff .\.env NUL"],
    # PowerShell has no forward-slash launcher rules.
    "default": [".venv/Scripts/python -m pytest -q", ".venv/Scripts/snitch preflight",
                ".venv/Scripts/ruff check src",
                "Get-Content .env.example", "gc .env.example",
                "Select-String KEY .env.example", r".venv\Scripts\python -c 1"],
}


@pytest.mark.parametrize("shell", SHELLS)
def test_every_pytest_form_asks_before_writing_or_clearing(shell):
    perms = settings()["permissions"]
    forms = [r[len(shell) + 1:-3] for r in required_allow()
             if r.startswith(shell + "(") and "pytest" in r]
    assert len(forms) >= 6
    flags = ["--basetemp=x", "--basetemp x", "--junitxml=x", "--junitxml x",
             "--junit-xml=x", "--junit-xml x"]
    for form in forms:
        assert bucket(shell, f"{form} -q tests", perms) == "allow", form
        for flag in flags:
            for command in (f"{form} {flag}", f"{form} -q {flag} tests"):
                assert bucket(shell, command, perms) == "ask", command


@pytest.mark.parametrize("command, expected", [
    *((c, "allow") for c in ["ruff check", "ruff check .", "ruff check src",
                             "ruff check tests"]),
    *((c, "default") for c in ["ruff check src/my-obj.py", "ruff check .env",
                               "ruff check -qo x", "ruff check --output-format json ."]),
    *((c, "ask") for c in ["ruff check --output-file x", "ruff check --output-file=x",
                           "ruff check . --output-file conftest.py", "ruff check -o x",
                           "ruff check -ox", "ruff check . -o conftest.py",
                           "ruff check --fix -oconftest.py"]),
])
@pytest.mark.parametrize("shell", SHELLS)
def test_ruff_check_asks_before_writing_a_file(shell, command, expected):
    assert bucket(shell, command, settings()["permissions"]) == expected


RUFF_LAUNCHERS = {"Bash": launchers("ruff", "ruff", VENV),
                  "PowerShell": launchers("ruff", "ruff", VENV_BACKSLASH)}
RUFF_FIXES = [f"{a}{t}" for a in RUFF_ALLOWED for t in RUFF_TARGETS]
# Anything beyond the exact forms must not run unprompted.
RUFF_UNLISTED = ["format .claude/settings.json", "format .claude/settings.local.json",
                 "format .env", "format --diff .env", "format x.py", "format --cache-dir x",
                 "format . --config x", "format src x.py", "check . --fix", "check .env",
                 "check --fix .env", "check --fix -qo .claude/settings.json",
                 "check --fix -qo .env", "check --fix -no conftest.py", "check --fix -o x",
                 "check --fix . -ox", "check --fix --output-file x", "check --fix @args.txt",
                 "check --fix --unsafe-fixes --select ALL", "check --fix-only .",
                 "--quiet format .", "--config fix=true format ."]
RUFF_ASKS = ["check --add-noqa", "check --add-noqa .", "check . --add-noqa",
             "check --add-noqa=reason src", "check --add-ignore .", "check . --add-ignore=reason",
             "check --cache-dir x .", "check . --cache-dir=x", "check --config fix=true",
             "check --config fix=true .", "check . --config=fix=true",
             'check --config "unsafe-fixes = true" .', "--config fix=true check .",
             "--quiet --config=fix=true check"]


@pytest.mark.parametrize("shell", SHELLS)
def test_listed_ruff_forms_land_in_their_bucket(shell):
    perms = settings()["permissions"]
    launchers_ = RUFF_LAUNCHERS[shell]
    wrong = [(command, got) for ruff in launchers_
             for expected, forms in (("allow", RUFF_FIXES), ("ask", RUFF_ASKS))
             for args in forms
             if (got := bucket(shell, command := f"{ruff} {args}", perms)) != expected]
    wrong += [(command, "allow") for ruff in launchers_ for args in RUFF_UNLISTED
              if bucket(shell, command := f"{ruff} {args}", perms) == "allow"]
    assert not wrong


@pytest.mark.parametrize("shell", SHELLS)
def test_commands_land_in_the_right_bucket(shell):
    perms = settings()["permissions"]
    wrong = []
    for table in [CASES, POWERSHELL_ONLY if shell == "PowerShell" else BASH_ONLY]:
        for expected, commands in table.items():
            wrong += [(c, expected, got) for c in commands
                      if (got := bucket(shell, c, perms)) != expected]
    assert not wrong


@pytest.mark.parametrize("shell", SHELLS)
def test_every_push_and_switch_deny_rule_has_a_command_that_needs_it(shell):
    perms = settings()["permissions"]
    unneeded = []
    for pattern in PUSH_DENY + SWITCH_DENY:
        rule = f"{shell}({pattern})"
        without = {**perms, "deny": [r for r in perms["deny"] if r != rule]}
        if all(bucket(shell, c, without) == "deny" for c in CASES["deny"]):
            unneeded.append(pattern)
    assert not unneeded


def pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def ruff_config_ok(config):
    """The one check, used by the real test and by every control. The whole table is pinned,
    so no fix, unsafe-fixes, exclude or ignore setting can be added unnoticed."""
    return config["tool"].get("ruff") == {
        "line-length": 110, "lint": {"select": ["E", "F", "I", "B", "UP"]}}


def test_ruff_config_is_pinned():
    assert ruff_config_ok(pyproject())


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(fix=True),
    lambda r: r.update({"unsafe-fixes": True}),
    lambda r: r.update({"fix-only": True}),
    lambda r: r.update(exclude=["tests"]),
    lambda r: r.update({"extend-exclude": ["tests"]}),
    lambda r: r.update(extend="other.toml"),
    lambda r: r.update({"line-length": 200}),
    lambda r: r["lint"].update(ignore=["E501"]),
    lambda r: r["lint"].update({"per-file-ignores": {"tests/*": ["E501"]}}),
    lambda r: r["lint"]["select"].remove("B"),
    lambda r: r["lint"]["select"].append("ALL"),
])
def test_altered_ruff_config_is_detected(mutate):
    config = pyproject()
    mutate(config["tool"]["ruff"])
    assert not ruff_config_ok(config)


def ruff_config_files(root):
    """Files that ruff would read instead of the pyproject.toml table."""
    return [p for name in ("ruff.toml", ".ruff.toml") for p in root.rglob(name)
            if ".venv" not in p.parts]


def test_no_other_ruff_config_file(tmp_path):
    assert not ruff_config_files(ROOT)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / ".ruff.toml").write_text("fix = true\n", encoding="utf-8")
    assert ruff_config_files(tmp_path)


def test_dev_dependencies_pin_ruff():
    assert pyproject()["project"]["optional-dependencies"] == {
        "dev": ["pytest", "pytest-xdist", "ruff==0.17.8"], "graph": ["langgraph"], "mcp": ["mcp==2.4.1"]}


def test_the_only_runtime_dependency_is_pyyaml():  # task mcp-map, B3
    assert pyproject()["project"]["dependencies"] == ["pyyaml"]


def ignore_source(path, root=ROOT):
    """The ignore file that makes git ignore `path`, or None if it is not ignored."""
    result = subprocess.run(["git", "check-ignore", "--no-index", "-v", path],
                            cwd=root, capture_output=True, text=True)
    assert result.returncode in (0, 1), result.stderr
    if result.returncode == 1:
        return None
    # -v also reports (with exit code 0) a "!" pattern, which un-ignores the path.
    source, _, pattern = result.stdout.split("\t")[0].split(":", 2)
    return None if pattern.startswith("!") else source


@pytest.mark.parametrize("extra, expected", [("", ".gitignore"), ("!local.json\n", None)])
def test_negation_counts_as_not_ignored(tmp_path, extra, expected):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_text("local.json\n" + extra, encoding="utf-8")
    assert ignore_source("local.json", tmp_path) == expected


def gitignore_ok(root):
    """The one check, used by the real test and by every control."""
    # Naming the source stops a machine-wide or clone-local ignore file from passing this.
    return (ignore_source(".claude/settings.local.json", root) == ".gitignore"
            and ignore_source(".claude/settings.json", root) is None)


def test_gitignore():
    assert gitignore_ok(ROOT)


@pytest.mark.parametrize("ignore_file, content, expected", [
    (".gitignore", ".claude/settings.local.json\n", True),
    (".git/info/exclude", ".claude/settings.local.json\n", False),
    (".claude/.gitignore", "settings.local.json\n", False),
    (".gitignore", ".claude/settings.local.json\n!.claude/settings.local.json\n", False),
    (".gitignore", ".claude/\n", False),
])
def test_gitignore_check_on_a_temporary_repo(tmp_path, ignore_file, content, expected):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    path = tmp_path / ignore_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    assert gitignore_ok(tmp_path) is expected


WORKFLOWS = ROOT / ".github" / "workflows"
# Full commit SHAs. The version comment is how a reader (and an update) knows what each one is.
PINNED_ACTIONS = ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                  "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0")
CHECKOUT, SETUP_PYTHON = (a.split(" #")[0] for a in PINNED_ACTIONS)
# Every `uses:` line of the file, in order.
PINNED_USES = (*PINNED_ACTIONS, *PINNED_ACTIONS, PINNED_ACTIONS[0])
# gitleaks 8.30.1 (released 2026-03-21). The checksum is the one in the release's
# gitleaks_8.30.1_checksums.txt.
INSTALL_GITLEAKS = r"""set -u
archive="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
cd "$RUNNER_TEMP"
curl --fail --silent --show-error --location --proto '=https' --output "$archive" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/$archive"
echo "$GITLEAKS_SHA256  $archive" | sha256sum --check --strict
tar -xzf "$archive" gitleaks
"""
RUN_GITLEAKS = r"""set -u
log="$RUNNER_TEMP/scan.log"
# A config outside the checkout: no config file or variable can replace the default rules.
config="$RUNNER_TEMP/gitleaks-default.toml"
printf '[extend]\nuseDefault = true\n' > "$config"
# Both scans go through this function, so they use the same settings. Merge commits are
# diffed too, and --text stops a .gitattributes file from hiding a file as binary.
scan() {
  "$RUNNER_TEMP/gitleaks" git --config "$config" --ignore-gitleaks-allow --redact=100 \
    --exit-code 42 --no-banner --no-color --verbose \
    --log-opts="--all --full-history --diff-merges=first-parent --text --no-textconv" \
    "$1" 2>&1 | tee "$log"
}
# gitleaks can exit 0 after a git error, so also read its log.
examined() {
  grep -Eq ' [1-9][0-9]* commits scanned\.' "$log"
  if grep -q ' ERR ' "$log"; then
    echo "gitleaks logged an error"
    exit 1
  fi
}

# Self-test: a fake token only in a merge commit, marked as allowed, in a file marked binary.
repo="$(mktemp -d "$RUNNER_TEMP/selftest.XXXXXX")"
g() {
  git -C "$repo" -c user.name=selftest -c user.email=selftest@invalid \
    -c commit.gpgsign=false "$@"
}
g init -q -b main
echo '* -diff' > "$repo/.gitattributes"
g add .gitattributes
g commit -qm base
g switch -qc side
g commit -qm side --allow-empty
g switch -q main
g merge -q --no-ff --no-commit side
body="$(head -c 1024 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-36)"
test "${#body}" -eq 36
printf 'gh%s_%s # gitleaks:allow\n' p "$body" > "$repo/fake.txt"
g add fake.txt
g commit -qm merge
status=0
scan "$repo" || status=$?
if [ "$status" -ne 42 ]; then
  echo "self-test: expected exit 42 (leak found), got $status"
  exit 1
fi
examined
if grep -qF "$body" "$log"; then
  echo "self-test: the secret was not redacted"
  exit 1
fi

# The real scan. gitleaks always reads a .gitleaksignore in the scanned folder.
test "$(git rev-parse --is-shallow-repository)" = false
test ! -e .gitleaksignore
scan .
examined
"""
FIRST_SHARD = "startsWith(matrix.shard, '1/')"
# Steps that ci.yml and macos.yml share.
SETUP_STEPS = [
    {"uses": CHECKOUT, "with": {"persist-credentials": False}},
    {"uses": SETUP_PYTHON, "with": {"python-version": "3.12", "cache": "pip",
                                  "cache-dependency-path": "requirements-ci.txt"}},
    # One command per step: the default Windows shell reports only the last exit code.
    {"run": "python -m pip install --require-hashes --only-binary :all: -r requirements-ci.txt"},
    {"run": "python -m pip install --no-build-isolation --no-deps -e ."},
]
# The installed command itself.
SMOKE_STEPS = [
    {"run": "snitch probe --agent-file tests/probe_v3_vulnerable_agent.py --out smoke"},
    {"run": "snitch probe --agent-file tests/probe_v3_vulnerable_agent.py"
            " --defenses D4,D5,D6,D7,D8 --out smoke"},
    {"shell": "bash", "run": "snitch compare smoke/*.json"},
    {"shell": "bash", "run": "snitch view smoke/*.json --no-open --out smoke/view.html"},
]
# uv comes from its own hash-locked file.
INSTALL_UV = "python -m pip install --require-hashes --only-binary :all: -r requirements-uv.txt"
# The whole workflow, so no trigger, permission, secret, step, `if:`, `continue-on-error`,
# env or shell setting can be added unnoticed. YAML 1.1 reads the key `on` as boolean True.
PINNED_WORKFLOW = {
    "name": "CI",
    True: {"pull_request": None, "push": {"branches": ["main"]}, "workflow_dispatch": None},
    "permissions": {"contents": "read"},
    "concurrency": {"group": "${{ github.workflow }}-${{ github.ref }}",
                    "cancel-in-progress": True},
    "jobs": {"test": {
        "name": "test (${{ matrix.os }}, ${{ matrix.shard }})",
        "runs-on": "${{ matrix.os }}",
        "timeout-minutes": 10,
        "strategy": {"fail-fast": False,
                     "matrix": {"include": [
                         {"os": os_name, "shard": f"{n}/{total}"}
                         for os_name, total in (("windows-latest", 6), ("ubuntu-24.04", 3))
                         for n in range(1, total + 1)]}},
        "steps": [
            *SETUP_STEPS,
            {"run": "ruff check ."},
            {"run": 'python -m pytest -m "not slow" -n auto --dist worksteal --shard ${{ matrix.shard }}'
                    " -rs --durations=30 -o faulthandler_timeout=120"},
            # The smoke commands, once per OS.
            *[{"if": FIRST_SHARD, **step} for step in SMOKE_STEPS],
        ],
    }, "install": {
        # The README's own install line, with a Python that uv downloads itself.
        "name": "install (${{ matrix.os }})",
        "runs-on": "${{ matrix.os }}",
        "timeout-minutes": 10,
        "strategy": {"fail-fast": False,
                     "matrix": {"os": ["windows-latest", "ubuntu-24.04"]}},
        "env": {"UV_PYTHON_PREFERENCE": "only-managed"},
        "defaults": {"run": {"shell": "bash"}},
        "steps": [
            {"uses": CHECKOUT, "with": {"persist-credentials": False}},
            {"uses": SETUP_PYTHON, "with": {"python-version": "3.12"}},
            {"run": INSTALL_UV},
            {"run": "uv tool install --editable . --python 3.12"},
            {"run": 'test -n "$(ls "$(uv python dir)")"'},
            {"run": '"$(uv tool dir --bin)/snitch" probe --agent-file tests/probe_v3_vulnerable_agent.py'
                    " --out smoke"},
        ],
    }, "ci-passed": {
        # The one required test check: it runs even when a test group failed or was cancelled.
        "needs": ["test", "install"],
        "if": "always()",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 5,
        "steps": [
            {"if": "needs.test.result != 'success' || needs.install.result != 'success'",
             "run": "exit 1"},
            {"run": "echo passed"},
        ],
    }, "secret-scan": {
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 5,
        "steps": [
            {"uses": CHECKOUT, "with": {"fetch-depth": 0, "persist-credentials": False}},
            # `shell: bash` runs with -eo pipefail; the default shell has no pipefail.
            {"name": "Install gitleaks", "shell": "bash",
             "env": {"GITLEAKS_VERSION": "8.30.1", "GITLEAKS_SHA256":
                     "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"},
             "run": INSTALL_GITLEAKS},
            {"name": "Self-test, then scan the full history", "shell": "bash",
             "run": RUN_GITLEAKS},
        ],
    }},
}


# macOS has its own workflow, which nothing requires: a missing runner blocks no merge.
PINNED_MACOS = {
    "name": "macOS",
    True: {"schedule": [{"cron": "17 2 * * *"}], "workflow_dispatch": None,
           "pull_request": {"paths": [
               "src/snitch/posix_terminal.py", "src/snitch/start_screen.py",
               "src/snitch/run_screen.py", "src/snitch/probe*.py",
               # the tests of the terminal screen, so a change to them alone runs on macOS too
               "tests/test_posix_terminal.py", "tests/pty_child.py", "tests/test_start_screen.py",
               "tests/test_run_screen.py", "tests/test_transcript.py", "tests/test_run_flow.py"]}},
    "permissions": {"contents": "read"},
    "concurrency": PINNED_WORKFLOW["concurrency"],
    "jobs": {"test": {
        "runs-on": "macos-latest",
        "timeout-minutes": 10,
        "steps": [
            *SETUP_STEPS,
            {"run": 'python -m pytest -m "not slow" -n auto --dist worksteal'
                    " -rs --durations=30 -o faulthandler_timeout=120"},
            *SMOKE_STEPS,
            # The install check: the install job's commands, so macOS needs one runner.
            {"shell": "bash", "env": {"UV_PYTHON_PREFERENCE": "only-managed"},
             "run": INSTALL_UV + "\n"
                    "uv tool install --editable . --python 3.12\n"
                    'test -n "$(ls "$(uv python dir)")"\n'
                    '"$(uv tool dir --bin)/snitch" probe --agent-file tests/probe_v3_vulnerable_agent.py'
                    " --out smoke\n"},
        ],
    }},
}


def ci_text():
    return (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")


def macos_text():
    return (WORKFLOWS / "macos.yml").read_text(encoding="utf-8")


def workflow_ok(text, pinned=PINNED_WORKFLOW, pinned_uses=PINNED_USES):
    """The one check, used by the real tests and by every control."""
    uses = tuple(re.findall(r"^\s*(?:- )?uses: (.*)$", text, re.M))
    return yaml.safe_load(text) == pinned and uses == pinned_uses


def test_ci_workflow_is_pinned():
    assert workflow_ok(ci_text())


def macos_ok(text):
    return workflow_ok(text, PINNED_MACOS, PINNED_ACTIONS)


def test_macos_workflow_is_pinned():
    assert macos_ok(macos_text())


def missing_paths(patterns):
    """The path filters that match no file: a renamed file would drop out of the trigger silently."""
    return [p for p in patterns if not any(ROOT.glob(p))]


def test_every_path_that_starts_the_macos_workflow_exists():
    assert missing_paths(PINNED_MACOS[True]["pull_request"]["paths"]) == []
    assert missing_paths(["tests/pty_child.py", "tests/no_such_test.py"]) == ["tests/no_such_test.py"]


@pytest.mark.parametrize("old, new", [
    ("  contents: read\n", "  contents: write\n"),
    ("    runs-on:", "    permissions: write-all\n    runs-on:"),
    ("@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7"),
    (" # v7.1.0", ""),
    ("persist-credentials: false", "persist-credentials: true"),
    # Triggers.
    ("      - src/snitch/run_screen.py\n", ""),
    ("src/snitch/probe*.py", "src/snitch/probes.py"),
    ('  schedule:\n    - cron: "17 2 * * *"\n', ""),
    ("  workflow_dispatch:\n", ""),
    ("  pull_request:\n", "  pull_request_target:\n"),
    # Weakened, missing or skippable checks.
    ('-m "not slow"', '-m "not slow and not hook"'),
    ("faulthandler_timeout=120", "faulthandler_timeout=120 || true"),
    ("      - run: python -m pip install --no-build-isolation --no-deps -e .\n", ""),
    ("--require-hashes ", ""),
    ("          uv tool install --editable . --python 3.12\n", ""),
    ("    runs-on:", "    continue-on-error: true\n    runs-on:"),
    ("      - run: >-", "      - continue-on-error: true\n        run: >-"),
    ("runs-on: macos-latest", "runs-on: ubuntu-24.04"),
    ("    timeout-minutes: 10\n", ""),
])
def test_altered_macos_workflow_is_detected(old, new):
    text = macos_text()
    assert old in text
    assert not macos_ok(text.replace(old, new, 1))


def shards_ok(include):
    """The one check, used by the real test and by every control."""
    by_os = {}
    for job in include:
        by_os.setdefault(job["os"], []).append(job["shard"])
    return (set(by_os) == {"windows-latest", "ubuntu-24.04"} and all(
        sorted(found) == sorted(f"{n}/{len(found)}" for n in range(1, len(found) + 1))
        for found in by_os.values()))


def matrix_include():
    return yaml.safe_load(ci_text())["jobs"]["test"]["strategy"]["matrix"]["include"]


def test_every_os_runs_every_shard():
    assert shards_ok(matrix_include())


@pytest.mark.parametrize("change", [
    lambda i: i.pop(2),  # a missing shard
    lambda i: i.append(dict(i[0])),  # a repeated one
    lambda i: i[0].update(shard="1/7"),  # a wrong N
    lambda i: i.__setitem__(slice(None), [j for j in i if j["os"] != "ubuntu-24.04"]),  # a missing OS
    lambda i: i.append({"os": "macos-latest", "shard": "1/1"}),  # macOS back in the required check
])
def test_a_missing_or_wrong_shard_is_detected(change):
    include = matrix_include()
    change(include)
    assert not shards_ok(include)


def only_known_workflows(folder):
    """The one check, used by the real test and by every control."""
    return sorted(p.name for p in folder.iterdir()) == ["ci.yml", "macos.yml"]


def test_ci_and_macos_are_the_only_workflows():
    assert only_known_workflows(WORKFLOWS)


@pytest.mark.parametrize("names, expected", [
    (["ci.yml", "macos.yml"], True), (["macos.yml", "ci.yml"], True),
    (["ci.yml", "macos.yml", "release.yml"], False), (["ci.yml", "macos.yml", "ci.yaml"], False),
    (["ci.yml"], False), (["macos.yml"], False), ([], False),
])
def test_only_workflow_check(tmp_path, names, expected):
    for name in names:
        (tmp_path / name).write_text("", encoding="utf-8")
    assert only_known_workflows(tmp_path) is expected


@pytest.mark.parametrize("old, new", [
    # The pinned step, written so that the uses-line pattern misses it.
    (f"- uses: {PINNED_ACTIONS[0]}", f'- "uses": {CHECKOUT}'),
    # YAML keeps the last duplicate key, so only the lines show the extra one.
    ("- uses: actions/checkout@", "- uses: other/action@main\n        uses: actions/checkout@"),
    (" # v7.0.1", " # v7.0.1 or later"),
])
def test_altered_uses_lines_are_detected_when_the_parsed_workflow_is_unchanged(old, new):
    text = ci_text()
    assert old in text
    altered = text.replace(old, new, 1)
    assert yaml.safe_load(altered) == PINNED_WORKFLOW
    assert not workflow_ok(altered)


def install_lines(text):
    return re.findall(r"^uv tool install .*$", text, re.M)


def test_ci_runs_the_readme_install_line():
    jobs = yaml.safe_load(ci_text())["jobs"]
    (line,) = install_lines((ROOT / "README.md").read_text(encoding="utf-8"))
    mac_steps = yaml.safe_load(macos_text())["jobs"]["test"]["steps"]
    (macos,) = [s for s in mac_steps if "env" in s]  # the install check
    for steps in (jobs["install"]["steps"], [macos]):
        runs = [row for s in steps for row in s.get("run", "").splitlines()]
        assert line in runs
        assert line + " --no-python-downloads" not in runs  # control: another line is not found


def unlocked_installs(text):
    """Every `pip install` line of a workflow that could fetch something the lock does not pin.
    """
    return [line for line in re.findall(r"pip install .*$", text, re.M)
            if not re.fullmatch(r"pip install --require-hashes --only-binary :all:"
                                 r" -r requirements-(ci|uv)\.txt"
                                 r"|pip install --no-build-isolation --no-deps -e \.", line)]


@pytest.mark.parametrize("text", [ci_text, macos_text])
def test_workflows_install_only_from_the_hash_locked_file(text):
    assert "--require-hashes" in text()
    assert unlocked_installs(text()) == []
    assert unlocked_installs(text().replace("--require-hashes ", "")) != []
    assert unlocked_installs(text() + '      - run: python -m pip install -e ".[dev]"\n') != []
    assert unlocked_installs(text() + "      - run: python -m pip install uv==0.14.0\n") != []


def locked(lock):
    """The packages a lock file pins with a version and a hash, as {name: version}."""
    entries = re.sub(r"\\\n", " ", lock).splitlines()
    pinned = {}
    for entry in entries:
        if not entry.strip() or entry.startswith("#"):
            continue
        requirement, *hashes = entry.split(" --hash=sha256:")
        pin = re.match(r"([\w.-]+)==([\d.]+)\s*(?:;|$)", requirement)
        if pin and hashes and all(re.fullmatch(r"[0-9a-f]{64}\s*", h) for h in hashes):
            pinned[pin[1].lower()] = pin[2]
    return pinned


def lock_problems(lock, pyproject):
    """What pyproject.toml asks for that the lock does not pin, with a hash, at an allowed version."""
    pinned = locked(lock)
    project = pyproject["project"]
    wanted = [*pyproject["build-system"]["requires"], *project["dependencies"],
              *project["optional-dependencies"]["dev"],
              *project["optional-dependencies"].get("mcp", [])]
    return [w for w in wanted if not _satisfied(w, pinned)]


def _satisfied(wanted, pinned):
    """Only the forms pyproject.toml uses: a bare name, ==X or >=X. Any other form fails."""
    name, op, version = re.fullmatch(r"([\w.-]+)\s*(==|>=)?\s*([\d.]*)", wanted).groups()
    found = pinned.get(name.lower())
    if found is None or op is None:
        return found is not None
    parts = [tuple(map(int, v.split("."))) for v in (found, version)]
    return parts[0] == parts[1] if op == "==" else parts[0] >= parts[1]


def lock_text():
    return (ROOT / "requirements-ci.txt").read_text(encoding="utf-8")


def test_every_pyproject_dependency_is_locked():
    assert lock_problems(lock_text(), pyproject()) == []


@pytest.mark.parametrize("old, new, missing", [
    ("\npyyaml==", "\nother==", "pyyaml"),
    ("\nsetuptools==", "\nother==", "setuptools>=68"),
    ("\nruff==0.17.8", "\nruff==0.17.5", "ruff==0.17.8"),
    ("\nmcp==", "\nother==", "mcp==2.4.1"),
])
def test_a_dependency_missing_from_the_lock_is_detected(old, new, missing):
    text = lock_text()
    assert old in text
    assert lock_problems(text.replace(old, new), pyproject()) == [missing]


def test_a_dependency_without_a_hash_is_detected():
    text = re.sub(r"(?m)^(pytest-xdist==\S+).*\n(?:    --hash.*\n)+", r"\1\n", lock_text())
    assert text != lock_text()
    assert lock_problems(text, pyproject()) == ["pytest-xdist"]


def uv_lock_text():
    return (ROOT / "requirements-uv.txt").read_text(encoding="utf-8")


def test_uv_is_locked_with_hashes():
    assert locked(uv_lock_text()) == {"uv": "0.14.0"}


@pytest.mark.parametrize("pattern, new", [
    (r"(?m) \\\n(    --hash.*\n)+", "\n"),  # no hashes
    (r"--hash=sha256:[0-9a-f]{64}", "--hash=sha256:0"),  # a cut-off hash
    (r"(?m)^uv==0\.14\.0", "uv>=0.14.0"),  # not an exact version
])
def test_an_unlocked_uv_is_detected(pattern, new):
    text = re.sub(pattern, new, uv_lock_text())
    assert text != uv_lock_text()
    assert locked(text) == {}


E2E = "test_e2e.py"
# Spellings that would multiply or skip the end-to-end test, as an attribute, a bare name or an import.
BANNED_IN_E2E = {"pytestmark", "parametrize", "skip", "skipif", "xfail", "importorskip"}


def slow_marks(tree):
    """Every `mark.slow` in the tree: as a decorator, in pytestmark or in pytest.param."""
    return [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "slow"
            and getattr(n.value, "attr", getattr(n.value, "id", None)) == "mark"]


def one_slow_test_ok(sources):
    """The one check, used by the real test and by every control. The only slow mark in the tests
    decorates the only test of the end-to-end file, which nothing multiplies or skips."""
    trees = {name: ast.parse(src) for name, src in sources.items()}
    if E2E not in trees or sum(len(slow_marks(t)) for t in trees.values()) != 1:
        return False
    tests = [n for n in ast.walk(trees[E2E])
             if isinstance(n, ast.FunctionDef) and n.name.startswith("test")]
    spellings = {s for n in ast.walk(trees[E2E]) for s in (
        getattr(n, "attr", None), getattr(n, "id", None), n.name if isinstance(n, ast.alias) else None)}
    return (len(tests) == 1 and not spellings & BANNED_IN_E2E
            and [ast.unparse(d) for d in tests[0].decorator_list] == ["pytest.mark.slow"])


def read_test_sources():
    folder = ROOT / "tests"
    return {p.relative_to(folder).as_posix(): p.read_text(encoding="utf-8")
            for p in folder.rglob("*.py")}


def test_exactly_one_slow_test_exists():
    assert one_slow_test_ok(read_test_sources())


@pytest.mark.parametrize("name, change", [
    (E2E, lambda s: s.replace("@pytest.mark.slow\n", "")),
    (E2E, lambda s: s + "\n\ndef test_second():\n    pass\n"),
    (E2E, lambda s: s + "\n\n@pytest.mark.slow\ndef test_second():\n    pass\n"),
    (E2E, lambda s: s.replace("@pytest.mark.slow\n", "") + "\npytestmark = pytest.mark.slow\n"),
    *[(E2E, lambda s, extra=extra: s.replace("@pytest.mark.slow\n", "@pytest.mark.slow\n" + extra))
      for extra in ('@pytest.mark.parametrize("n", [1, 2])\n', "@pytest.mark.skip\n",
                    '@pytest.mark.skipif(True, reason="x")\n', "@pytest.mark.xfail\n",
                    '@pytest.mark.usefixtures("x")\n')],
    (E2E, lambda s: s + "\npytestmark = pytest.mark.skip\n"),
    (E2E, lambda s: s + '    pytest.skip("no")\n'),
    ("test_new.py", lambda s: "import pytest\n\n@pytest.mark.slow\ndef test_x():\n    pass\n"),
    ("test_new.py", lambda s: "from pytest import mark\n\n@mark.slow\ndef test_x():\n    pass\n"),
    ("test_new.py", lambda s: "import pytest\npytestmark = [pytest.mark.slow]\n"),
])
def test_changed_slow_marks_are_detected(name, change):
    sources = read_test_sources()
    before = sources.get(name, "")
    sources[name] = change(before)
    assert sources[name] != before
    assert not one_slow_test_ok(sources)


# each addition trips only the banned-spelling condition: the marks and decorators stay as they are.
# The names are written out, not read from BANNED_IN_E2E: removing one there must fail its controls.
@pytest.mark.parametrize("addition", [
    'pytestmark = pytest.mark.usefixtures("x")',
    *[line for name in ("parametrize", "skip", "skipif", "xfail", "importorskip")
      for line in (f"from pytest import {name} as other", f"{name}()", f"pytest.{name}()")],
])
def test_each_banned_spelling_in_the_e2e_file_is_detected(addition):
    sources = read_test_sources()
    assert one_slow_test_ok(sources)
    sources[E2E] += f"\n{addition}\n"
    assert not one_slow_test_ok(sources)


# Files that pytest would read instead of the pyproject.toml table, or that could change which
# tests are selected. None is needed today.
PYTEST_OVERRIDES = ("pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini", "tox.ini",
                    "setup.cfg", "conftest.py")


def pytest_config_ok(config):
    """The one check, used by the real test and by every control. A plain local run leaves out
    slow and hook tests; CI passes its own -m to run the hook tests."""
    return config["tool"].get("pytest") == {"ini_options": {
        "testpaths": ["tests"],
        "markers": ["slow: slow tests, deselected by default; run with -m slow",
                    "hook: hook and repo-config tests, deselected by default; run with -m hook"],
        "addopts": "-m 'not slow and not hook'"}}


def test_pytest_config_is_pinned():
    assert pytest_config_ok(pyproject())


@pytest.mark.parametrize("mutate", [
    lambda t: t["ini_options"].pop("addopts"),
    lambda t: t["ini_options"].update(addopts=""),
    lambda t: t["ini_options"].update(addopts="-m 'not slow' -m slow"),
    lambda t: t["ini_options"].update(testpaths=["tests/test_smoke.py"]),
    lambda t: t["ini_options"].update(markers=[]),
    lambda t: t["ini_options"].update(python_files=["test_smoke.py"]),
    lambda t: t.update(addopts=["-m", "slow"]),
])
def test_altered_pytest_config_is_detected(mutate):
    config = pyproject()
    mutate(config["tool"]["pytest"])
    assert not pytest_config_ok(config)


# The one conftest.py allowed, with exactly this text: it marks tests, and drops some only for --shard.
CONFTEST = r'''"""Marks the hook and repo-config tests, which a plain local run leaves out, and keeps one CI
shard's tests when --shard is given."""

import re
import zlib

import pytest

HOOK_TEST_FILES = {"test_hooks.py", "test_repo_config.py"}


def shard(text):
    """(number, total) of "2/6". Anything else is an error, never "run nothing"."""
    found = re.fullmatch(r"([1-9][0-9]?)/([1-9][0-9]?)", text)
    if not found or int(found[1]) > int(found[2]):
        raise pytest.UsageError(f"--shard must be like 2/6, not {text!r}")
    return int(found[1]), int(found[2])


def shard_of(test_id, total):
    """The one shard a test belongs to: from its id alone, so a new test needs no list."""
    return zlib.crc32(test_id.encode()) % total + 1


def pytest_addoption(parser):
    parser.addoption("--shard", type=str, help="run one part of the suite, like 2/6")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if item.path.name in HOOK_TEST_FILES:
            item.add_marker(pytest.mark.hook)
    if (text := config.getoption("--shard")) is not None:
        number, total = shard(text)
        dropped = [i for i in items if shard_of(i.nodeid, total) != number]
        items[:] = [i for i in items if shard_of(i.nodeid, total) == number]
        config.hook.pytest_deselected(items=dropped)
'''


def pytest_override_files(root):
    """The one check, used by the real test and by every control."""
    allowed = root / "tests" / "conftest.py"
    return [p for name in PYTEST_OVERRIDES for p in root.rglob(name)
            if ".venv" not in p.relative_to(root).parts
            and not (p == allowed and p.read_text(encoding="utf-8") == CONFTEST)]


def test_no_pytest_override_file():
    assert not pytest_override_files(ROOT)


@pytest.mark.parametrize("path, text, expected", [
    ("tests/conftest.py", CONFTEST, False),
    ("tests/conftest.py", CONFTEST + "collect_ignore = ['test_hooks.py']\n", True),
    ("conftest.py", CONFTEST, True),
    ("tests/sub/conftest.py", CONFTEST, True),
])
def test_only_the_pinned_conftest_is_allowed(tmp_path, path, text, expected):
    file = tmp_path / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")
    assert bool(pytest_override_files(tmp_path)) is expected


@pytest.mark.parametrize("folder", ["", "tests"])
@pytest.mark.parametrize("name", ["pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini",
                                  "tox.ini", "setup.cfg", "conftest.py"])
def test_pytest_override_file_is_detected(tmp_path, folder, name):
    assert not pytest_override_files(tmp_path)
    (tmp_path / folder).mkdir(exist_ok=True)
    (tmp_path / folder / name).write_text("", encoding="utf-8")
    assert pytest_override_files(tmp_path)


@pytest.mark.parametrize("root, path, expected", [
    ("", "tests/sub/conftest.py", True),
    ("", ".venv/Lib/conftest.py", False),
    # Only folders below the root count, not the ones the checkout happens to lie in.
    (".venv/repo", "conftest.py", True),
])
def test_override_check_depends_on_where_the_file_is(tmp_path, root, path, expected):
    file = tmp_path / root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("", encoding="utf-8")
    assert bool(pytest_override_files(tmp_path / root)) is expected


@pytest.mark.parametrize("old, new", [
    # Unpinned or unlabelled actions.
    ("@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7"),
    ("@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "@6d4fd22"),
    (" # v7.0.1", ""),
    (" # v7.1.0", " # v6.0.0"),
    # Top-level keys.
    ("permissions:\n", "env:\n  PYTEST_ADDOPTS: -m slow\npermissions:\n"),
    ("name: CI", "name: Other"),
    # Token, triggers and secrets.
    ("  contents: read\n", "  contents: write\n"),
    ("  contents: read\n", "  contents: read\n  pull-requests: write\n"),
    ("permissions:\n  contents: read\n", ""),
    ("    runs-on:", "    permissions: write-all\n    runs-on:"),
    ("persist-credentials: false", "persist-credentials: true"),
    ("  pull_request:\n", "  pull_request_target:\n"),
    ("  pull_request:\n", "  pull_request:\n  pull_request_target:\n"),
    ("  pull_request:\n", "  pull_request:\n    paths: [src/**]\n"),
    ("branches: [main]", "branches: [dev]"),
    ("      - run: ruff", "      - env:\n          T: ${{ secrets.TOKEN }}\n        run: ruff"),
    # Missing, weakened or skippable checks.
    ("      - run: ruff check .\n", ""),
    ("      - run: >-\n          python -m pytest", "      - run: >-\n          echo pytest"),
    ("ruff check .", "ruff check . --exit-zero"),
    ('python-version: "3.12"', 'python-version: "3.13"'),
    ('python-version: "3.12"', "python-version: 3.12"),
    ("-r requirements-ci.txt", "pytest"),
    ('-m "not slow"', "-m slow"),
    ('-m "not slow"', '-m "not slow and not hook"'),
    ("faulthandler_timeout=120", "faulthandler_timeout=120 || true"),
    ("      - run: >-", "      - env:\n          PYTEST_ADDOPTS: -m slow\n        run: >-"),
    ("      - run: >-", "      - continue-on-error: true\n        run: >-"),
    # The installed command, once per OS.
    ("run: snitch probe", "run: echo snitch probe"),
    ("        run: snitch compare smoke/*.json\n", "        run: exit 0\n"),
    ("if: startsWith(matrix.shard, '1/')", "if: false"),
    ("      - run: ruff", "      - if: false\n        run: ruff"),
    ("    runs-on:", "    continue-on-error: true\n    runs-on:"),
    ("    runs-on:", "    if: false\n    runs-on:"),
    # Runner, timeout and cancellation.
    ("windows-latest", "ubuntu-latest"),
    ("runs-on: ${{ matrix.os }}", "runs-on: ubuntu-24.04"),
    ("    timeout-minutes: 10\n", ""),
    # The shards and the final check.
    ("          - {os: windows-latest, shard: 4/6}\n", ""),
    ("shard: 2/3}", "shard: 1/3}"),
    (" --shard ${{ matrix.shard }}", ""),
    (" --dist worksteal", ""),
    ("--shard ${{ matrix.shard }}", "--shard ${{ matrix.shard }} tests/test_smoke.py"),
    ("-n auto", "-n auto --ignore=tests/test_engine.py"),
    ("  workflow_dispatch:\n", ""),
    ("fail-fast: false", "fail-fast: true"),
    ("    needs: [test, install]\n", ""),
    ("    if: always()\n", ""),
    ("needs.test.result != 'success'", "needs.test.result == 'failure'"),
    # The install job: the README's line, on both its OSes, with a downloaded Python, and it counts.
    ("needs: [test, install]", "needs: [test]"),
    (" || needs.install.result != 'success'", ""),
    ("os: [windows-latest, ubuntu-24.04]", "os: [windows-latest]"),
    ("-r requirements-uv.txt", "uv"),
    (" --require-hashes --only-binary :all: -r requirements-uv.txt", " -r requirements-uv.txt"),
    ("    env:\n      UV_PYTHON_PREFERENCE: only-managed\n", ""),
    ("- run: uv tool install --editable . --python 3.12\n",
     "- run: uv tool install --editable . --python 3.12 --no-python-downloads\n"),
    ("run: exit 1", "run: exit 0"),
    ('cache: pip', 'cache: poetry'),
    ("cancel-in-progress: true", "cancel-in-progress: false"),
    ("-${{ github.ref }}", ""),
])
def test_altered_workflow_is_detected(old, new):
    text = ci_text()
    assert old in text
    assert not workflow_ok(text.replace(old, new, 1))


@pytest.mark.parametrize("old, new", [
    # Runner, timeout, history and token.
    ("ubuntu-24.04", "ubuntu-latest"),
    ("    timeout-minutes: 5\n", ""),
    ("fetch-depth: 0", "fetch-depth: 1"),
    ("          fetch-depth: 0\n", ""),
    ("persist-credentials: false", "persist-credentials: true"),
    ("@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7"),
    (" # v7.0.1", ""),
    ("    runs-on:", "    permissions:\n      contents: write\n    runs-on:"),
    ("    runs-on:", "    continue-on-error: true\n    runs-on:"),
    ("    runs-on:", "    if: false\n    runs-on:"),
    ("    runs-on:", "    env:\n      GITLEAKS_CONFIG: x.toml\n    runs-on:"),
    # Download and verification.
    ('"8.30.1"', '"8.30.0"'),
    ("551f6fc8", "661f6fc8"),
    ("sha256sum --check --strict", "sha256sum --check --strict || true"),
    ('          echo "$GITLEAKS_SHA256  $archive" | sha256sum --check --strict\n', ""),
    ("--fail ", ""),
    ("gitleaks/gitleaks/releases", "other/gitleaks/releases"),
    # Shell error handling.
    ("        shell: bash\n", ""),
    ("        shell: bash\n", "        shell: sh\n"),
    ("set -u\n", "set +e\n"),
    # Scanner settings.
    (" --ignore-gitleaks-allow", ""),
    ("--redact=100", "--redact=0"),
    ("--exit-code 42", "--exit-code 0"),
    ('--config "$config" ', ""),
    ("useDefault = true", "useDefault = false"),
    ("--all ", ""),
    (" --diff-merges=first-parent", ""),
    (" --text", ""),
    (" --no-textconv", ""),
    ('"$1" 2>&1', '--baseline-path b.json "$1" 2>&1'),
    ('| tee "$log"', '| tee "$log" || true'),
    # Checks on the results.
    ("[1-9][0-9]* commits", "[0-9]* commits"),
    ('              echo "gitleaks logged an error"\n              exit 1\n',
     '              echo "gitleaks logged an error"\n'),
    ("-ne 42", "-eq 0"),
    ('scan "$repo" || status=$?', "status=42"),
    ('if grep -qF "$body"', 'if false && grep -qF "$body"'),
    ('          test "$(git rev-parse --is-shallow-repository)" = false\n', ""),
    ("test ! -e .gitleaksignore", "true"),
    ("          scan .\n", "          scan . || true\n"),
    ("          scan .\n", ""),
])
def test_altered_secret_scan_job_is_detected(old, new):
    head, marker, job = ci_text().partition("  secret-scan:\n")
    assert marker and old in job
    assert not workflow_ok(head + marker + job.replace(old, new, 1))


def scanner_config_files(root):
    """The one check, used by the real test and by every control. gitleaks reads these from the
    scanned folder, and its default allowlist skips any path containing "gitleaks.toml"."""
    return [p for p in root.rglob("*")
            if ("gitleaks.toml" in p.name or p.name == ".gitleaksignore")
            and not {".venv", ".git"} & set(p.relative_to(root).parts)]


def test_no_gitleaks_config_or_ignore_file():
    assert not scanner_config_files(ROOT)


@pytest.mark.parametrize("path", [".gitleaks.toml", ".gitleaksignore", "gitleaks.toml",
                                  "sub/.gitleaks.toml", "sub/.gitleaksignore",
                                  "sub/notes-gitleaks.toml.txt",
                                  "docs/.gitleaks.toml", "docs/sub/.gitleaksignore",
                                  "tests/.gitleaksignore", "tests/data/old-gitleaks.toml"])
def test_gitleaks_config_or_ignore_file_is_detected(tmp_path, path):
    assert not scanner_config_files(tmp_path)
    file = tmp_path / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("", encoding="utf-8")
    assert scanner_config_files(tmp_path)


def git(root, *args, **kwargs):
    """Git without this machine's global and system attribute files."""
    return subprocess.run(["git", "-c", f"core.attributesFile={os.devnull}", *args], cwd=root,
                          env={**os.environ, "GIT_ATTR_NOSYSTEM": "1"}, capture_output=True,
                          check=True, **kwargs).stdout


def repo_files(root):
    """Tracked files, and new files that are not ignored."""
    out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return out.decode().split("\0")[:-1]


def effective_attributes(root, paths):
    """What git says: {path: {attribute: value}} for every attribute set on each path."""
    out = git(root, "check-attr", "-a", "-z", "--stdin",
              input="".join(p + "\0" for p in paths).encode()).decode().split("\0")[:-1]
    found = {p: {} for p in paths}
    for path, name, value in zip(out[::3], out[1::3], out[2::3], strict=True):
        found[path][name] = value
    return found


def attributes_ok(root):
    """The one check, used by the real test and by every control. Git detects text files and
    uses LF for them. No other attribute (binary, filter, another eol) may apply."""
    found = effective_attributes(root, repo_files(root))
    return bool(found) and all(a == {"text": "auto", "eol": "lf"} for a in found.values())


def test_line_ending_attributes():
    assert {".gitattributes", "CLAUDE.md", ".github/workflows/ci.yml"} <= set(repo_files(ROOT))
    assert attributes_ok(ROOT)


RULE = "* text=auto eol=lf\n"


@pytest.mark.parametrize("attributes, expected", [
    ({".gitattributes": RULE}, True),
    ({".gitattributes": "# comment\n" + RULE}, True),
    ({}, False),
    ({".gitattributes": "* text=auto\n"}, False),
    ({".gitattributes": "* eol=lf\n"}, False),
    ({".gitattributes": "* text eol=lf\n"}, False),
    ({".gitattributes": "* text=auto eol=crlf\n"}, False),
    ({".gitattributes": "*.py text=auto eol=lf\n"}, False),
    ({".gitattributes": RULE + "*.md eol=crlf\n"}, False),
    ({".gitattributes": RULE + "*.py -text\n"}, False),
    ({".gitattributes": RULE, "sub/.gitattributes": "* eol=crlf\n"}, False),
    ({".gitattributes": RULE, "sub/.gitattributes": "*.md -text\n"}, False),
    ({".gitattributes": RULE, "sub/.gitattributes": "*.py binary\n"}, False),
    ({".gitattributes": RULE, "sub/.gitattributes": "*.py -diff\n"}, False),
])
def test_attributes_check_on_a_temporary_repo(tmp_path, attributes, expected):
    git(tmp_path, "init", "-q")
    files = {"a.py": "x\n", "a.md": "x\n", "sub/b.py": "x\n", "sub/c.md": "x\n", **attributes}
    for name, content in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(content, encoding="utf-8")
    assert attributes_ok(tmp_path) is expected


# autocrlf=true converts to LF on add by itself, so only autocrlf=false shows that the rule does.
@pytest.mark.parametrize("autocrlf", ["true", "false"])
@pytest.mark.parametrize("with_rule", [True, False])
def test_checkout_and_index_use_lf_whatever_autocrlf_says(tmp_path, with_rule, autocrlf):
    lf, crlf = b"one\ntwo\n", b"one\r\ntwo\r\n"
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "core.autocrlf", autocrlf)
    if with_rule:
        (tmp_path / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
    file = tmp_path / "a.txt"
    file.write_bytes(crlf)
    git(tmp_path, "add", ".")
    stored = crlf if not with_rule and autocrlf == "false" else lf
    assert git(tmp_path, "cat-file", "blob", ":a.txt") == stored
    file.unlink()
    git(tmp_path, "checkout-index", "a.txt")
    assert file.read_bytes() == (lf if with_rule else crlf)


def headings(text):
    return re.findall(r"^## (.+?)\s*$", text, re.M)


def flat(text):
    """Lower case, without line breaks or markdown emphasis, so wrapping does not matter."""
    return " ".join(text.replace("**", "").replace("`", "").split()).lower()


TEMPLATE = ".github/pull_request_template.md"
DOCS = {
    TEMPLATE: (["What changed", "Why", "How tested", "Reviewer findings"], []),
    "CONTRIBUTING.md": (["Workflow", "Commit messages", "Local setup"], [
        "one branch per task", "open a pull request", "pull_request_template.md",
        "ci runs on every pull request and on pushes to main", "ruff check .", "pytest",
        "gitleaks", "it first checks itself against a fake secret",
        "do not add a gitleaks config or ignore file", "docs/known-issues.md",
        "start with a type, such as", "you need python 3.12", "py -3.12 -m venv .venv",
        "independent review", "principles in claude.md", "mutation testing",
        "surviving mutation is blocking", "squash and merge, never a merge commit",
        "when ci is green on the exact head commit", "the repository owner decides",
        "no force-push", "github enforces green ci before merge",
        "github cannot check the review", "a rule people follow",
        "blocks branch deletion and force pushes",
        'pip install -e ".[dev]"', "python -m pytest", "python -m ruff check .",
        "git 2.41 or later", "python3.12 -m venv .venv", "source .venv/bin/activate",
        r".venv\scripts\activate.ps1"]),
    "SECURITY.md": (["Responsible use", "Reporting a vulnerability"], [
        "authorized security testing only",
        "systems you own or have explicit written permission to test",
        "real attack wording", "email tool never sends",
        "to report a vulnerability, use github's \"report a vulnerability\" button",
        "security tab of this repository", "private vulnerability reporting is enabled",
        "rates from one run of one demo agent with one model. they are not a benchmark",
        "do not put vulnerability details in a public place",
        "never include real secrets or other people's data"]),
}


# SECURITY.md must not claim that a GitHub security feature is on. A test can only block known
# wording, so it blocks naming these features at all. Private vulnerability reporting is the one
# exception: it is enabled, and the document sends reporters to it.
GITHUB_FEATURES = (r"secret[- ]scanning|push protection|security advisor"
                   r"|dependabot|code[- ]scanning|codeql|advanced security|branch protection")


def doc_ok(name, text):
    """The one check, used by the real test and by every control."""
    wanted, statements = DOCS[name]
    found = headings(text)
    sections = found == wanted if name == TEMPLATE else set(wanted) <= set(found)
    claims = name == "SECURITY.md" and re.search(GITHUB_FEATURES, flat(text))
    return sections and not claims and all(s in flat(text) for s in statements)


def doc_text(name):
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", DOCS)
def test_document_has_required_sections_and_statements(name):
    assert doc_ok(name, doc_text(name))


@pytest.mark.parametrize("name, heading", [(n, h) for n, (wanted, _) in DOCS.items()
                                           for h in wanted])
def test_missing_section_is_detected(name, heading):
    text = doc_text(name)
    assert f"## {heading}\n" in text
    assert not doc_ok(name, text.replace(f"## {heading}\n", f"{heading}\n"))


@pytest.mark.parametrize("claim", [
    "GitHub secret scanning is enabled.",
    "**Secret\nscanning** is on.",
    "Secret-scanning is on.",
    "Push protection is enabled.",
    "Open a draft security advisory.",
    "See GitHub Security Advisories.",
    "Dependabot alerts are enabled.",
    "Code scanning is enabled.",
    "Code-scanning is on.",
    "CodeQL checks every change.",
    "GitHub Advanced Security is enabled.",
    "Branch protection is enabled.",
])
def test_github_security_feature_claim_is_detected(claim):
    assert not doc_ok("SECURITY.md", f"{doc_text('SECURITY.md')}\n{claim}\n")


@pytest.mark.parametrize("name, heading", [(n, h) for n, (wanted, _) in DOCS.items()
                                           for h in wanted])
@pytest.mark.parametrize("level", ["#", "###"])
def test_heading_of_another_level_is_detected(name, heading, level):
    text = doc_text(name)
    assert f"## {heading}\n" in text
    assert not doc_ok(name, text.replace(f"## {heading}\n", f"{level} {heading}\n"))


@pytest.mark.parametrize("mutate", [
    lambda t: t + "\n## Extra\n",
    lambda t: "## Extra\n\n" + t,
    lambda t: t + "\n## Why\n",
    lambda t: t.replace("## Why", "## Swap").replace("## How tested", "## Why")
    .replace("## Swap", "## How tested"),
])
def test_extra_or_reordered_template_heading_is_detected(mutate):
    text = doc_text(TEMPLATE)
    assert mutate(text) != text
    assert not doc_ok(TEMPLATE, mutate(text))


@pytest.mark.parametrize("name, statement", [(n, s) for n, (_, statements) in DOCS.items()
                                             for s in statements])
def test_missing_statement_is_detected(name, statement):
    # The headings stay on lines of their own, so only the statement can make the check fail.
    stub = "".join(f"## {h}\n" for h in DOCS[name][0])
    body = flat(doc_text(name))
    assert doc_ok(name, stub + body)
    assert not doc_ok(name, stub + body.replace(statement, ""))


def has_email_address(text):
    """The one check, used by the real test and by every control."""
    return re.search(r"[\w.+-]+@[\w-]+\.\w+", text) is not None


@pytest.mark.parametrize("name", DOCS)
def test_document_has_no_email_address(name):
    assert not has_email_address(doc_text(name))


@pytest.mark.parametrize("text", [
    "someone.else+x@example.org", "a@b.co", "first.last@mail.sub.domain.com",
    "USER_9@My-Host.IO", "12345+name@users.noreply.github.com", "<mailto:sec-team@corp.dev>",
    "Write to (jane@uni.ac.uk).",
])
def test_email_address_is_detected(text):
    assert has_email_address(f"Contact:\n{text}\n")


def test_github_handle_is_not_an_email_address():
    assert not has_email_address("Contact the repository owner (@mayador1231) privately.")

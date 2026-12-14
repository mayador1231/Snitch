"""Choose the CI test groups and write them as the job matrix.

Only the git-hook group is ever left out: for a pull request that touches none of its paths.
Whenever the changed files are not known, every group runs.
"""

import json
import os
import subprocess

HOOK_TEST_DIRS = (".claude/", ".github/", "docs/spec/")
HOOK_TEST_FILES = {"tests/test_git_hook.py", "tests/test_hooks.py", "tests/test_repo_config.py",
                   "tests/conftest.py", "CLAUDE.md", "docs/spec.md", "pyproject.toml"}

GROUPS = {
    "git-hook": "tests/test_git_hook.py",
    "hooks-and-config": "tests/test_hooks.py tests/test_repo_config.py",
    # Everything else, so a new test file lands here by itself.
    "product": "-n auto --ignore=tests/test_git_hook.py --ignore=tests/test_hooks.py"
               " --ignore=tests/test_repo_config.py",
}


def changed_paths(event, cwd="."):
    """The files a pull request changes, or None when that cannot be known."""
    if event != "pull_request":
        return None

    def git(*args):
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True).stdout

    try:
        # Only against a merge commit (what CI checks out) is HEAD^1 the whole pull request.
        git("rev-parse", "--verify", "--quiet", "HEAD^2")
        # --no-renames: a file moved out of a trigger folder must still list its old path.
        out = git("diff", "--name-only", "--no-renames", "-z", "HEAD^1", "HEAD")
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.decode(errors="replace").split("\0")[:-1]


def git_hook_needed(paths):
    if not paths:
        return True
    for path in paths:
        path = path.replace("\\", "/").removeprefix("./")
        if path in HOOK_TEST_FILES or path.startswith(HOOK_TEST_DIRS):
            return True
    return False


def matrix(paths):
    hook = git_hook_needed(paths)
    return {"include": [{"group": group, "args": args} for group, args in GROUPS.items()
                        if hook or group != "git-hook"]}


def main():
    paths = changed_paths(os.environ.get("GITHUB_EVENT_NAME"))
    line = f"matrix={json.dumps(matrix(paths))}"
    print("changed files:", "unknown" if paths is None else len(paths))
    print(line)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(line + "\n")


if __name__ == "__main__":
    main()

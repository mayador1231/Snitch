"""PreToolUse guard for the reviewer agent's Bash tool: only a hardened, read-only `git diff`.

An allowlist that fails closed: exit 2 blocks the call. An accepted command exits 0 with no
output, so the guard approves and rewrites nothing: the normal permission flow, with its deny
and ask rules, applies to exactly the text that runs.

A plain `git diff` can run programs and write files, so the command must begin with PREFIX:
  --no-pager, core.fsmonitor=false  no pager, no fsmonitor command
  diff.autoRefreshIndex=false       the index is not rewritten
  --attr-source=<empty tree>        .gitattributes files select no filter or diff driver
  filter.lfs.*                      Git for Windows' LFS filter stays off even when
                                    .git/info/attributes selects it (--attr-source misses that)
  --no-ext-diff, --no-textconv      no external diff or textconv program
  --ignore-submodules=dirty         git does not look inside submodule working trees
  --submodule=short                 no diff run inside a submodule

Not covered: a filter with another name, defined in git config AND selected by
.git/info/attributes or core.attributesfile, still runs on working-tree files.
"""
import json
import os
import re
import sys
from pathlib import Path

PREFIX = ("git --no-pager --attr-source=4b825dc642cb6eb9a060e54bf8d69288fbee4904 "
          "-c core.fsmonitor=false -c diff.autoRefreshIndex=false "
          "-c filter.lfs.process= -c filter.lfs.clean= -c filter.lfs.required=false "
          "diff --no-ext-diff --no-textconv --ignore-submodules=dirty --submodule=short")
OPTIONS = {"--cached", "--staged", "--merge-base",
           "--stat", "--numstat", "--shortstat", "--name-only", "--name-status", "--summary",
           "--patch", "-p", "--check", "--no-color", "--word-diff", "--no-renames",
           "-w", "-b", "--ignore-all-space", "--ignore-space-change",
           "--no-ext-diff", "--no-textconv"}
CONTEXT_LINES = re.compile(r"(-U|--unified=)[0-9]+")
# Everything a shell could act on is missing: quotes, $ ` ; & | < > ( ) { } [ ] * ? ! # \ and
# any whitespace but a space. No ":" either (drive letters, rev:path, pathspec magic).
PLAIN = re.compile(r"[A-Za-z0-9_./~^@+,= -]+")


def refusal(command):
    """Why the command is not allowed, or None if it is."""
    if not PLAIN.fullmatch(command):
        return "it has a character that is not allowed"
    if command != PREFIX and not command.startswith(PREFIX + " "):
        return "it does not begin with the exact prefix"
    paths_only = False
    for word in command[len(PREFIX):].split():
        if word.startswith("-"):
            if paths_only or not (word == "--" or word in OPTIONS or CONTEXT_LINES.fullmatch(word)):
                return f"option {word} is not on the list"
            paths_only = word == "--"
            continue
        # bash expands ~ at the start of a word and after =
        if word.startswith(("/", "~")) or "=" in word:
            return f"{word} is not a revision or a repo-relative path"
        for part in word.split("/"):
            if len(part) > 1 and not part.strip("."):
                return f"{word} leaves the repo"
            if ".env" in part.lower() and part.lower() != ".env.example":
                return f"{word} names a .env file"
    return None


def outside_project(cwd):
    """Outside a repo git compares any two paths, .env files included."""
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return True
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).parents[2]).resolve()
    return not Path(cwd).resolve().is_relative_to(root)


def block(reason):
    message = (f"git diff guard: blocked, {reason}. Run one command, from inside the project, "
               "that begins with exactly this prefix, followed only by listed options, "
               f"revisions and repo-relative paths:\n{PREFIX}\n")
    sys.stderr.buffer.write(message.encode("utf-8", "backslashreplace"))
    return 2


def main():
    payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    if outside_project(payload.get("cwd")):
        return block("the working folder is missing or outside the project")
    reason = refusal(payload["tool_input"]["command"])
    return block(reason) if reason else 0


if __name__ == "__main__":
    try:
        code = main()
    except BaseException as error:  # fail closed; any other exit code would let the call run
        code = block(f"the input could not be checked ({type(error).__name__})")
    sys.exit(code)

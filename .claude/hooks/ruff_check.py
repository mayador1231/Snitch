"""PostToolUse hook for Edit|Write: run ruff on the edited Python file. It never changes a file.

Exit 2 shows stderr to Claude (findings, or "the file was not checked"). Exit 0 is silent.
"""
import json
import os
import subprocess
import sys
from pathlib import Path


def say(message):
    # Bytes, because the console codepage (cp1255 on a Hebrew Windows) cannot encode every path.
    sys.stderr.buffer.write(f"ruff hook: {message}\n".encode("utf-8", "backslashreplace"))
    return 2


def find_ruff(root):
    for relative in (".venv/Scripts/ruff.exe", ".venv/bin/ruff"):
        if (root / relative).is_file():
            return root / relative
    # Not shutil.which: on Windows it looks in the working folder first and also finds .bat
    # files, which run through a shell.
    name = "ruff.exe" if os.name == "nt" else "ruff"
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.isabs(folder) and (Path(folder) / name).is_file():
            return Path(folder) / name
    return None


def main():
    payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    edited = payload["tool_input"]["file_path"]
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR") or Path(__file__).parents[2]).resolve()
    path = (root / edited).resolve()
    if path.suffix.lower() not in (".py", ".pyi") or not path.is_relative_to(root) or not path.is_file():
        return 0
    ruff = find_ruff(root)
    if ruff is None:
        return say(f"ruff was not found in .venv or on PATH; {path} was NOT checked")
    # The flags beat any `fix` or `fix-only` setting; --force-exclude keeps the exclusions
    # in force for a file that is named explicitly.
    command = [str(ruff), "check", "--no-fix", "--no-fix-only", "--no-cache", "--force-exclude",
               "--output-format=concise", "--"]
    if os.name == "nt":
        # ruff expands globs in unquoted arguments on Windows, so `[a].py` would check `a.py`.
        # Always quote the path. A Windows path cannot contain a quote or end in a backslash here.
        command = f'{subprocess.list2cmdline(command)} "{path}"'
    else:
        command.append(str(path))
    # RUFF_OUTPUT_FILE would make ruff write its report to a file.
    env = {k: v for k, v in os.environ.items() if k.upper() != "RUFF_OUTPUT_FILE"}
    result = subprocess.run(command, cwd=root, env=env, capture_output=True, timeout=20)
    if result.returncode == 0:
        return 0
    output = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
    if result.returncode == 1:
        return say(f"ruff found problems in the edited file (nothing was changed):\n{output}")
    return say(f"ruff failed (exit {result.returncode}); {path} was NOT checked:\n{output}")


if __name__ == "__main__":
    try:
        code = main()
    except Exception as error:  # a short visible message instead of a traceback
        code = say(f"could not run ({type(error).__name__}: {error}); the file was NOT checked")
    sys.exit(code)

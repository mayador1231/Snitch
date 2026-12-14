# Start screen (Task 25): charter and plan

**Spec:** `docs/spec/task-25.md`. Its values are binding; this file only records what it leaves open.

## Charter

- **Goal:** a bare `snitch` shows the approved screen.
- **Scope:** `src/snitch/start_screen.py`, a full-help path in `src/snitch/cli.py`, `tests/test_start_screen.py`, short notes in README, CONTRIBUTING and known issues.
- **Out of scope:** as listed in the spec. No new dependency, no version bump, no live model or hosted run.
- **Done:** every spec bullet has a test or is in the manual check; ruff clean; reviewer findings fixed; PR open with `ci-passed` green on the head commit.
- **Verification:** `python -m pytest tests/test_start_screen.py tests/test_cli.py -q --no-header --tb=line -rfE`; `ruff check src tests`.
- **Stop conditions:** a needed dependency, a live model or download, or a change to engine, detectors, defenses or report format. Stop cleanly and commit if usage runs low. No merge.

## Plan (native, in this session)

`Progress` and its tests stay. The rest of `start_screen.py` is replaced.

1. **Tests first:** logo rows, header fallback, status words (good and failing), keys and both choice menus, session choice, run confirmations, pinned destination, key leaks, hosted errors, compare, dashboard, help, PowerShell quoting through a real `powershell.exe`. See them fail.
2. **Implement:**
   - `cli.full_help() -> str`; bare non-terminal prints it and returns 2.
   - `Session` (the choice, in memory only); `resolve(session, environ) -> Plan` (env file, merged settings, `$env:` overrides, hosted refusal). This and the pinning in the run are "what is sent where": they get the mutation testing.
   - `check_status(plan, fetch) -> Status`, `header(version, folder, width, encoding)`, `status_lines(items, width, sep)`, `powershell_quote(arg)`, `estimate(kind, model)`.
3. **Docs, commit, one reviewer, fix, push, PR, CI.**

## Review Focus

1. A `.env` from someone else's folder: no request leaves the machine and no file of theirs runs before the confirmation.
2. A key or URL password never reaches the screen, a command or a report.
3. A key from one place is never sent to an address from another.
4. Keys pressed by accident never start a run.
5. A broken `.env`, agent file, report or endpoint is a status or message, never a traceback.

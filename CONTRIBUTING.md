# Contributing

## Workflow

1. Use one branch per task.
2. Open a pull request and fill in [the template](.github/pull_request_template.md).
3. CI runs on every pull request and on pushes to `main` (and can be started by hand). It is the
   full-suite gate:
   - `test (git-hook)`, `test (hooks-and-config)` and `test (product)` (Windows, Python 3.12, in
     parallel): `ruff check .` and `pytest -m "not slow"`. `git-hook` is `tests/test_git_hook.py`,
     `hooks-and-config` is `tests/test_hooks.py` and `tests/test_repo_config.py`, and `product` is
     everything else, run with `pytest-xdist`.
   - `test (git-hook)` is path-filtered: a pull request that touches none of its paths skips it
     (the list is in `.github/scripts/ci_groups.py`). The other two groups always run.
   - `ci-passed`: fails unless the path filter and every test group that ran succeeded.
   - `secret-scan` (Linux): gitleaks scans the full git history and fails on any finding. It first
     checks itself against a fake secret. Do not add a gitleaks config or ignore file. It does not
     cover everything: see [known issues](docs/known-issues.md).
4. Get an independent review against the Principles in `CLAUDE.md`. For detector, defense and
   result-calculation logic the review includes mutation testing: break the code on purpose and
   check that a test fails. There a surviving mutation is blocking. Elsewhere, at most 5 mutants,
   run once.
5. Merge with squash and merge, never a merge commit. A session never merges: it stops when CI is
   green on the exact head commit of its open pull request, and the repository owner decides.

No force-push.

GitHub does not enforce green CI before merge on this repository, and `gh pr merge` is auto-allowed
by the git command hook, which cannot check CI or the review. Checking both is a rule people
follow. Before the repository goes public, GitHub rules that require passing checks must be set.
The checks to require are `ci-passed` and `secret-scan` only: `test (git-hook)` does not run on
every pull request.

## Commit messages

Start with a type, such as `feat:`, `fix:`, `test:`, `docs:`, `plan:`, `chore:`, `ci:` or
`style:`. Say what changed in the first line, and why in the body when the first line does not
already say it. Keep commits small, one or more per task.

## Local setup

You need Python 3.12. In PowerShell, from the repository folder:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest
.venv\Scripts\python -m ruff check .
```

The install brings the development tools: `pytest`, `pytest-xdist` and `ruff`. Plain `pytest` skips
the slow test and the hook tests (those in the `git-hook` and `hooks-and-config` groups). For a quick
local check before a push, run `.venv\Scripts\python -m pytest -m "not slow"`, which includes the
hook tests; `-m hook` runs only those. CI is the full-suite gate.

Snitch ships no agent. `snitch run` and the slow end-to-end test need `SNITCH_AGENT_FILE`: the path
of `doc_assistant.py` in a clone of the private repository `Snitch-vulnerable-agent`. Without it the
tests of DocAssistant's own behaviour are skipped (CI too); set it and run `pytest` again to run them.

A bare `.venv\Scripts\snitch.exe` (or `.venv\Scripts\python.exe -m snitch`) in a terminal opens a guided
start screen (spec Task 25): a status line with selectable model and agent file, a menu for a run, a
comparison, the dashboard and help, and live progress. `snitch run`, `compare` and `view` work as
before.

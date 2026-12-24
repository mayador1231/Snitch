# Contributing

## Workflow

1. Use one branch per task.
2. Open a pull request and fill in [the template](.github/pull_request_template.md).
3. CI runs on every pull request and on pushes to `main` (and can be started by hand). It is the
   full-suite gate:
   - `test (<os>, <n>/<N>)` (Windows, Ubuntu and macOS, Python 3.12, in parallel): `ruff check .`
     and `pytest -m "not slow"`, run with `pytest-xdist`. Each OS splits the suite into N shards
     with `--shard n/N`, so every test runs once per OS; a new test file needs no entry anywhere.
     The first shard of each OS also runs the installed `snitch` command.
   - `ci-passed`: fails unless every shard succeeded.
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

GitHub enforces green CI before merge: the active ruleset "Protect main" covers the default branch
with no bypass actors. It requires a pull request (0 approving reviews) and the checks `ci-passed`
and `secret-scan` on an up-to-date branch, and blocks branch deletion and force pushes. GitHub
cannot check the review above, and neither can the permission prompt for `gh pr merge`, so the
review is a rule people follow.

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
the slow test and the hook tests. For a quick
local check before a push, run `.venv\Scripts\python -m pytest -m "not slow"`, which includes the
hook tests; `-m hook` runs only those. CI is the full-suite gate.

Snitch ships no agent. `snitch run` and the slow end-to-end test need `SNITCH_AGENT_FILE`: the path
of `doc_assistant.py` in a clone of the private repository `Snitch-vulnerable-agent`. Without it the
tests of DocAssistant's own behaviour are skipped (CI too); set it and run `pytest` again to run them.

A bare `.venv\Scripts\snitch.exe` (or `.venv\Scripts\python.exe -m snitch`) in a terminal opens a guided
start screen (spec Task 25): a status line with selectable model and agent file, a menu for a run, a
comparison, the dashboard and help, and live progress. `snitch run`, `compare` and `view` work as
before.

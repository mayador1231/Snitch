# Contributing

## Workflow

1. Use one branch per task.
2. Open a pull request and fill in [the template](.github/pull_request_template.md).
3. CI runs on every pull request and on pushes to `main` (and can be started by hand). It is the
   full-suite gate:
   - `test (<os>, <n>/<N>)` (Windows and Ubuntu, Python 3.12, in parallel): `ruff check .`
     and `pytest -m "not slow"`, run with `pytest-xdist`. Each OS splits the suite into N shards
     with `--shard n/N`, so every test runs once per OS; a new test file needs no entry anywhere.
     The first shard of each OS also runs the installed `snitch` command.
   - `install (<os>)` (Windows and Ubuntu): runs the README's install line with only a Python that
     uv downloads itself, then the installed command.
   - `ci-passed`: fails unless every shard and every install succeeded.
   - `secret-scan` (Linux): gitleaks scans the full git history and fails on any finding. It first
     checks itself against a fake secret. Do not add a gitleaks config or ignore file. It does not
     cover everything: see [known issues](docs/known-issues.md).

   macOS has its own workflow, `macOS`: the whole suite, the installed command and the install
   check in one job. It runs nightly, by hand, and on pull requests that change the terminal
   screen, its tests or the probe files. It is not a required check and nothing depends on it, so a red run
   there does not block a merge.
4. Get two independent reviews of the same commit against the Principles in `CLAUDE.md`: a spec
   review (does it do what the task says) and a quality review (code and security). A small change
   to text, config or one line needs only the quality review. For detector, defense and
   result-calculation logic and for every security check, the quality review includes mutation
   testing: break the code on purpose and check that a test fails. It is one full run per task, at
   most 50 mutants, and there a surviving mutation is blocking. Elsewhere, at most 5 of the 50.
   After a fix that adds only tests, the earlier reviews still count for the new commit once the
   reviewer that reported the gap confirms the new tests.
5. Merge with squash and merge, never a merge commit. A session stops when CI is green on
   the exact head commit of its open pull request, and the repository owner decides: the session
   merges only after the owner approves.

No force-push.

GitHub enforces green CI before merge: the active ruleset "Protect main" covers the default branch
with no bypass actors. It requires a pull request (0 approving reviews) and the checks `ci-passed`
and `secret-scan` on an up-to-date branch, and blocks branch deletion and force pushes. GitHub
cannot check the reviews above, and neither can the permission prompt for `gh pr merge`, so the
reviews are a rule people follow.

## Commit messages

Start with a type, such as `feat:`, `fix:`, `test:`, `docs:`, `plan:`, `chore:`, `ci:` or
`style:`. Say what changed in the first line, and why in the body when the first line does not
already say it. Keep commits small, one or more per task.

## Local setup

You need Python 3.12 and git 2.41 or later (the reviewer agent's diff command uses `--attr-source`).
From the repository folder, make the virtual environment and activate it once per window, then run the
last three commands, which are the same on every system:

```shell
py -3.12 -m venv .venv             # Windows, PowerShell
.venv\Scripts\Activate.ps1

python3.12 -m venv .venv           # macOS and Linux
source .venv/bin/activate

python -m pip install -e ".[dev]"  # every system
python -m pytest
python -m ruff check .
```

On Ubuntu 24.04, `python3.12 -m venv` needs a system package first: `sudo apt install python3.12-venv`.

If PowerShell refuses the activation script, run `Set-ExecutionPolicy -Scope Process RemoteSigned`
first; it holds for that window only. Start `claude` from the activated shell: its hooks need
`python` on PATH.

The install brings the development tools: `pytest`, `pytest-xdist` and `ruff`. Plain `pytest` skips
the slow test and the hook tests; `-m hook` runs only the hook tests. Before a push, run only the
tests related to your change: the ones you touched, the ones that cover what it could break, and the
existing tests of code that calls what you changed. Name the files and add `-m "not slow"` to include
their hook tests, for example `python -m pytest tests/test_attacks.py -m "not slow"`. Also run
`python -m ruff check .` and the other quick CI checks that need no install and no live system. Do
not run the full suite locally: CI is the full-suite gate. If CI fails, fix only the cause, then run
the failed tests, the tests of what the fix touched, and ruff.

Snitch ships no agent for `snitch run`; `snitch mcp attack` brings its own small one (`mcp_agent.py`). `snitch run` and the slow end-to-end test need `SNITCH_AGENT_FILE`: the path
of `doc_assistant.py` in a clone of the private repository `Snitch-vulnerable-agent`. Without it the
tests of DocAssistant's own behaviour are skipped (CI too); set it and run `pytest` again to run them.

A bare `snitch` (or `python -m snitch`) in a terminal opens a guided
start screen (spec Task 25): a status line with selectable model and agent file, a menu for a run, a
comparison, the dashboard and help, and live progress. `snitch run`, `compare` and `view` work as
before.

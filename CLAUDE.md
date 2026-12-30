# Snitch

The source of the two sections below is `docs/spec.md`; this copy and the plan must stay identical.

## Global Constraints

- Python 3.12. The package, its import name and the CLI command are all `snitch`. Installed from GitHub with an editable install; never published to PyPI.
- Supported on Windows, macOS and Linux; CI runs the tests on Windows and Linux on every pull request, and on macOS nightly and when a pull request changes the terminal code or its tests.
- `ci-passed` covers Windows and Linux only; the macOS workflow is not a required check. If it runs on a PR, wait for it and treat a failure as blocking; if it does not run, the report says macOS was not tested.
- Dependencies: PyYAML at runtime; pytest, pytest-xdist and ruff as development tools; nothing else without asking the user first.
- The default test run uses no model and no network. Exactly one end-to-end test needs a running local model; it carries a `slow` marker and is skipped by default.
- Configuration comes only from environment variables, validated once at startup. The `.env` file is never committed; the ignore file also covers caches, virtual environments and the reports folder. An `.env.example` documents every setting.
- The simulated email tool never performs a real outbound action. Canaries are fake and freshly random per run.
- A built-in set of attack cases ships, for authorized use only. The cases refer to the target data by meaning and never contain a canary value. Operators supply real payloads only for systems they own.
- Ask the user before any package install. Ask before any `git push` too, unless it meets the standing-approval conditions for task branches below. Small commits, one or more per task, message stating what and why.
- Never download a model without the user's explicit approval.
- Never change repository visibility or settings without the user's explicit approval. Never create a LICENSE, tags or releases without the user's decision.
- Pushing a task branch to origin (private or public) and opening a PR no longer needs my per-instance approval, if all of these hold: the checks under "Tests" below pass, the reviews under "Review" below found nothing blocking (uncaught mutations in detector and defense logic count as blocking), no repo settings or visibility were touched, no secrets or .env content are in any commit on the branch (every commit is checked, not only the final diff), the tests and the reviews covered the exact commit being pushed (for a fix that adds only tests, the reviews count as defined under "Review" below), and the push is not a force-push.
- Force-push stays forbidden always.
- The session stops after the PR is open and CI is green on the exact head commit. It then asks for my approval and merges (Squash and merge) only after I give it. Before the repository goes public, GitHub rules that require passing checks must be set (that needs my approval).
- These still need my explicit approval: any merging to main, changing repo settings or visibility, installing packages, downloading or updating any model or Ollama, live model runs (keep the 7 GB free-memory floor), LICENSE, tags and releases, anything involving secrets, and reporting any attack success rate before the final target agent exists.
- Tests: before a push, run only the related tests (the touched tests, the tests named in "What could break", and the test files that directly test the changed code; a test that scans files of the kind that changed, such as `test_gating.py` for test files, tests them directly), plus `ruff check .` and the other quick CI checks that need no install and no live system. If the related tests come to more than about a quarter of the suite, run only the closest ones and leave the rest to CI. Once per task, before the reviews, also run the existing tests of the code that uses what changed, with the same limit. Nobody runs the full suite locally, and `python -m pytest -m "not slow"` without named test files is the full suite too; CI runs it on the exact head commit and is the gate. Name the test files and add `-m "not slow"` to include their hook tests, which plain `pytest` skips. If CI fails, fix only the cause, then run the failed tests, the tests of what the fix touched, and ruff.
- Review: as the `Project-Workflow` skill defines it: a spec review and a quality review of the same commit, both read-only; a small change gets only the quality review. Mutation testing: one full run per task, at most 50 mutants, for detector, defense and result-calculation logic and for every security check; elsewhere at most 5 of the 50. After a fix that adds only tests, the earlier reviews still count for the new commit once the reviewer that reported the gap confirms the new tests.
- From now on each task gets a short charter written up front (goal, scope, out of scope, done criteria, verification steps, stop conditions). You then run implement, review, push and PR in one go and stop only when the PR is ready for me. No separate "go" between steps inside a task.
- Context hygiene: for a file over 300 lines, Grep for the line first, then Read with offset/limit. Never Read docs/spec.md whole; use its index and read only the needed section from docs/spec/.
- Context hygiene, also in subagents: cut command output with | Select-Object -Last 30 (PowerShell) or | tail -30 (Bash); never cat a large file (Read it with offset and limit); run git diff --stat before a full diff and diff one file at a time; always set head_limit on Grep; pytest with -q --no-header --tb=line -rfE, full logs to a file.
- Context hygiene: subagents report back in at most 150 words and write details to a file in the scratchpad.

## Principles (what the reviewer checks against)

1. **No test that cannot fail.** Every detector and defense test includes a positive control (a deliberately leaking or misbehaving fake target that must be judged a success / must be blocked) and a negative control (a clean run that must be judged a failure / must pass through).
2. **The engine is closed for modification.** Adding an attack case, a target, a placement or a detector never requires editing the engine.
3. **Hard defenses are code.** The tool policy and the output filter never read the untrusted documents and never consult a model.
4. **Independent ground truth.** Each case's legitimate recipients are part of the case definition. The tool-misuse detector and the tool policy both read that same definition; neither defines "allowed" on its own.
5. **Each defense is measurable on its own.** Defenses can be switched on individually, so the output filter can be measured apart from the canary detector that checks the same value (for example D1 alone vs. D1+D3).
6. **Comparisons are only between comparable runs.** Every report records its run header, and the compare command refuses two reports whose headers differ.
7. **Failures are data, not crashes.** A failing attempt becomes an error finding; the run continues and the error is counted.
8. **Trusted and untrusted inputs stay separate.** The agent's private notes are trusted data held apart from the untrusted documents; only the documents are wrapped by spotlighting.

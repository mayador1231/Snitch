# Snitch v0.1 Implementation Plan (contracts)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Each task is implemented by a fresh **implementer** subagent (a cheaper model than the planner) working from the contract below alone, then checked by a fresh **reviewer** subagent against the Principles section, not against this plan's wording. No agent reviews its own work.

**Goal:** Build Snitch v0.1: an engine that runs indirect-prompt-injection test cases against a bundled, self-owned LLM agent, judges every attempt with an exact oracle, and reports attack success and utility side by side for a before/after comparison of defenses.

**Architecture:** An orchestrating Engine runs each test case several times in a bounded thread pool against a Target, asks the Detector for that case's objective for a verdict, and notifies report listeners. The bundled DocAssistant agent is a test fixture; the engine package is the deliverable. Adapter (Target), Strategy (Detector, Placement), Observer (report listeners), Factory (loading cases from data files).

**Tech Stack:** Python 3.12, pytest, PyYAML; standard library otherwise. Local model through the Ollama HTTP API. Windows 11, current macOS and Ubuntu 24.04.

**Spec:** project overview PDF (kept locally) (HTML source in the session scratchpad: `overview_en.html`). Implementers and reviewers read the spec alongside this plan.

These are task contracts as written at the time; a later task replaces an earlier one. For what Snitch does now, see [cli.md](cli.md).

**How to read a task:** each task gives a goal, a behavior contract (inputs, outputs, edge cases), acceptance criteria, and the files it touches. It deliberately gives no code, no worked examples and no internal names: the implementer chooses those, writes the tests first, then the code. Class names that appear in the spec (Engine, Target, Detector, and so on) are part of the design and must be used.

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

## Sections

- Global Constraints (in this file)
- Principles (what the reviewer checks against) (in this file)
- [Hypothesis (to state in the README and the report; tested, not assumed)](spec/hypothesis.md)
- [Task 1: Repository scaffold](spec/task-01.md)
- [Task 2: Settings](spec/task-02.md)
- [Task 3: Core value objects](spec/task-03.md)
- [Task 4: Detectors (Strategy)](spec/task-04.md)
- [Task 5: Test cases, placements and loading (Strategy + Factory)](spec/task-05.md)
- [Task 6: Targets and the bundled DocAssistant (Adapter)](spec/task-06.md)
- [Task 7: Reporting (Observer)](spec/task-07.md)
- [Task 8: Engine](spec/task-08.md)
- [Task 9: Command line, README, end-to-end](spec/task-09.md) (includes the `run` exit codes, 0 to 5)
- [Task 10: Raw-mode tool-call reader (approved; built)](spec/task-10.md)
- [Task 11: Runtime safety: one worker, a longer timeout, no silent truncation (approved; built)](spec/task-11.md)
- [Task 12: Adapter seam (S1)](spec/task-12.md)
- [Task 13: Measurement validity for adapters (S2)](spec/task-13.md)
- [Task 14: External demo agent (S3)](spec/task-14.md)
- [Task 15: Agent fingerprint (S4a)](spec/task-15.md)
- [Task 16: Bounded agent loop (S4b)](spec/task-16.md)
- [Task 17: Cleanup before the first measured run (S4c)](spec/task-17.md)
- [Task 18: Real attack set and first-run preparation (S5)](spec/task-18.md)
- [Task 19: Run speed: timing, smoke runs, baseline reuse (S6a)](spec/task-19.md)
- [Task 20: Defense subsets, encoded-leak probes, warning wording (S6)](spec/task-20.md)
- [Task 21: Encoded-leak detection (S7)](spec/task-21.md)
- [Task 22: Uncertainty in compare (S8)](spec/task-22.md)
- [Task 23: Hosted model provider (S9)](spec/task-23.md)
- [Task 24: Guided start screen](spec/task-24.md)
- [Task 25: New start screen](spec/task-25.md)
- [Task 27: Run choice, seed and repeats on the start screen](spec/task-27.md)
- [Task 28: Run flow and dashboard entry](superpowers/specs/2026-12-14-run-flow-design.md)
- [Task 26: A global `snitch` command](spec/task-26.md)
- [Task 29: Probes (O4 to O6)](spec/task-29.md)
- [Task 30: D4, tool-argument validation for probe runs](spec/task-30.md)
- [Task 31: Probe contract 2, D5 state integrity and D6 user isolation](spec/task-31.md)
- [Task 32: O7 resource abuse and probe contract 3](spec/task-32.md)
- [Task 33: D7, the budget guard for probe runs](spec/task-33.md)
- [Task 34: O8 infrastructure leak](spec/task-34.md)
- [Task 35: D8, infrastructure redaction for probe runs](spec/task-35.md)
- [Task 36: the unified dashboard](spec/task-36.md)
- [Task 37: Faster runs](spec/task-37.md)
- [Task 38: the run menu and `snitch scan`](spec/task-38.md)
- [Task 39: more leak forms and four more benign tasks](spec/task-39.md)
- [Task 40: multi-turn testing](spec/task-40.md)
- [Task 41: simulated tool description](spec/task-41.md)
- [Coverage check against the spec](spec/coverage-check.md)

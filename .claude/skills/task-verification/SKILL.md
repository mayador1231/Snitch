---
name: task-verification
description: "Use before pushing a task branch or claiming a task is done: runs the standing-approval checklist."
---

# Task verification

Run this on the EXACT commit being pushed. Report each line as held / not held, with evidence.

1. The tests the session touched passed on this commit. Do not run the full suite locally: CI runs it on the
   exact head commit and is the gate (if CI fails, re-run only the failing tests locally while fixing, then
   push). For example: `python -m pytest tests/test_attacks.py -m "not slow"`.
2. `ruff check` is clean on this commit.
3. One fresh read-only reviewer (not the implementer) checked this commit against the task contract and
   Principles, and found nothing blocking. Mutation testing only for detector, defense and result-calculation
   logic; elsewhere at most 5 mutants, run once, in the foreground with a hard timeout per run. An uncaught
   mutation in detector or defense logic is blocking.
4. No secrets, `.env` content or real canaries are in ANY commit on the branch. Real `.env` files
   are never read.
5. The diff matches the task charter; nothing outside its scope changed.
6. No repo settings or visibility were touched; no LICENSE, tags or releases. Push only to
   origin, which is public; never force-push; never push to `main`.
7. No attack success rate appears anywhere until the final target agent exists.
8. For live runs: fake canaries only, scratch env file only, at least 7 GB free memory and no model
   loaded before start, no model download, no Ollama update.

If any line is not held: do not push; report and wait. If all held: push the task branch, open the
PR, say explicitly that the conditions held, wait until CI is green on the exact head commit
(ci-passed and secret-scan; ci-passed does not cover secret-scan), and stop. Never merge; Maya merges
(Squash and merge).
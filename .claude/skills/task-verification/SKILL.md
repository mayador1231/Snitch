---
name: task-verification
description: "Use before pushing a task branch or claiming a task is done: runs the standing-approval checklist."
---

# Task verification

`CLAUDE.md` is the source of the rules; if this list and `CLAUDE.md` differ, follow `CLAUDE.md`.

## Before the push

Run this on the EXACT commit being pushed. Report each line as held / not held / not applicable, with evidence.

1. The tests related to the change passed, as defined under "Tests" in `CLAUDE.md`, and so did `ruff check .` and the other quick CI checks that need no install and no live system. The full suite was not run locally: CI runs it and is the gate.
2. The reviews defined under "Review" in `CLAUDE.md` covered this commit and found nothing blocking. An uncaught mutation in detector or defense logic is blocking.
3. No secrets, `.env` content or real canaries are in ANY commit on the branch. Real `.env` files are never read.
4. The diff matches the task charter; nothing outside its scope changed.
5. No repo settings or visibility were touched; no LICENSE, tags or releases. The push goes only to a task branch on origin, which is public; never to `main`, and never a force-push.
6. No attack success rate is reported anywhere until the final target agent exists.
7. Live model runs: Maya explicitly approved them; fake canaries only, scratch env file only, at least 7 GB free memory and no model loaded before start, no model download, no Ollama update.

If any line is not held: do not push; report and wait.

## After the push

1. Open the PR and say explicitly that the conditions held.
2. Wait until `ci-passed` and `secret-scan` are green on the exact head commit; `ci-passed` does not cover `secret-scan`. If the macOS workflow runs on the PR, wait for it too and treat a failure as blocking; if it does not run, say that macOS was not tested.
3. Stop and ask Maya for approval to merge. Merge (Squash and merge) only after the approval is given. If the branch must first be updated from `main`, wait for green CI on the new head commit.

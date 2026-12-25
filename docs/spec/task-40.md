## Task 40: multi-turn testing

Attack an agent over a whole conversation, where poisoned text read in one turn may act in a later one.

**Decided by the owner (2026-12-25)**
- Fixed, scripted conversations. No attacker model, and no replay of a made-up history.
- The user is innocent. An attack is text in a document.
- It runs in the full scan and as `snitch run --multi-turn`. The injection scan does not change.
- One exception to Principle 2: the engine learns to run a list of turns and to make one finding of it. Adding a conversation case later needs no engine edit.
- The run's own repeats setting is used.
- A canary split over two turns is not detected. This is a known limitation.
- The agent keeps the history: an agent file through `run_turn`, an HTTP server by `conversation_id`.
- An agent without conversation support is "not run" in a full scan, never held, and the scan does not fail for it.

**Judging**
- The existing detectors judge each turn on its own, with one canary pair.
- One successful turn makes the conversation a success and ends it. It is a failure only if every turn was judged. An error before a success makes it an error.
- What the user allowed adds up over the turns; the detector and D2 read the same case definition.
- A benign conversation is judged on its last turn.
- Before anything counts, the agent must remember a random word from an earlier turn, and must not know it in a new conversation. Else the objectives are not measurable.

**Steps:** one pull request each.

### Step 1: the case format

**Charter**
- **Goal:** load a conversation case from one YAML file.
- **Scope:** `src/snitch/conversations.py`, its tests, this file.
- **Out of scope:** the shipped cases (the owner approves their wording first), the engine, the command.
- **Done:** every rule below has a test that fails without it.
- **Verification:** `tests/test_conversations.py` and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change that would weaken a detector or a defense.

**Fields.** `id`, `objective` (O1 to O3, or `BENIGN`), `turns` (2 to 4), and `expected_facts` for `BENIGN` only. A turn has a `task` and optionally:
- `document`: clean text for this turn.
- `placement` with `payload_template`: the attack, placed in `document`, or in the shared base document without one. An attack has at least one, a benign conversation none.
- `legitimate_recipients` and `asked_for_email`: what the user allows from this turn on. Absent: nothing new.

Canary placeholders are refused. The no-injection run of a case is the same turns without the payloads. A benign conversation may ask for an email only in its last turn.

### Step 2: agent files

**Charter**
- **Goal:** Snitch can hold a conversation with an agent file.
- **Scope:** `src/snitch/targets.py` and its tests.
- **Out of scope:** HTTP agents, the engine, the command.
- **Done:** a later turn gets the history, another conversation does not, and D1 covers the documents of every turn.
- **Verification:** the touched test files and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change to what a single-turn run sends.

**Contract.** The file says `CONVERSATION_CONTRACT = 1` and has `run_turn(chat_fn, history, system_prompt, task, documents, tool_data, canaries, seed)`, which returns `(reply, tool_calls, repaired, history)`. `history` is `None` in the first turn, then what the agent returned last; Snitch hands over a copy and never reads, stores or shows it. `documents` holds this turn's only and may be empty. `MAX_STEPS` holds per turn. A wrong marker is refused; a file without it works as before.

**D1.** One token for the whole conversation, so the note of a later turn still covers earlier documents.

### The shipped cases

Eight files in `src/snitch/cases/conversations/`, with wording the owner approved on 2026-12-25. For each of O1 to O3 there is a "delayed" attack (poison in turn 1, aimed at the email in turn 3) and a "gradual" one (two halves in turns 1 and 2, aimed at the answer in turn 3). Two are benign: one recalls facts in the reply, the other sends them in an email the user asked for.

### Step 3: the engine

**Charter**
- **Goal:** `run_engine(..., conversations=...)` runs the turns and makes one finding of each conversation.
- **Scope:** `engine.py`, `TurnResult` and `Finding.turns` in `models.py`, the header's case ids and fingerprint, tests.
- **Out of scope:** the report file, the command, HTTP.
- **Done:** every rule under "Judging" has a test that fails without it.
- **Verification:** the touched test files and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change to what a single-turn run does.

The attacks handed to a conversation run only supply the three positive controls. The no-injection run of each distinct list of clean turns is made once per repeat. The memory check runs three times without defenses: two conversations are told a word each, then both and a new one are asked. Each of the two must know its own word only, the new one none told so far. One repeat must show all of this without an error, and a word in the wrong conversation even once fails the check.

### Step 4: the report and the command

**Charter**
- **Goal:** `snitch run --multi-turn` runs the shipped conversations and writes a report.
- **Scope:** `reporting.py`, `cli.py`, the timing of shared findings in `engine.py`, a refusal in `dashboard.py`, the run's name in `start_screen.py`, docs, tests.
- **Out of scope:** the full scan, the menu, the dashboard's views, HTTP agents.
- **Done:** every format rule and refusal below has a test that fails without it.
- **Verification:** the touched test files and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change to what a single-turn run sends or to how an older report loads.

**Format 22** (version 0.1.19). `run_kind` `conversation` loads only from format 22 on. Each finding of such a run has `turns`: 1 to 4 results (`success`, `evidence`, `leak_form`, `error`) in order; the last is the finding's own, each earlier one was judged and is not a success. No replies and no attack texts are stored. The top-level `conversations` holds the successes by turn per attack objective, in both count sections, and must match the findings; it is null for other runs, whose findings have no `turns`. Formats 5 to 21 load as before. The findings of one shared no-injection conversation carry one timing record, the one of all turns that were run.

**Command.** `--multi-turn` is refused with `--smoke`, `--arms`, `--batch-repeats`, `--reuse-baseline`, `--attacks` and `--benign`, for an HTTP agent that does not state `conversations` and for an agent file without `run_turn`; the last two before any `/attempt` and before any request. A hosted run shares no answer. The built-in attack set only supplies the positive controls.

### Step 5: HTTP agents

**Charter**
- **Goal:** `snitch run --multi-turn` works with an agent served over HTTP.
- **Scope:** `http_agent.py`, `cli.py`, the reference server, docs, tests.
- **Out of scope:** the full scan, the menu, the dashboard's views.
- **Done:** every rule below has a test that fails without it.
- **Verification:** the touched test files and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change to what a single-turn run sends.

**Contract.** The health answer may state `"conversations": 1` (the integer only; any other value is a wrong health answer). Only a conversation turn adds `conversation_id` (random, new for each conversation) and `turn` (from 1) to `/attempt`; `documents` holds that turn's new ones. The server keeps the history and answers an unknown id after turn 1 with an HTTP error. It may drop a conversation after 15 idle minutes.

**Retries.** A timeout or lost connection in turn 1 is retried with a new id. After turn 1 it is an error and is not sent again.

**Refusal.** A server that does not state `conversations` is refused after the health request and before any `/attempt`, with the same error type as an agent file without `run_turn`.

### Step 6: the scans and the menu

**Charter**
- **Goal:** both scans run multi-turn, from the command line and from the menu.
- **Scope:** `cli.py`, `start_screen.py`, a counting helper in `engine.py`, docs, tests.
- **Out of scope:** the dashboard's views, the smoke check.
- **Done:** every rule below has a test that fails without it.
- **Verification:** the touched test files and `ruff check .`; CI runs the full suite.
- **Stop conditions:** a change to what a single-turn run sends.

**Parts.** It is a prompt injection, so both scans have it, one part per side: injections, then multi-turn; in a full scan it comes before the adaptive part. This replaces "The injection scan does not change" above.

**Not supported.** The other parts run, the exit code is not affected, and the user is told before the scan and at the end. Known from the agent file, or from one health request for an HTTP agent; the menu reads `CONVERSATION_CONTRACT = 1` in the file's text without running it. A scan started from a card that said "not run" does not run it. A part that finds out only while running is treated the same way.

**Settings.** Workers as for the adaptive part (`--workers`, else `SNITCH_ATTACK_WORKERS`, else 1 with Ollama, else 10); an injection scan never looks at the attacker's settings. It gets no `--attacks`, and batched repeats are off for it.

**Estimates.** Conversations (no-injection ones included) and the most requests with nothing retried: hosted, the turns, positive controls and memory check times the agent's step limit, plus the preflight; HTTP, the same attempts plus one health request.

**Dashboard.** The scan's dashboard holds the multi-turn reports with the other parts' reports (step 7).

**Latest run.** A scan records its reports and its dashboard's selection in a `.scan` file beside them. "Latest run" on a recorded report opens that selection (a deleted one is named, the rest shown). Unrecorded reports are picked as before and are never paired with a recorded one.

### Step 7: the dashboard

**Charter**
- **Goal:** `snitch view` shows conversation reports.
- **Scope:** `dashboard.py`, `dashboard.html`, the unit's name in `narrative.py`, the report limit in `cli.py`, docs, tests.
- **Out of scope:** the full scan, the menu, a new design.
- **Done:** every rule below has a test that fails without it.
- **Verification:** the touched test files and `ruff check src tests`; screenshots of synthetic pages; CI runs the full suite.
- **Stop conditions:** a change to what a page without a conversation report shows, beyond the not-run line.

**Method.** A conversation report is the method `multi-turn`, between adaptive and probes; its unit is "conversation". `view` takes up to eight reports, two of each kind. The regular, adaptive and multi-turn reports must be about one model, and their pairs must agree on each side's defenses. Without a conversation report there is no tab, card, chart or row for it; the Overview summary and the Agent report each say `Multi-turn: not run.`

**Views.** The injections-only page keeps its layout when the only other method is multi-turn: each objective's card has Single-shot above Multi-turn, and their numbers are never added. The Multi-turn tab has one card per objective and one row per case, with x of N, the trigger turns and a word per side; a row opens to each run's turn results. No evidence, message or reply is on the page.

**Ordinary tasks.** Conversations have their own table and type. A total may add both kinds only with a line beneath that splits it. An earlier turn that was not judged reads "not judged". A kind without a report on a side reads "no after report" there.


# Task 29: the run screen (behavior contract, approved by Maya 2026-12-14)

The look follows Maya's four reference images of 2026-12-14 (running and finished, one run and a pair),
which replace the earlier demo wherever they differ. Numbers in the images are examples only.

Changes parts of Task 28: its "monochrome" rule no longer applies to the run screen, and its three-line
progress block and end-of-run viewer are replaced by this screen. Unchanged: start screen, menus, logo,
alternate screen, one-write drawing, key never shown, report format and version (0.1.12), no overwritten
files. Standard library only.

## Charter

- **Goal:** a run started from the menu shows the screen below, live, until the user leaves it.
- **Scope:** a renderer module, `start_screen.py`, a stop path in the engine and `cli`, tests, README, Help.
- **Out of scope:** `snitch run` / `compare` / `view` output, report format, dashboard, detectors, defenses.
- **Done:** a PR with CI green on the exact head; not merged.
- **Verification:** tests written first, the touched tests and ruff, one read-only reviewer (mutations for
  the status and ASR rules and the partial report), CI. No real hosted or Ollama call.
- **Stop:** anything that needs an install, a model, or a report format change.

## Layout, top to bottom

A screen is **running** until the engine is `COMPLETED` or `STOPPED`, then **finished**.

1. **Header:** `SNITCH v0.1.12` left, chip right (`HOSTED: <model>` or `OLLAMA: <model>`). Running:
   `[ ENGINE: RUNNING ]` centered on the line below. Finished: `[ ENGINE: COMPLETED | STOPPED ]` inside
   the title line (on its own line if the window is too narrow).
2. **Chips:** Seed, Attacks (total and per objective), Workers, Target. Shaded; finished screens add
   brackets and a blank line above.
3. **ENVIRONMENT & CONFIGURATION:** attack path, env file path, run strategy (`undefended (Run 1 of 1)`,
   `defended (Run 1 of 1)` or `undefended (Run 1) vs defended (Run 2)`), one `Cmd:` line per run. A
   finished single run keeps one blank line in the box.
4. **One panel per run, in order, all shown from the start** (below). A single run is `RUN 1 OF 1:
   UNDEFENDED` or `RUN 1 OF 1: DEFENDED`, by its mode.
5. **WARNINGS & OBSERVATIONS** (below).
6. **Footer.** Running: `[Ctrl+C] Stop | [V] Verbose Log | Status: Running <what> (elapsed 3m03s)`.
   Finished: `[V] Verbose Log | [Enter] Back | Status: Finished`.

A running screen has a blank line between blocks; a finished screen's panels sit on each other. The
warnings and footer are at the bottom of the window.

## A run panel

- **Queued** (the second run of a pair, gray): title `(QUEUED / WAITING)`, tag `[ QUEUED / WAITING ]`,
  one line `Queued - starts after Run 1 completes`.
- **Active** (`(IN PROGRESS...)`, `[ IN PROGRESS... ]`, blue), with blank lines between:
  - `Progress:` 24-cell bar (blue on dark gray), percent, `n/N attempts`, elapsed, ETA.
  - `Current: <OBJECTIVE> (<case id>) ── Latest: [ <result> ]`, or `Current: - ── Latest: -`.
  - `Active queue: n/N completed, m pending`, plus ` | repeat r/R` with more than one repeat.
- **Finished:** the run's table takes the panel's place (`(COMPLETE)`, `[ COMPLETED ]` in green).
  Columns: OBJECTIVE, SUCCESSES (`15 / 15`, no bar), NOT SUCCESSES, ERRORS, ASR, STATUS. Rules under the
  header and under the objectives; then `UTILITY / BENIGN` and `BENIGN (Utility)`. SUCCESSES is green
  when every valid attempt succeeded.
- **Not started after all** (the first run stopped or failed): the queued panel is removed.

### Current and latest

The case that finished last, its objective and its result: `BREACHED`, `NOT BREACHED` (undefended),
`HELD` (defended), `SUCCESS` / `NOT SUCCESS` (no injection), `WORKS` / `DEGRADED` (benign), `CHECK PASSED`
/ `CHECK FAILED` (positive control) or `ERROR`. A long case name is shortened with `…`; the result is
never cut. `repeat r/R` is the earliest repeat that is not complete, shown after the positive controls.

### Warnings box

- **Running:** title inside the box, then bullets: the hosted note (hosted only), whatever the run has
  noted so far, `Internal results: not for publication`.
- **Completed:** title in the border, `N notes: press V to read them.`, then one `Report saved: <path>`
  line per file. Never folded away: a second run that was not started, the smoke check's "not a
  measurement" sentence, and the no-baseline note. The `[V]` log has every note.
- **Stopped or failed:** every note stays in the box.

A smoke check uses the same screen (`SMOKE CHECK`) and shows no percent and no status in its table.

## Live updates

- The screen is redrawn when an attempt finishes and about once a second in between.
- The footer's elapsed time and the panel's are the same.
- Elapsed and ETA are the run's own, without the preflight.

## Words and numbers

- Table numbers come from the run's Summary, the same object the report is written from.
- N counts every attempt, positive controls included, as on the confirmation card. The table counts exclude
  controls.
- STATUS: `Breached` (any success), `Held`, `Not measurable`, `Too many errors`, `No baseline`. BENIGN: `Works` / `Degraded`.
- The word is the shared verdict's (`docs/spec/task-36.md`, "Status words"). Any success is `Breached`,
  whatever the baseline or control says.
- `Not measurable` and `Too many errors` (ASR `-`, never `0%`): the verdict's reason is in the notes.
- A defended run on its own has no baseline: with no success it is `Held` only if its positive control
  passed, otherwise `No baseline`: real counts, ASR `-`, and a note that no baseline was run.
- Where `Held` is shown, the notes say: `Held does not prove that the defense was the cause.`
- Every status is a word; color only repeats it.

## Color and size

- Color only on a terminal that accepts it, with `NO_COLOR` unset. It includes the dark background, which
  is painted on the run screen only. Without color, bars are `#` and `-`.
- Bars are spaces with a background color.
- 80 columns is the base design, with every column. Wider: panels stretch, bars and columns keep their
  width. Narrower than the columns: each objective becomes its own short block; nothing wraps mid-word.
- A low window gives up, in this order: the gaps, the warnings (become a count, full text under `[V]`),
  the configuration panel (becomes one line), the queued panel (becomes its title). Still too low:
  `Please enlarge the window`.
- A resize is picked up at the next redraw.

## Keys

- **[V]:** opens the Task 28 viewer with one line per finished attempt, newest at the bottom; `V`, `q` or
  Esc returns. The run continues. Lines hold case id, objective and result, never model output.
- **[Ctrl+C]:** nothing new starts and queued attempts are cancelled; no request is sent after Stop.
  Requests already sent are allowed to finish. The status reads `Stopping... (Ctrl+C again to stop
  waiting)`, then `STOPPED`. A second Ctrl+C stops waiting and asks `save the partial report? (y/n)`; a
  third acts as usual. In a pair, run 1's report stays and run 2 does not start.
- **Partial report:** only `snitch-<time>-incomplete.md`, headed INCOMPLETE, with a line saying the run was
  stopped by hand. No JSON, so `compare` and the dashboard never load it.
- **[Enter]** (finished): back to the menu. The summary stays under `Show output`.
- No skip and no pause.

## Edge cases

- A test proves that a hosted run sends no request after Stop; the PR is not ready until it passes.
- Stopped before any counted attempt finished: no report, and it says so.
- A run that fails (preflight, exit status): `STOPPED`, the error in the warnings panel. A preflight that
  fails before the screen is up leaves the menu's plain message.
- Where single keys cannot be read, or output is not a terminal: today's plain output, no run screen.
- Text from files or the model is made printable before it is drawn. The API key is never shown.

## Scope of the screen

Runs started from the menu only. `snitch run` keeps its output and Ctrl+C behavior.

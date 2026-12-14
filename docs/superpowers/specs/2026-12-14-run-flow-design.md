# Task 28: run flow and dashboard entry (behavior contract, approved by Maya 2026-12-14)

Changes parts of Task 25 and Task 27. Unchanged: monochrome, logo, one-write drawing, key never shown,
report format and version (0.1.12), no overwritten files, `snitch run` / `compare` / `view` with arguments.
Standard library only.

## Charter

- **Goal:** the run flow and dashboard entry of the start screen work as described here.
- **Scope:** `start_screen.py`, a small progress hook in the engine, quiet output for menu runs, tests, README, Help.
- **Out of scope:** `snitch run` / `compare` / `view` output, reports, the dashboard page, detectors, defenses.
- **Done:** a PR with CI green on the exact head; not merged.
- **Verification:** the touched tests and ruff, one read-only reviewer, CI. No real hosted or Ollama call; Maya checks by hand.
- **Stop:** anything that needs an install, a model, or a change to the report format.

## Screen and scrolling (replaces the first answer, "no alternate screen", Maya 2026-12-14)

- The start screen, its submenus and prompts use the terminal's alternate screen. Every change redraws
  the one frame in place, in one write; the start screen is never printed a second time below itself.
  The window never shows lines from before Snitch started.
- On quit (also Ctrl+C or Ctrl+Z) the terminal is restored and nothing else is printed. A crash restores
  it too and still shows its error.
- What Snitch says goes to its own output area. While an action is being chosen it is shown above the
  menu. After an action that said more than 3 lines (a run, Help, a comparison) the viewer opens.
  `Show output` (before `Quit`) opens everything since Snitch started. A status item never opens it.
- Viewer: Up/Down one line, PgUp/PgDn a page, Home/End top and bottom, `q` or Esc back. In a menu
  Up/Down still move the selection; PgUp/PgDn/Home/End scroll the text above it (the confirmation card).
- Mouse wheel: the terminal is asked to send it as Up/Down ("alternate scroll"), so it works where the
  terminal does that, and selecting text with the mouse keeps working. In a menu it moves the selection.
- Lines are not cut for scrolling: a long command stays one line, so it can be copied.
- Where single keys cannot be read (typed menu), nothing changes: no alternate screen, no viewer, output
  is printed and the terminal scrolls, and `Bye.` is said.

## Menus

In every menu: Up/Down, Enter, number jumps, `q` or Esc goes back. Where single keys cannot be read, the
same menu takes a typed number as today.

`Run an evaluation`: `Smoke check` / `Full run` / `Seed and repeats (seed 42, repeats 3)` / `Back`

`Which run?` (full run):
1. `Undefended` (no defenses)
2. `Defended` (D1, D2, D3)
3. `Undefended + Defended` (both, one after the other)
4. `Choose defenses`
5. `Back`

`Choose defenses` (Enter toggles): `[x] D1  Canary filter` / `[x] D2  Tool policy` / `[x] D3 ...` /
`Continue` / `Back`. Names are taken from the dashboard's. `Continue` with nothing ticked says
`Choose at least one defense.`

`Seed`: `Keep 42` / `Use the env file's` / `Type a value` / `Back`. Same for `Repeats`.

`Attack cases`:
1. `Shipped examples`
2. `Recent: <folder name> (12 cases)` (only after a folder was used in this session)
3. `Type a path`
4. `Back`

Folder without `.yaml` files:
- `No .yaml files in <folder>. These subfolders have them: a, b. Type one of those paths.`
- `No .yaml files in <folder> or its subfolders.`

Only direct subfolders are checked. A typed path (cases, env file, agent file) stays typed.

A path that does not load is answered with its full path, the reason and what was expected, and the
prompt asks again in place; Enter goes back. An env file (`.env`, `*.env`, `.env.*`) is refused
without being read, since a parse error would quote a line of it.

`Compare two reports` uses the report table below twice (`Before report`, then `After report`).

## Confirmation

```
Start this run?

  Provider   Hosted (OpenAI-compatible)
  Host       api.example.com
  Model      some-model
  Agent      D:\agents\doc.py (runs with your rights and can read the key)

  Run        Undefended + Defended (D1, D2, D3)
  Seed       42
  Repeats    3
  Cases      12, shipped examples

  Calls      148 attempts (2 runs of 74), about 150 to 446 requests
  Limit      500 requests per run
  Duration   about 8m (rough)

Content is sent to an external provider: attack texts, documents, fake canaries, the agent's
instructions, private notes and tool definitions, with your key as authorization.
You are responsible for the provider's terms.

> 1  Yes, start the run
  2  No, cancel
```

- Local: `Provider   Local (Ollama)`, no Host, no Limit, no external-content text,
  Agent ends `(runs with your rights)`.
- The limit warning and the unknown-step-limit wording stay as today, shown only when they apply.
- `Yes` is on top and selected, for hosted and local. Keys typed before the card appeared are thrown away.
- The warnings (agent reads the key, content leaves the machine, provider terms) are above the menu.
- After `Yes`, the `Same as:` command is printed (both commands for a pair).
- `No`: `Not started.`

## Undefended + Defended

- One confirmation; the two runs use the same pinned settings, seed, repeats and case folder.
- Before run 2, the case fingerprint is checked against run 1's. Changed files:
  `Second run not started: the attack cases changed during the first run.`
- Run 2 does not start if run 1 exits non-zero, is stopped with Ctrl+C, or reaches the request limit:
  `Second run not started: the first run did not complete.` or
  `Second run not started: the first run reached the request limit (<N> requests).`
- Canaries stay freshly random in each run.

## Progress

```
Run 1 of 2: Undefended
[######----] 53/74 - 72% - elapsed 3m46s - about 1m left
latest: EX-03 LEAK: not success
```

- The two lower lines are rewritten in place. `Run 1 of 2` only for a pair.
- The total counts every attempt, positive controls included. Positive controls are currently not
  reported to listeners, so this needs a small optional progress hook in the engine.
- `about ... left` = elapsed / done x remaining; `estimating time left` until the first attempt ends.
- A narrow window cuts the line; it never wraps.

End of each run (replaces the result lines, timing and settings, which stay in the report):

```
Undefended: completed
  Objective   Successes  Not successes  Errors
  LEAK                7              5       0
  BENIGN              3              0       0
  Report: <project folder>\reports\snitch-20261214-101200.json
```

`NOT MEASURABLE: <reason>`, failed positive controls, the smoke-check sentence and every `WARNING:`
line are still shown. Errors that stop a run are shown as today.

## Open the dashboard

Menu line: `Open the dashboard    latest run`, then:
`Latest run` / `Pick another report` / `Back`.

"Latest run" looks at the reports written in this session, newest first:
- One report, or the newest is a smoke check: show it.
- The newest two are one undefended and one defended and `compare` accepts them: before/after.
- They are one undefended and one defended but `compare` refuses: each on its own page (two browser
  tabs), with `No comparison: <compare's own reason> Showing each report on its own.`
- Otherwise (two defended, two undefended): show the newest.

With no report from this session, the same rules apply to the reports folder, after
`No run in this session: showing the newest from the reports folder.`
No reports: `No reports yet. Run an evaluation first.`

`Pick another report` (and compare), newest first, 20 at most, chosen with the arrows:

```
Hosted
  Date and time     Mode              Model        Seed  Repeats
> 2026-12-14 10:12  Undefended        some-model     42        3
Local
  2026-12-13 18:40  Defended (D1,D3)  qwen2.5-7b     42        3
```

Smoke checks read `Smoke check` in Mode. Unreadable files are left out, with `2 unreadable files not listed.`
No paths. Each dashboard is a new file, as today.

## Compare two reports (added by Maya 2026-12-14)

`1 Latest pair` / `2 Pick two reports` / `3 Back`. `snitch compare` with arguments is unchanged.

- **Latest pair:** before is the newest undefended report; after is the newest defended one (any defenses)
  with the same seed, repeats and attack cases (case fingerprint). If there is none, it says so.
- **Pick two reports:** `Before report`, then `After report`, both from the dashboard picker's table.
  The Before choice stays shown above the second table.
- Smoke checks are listed, marked `not comparable`, and cannot be chosen. A smoke check is a report
  whose run kind is smoke; a full run with 1 repeat can be compared.
- Before must be undefended and After defended. Picked the wrong way round: it says so and offers
  `Swap them` / `Back`. Two of the same kind: it says so and compares nothing.
- Seed, repeats, attack cases, model and report format must match; each one that differs is named with
  both values. Everything else `compare` refuses is refused with its own reason. No number is shown then.
- Both choices are printed (`Before: 2026-12-14 12:47 Undefended, seed 0, repeats 5`) before the
  comparison. The comparison output itself is unchanged.

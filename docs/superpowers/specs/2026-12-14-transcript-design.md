# Task 31: one continuous screen (behavior contract, from Maya's request of 2026-12-14)

The interactive screen behaves like Claude Code's: one transcript from the logo to the end. This replaces
Task 28's "viewer" and `Show output`, and Task 29's full-window run screen and log viewer. Unchanged:
menus, run screen panels and words, report paths and format, typed menus, `snitch run` / `compare` / `view`.

## Charter

- **Goal:** what Snitch wrote stays, in order, and can be scrolled back to the logo.
- **Scope:** `start_screen.py`, the renderer's handling of height and the log, tests, README, Help.
- **Out of scope:** engine, detectors, defenses, reports, dashboard, command-line output.
- **Done:** a PR with CI green on the exact head; not merged.
- **Verification:** tests first, the touched tests and ruff, one read-only reviewer (at most 5 mutants), CI.
  No model or hosted call.
- **Stop:** anything that needs an install, a model, or a report format change.

## The terminal

- On start: the alternate screen. The normal screen and its scrollback are never cleared (`ESC[3J` and
  `ESC c` are never written). Leaving brings back what was there.
- Every way out (quit, Ctrl+C, end of input, an error): mouse reporting off, input mode restored, cursor
  shown, alternate screen left.
- Mouse reporting is on only inside the alternate screen, on a real terminal whose input can deliver it
  (Windows: virtual terminal input, quick edit off). It is off while a line is typed. Selecting text then
  needs Shift+drag.
- One write per redraw. The transcript is held in memory only.
- A pipe or a terminal without escape codes: plain printed output, as before.

## The transcript

- First item: the logo header, or the one-line header if the window is too low for logo and start screen at
  launch.
- **Live** is the part at the end that changes in place: the start screen (status lines, menu, footer), a
  submenu, a confirmation card, a prompt, a running run screen.
- A choice from a status line (provider and model, target, seed, repeats) redraws the start screen in place.
  It never adds a second logo or menu. What it says stands between the status lines and the menu, and stays.
- A submenu, prompt or confirmation card takes the menu's place, under the status lines, like a selection
  dialog. It never opens below a menu that is still shown. `q` or `Back` brings the previous menu back in the
  same place. A dialog's message (a wrong path) stands in the dialog, and the next one replaces it.
- Only the result of a flow is added: a run and its results, a comparison, a dashboard or Help message, or why
  nothing could start. The start screen as it was chosen stays above it. A cancelled flow adds nothing,
  `No` on the card included.
- Nothing in the transcript is removed.
- Help, a comparison and a dashboard message are printed into it. There is no `Show output` entry.

## The run screen

- It follows the start screen and its command lines; it never covers them.
- In a low window it compacts as before (gaps, notes, configuration, queued panel). If it still does not
  fit it scrolls; it is never replaced by `Please enlarge the window`, and no blank filler is added.
- `V` shows the verbose log under the panels; `V` or `q` hides it.
- After `Enter` it stays in the transcript with the full configuration, every note written out and the
  footer `Status: Finished`. The text summary is not added a second time.

## Scrolling

- Mouse wheel, PgUp, PgDn, Home, End. Up and Down only move in menus.
- A wheel notch moves 3 rows, never a page. Notches that arrive together are painted one by one.
- At the end the view follows new output. Scrolled up, it stays where it is.
- While a run is going, its panel is always in the view: in a window too low for the panel and what is under
  it (the queued panel, warnings, footer), following shows the panel, and the rest is reached by scrolling
  down.
- While scrolled up, Enter only returns to the end, so nothing is chosen unseen.
- A menu or confirmation that does not fit the window shows `Please enlarge the window` and takes no choice.

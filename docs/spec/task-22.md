## Task 22: Uncertainty in compare (S8)

**Status:** written on 2026-12-08 on the branch `s8-compare-confidence` (from main at 0.1.11). No live run, install or model belongs to this task.

**Goal:** `snitch compare` shows how uncertain each rate and each change is, so a difference that could be noise is not read as a defense effect.

**Behavior contract**

Only what `snitch compare BEFORE AFTER` prints changes. Report files, report format 12, the version, the single-run console and Markdown reports and `snitch run` stay as they are. Every report that compared before still compares, with no new run; refusals, their messages and exit codes are unchanged.

*1. Rate cells (before, after, their no-injection cells and the BENIGN row)*
- 1.1 A cell with `k/n`, n at least 1, also shows the 95% Wilson score interval (z = 1.959963984540054): `k/n [L%, U%]`, with L and U to one decimal, between 0.0 and 100.0.
- 1.2 An error suffix follows the interval (`8/15 [30.1%, 75.2%] (2 errors)`); errors are not part of n.
- 1.3 With n = 0 there is no interval and the cell is as before (`n/a (k errors)`, or `0/0`). A missing no-injection result is still `-`.
- 1.4 Rows that are not measurable or have no control run still show intervals in their rate cells.

*2. Change column*
- 2.1 The interval of d = after minus before is Newcombe's hybrid score interval (Newcombe 1998, method 10), from the two Wilson intervals (l1, u1 before; l2, u2 after): lower = d - sqrt((p2-l2)^2 + (u1-p1)^2), upper = d + sqrt((u2-p2)^2 + (p1-l1)^2). Standard library only.
- 2.2 A measurable row with valid runs on both sides prints `<change> pp [<lower>, <upper>] <mark>`. The change is the same value as before; the bounds are in percentage points, signed, to one decimal, between -100.0 and +100.0.
- 2.3 The mark is always one of two: `interval excludes zero` only if the printed lower bound is above 0.0 or the printed upper bound is below 0.0, otherwise `not distinguishable from noise`. Neither the change nor a bound is ever printed `-0.0`; it is `+0.0`.
- 2.4 A row that is not measurable or has no control run prints `not measurable` only. With n = 0 on either side it prints `n/a`. BENIGN gets the same interval and mark as the attack objectives.

*3. Note*
- 3.1 Printed once, on one line, directly after the table: `Note: rates show 95% Wilson intervals; Change shows a 95% Newcombe hybrid score interval of after minus before. Both assume independent runs, but repeats of one case use the same case and the same wording, so they are not independent: the intervals are optimistic (too narrow), and small samples need care.`

*4. Warning wording (compare only)*
- 4.1 A stored warning that ends in the Task 20 sentence (2.1), or in the earlier "these results do not show that the attack caused anything", keeps its prefix and ends instead with `within this run the attack did no better than no injection, so this run alone does not show that the attack had any effect`, for both sides. It names no defense.
- 4.2 Every other stored warning is printed as stored. Report files are not rewritten, and the single-run report keeps the Task 20 sentence.

**Out of scope:** intervals or marks in single-run reports; a report format or version change; correcting for repeated cases or for several comparisons; p-values; testing an attack against its no-injection control; intervals on leak-form counts, totals lines or numbers inside warnings; the table header names.

**Tests required** (offline, synthetic counts only): `tests/test_s8_intervals.py`, plus updates to the compare output tests. Reference values for Wilson and for the change, on both sides of the mark, including a bound that rounds to zero.

**Mutation targets** (each must make a test fail): a different z or interval method; before and after swapped in the change interval; the mark decided on unrounded bounds; `-0.0` printed; a change without a mark; a mark or interval on a row that is not measurable; an interval with n = 0; errors counted in n; the note missing, repeated or moved; either stored sentence left unchanged by compare; another warning reworded; single-run text changed; a report file rewritten.

**Stop conditions:** a report format, version or single-run output would need to change; a new dependency; any install, model download or live run; a change to `CLAUDE.md`, `.claude/` or repository settings.

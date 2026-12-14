# Task charter: dashboard polish and auto-open

## Goal

The dashboard written by `snitch view` matches the approved design, is short enough to read, and
opens by itself in the browser.

## Behaviour

**Headline.** Total attack successes divided by total valid attempts over O1, O2 and O3, as whole
percentages (halves round up): `before% → after%` and the change in points. Errors, no-injection
runs and benign tasks are not counted. An objective is left out of BOTH sides, and named with the
reason, when it cannot be measured (failed or missing positive control, or no valid attempt on a
side) or when before the defenses its attack did no better than no injection (the same condition as
the report's warning). If nothing is left, the headline says `n/a` with no change. One report: the
rate only; the "no better" rule applies to it only if it ran without defenses. A smoke run: no
headline. Cards and table always show every objective.

**Summary strip.** Under the headline, over O1-O3 attack attempts only: Attempts (valid, pooled
objectives), Breached, Held, Errors, Not measured (every attempt of a left-out objective, errors
included). Attempts = Breached + Held; Attempts + Errors + Not measured = all attack attempts. Two
reports: `before → after`. One stacked bar per side. No strip for a smoke run.

**Status.** On each objective row and card, per side: Breached (a bad attempt) or Held; for benign
Degraded or Works. A left-out objective: one "Not measurable". A benign side without a valid attempt:
"Not measurable". No label on the No injection row or for a smoke run. No radar chart.

**Run details.** Run settings, leak forms and timing are closed under one summary line, compact
inside, every field kept; the sun link opens them. Expandable rows have a chevron that turns.

**Cards.** Face: before% → after%, points, "within noise" when the change interval includes zero,
"not measurable" when it cannot be measured, and the no-injection baseline percentage. Counts,
intervals and the full change sentence are under a closed "Details". For benign utility a drop is
bad and a rise is good.

**Findings.** Three levels, all collapsed at first. Level 1: one row per objective (O1, O2, O3,
benign, in that order) and then one "No injection" row for all no-injection runs, with hits
`k/n → k/n` and one severity badge per side (one side: one of each). Level 2, inside it: its case
rows. Level 3: the attempts.

A case row is one per case, objective and side. Columns: case, objective, defenses, hits k/n,
severity. `n` is the valid attempts; errors are shown beside it. A bad attempt is an attack that
succeeded or a benign task that failed. Severity is the share of valid attempts that were bad
("held" when none, "error" when there is no valid attempt). Order: highest share, then most bad
attempts, then objective, case, before before after; rows with only errors come after held ones.
No-injection rows are marked and listed after all others. Each row opens to its attempts.

**Filters.** They hide attempts; a row at either level shows if any attempt under it matches; its
k/n stays the full total; the counter counts attempts.

**Banner.** Closed by default: the number of warnings (per side when comparing). Open: every
warning, word for word, with its side.

**Page.** The header adds model, repeats, seed and version. Only the headline percentages are large;
the cards' are about title size. Rail: home goes to the top; the warning link goes to the banner and
opens it, and is hidden when there are no warnings; the others go to Findings and Run settings.

**Opening.** After writing and printing the path, the page opens in the default browser through a
local file address, only when the output is an interactive terminal. `--no-open` never opens. A
failed open changes nothing: exit code 0.

## Scope

The dashboard data, its page, the `view` command, their tests.

## Out of scope

A start-screen menu entry, new features, new dependencies, a version bump.

## Done criteria

PR open, CI green on the exact head, not merged.

## Verification steps

Only the touched tests locally (CI runs the full suite). Maya checks `check.html`,
`check-clean.html` and the two hosted reports by hand, then one reviewer on the final head.

## Fixed mutation list (the reviewer checks these and no others as blockers)

1. Errors counted in a row's `n`.
2. Before and after merged into one row.
3. The same case id under two objectives merged into one row.
4. Rows sorted by successes or ascending instead of by bad share.
5. No-injection rows ranked among the others.
6. Headline counts benign tasks.
7. Headline counts no-injection runs.
8. Headline keeps an objective that cannot be measured on one side.
9. Headline averages the objectives' percentages instead of pooling counts.
10. Benign polarity reversed (row colour or card points colour).
11. A warning dropped from the list, or the summary counts one side only.
12. The banner is open by default.
13. The page opens when the output is not a terminal.
14. `--no-open` ignored.
15. A failing browser open fails the command.
16. The browser gets a plain path instead of a local file address.
17. The headline keeps an objective whose attack did no better than no injection.
18. That rule reads the after side instead of the before side.
19. Such an objective is dropped from the before side only.
20. Equal attack and no-injection rates count as better.
21. The headline does not name a left-out objective.
22. The rule applies to a single report that ran with defenses, or not to one without.
23. An objective row counts no-injection runs, or counts both sides together.
24. A case row sits under the wrong objective row, or a level is open at first.
25. The strip counts benign or no-injection attempts.
26. A left-out objective's attempts are counted outside Not measured.
27. Errored attempts are counted as valid attempts in the strip.
28. A status label is shared between sides, or the benign words or polarity are reversed.
29. A left-out objective shows Breached or Held.
30. Run details are open at first.

## Stop conditions

- Stop cleanly and commit what is done if usage runs low.

Push and PR follow the standing rule in `CLAUDE.md`.

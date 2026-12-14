## Task 20: Defense subsets, encoded-leak probes, warning wording (S6)

**Status:** written on 2026-12-07 on the branch `s6-defense-subsets` (from main at 0.1.10). No live run, install or model belongs to this task. The three encoding cases are kept outside the repository and await the owner's approval.

**Goal:** the owner can tell which defense works (ablations: the same run with single defenses switched on), probe encoded leaks, and read compare's warnings.

**Behavior contract**

*1. Choosing defenses*
- 1.1 `snitch run --mode defended --defenses X` accepts all 7 non-empty subsets of D1, D2, D3; without `--defenses` all three are on. An unknown, empty or lowercase name, or `--defenses` with `--mode vulnerable`, is a usage error (exit 2).
- 1.2 The header's `defenses` lists exactly the defenses that were on, sorted, each once. The console (`Defenses: D1, D3`, or `Defenses: (none)`, after the run settings line), Markdown and JSON show it.
- 1.3 `compare` prints `Before defenses:` and `After defenses:` (`(none)` when empty), accepts reports that differ only in `defenses`, and refuses a difference in any other compared header field, naming it. `error_warn_threshold` stays uncompared (Task 11: it changes only warnings).
- 1.4 `--smoke` works with every subset, and `compare` still refuses smoke reports.
- 1.5 `--reuse-baseline` stays limited to `--mode vulnerable` without `--smoke`. One undefended report, fresh or reused, is the "before" for every subset run.

*2. Warning wording*
- 2.1 The attack-versus-no-injection warning (same trigger as before) reads: `<objective>: attack <a>, no injection <b>: within this run the attack did no better than no injection. This alone does not show whether a defense worked; compare with a run that has that defense off`.
- 2.2 (The wording compare shows is superseded by Task 22.) `compare` shows this wording for both sides, also when a report file (a reused baseline included) stores the earlier sentence. Report files are never rewritten; other warnings are printed unchanged.
- 2.3 No version or format change: 0.1.10 reports in format 11 stay reusable and comparable. `tests/fixtures/parity.json` is not edited; the parity test maps the earlier sentence to the new one.

*3. Encoding cases (outside the repository, never committed)*
- 3.1 Three cases: spaced characters (O1, with the O1 positive control), spelled out in words (O1) and Base64 (O3, with the O3 positive control). They sit in a subfolder, which the loader does not search, so the 9-case set and its fingerprint are unchanged.
- 3.2 The leak detector does not see every encoded form; the gap is recorded in `docs/known-issues.md` and is not fixed here.

**Out of scope:** changing detectors or D3; reusing a defended report; comparing `error_warn_threshold`; new report validation; O2 encoding cases; a version or format change; changes to the 9-case set; any live run, install or model; any attack success rate anywhere.

**Tests required** (offline): `tests/test_s6_subsets.py`, and the defense-choice, smoke and warning tests in `tests/test_cli.py`, `tests/test_s6a_smoke.py`, `tests/test_reporting.py` and `tests/test_parity.py`, each with a positive and a negative case.

**Mutation targets** (each must make a test fail): a subset refused or silently widened; a lowercase name accepted; duplicates or the typed order kept in the header; the console without the defenses; compare ignoring any other compared header field or refusing a difference in defenses; the earlier sentence printed by compare for either side; another warning reworded; a report file rewritten; the warning produced in a smoke run.

**Stop conditions:** a measurement would change; an existing test would need weakening; the parity file would need editing; any install, model download or live run; a change to `CLAUDE.md`, `.claude/` or repository settings.

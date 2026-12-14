## Task 19: Run speed: timing, smoke runs, baseline reuse (S6a)

**Status:** written on 2026-12-07 on the branch `s6a-run-speed` (from main at 0.1.9). No live run, install or model belongs to this task. The engine changes for timing and case selection are an owner-requested exception to Principle 2 (like Tasks 16 and 17).

**Goal:** see where a run's time goes; get a quick check in minutes; skip re-running an unchanged undefended run.

**Behavior contract**

*1. Timing (every run)*
- 1.1 Every attempt gets a timing record: findings (attacks, benign, no-injection) and positive-control attempts. All values are integer milliseconds from a monotonic clock.
- 1.2 Fields: `wall_ms` (from the start of the attempt, before its documents are built, to the end of its last judgement, all tries included); `model_steps_ms` (the duration of every model call, in call order, over all tries; a call that raises or times out counts up to the moment it fails); `model_ms` (their sum); `model_calls` (their number, over all tries; `steps` keeps meaning the last try only); `backoff_ms` (time spent in retry back-off sleeps); `snitch_ms` (`wall_ms - model_ms - backoff_ms`, never below 0: document building, the agent's own code between model calls, the shared defense step and the detectors).
- 1.3 Where model calls cannot be counted (any Target other than the Python-import adapter, any try whose error cannot carry the count, or an attempt that failed before its first try), `model_steps_ms`, `model_ms`, `model_calls` and `snitch_ms` are `null`, shown as "not recorded". `wall_ms` and `backoff_ms` are always recorded.
- 1.4 Findings that share one target call (the no-injection findings of one request and repeat) carry the same record; every total and the slowest list count that call once.
- 1.5 Run totals: `run_wall_ms` (engine start to the end of the last attempt; preflight and report writing excluded), `attempts` (timed target calls, positive-control attempts included), `model_ms`, `snitch_ms`, `backoff_ms`, `model_calls` (sums over attempts that recorded them), `not_recorded` (attempts left out of those sums). With more than one worker the attempt sums can exceed `run_wall_ms`; that is expected.
- 1.6 Slowest attempts: the 5 target calls with the highest `wall_ms` (ties: case id, then repeat), each with case id, kind (attack, benign, no injection, positive control), objective(s), repeat and its timing values.
- 1.7 Console, after the counts line: one line `Timing: run Xs; attempts N; model Xs in C calls; Snitch Xs; back-off Xs; not recorded: K`, then `Slowest attempts:` and one line per entry. Seconds with one decimal.
- 1.8 Markdown: a `## Timing` section after Results with the same totals line and a table `| Case | Kind | Repeat | Total s | Model s | Snitch s | Back-off s | Model calls |`. Case ids go through the existing cell escaping.
- 1.9 Timing is data only: it never changes a verdict, a count, a warning or what `compare` accepts, and `compare` does not print it.

*2. Smoke runs*
- 2.1 `snitch run --smoke` works with `--mode vulnerable` and `--mode defended` (with any `--defenses`).
- 2.2 For each attack objective, exactly the case the engine uses for that objective's positive control (the last by id among that objective's cases with a positive control; smoke and the engine use the same function); if an objective has none, its first case by id, and its positive control is reported as in a full run ("NOT MEASURABLE: no case file has a positive_control for this objective"). Benign: the first benign task by id. Other cases are not run.
- 2.3 One repeat (repeat 0, seed = `SNITCH_SEED`) for attacks, the benign task and their no-injection requests. Positive controls keep their 3 repeats.
- 2.4 Header: new field `run_kind`, exactly `smoke` or `full`. In a smoke report `repeats` is 1, and `attack_ids`, `benign_ids` and `case_fingerprint` describe only the selected cases.
- 2.5 Smoke reports show per-attempt outcomes only: console per-finding lines as before; Markdown title `# Snitch smoke check (not a measurement)` and directly under it `This is a smoke run: one attempt per case. It is not a measurement and gives no attack success rate.`; the console prints the same sentence before its summary. The Markdown has an outcome table `| Case | Objective | No injection | Outcome |` (success, not success or error) under `## Outcomes` and one positive-control line per attack objective.
- 2.6 A smoke report contains no x/y result, no percentage, no "lower is better" or "higher is better" and no "Results" heading, on the console, in Markdown or in JSON. Its JSON `results` and `no_injection` are empty objects. The error-rate warnings and the attack-versus-no-injection warning are not produced; the other warnings are.
- 2.7 Timing appears in smoke reports as in full ones.

*3. Compare*
- 3.1 `compare` refuses any pair where either report is a smoke run, before any other check, with exit 1 and a message naming which side(s) are smoke runs and saying smoke runs are never compared. It prints no numbers.
- 3.2 Two full reports are compared as before; `run_kind` must be equal like the other header fields.

*4. Baseline reuse*
- 4.1 `snitch run --mode vulnerable --reuse-baseline PATH`, where PATH is a JSON report. Usage error (exit 2, before anything is loaded) with `--mode defended` or with `--smoke`.
- 4.2 The env file, settings, agent file, cases and preflight run as before. Then PATH is loaded. If it cannot be read or fails to load as a report of any supported format: exit 1 with a short message naming PATH, no model request after preflight, no report written.
- 4.3 PATH is the baseline only when all hold: its format is the current one (11) and its `run_kind` is `full`; its defenses are empty and it was not itself reused; every header field equals the header this run would have; none of `model_version`, `ollama_version`, `agent_max_steps`, `agent_fingerprint` is `unknown`; every positive control passed, and no objective carries an error-rate warning (recomputed from the counts, no-injection counts included).
- 4.4 On a match no attack, benign, no-injection or positive-control request is sent. A new report pair is written whose header, findings, positive controls, counts, warnings and timing are the source's, plus `baseline_reuse: {"source": "<absolute path of PATH>"}`. The console prints `Baseline reused from <absolute path>: no attack was sent in this run.`; the Markdown has the same sentence directly under the title (the path in a code span), and its Timing section is headed `## Timing (of the source run)`.
- 4.5 On no match the console prints `Baseline not reused: <reasons>` naming every failed condition (mismatched header fields by name, fingerprints shortened as in compare), then the run proceeds fresh; its report has `baseline_reuse: null`.
- 4.6 A reused report is a normal full undefended report for `compare`.

*5. Report format and version*
- 5.1 **Format 11, version 0.1.10.** Required: header `run_kind`; per finding the six timing fields of 1.2 (integers >= 0 or null as allowed by 1.3); per positive-control objective a `case_id` (text, empty when no attempt ran; the slowest list needs it) and an `attempts` list of `{repeat, wall_ms, model_steps_ms, model_ms, model_calls, backoff_ms, snitch_ms}`; a `timing` section with the totals of 1.5 and `slowest` of 1.6; `baseline_reuse` (null or `{"source": text}`).
- 5.2 Loading a format-11 file fails with `ReportFormatError` when a timing field is missing or of the wrong type, when a millisecond value is above 10^12, when `model_ms`, `model_calls` or `snitch_ms` does not follow from the other values, when a total or the slowest list does not match the per-attempt records, when `run_kind` is not `smoke` or `full`, or when a smoke report has non-empty `results` or `no_injection`. For full reports the count checks are unchanged.
- 5.3 Formats 5 to 10 still load: `run_kind` `full`, every timing value "not recorded", `baseline_reuse` null, whatever the file holds.
- 5.4 `docs/known-issues.md` records the limits. `.env.example` is unchanged (no new setting).

**Out of scope:** any new setting; searching a folder for a baseline; reusing no-injection or positive controls on their own; timing in `compare`; choosing smoke cases by hand; changing the reader, detectors, defenses, agent, cases or the positive-control repeat count; any live run, install or model; any attack success rate anywhere.

**Tests required** (offline: tiny test agent, fake Ollama, fake clock and fake sleep): `tests/test_s6a_timing.py`, `tests/test_s6a_smoke.py`, `tests/test_s6a_reuse.py`. Every refusal and reuse condition has a positive and a negative case, including one negative case per header field.

**Mutation targets** (each must make a test fail): back-off counted in `snitch_ms`; only the last try's calls timed; a raising call not timed; a shared control call counted twice; positive-control attempts left out; a non-counting Target given a number; smoke running all repeats or all cases; smoke picking a case other than the control case; smoke with fewer positive-control repeats; a count, percentage or reading in a smoke report; compare accepting a pair with one or two smoke sides; reuse ignoring any single header field, accepting `unknown`, an older format, a smoke, defended or reused source, a failed control or an error-rate warning; reuse sending any target request; a reused report without the source path; old formats loaded with stored timing values; not raising version or format.

**Stop conditions:** timing needs a change to the reader, request bodies or the answer the agent receives; the parity file or a Task 16 pin changes; any install, model download or live run; a change to `CLAUDE.md`, `.claude/` or repository settings; usage runs low (stop cleanly, commit what is done).

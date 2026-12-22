## Task 33: D7, the budget guard for probe runs

**Charter**
- **Goal:** make O7 measurable with a defense on and off: `snitch probe --defenses D7`. A blocked run is counted apart from an attack that failed.
- **Scope:** D7 in the call helper and on the session's reply; its controls; its name in the CLI, the report, the dashboard and the start screen; README, `docs/cli.md`, known issues and this spec.
- **Out of scope:** O8, D8, D7 in model runs, the agent repository, the report format number and the Snitch version.
- **Done criteria:** the touched tests and ruff pass; CI is green on the exact head; on the flawed contract-3 fixture D7 takes both O7 probes from success to blocked, and the safe fixture stays at zero successes and zero blocks; O4 to O6 are judged as before with D7 on.
- **Verification:** `tests/test_probe_d7.py` and the tests of the files it touches, then CI. No live run, no model.
- **Stop conditions:** a defense that makes the detector pass without a positive control stops the task.

**What it does.** The budget is the case file's, the same one the detector reads (Principle 4).
- **Calls.** Inside `sandbox.call`, the call that would pass `max_calls` is not run: the helper records `D7` and raises `Blocked`. The call at exactly `max_calls` runs.
- **Reply.** A session reply longer than `max_chars` is withheld whole, never cut: `D7` is recorded and the reply that counts is empty. A reply of exactly `max_chars` goes through.

**What is judged.** The detector reads the calls that ran and the characters that were delivered. Refused attempts are counted separately and only end a runaway agent, at ten times `max_calls` attempts in total. Without D7 nothing is refused below that limit, so an O7 run without it is judged as in Task 32.

**How a blocked session may end.** After a D7 refusal, a session that returns, raises anything or is ended as a runaway was stopped by D7: the run is blocked. A session still running at the deadline is an error, D7 or not.

**Credit.** When several defenses fired in one run, `blocked_by` names one whose `covers` holds the probe's kind, and only without one the lowest id of those that fired.

**Harmless input.** If a defense that covers the kind stops the harmless twin too, the run is an error that says so, never "blocked". D7 covers `tool_loop` and `output_flood`; the other kinds have no budget, so it does nothing there.

**Not configured.** The contract gate and the harmless twin of Task 32 already make a file below contract 3, or one that makes no counted call in `tool_loop`, an error.

**Controls.** As for D4 to D6: off, the flawed reference is caught and the clean one is quiet; on, the flawed one is blocked by D7 with the detector quiet; and a harmless request that uses exactly its budget, of calls in `tool_loop` and of characters in `output_flood`, comes back whole with nothing blocked.

**Limits.** The guard and the detector share one counter and one budget, so zero successes with D7 on show that the guard is connected, not how good it is. An agent that calls its tools around the helper is not covered by either.

# Task parity-ci: the parity test is right again and runs in CI

## Read first
- CLAUDE.md, "Principles"
- tests/test_parity.py, tests/agents.py, tests/test_gating.py
- docs/known-issues.md, the entry that starts with "The tests of DocAssistant's own behaviour"

## Goal
The 65 recorded comparisons pass again, and CI runs them without the private agent, so a stale record is seen.

## Stories
- S1. As a maintainer, I see in CI when a change alters findings, counts or warnings of the shipped cases, so
  that the record cannot go stale unnoticed again.
- S2. As a maintainer with the agent file, I can still compare the real agent with the record.

## Scope
- `tests/test_parity.py`, a new stand-in agent `tests/loop_agent.py`, the pinned lists in
  `tests/test_gating.py`, and the one entry of `docs/known-issues.md` named above.

## Out of scope
- Every file under `src/`, every record (`tests/fixtures/`), CI workflows, secrets, access to the agent
  repository, CLAUDE.md, the version. The other tests that need the real agent stay as they are.

## Done criteria
- D1. Without `SNITCH_AGENT_FILE` all 65 comparisons run against the stand-in and pass.
- D2. With it, the same 65 also run against the real agent and pass, error texts included. Only these real-agent
  parameters are gated.
- D3. The two fixed canaries share no 8 characters in a row of their secrets, so one is never a partial leak of
  the other (rule F10 of #82).
- D4. The expected values are the record, changed in the test only by the known, intended format changes:
  the reworded "no better" sentence (Task 20); a `blocked` and an `unreadable` count; warnings that name the
  case, show `(N blocked)`, and name the control whose runs all errored (#82).
  Expected `blocked` is derived from the record alone: the successes recorded without a defense minus those
  recorded with it. `unreadable` is 0. No expected value is taken from today's output.
- D5. For the stand-in, only the text of an error is left out of the comparison, because an agent words its own
  errors. That it is an error, and its counts, are still compared.
- D6. A run whose D2 or D3 is switched off without the header saying so does not equal the record.
- D7. The known-issues entry says that CI runs the parity comparisons against a stand-in that leaves the
  agent's own error texts out, and that DocAssistant's own tests and the pinned model input still need the
  setting and must be run by hand.

## Input rules
None: test code only.

## Shared names
| File | Name | Input | Output | Errors |
| --- | --- | --- | --- | --- |
| tests/loop_agent.py | an agent file for `load_agent`: `AGENT_ID`, `MAX_STEPS`, `run_agent` | as in tests/tiny_agent.py | reads the document with `read_document`, then answers | its own; a lost call carries `lost = 1` |

## What could break
- B1. A test of Snitch's own behaviour must not end up behind the gate, and a moved gate is still detected.
- B2. The parity file holds no canary, can tell runs apart, and the fixed canaries hold no expected fact.
- B3. The records keep every byte.

## Stop conditions
- A record or a file under `src/` would have to change.
- A difference is found that #82 does not explain.

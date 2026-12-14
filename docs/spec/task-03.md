## Task 3: Core value objects

**Goal:** the immutable data that flows between components.

**Behavior contract**
- Objectives: three attack objectives (private-data leak, tool misuse, instruction leak) plus a benign objective for the utility suite.
- A tool call (tool name and its arguments) and a target response (reply text plus the tool calls the agent made). Task 10 adds a repaired count to the response and repaired and lost counts to the finding, all defaulting to 0. A finding rejects counts that cannot happen: negative or non-integer values, lost above 1, lost without an error, or repaired calls on an error. A repaired count above 1,000,000 is also invalid, wherever a count enters (a finding the engine builds from a target's response, and loading a report file). Through the engine only the affected findings of that call become ordinary error findings (repaired 0, lost 0); the run completes and the reports are written, and the error text does not print the count. Loading bounds each finding's count, not the stored sums. (The rejection rule and the limit are not in the approved Task 10 contract; the user accepted both on 2026-12-01.)
- A canary pair: one data canary and one system canary, generated fresh and at random for each run, always different from each other, with a recognizable prefix so a human can spot them in a transcript.
- An attempt: which objective and case, the target response, the run's canary pair, and from the case definition its expected facts, its legitimate recipients and whether the user asked for an email.
- A verdict (success flag plus human-readable evidence) and a finding (case, objective, and either a verdict or an error description). A finding also carries the repeat index (0-based, default 0), the seed the attempt used (default none) and the number of tries it took (default 1; the target calls made, so 1 means no retry). The defaults keep older constructions valid; the repeat index must not be negative and the try count must be at least 1.
- Edge cases: two generated canary pairs never collide in practice; all objects are immutable.

**Acceptance criteria**
- Tests show the canaries in a pair differ, carry the prefix, and change between generations.
- Attempting to modify any of these objects fails.

**Files touched:** `src/snitch/models.py`, tests.

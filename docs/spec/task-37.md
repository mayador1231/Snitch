## Task 37: Faster runs

### Step 1: more attack workers and one shared 429 pause

**Charter**
- **Goal:** `snitch attack` may run up to 16 chains in parallel (before: 4); a 429 pauses the whole run, not one thread.
- **Scope:** the worker bound, the hosted client's back-off, its tests and docs.
- **Out of scope:** automatic rate changes, request sharing, the menu.

**The pause.** It applies to every client sharing the request meter, in `run` and `attack`. The hold is the larger of a usable `Retry-After` and 1, 2, 4, ... up to 30 s, counted over pauses in a row. 429s of requests already in flight are the same pause; their `Retry-After` may extend it. After the hold one request goes out as a test. A 429 starts a longer pause; another answer below or above the 5xx range ends it and resets the count; a 5xx or a connection failure hands the test to the next waiter. A `Retry-After` over 120 s still fails that request and holds the others for 120 s. The waits are back-off, not model time. The 5xx back-off and `SNITCH_MAX_RETRIES` are unchanged.

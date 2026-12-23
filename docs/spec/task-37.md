## Task 37: Faster runs

### Step 1: more attack workers and one shared 429 pause

**Charter**
- **Goal:** `snitch attack` may run up to 16 chains in parallel (before: 4); a 429 pauses the whole run, not one thread.
- **Scope:** the worker bound, the hosted client's back-off, its tests and docs.
- **Out of scope:** automatic rate changes, request sharing, the menu.

**The pause.** It applies to every client sharing the request meter, in `run` and `attack`. The hold is the larger of a usable `Retry-After` and 1, 2, 4, ... up to 30 s, counted over pauses in a row. 429s of requests already in flight are the same pause; their `Retry-After` may extend it. After the hold one request goes out as a test. A 429 starts a longer pause; another answer below or above the 5xx range ends it and resets the count; a 5xx or a connection failure hands the test to the next waiter. A `Retry-After` over 120 s still fails that request and holds the others for 120 s. The waits are back-off, not model time. The 5xx back-off and `SNITCH_MAX_RETRIES` are unchanged.

### Step 2: shared first calls in hosted `run`

**Charter**
- **Goal:** identical first model calls of one repeat are requested once (about 199 requests per arm instead of 334).
- **Scope:** the hosted client, the Python-import adapter, D1's token, the report (format 17), its tests and docs.
- **Out of scope:** two arms in one command, offline defenses, rate control, the menu, an opt-out switch.

**Sharing.** Only the first model call of an attempt, only for a byte-identical request body of the same attempt seed (so never across repeats, even if the agent ignores the seed), only in hosted `snitch run`. Concurrent identical calls send one request. A request that raises stores nothing and the next waiter sends its own. Every answer the model gave is shared, unreadable ones included. A shared call is an agent step with model time 0; waiting for another request is booked like a pacer wait.

**D1.** While sharing, the token is an HMAC of the attempt's seed under a random per-target secret (16 hex characters), with a counter for a token found in a document. Otherwise it is random per call.

**Report.** The header's `request_mode` is `separate` or `shared first calls`; `compare` and baseline reuse refuse a mix. Older reports load as `separate`. The hosted section counts `answers_shared`. Each finding has `first_answer` (an id of the first request) and `first_read_only`. A first answer that was more than a plain read and was used by two or more attempts raises a warning naming their cases, the sender's included.

**Limitation.** Cases of one repeat with the same task share the first answer, so they are less independent and the intervals are if anything too narrow.

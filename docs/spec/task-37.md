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

### Steps 3 and 4: several arms in one command

**Charter**
- **Goal:** `snitch run --arms none D1,D2,D3` runs several arms at once and asks identical content only once (about 384 requests for the pair instead of 668; five arms cost no more than two).
- **Scope:** the CLI, the hosted client's line and cap, a store in the Target, the report (format 18), `compare`, the dashboard, tests and docs.
- **Out of scope:** rate control, five repeats, the menu, smoke runs with arms, Ollama arms.

**Arms.** Each arm is a normal `run_engine` in its own thread with its own report pair, client count and cap, stop control and listeners. They share one preflight, one canary pair (`run_engine(canaries=...)`, the engine's only change), the D1 secret, the pacer, the 429 pause and the first-call store.

**Reuse.** The key is everything the adapter receives: prompt, task, documents, notes, canaries, seed. It is single flight, with the same code as shared first calls. Each arm takes the lowest slot of a key it has not taken. An outcome is kept only when the model was asked, no call failed and the error, if any, is not of the network, the provider or the cap. A reused attempt has the same steps and flags and model time 0; the wait is booked like a pacer wait. Each arm applies its own D2 and D3.

**Report.** `hosted.arms` holds the command's random id, this arm, the others and the number of attempts that reused another arm's answer. It is outside the compared header, so arms compare with each other and with a single run in the same `request_mode`. `compare` and the dashboard add the paired-data note only when both reports carry the same id. Older formats load unchanged.

### Step 5: self-adjusting request rate

**Charter**
- **Goal:** `--auto-rpm` (or `SNITCH_AUTO_RPM=1`) finds a request rate the provider accepts; off by default.
- **Scope:** the pacer, the setting and flag, the report (format 19), tests and docs.
- **Out of scope:** changing `SNITCH_MAX_WORKERS`.

**Rate.** It starts at `SNITCH_MAX_RPM` if set, else at 30. `SNITCH_MAX_RPM` / `--max-rpm` is then only the start, not a limit (said once at the start); the bound is 100000. As many answers as the rate, without a 429, are one clean minute: up 10%, at least 1. Each new 429 pause lowers it to 70%, at least 1; it then stays at most at 90% of the rate that failed until 10 clean minutes have passed. Only answers to requests sent after the last pause count; 5xx and connection failures count neither way. The pause and test request of step 1 are unchanged. Without the setting the pacer's gap is constant.

**Report.** `auto_rpm` (the final rate) in the hosted section, and in the attacker's usage of an attack; outside the compared header. Older formats load unchanged.

### Step 6: batched repeats

**Charter**
- **Goal:** `run --batch-repeats` asks for all repeats' answers in one request; off by default.
- **Scope:** the setting and flag, the hosted client, the Target, the report (format 20), `scripts/validate_batch.py`, tests and docs.
- **Out of scope:** Ollama, HTTP agents, `attack`, smoke runs, baseline reuse, any mixing with other modes.

**Requests.** Every model call is sent with `n` = repeats and the base seed, so the body has nothing of the repeat. Repeat r takes choice r (by `index` when valid, else position) of the request with its own body, through the single-flight store; a repeat at or past `n` (a positive control's third of two) has a second request. First calls are shared across cases as in step 2. Later calls take the lowest free slot of (body, repeat), one list for all arms, so no two attempts of one repeat get the same choice. A request that raises stores nothing.

**Stop.** Too few, too many or wrongly numbered choices, or two identical replies of 200 characters or more, stop the whole run with no report and no further request. An unreadable choice is its repeat's error only.

**Report.** `request_mode` is `batched repeats`; findings have `seed` null and no per-answer token count; D1's token is one per run. Every such report carries a warning to validate the model.

**Validation** (owner, once per model): `python scripts/validate_batch.py --env-file .env --attacks SET --cases ID1 ID2 ID3 --out validate.txt`. See `docs/cli.md` for the checks and limits. A `PASS` is weak evidence: in a simulation a true 18-point difference still passed about 12% of the time, and identical modes did not pass roughly 11 to 13% of the time. The pooled difference passes up to 0.10, is inconclusive up to 0.18 and fails beyond.

**Limitation.** The answers of one request may be dependent; then the intervals are too narrow. The validation tests three cases, not the whole set, and not the sharing between cases.

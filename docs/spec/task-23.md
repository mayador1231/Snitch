## Task 23: Hosted model provider (S9)

**Status:** written on 2026-12-08 on the branch `s9-hosted-provider` (from main at 0.1.11). No live run, network call, install, model or real key belongs to this task. Engine change accepted as an owner-requested exception to Principle 2 (back-off and request totals).

**Goal:** the agent can run against any OpenAI-compatible chat-completions endpoint. Ollama stays the default and behaves exactly as before. The API key never appears in any output.

**Facts that shape the contract:** the agent loop is in the external agent file: `chat_fn(messages, tools, seed)` returns the dict DocAssistant already reads (`reply`, `tool_calls`, `repaired`, `eval_count`, `done_reason`, `unreadable`/`more_blocks`, `too_long`, `ollama_error`), and its history is in Ollama's shape (arguments as objects, no call ids, tool messages with `tool_name`). `urllib` forwards `Authorization` across a 301/302/303 of a POST, and `http.client` puts a header value with a line break into its `ValueError`.

**Behavior contract**

*1. Settings (`.env.example` documents each)*
- 1.1 `SNITCH_PROVIDER`: `ollama` (default when unset) or `openai-compatible`. Anything else is a ConfigError that lists the two values and does not repeat the given one.
- 1.2 With `ollama` the hosted settings are not read, checked or sent; an Ollama request carries no `Authorization` header even when a key is set.
- 1.3 With `openai-compatible`, `SNITCH_API_BASE_URL`, `SNITCH_API_KEY` and `SNITCH_MODEL` are required, with no default, read like every other setting (the real environment wins over `--env-file`). A missing or blank key is a ConfigError before the agent file loads and before any request. So is a key and base URL that come one from the environment and one from the env file, wherever the key would be sent.
- 1.4 Base URL: `https`, or `http` only for a loopback host (`localhost`, `127.0.0.0/8`, `::1`). No user name, password, query or fragment. Each refusal names the rule and never repeats the URL. Requests go to `<base URL without trailing slash>/chat/completions`.
- 1.5 Key: at least 8 characters of visible ASCII (0x21 to 0x7E). Refusals do not repeat it. A `SNITCH_MODEL` or `SNITCH_AGENT_FILE` that contains the key is refused, because both are printed or recorded.
- 1.6 `SNITCH_MAX_REQUESTS`: hard cap on HTTP requests per run, default 500, 1 to 100000, hosted only.
- 1.7 The key is not in `repr()`/`str()` of the settings, in any exception message, or exported to `os.environ`.

*2. Requests and responses (hosted)*
- 2.1 One POST per model call: `model`, `messages`, `tools` (as given), `temperature`, `seed`, `stream: false`. No `max_tokens`, no `num_ctx`.
- 2.2 The key is sent only as `Authorization: Bearer <key>`, only to the configured host.
- 2.3 Redirects are never followed: `the endpoint answered with a redirect (HTTP <code>); redirects are not followed`. The Location is not shown.
- 2.4 No proxy: environment and system proxy settings are ignored. TLS checking is never turned off.
- 2.5 History translation: each assistant tool call gets an id and `type: "function"` with arguments as a JSON string; each `tool` message gets the `tool_call_id` of the most recent earlier call with its `tool_name`. Other messages pass unchanged.
- 2.6 A 200 answer is read only from `choices[0].message`; unknown keys are ignored. `content` string or null becomes `reply` (null is `""`). Each `tool_calls[i].function` gives `name` and `arguments` (a JSON object, or a string strict `json.loads` reads as an object). `finish_reason` becomes `done_reason`; an integer `usage.completion_tokens` becomes `eval_count`. `repaired` is always 0; the tolerant reader is never used; `too_long` and `ollama_error` are never set.
- 2.7 A tool call that cannot be read returns `unreadable` (a kind) with `more_blocks: false` and `snitch_raw_output` holding the content and raw arguments, so the existing lost-call and unreadable-canary rules apply.
- 2.8 Run errors, never retried: a body that is not a JSON object; no `choices`; `message` not an object; `content` neither string nor null; a body over 10 MiB; a 4xx other than 429. Messages are fixed words plus at most a status code. An empty reply and `finish_reason: "length"` follow the agent's existing rules.
- 2.9 Timeouts (`SNITCH_TIMEOUT_S`) and connection failures follow the local rule (the engine retries the attempt up to `SNITCH_MAX_RETRIES`, then an error finding).
- 2.10 Reasoning fields are ignored: not judged, not recorded.

*3. Retry, back-off and cap*
- 3.1 429 and 500 to 599 are retried inside the client, up to `SNITCH_MAX_RETRIES` retries per request, waiting 1, 2, 4 ... seconds capped at 30 when there is no usable Retry-After.
- 3.2 `Retry-After` is honoured as ASCII digits (seconds) or an HTTP date (past means 0). Above 120 s it is not waited out: the request fails with `server asked to wait longer than 120 s`. Anything else (negative, fraction, garbage, huge digit strings) falls back to the own back-off and never raises.
- 3.3 These waits go into the attempt's `backoff_ms`, not model time.
- 3.4 Exhausted retries: `HostedRequestError: HTTP <code> after <n> tries`, a run error, never an attack result, not retried again by the engine.
- 3.5 Every HTTP request counts toward the cap before it is sent (probe, retries, failures included), safely across workers.
- 3.6 At the cap nothing more is sent: later calls raise `RequestCapError: request cap of N reached`, not retried. The run finishes with error findings (positive controls included) and reports are written.

*4. Preflight (hosted)*
- 4.1 No Ollama check runs. One probe request (`PROBE_MESSAGES`, the agent's tools) is sent instead, counted, and must read as in 2.6.
- 4.2 Failures give the endpoint host and status code; 401/403 says to check `SNITCH_API_KEY`, 404 to check `SNITCH_API_BASE_URL` and `SNITCH_MODEL`. Never the body, reason phrase, headers, path or key. No report file is created.
- 4.3 The response's `model` and `system_fingerprint` are recorded (`none returned` when absent). A value that is not text, blank, not printable or over 200 characters is `unknown`.
- 4.4 During the run a response whose `model` differs from preflight's is an error finding: `the endpoint reported a different model than at preflight`. A different fingerprint is recorded and warned about, not an error.

*5. Reports (format 13, version 0.1.12)*
- 5.1 New header fields: `provider`, `endpoint_host` (lowercased host, plus a non-default port; for Ollama from `SNITCH_OLLAMA_URL`), `system_fingerprint` (`not used` for Ollama). Hosted: `model_version` is the probe's `model`, `ollama_version` is `not used`. The case fingerprint is unchanged.
- 5.2 Every hosted report carries `hosted provider: the model can change without notice; runs are not reproducible like local ones` on the console, in Markdown and JSON; `compare` prints it for each side.
- 5.3 JSON `hosted` is null for Ollama, else `requests_sent`, `request_cap`, `cap_reached`, `models_seen`, `system_fingerprints_seen`. Console and Markdown show `Hosted requests: N of cap M` (plus `(cap reached)`). Reaching the cap adds a warning counting the `RequestCapError` findings.
- 5.4 Hosted reports leave out the known limitations that apply only to Ollama or the raw reader, and add: attack texts were sent to a third party; the endpoint may cut long prompts silently; reasoning fields are not judged. Ollama reports keep their list.
- 5.5 Formats 5 to 12 still load, as `provider: ollama`, `endpoint_host: not recorded`, `system_fingerprint: not used`, `hosted: null`, whatever the file holds. In format 13 a malformed new field is a ReportFormatError.

*6. compare and reuse*
- 6.1 The new header fields are compared; a differing `provider`, `model` or `system_fingerprint` refuses with exit 1, naming the field. Format 12 against 13 is refused as differing formats; two format 12 reports compare as before.
- 6.2 A report with `cap_reached` is refused by `compare` and `--reuse-baseline`.
- 6.3 `--reuse-baseline` works for hosted: its probe is counted and printed; the written report carries the source's `hosted` section, labelled as of the source run.
- 6.4 Smoke mode works the same, and is still refused by compare.

*7. The key never leaks (fake server)*
- 7.1 With a key generated in the test and echoed by the server in the error body, reason phrase, `Retry-After`, `model`, `system_fingerprint`, reply, tool names and arguments: after a full run, a smoke run, a capped run and a failed preflight it is in none of stdout, stderr, either report file, any finding, or a reloaded summary.
- 7.2 Every exact copy in a value the client returns or records is replaced by `[API KEY REMOVED]`; client errors are raised `from None`.

**Out of scope:** the HTTP agent adapter; edits to the agent repository; proxy support; streaming; a live check of any endpoint.

**Tests required** (offline): all network use goes to `http.server` on 127.0.0.1; a positive and a negative control per rule, including the exact request body, the header only on hosted requests, and the Ollama path unchanged.

**Mutation targets** (each must make a test fail): redirect followed; proxy honoured; `http` to a non-loopback host; credentials, query or fragment accepted; a key with a line break accepted; the key in `repr` or an error; the key not removed from `model`, reply or arguments; Retry-After ignored, its limit removed or its date form dropped; a retry not counted; the cap exceeded with several workers or a request sent after it; an exhausted retry counted as an attack result; 4xx retried; the tolerant reader used for hosted answers; unknown shapes accepted; back-off counted as model time; `provider` not compared; old formats rejected; the warning missing; the Ollama path changed.

**Stop conditions:** a new dependency; any real network call or key; a change to `CLAUDE.md`, `.claude/`, repository settings or the agent repository; a change to the Ollama path's requests or results.

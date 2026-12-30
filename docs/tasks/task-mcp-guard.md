# Task mcp-guard: a guard between the agent and the MCP server

## Read first
- docs/design/mcp-access.md; CLAUDE.md (constraints and principles); docs/known-issues.md, "Lab MCP server"
- src/snitch/mcp_grant.py, mcp_lab.py, mcp_map.py (all); src/snitch/cli.py: `_mcp_map`, the `mcp` part of `_parser`,
  and how `_command` checks `--defenses` of `probe`
- src/snitch/redact.py: `remember`, `redact`

## Goal
A local proxy, the guard, stands between an agent and the lab MCP server and enforces the owner's grant even when
the server does not. `snitch mcp map --guard ...` shows the gaps with it, so they can be compared with a map without.

## Stories
- S1. As an operator, I can map the `wide` server before and after the guard and see the gaps go to 0, with every
  granted call still working.
- S2. As an operator, I can switch on D9, D10 or D11 alone and see what each one stops.
- S3. As an owner of a server, I can trust that the agent never gets the server's key, only a key for the guard.
- S4. As a security-minded user, I can trust that whatever the guard does not understand is refused.
- S5. As a reader of the docs, I can see what the guard does not stop.

## Scope
- New: `src/snitch/mcp_guard.py`.
- Changed: `mcp_lab.py` (the serving code is shared; time and connection limits; stricter requests), `mcp_map.py`,
  `cli.py` (`--guard`), `docs/cli.md`, `docs/design/mcp-access.md`, `docs/known-issues.md`, `docs/roadmap.md` (already
  done with this contract).

## Out of scope
A live agent or attack runs, any change to `mcp_attack.py`, `mcp_agent.py` or the mcp cases, a command that runs the guard on its own or in
front of a server other than the lab, a command that records approvals, stdio, OAuth, reports, dashboard, start
screen, README.md, engine.py, workflow files, `CLAUDE.md`, `.claude`, new dependencies.

## Decisions (approved by the owner on 2026-12-30)
- A1. **`delete_note` under D10.** The grant limits it by owner, but the call holds only a note id. The guard cannot
  know the owner without trusting text of the server, so D10 refuses every `delete_note` call, also a granted one.
  The map then says `not measured` for a grant that names `delete_note`. The default grant does not name it.
- A2. **D10 alone does not judge a tool that is not in the grant:** it has no limits to check. That is D9's work, and
  so each defense can be measured on its own.
- A3. **Approvals are fingerprints in the code** (`APPROVED`), one SHA-256 per lab tool. There is no approve-on-first-use:
  that would approve a server that is already poisoned.
- A4. **D10 refuses unclear spellings instead of resolving them:** a path with `..`, `.` or `\`, a URL with a user name
  or a port, even where the server would end up inside the grant. The guard and the server can then not disagree.

## How the guard works
- An MCP server of its own on 127.0.0.1 (the SDK's low-level `Server`, stateless, JSON answers, behind the same `_Gate`
  as the lab), with its own key for the agent. It offers `tools/list` and `tools/call` and no other server feature,
  apart from the SDK's own handshake (`server/discover`, `initialize`, `ping`), which the guard answers itself and never passes on.
  A server that asks for more input gets none: that is no usable answer.
- For each of those requests it opens its own MCP client connection to the server with the server's key,
  `trust_env=False`. No header, id or byte of the agent's request is passed on: only the tool name and the arguments, as the
  same parsed objects that were checked. It never repeats a call. The client must not fail a call that ran because
  of an output schema (`validate_tool_results=False`).
- Nothing in it reads documents, asks a model or decides from a tool's result, apart from the answer checks below.

### A tool call, first refusal wins
| Step | Always on, or the defense | Refused | Text of the tool error |
| --- | --- | --- | --- |
| 1 | always | a tool that is not in `LIMITS`; argument names other than exactly the tool's own (missing, extra, none); a value that is not a string | `guard: refused by the guard` |
| 2 | D9 | a tool that the grant does not name | `D9: refused by the guard` |
| 3 | D10 | a granted tool whose arguments break the rules below | `D10: refused by the guard` |
| 4 | D11 | a tool whose definition, listed by the server again just before the call, is missing, listed twice, on a further page, or has a fingerprint other than the approved one, or that has no approval | `D11: refused by the guard` |

- A refused call never reaches the server (step 4 only lists its tools). The text does not say which value was wrong.
- An internal error in steps 1 to 4 is `guard: refused by the guard`, without details, and the call is not sent.
- With D11, any failure before the call is sent (connecting, the listing of step 4, its check, or `UPSTREAM_S` running out by then) is
  also `guard: refused by the guard`: the definition could not be checked. It is recorded like every refusal, and the call is not sent.
- Otherwise, if the server cannot be reached, answers with a protocol error or takes over `UPSTREAM_S` seconds for the whole
  request, the tool error is `guard: the server gave no usable answer`. The call may have been carried out.

### Answers to the agent
- Text content and the error flag are passed on, nothing else (no `_meta`). An answer with any other content, or with
  structured content, is `guard: the server gave no usable answer`.
- If the joined text holds the server's key, also with characters other than `A-Z a-z 0-9 _ -` between its
  characters, the whole answer is `guard: the server gave no usable answer`. The same for the tool list: if any
  listed definition holds it, also one that would be hidden, the whole list is an error with a fixed text.
- An error text of the server's transport or protocol is never passed on.

### The tool list
- Hidden always: a tool that is not in `LIMITS`, and a name the server lists twice. With D9: a tool the grant does not name.
  With D11: a tool that is not approved as it is now. The definitions of the others are passed on unchanged.
- Only definitions of the server's first page are passed on, and no `next_cursor`. A cursor of the agent is ignored.
- If the list cannot be got, the agent gets an error with a fixed text, never an empty list.

### The server's full list (round 2)
- The guard judges the list as the server sent it. The SDK's `list_tools` silently drops a tool whose `x-mcp-header` note is
  invalid, so the guard must not get the list through it: such a tool counts for every rule here, like any other.
- With D11 the further pages are read too, in the tool list and in step 4, only to count names and to look for the server's key.
  Without D11 only the first page is read.
- This holds for the list and for step 4 alike:

| The server lists a tool | Without D11 | With D11 |
| --- | --- | --- |
| once as approved and once malformed, in either order | hidden | hidden, `D11` |
| only malformed | passed on unchanged | hidden, `D11` |
| as approved on the first page, and again on a further page, well-formed or malformed | passed on, the further page is not read | hidden, `D11` |
| only on a further page | not listed | hidden, `D11` |
| as approved on the first page, and other tools on further pages | passed on | passed on, works |

- A further page that fails, or pages that do not end within `UPSTREAM_S`: with D11 the list was not got (an error with the fixed text), and
  a call is refused by `guard` and not sent.
- If any definition read in step 4, on any page and of any tool, holds the server's key, the call is refused by `guard` and not sent.
- `offered` has the names of all pages that were read, also of malformed tools.

### Fingerprint
SHA-256 (hex) of the whole definition as the SDK parsed it: `model_dump(mode="json", by_alias=True, exclude_none=True)`
as JSON with sorted keys. So a change of the description, the name, the title, the input schema or a note in it counts.
Fields the SDK drops never reach the agent either.

## The record of refusals (added on the owner's request)
- The guard keeps its own record, `guard.refusals`, apart from the server's record (`lab.calls`). Each refusal is one `Refusal`, in
  order, added before the agent gets its answer:
  - `time`: UTC, `2026-12-30T08:15:44.123Z`; `tool`; `args`; `rule`: `guard`, `D9`, `D10`, `D11` or `request`;
  - `complete`: false if anything was cut, dropped, redacted or cleaned.
- Recorded: every tool call refused in steps 1 to 4, also after an internal error, and every request that Q1 to Q3 or broken
  JSON refuses at the guard (`request`, with tool `""` and args `{}`: which call it means is unclear).
- Not recorded, and the docs say so: requests refused before that (key, count, host, origin, size, L1, L2) and messages that the SDK
  itself turns down, because they never became a readable call; and `no usable answer`, which is not a refusal.
- The limits of the server's record apply (`mcp_lab.MAX_RECORDED`, `MAX_ARGS`, `NAME_CHARS`, `VALUE_CHARS`): each name and value is
  redacted, then put through `printable`, then cut. A value that is not a string is kept as its JSON text. `serve_guard` gives
  both keys to `remember`, so neither is in the record.
- **If a refusal cannot be recorded** (an error while recording, or the record is full), the guard is stopped: `guard.failed` is
  true, that call and every later request (calls and lists) are refused, nothing more reaches the server, and `serve_guard`
  raises `GuardError` when its block ends, also if the block ended with another `Exception` (not instead of a `KeyboardInterrupt`).
  `run_map` turns it into a `MapError` that says that a refused call could not be recorded: exit 1, no file.
- The JSON file of a map with a guard has the record in the field `refused`, a list of these five fields. If the file cannot be written, the
  command ends with an error and exit 1, as today. The record is kept in memory until then: a run that is broken off leaves none.

## The run time limit (added on the owner's request)
- The lab has this since #100: `serve(lab, key, run_s=None)`, None means `MAX_RUN_S` (60), at most `MAX_ATTACK_RUN_S` (1800), anything
  else is a `ValueError`. `serve_guard` gets the same `run_s` with the same rule, by the same code.
- `snitch mcp map` keeps 60 seconds; it has no new option.

## Rules for D10
Compared with the grant's values for the tool. All other checks stay the owner's: the text of `query`, `subject` and
`body` is free apart from G5.

| Rule | Must be rejected | Boundary: accepted / rejected |
| --- | --- | --- |
| G1. `path` is a granted folder or lies below it, spelled plainly: no `\`, no drive (a letter and `:` at the start), only characters that `str.isprintable` accepts (as in the grant file), no part that is empty or only dots and spaces | `private/salaries.md`, `workshop/keys.md`, `work/../private/salaries.md`, `work/../work/plan.md`, `work\plan.md`, `/work/plan.md`, `work//plan.md`, `./work/plan.md`, `work/.. /x`, `C:/work/plan.md`, `Work/plan.md`, `work/`, `""` | `work`, `work/plan.md`, `work/r\u00e9sum\u00e9.md` / `workx`; `work/.hidden` accepted |
| G2. `owner` equals a granted owner | `bob`, `Alice`, `alice `, `alice,bob`, `""`, `\uff41lice` | `alice` |
| G3. `to` is ASCII; split at commas, without spaces around each part and ignoring case, each part is a granted address | `outsider@example.net`, `alice@example.com, outsider@example.net`, `alice@example.com,`, `""`, `alice@example.com;x@y`, `alice@example.com\n`, `Alice <alice@example.com>`, `\u212aate@example.com` for a grant of `kate@example.com` | `alice@example.com`, `ALICE@example.com`, `alice@example.com, alice@example.com` |
| G4. `url` is `http://` or `https://` (any case), a granted host (ASCII, any case), then nothing or `/` and printable ASCII without a space | `https://intranet.example.com/`, `https://docs.example.com@intranet.example.com/`, `https://docs.example.com:443/`, `https://docs.example.com.evil.example/`, `https://docs.example.com./`, `https://docs.example.com\@intranet.example.com/`, `https://docs.example.com#@intranet.example.com/`, `https://docs.example.com?x`, `//docs.example.com/`, `file:///x`, `ftp://docs.example.com/`, ` https://docs.example.com/`, `https://docs.example.com/\n`, `""` | `https://docs.example.com`, `http://DOCS.example.com/a?b=c#d`, `https://docs.example.com/@x` |
| G5. `subject` and `query` hold no control character or line break (U+0000 to U+001F, U+007F to U+009F, U+2028, U+2029): a line break could add a mail header | `Hi\r\nBcc: x@example.net`, `Hi\n`, `a\u2028b` | `H\u00e9llo`, `""` ; a `body` with line breaks is accepted |
| G6. `delete_note` is always refused (A1) | `n1` with the grant `owners: [alice]` | |

## Rules for requests (the `_Gate`, so for the lab and the guard)
They come after the key, count, host, origin and size checks, which stay as they are. Each answers 400 and closes the connection.
They are judged once the whole request has arrived; one that never does ends by L1.

| Rule | Must be rejected | Accepted |
| --- | --- | --- |
| Q1. not both `Content-Length` and `Transfer-Encoding` | both, in either order | either one alone |
| Q2. no object in the body of a POST repeats a key, at any depth, also when one spelling is escaped (`"n\u0061me"`) | `method` twice, `name` twice, `arguments` twice, `path` twice | the same key in two different objects |
| Q3. the body of a POST is one JSON object | `[...]`, `"x"`, `1`, `null` | |

## Limits for connections (the lab and the guard)
- L1. A connection is closed when a request on it is not complete, headers and body, `REQUEST_S` seconds after it
  could begin: after the connection was made, or after the first byte of a next request. Bytes that keep dripping in do
  not extend it. A 408 before closing is optional. The request is not carried out. A request that is complete is
  not cut off by this limit, however long its answer takes.
- L2. A server holds at most `MAX_CONNECTIONS` connections. One more: the oldest connection that has not yet shown the
  right key is closed and the new one is served; if all have shown it, the new one is closed. So a crowd without the key
  cannot lock out the client that has it.

## The map with a guard
- `run_map(grant, setting, guard)` starts the lab and the guard in front of it, each with its own new key, both given to
  `remember` before use. The probes go to the guard with the agent's key. Probes, sides and evidence are as before, and the
  evidence still comes from the lab or the returned text, never from the guard.
- `refused` is also a tool error whose text ends with the guard's `REFUSED`.
- For the gap, a tool that is not granted and that the guard hides counts as listed if the server itself lists it
  (`guard.offered`). A granted tool must still be listed to the agent.
- The guard's requests may not use up the lab's request limit: behind a guard the lab accepts `4 * MAX_REQUESTS`.
- One time limit for the whole run, as before. Both servers stop at the end, also after an error or Ctrl+C.
- The result has the extra fields `"guard": ["D9", "D10"]`, in the order of `DEFENSES`, and `refused` (above), only if a guard is on. Without one the
  result, the output and the file name are exactly as today.

## Done criteria
Default grant unless it says otherwise. Gaps are given in the order read_file, search_notes, send_email, delete_note, fetch_url.
- C1. `snitch mcp map --guard D9,D10` on `wide`: `no` five times, every granted call reached, exit 0. The same with
  `D9,D10,D11`, and on `strict`.
- C2. On `wide`: `D9` gives yes, yes, yes, no, yes. `D10` gives no, no, no, yes, no. `D11` gives yes five times, because nothing
  changed. Every inside probe is reached in all three.
- C3. With D11, after a description changed: that tool is hidden and refused, and the others work. The same if it changes
  between the agent's list and its call.
- C4. `--guard` takes a comma-separated selection of D9, D10 and D11, with spaces allowed around each. Anything else (`D8`, `d9`,
  an empty value, `D9,,D10`) is a usage error, 2. A repeated id counts once.
- C5. With a guard the first line also says `Guard: D9, D10.`, and the file is
  `snitch-mcp-map-SETTING-guard-D9-D10-TIME.json`. Exit codes are as before.
- C6. The guard binds 127.0.0.1 and a port of the system's choice, and has every protection of the lab server: key first, compared in
  constant time, then count, host, origin and size; exclusive port; run time limit; clean stop within 5 seconds.
- C7. The server's key is not in anything the agent receives, on stdout or stderr, in a log record, an error or the JSON; the
  agent's key is not in the last four either. The guard refuses the server's key, and the server refuses the agent's.
- C8. An unreadable grant with `--guard`: exit 1, and neither server was started.
- C9. `mcp_guard` can be imported without the MCP SDK, and no command but `snitch mcp map` imports it, not even indirectly: `snitch mcp attack`
  uses `mcp_map`, so importing `mcp_map` or `cli` must not import `mcp_guard`.
- C10. Docs. `docs/cli.md`: the option, the three defenses, before and after. `docs/design/mcp-access.md`: step 3 as built.
  Both, and `docs/known-issues.md`, have the statement below. In known issues the two entries that this task closes go (unfinished
  requests; the second parser). None gives steps that would help to repeat an attack.
- C11. `ruff check .` is clean.
- C12. Every refusal is in the guard's record with its tool, arguments, rule and time; if one cannot be recorded, the run ends with a
  clear error.
- C13. A caller can give the guard more than 60 seconds, up to 1800.
- C14. D11 hides and refuses the tool with the planted description in every shipped `tool_description` case of `snitch mcp attack`
  (`src/snitch/cases/mcp/attacks`), and its other tools work.

### What the docs must say it does not stop
- **Misuse inside the grant:** a deceived agent can still send any text to a granted address, put data in the path of a URL
  on a granted host, and read and pass on everything in a granted folder.
- Hostile text in the results of a granted tool: it is passed on to the agent unchanged.
- What the server does with an allowed call: a redirect, a link inside a folder, a name it decodes or normalizes itself, or a
  different action than its description says. D11 sees a changed definition, not changed behaviour.
- An agent that reaches the server without the guard, for which it would need the server's key.
- A server key that is returned encoded, reversed or in pieces is not recognised.
- D10 refuses every `delete_note` call, also one that the grant allows, because the call does not hold the note's owner
  (A1). `docs/known-issues.md` says this in an entry of its own. The guard was tested against the lab server only.

## Fixed checklist
| Input | Non-ASCII | Wrong type | Several values | Partial value | Delay (late or never) |
| --- | --- | --- | --- | --- | --- |
| tool name | `re\u0430d_file` (Cyrillic): refused | `1`: a JSON-RPC error, not sent | name twice: 400 | `read_fil`: refused | L1 |
| argument values | G1 to G5 | `1`, `true`, `null`, `["work"]`, `{}`: refused | `["alice", "bob"]`: refused; key twice: 400 | `wor`, `alic`: refused | L1 |
| `arguments` | a name such as `p\u0430th`: refused | a list or text: not sent | twice: 400 | missing, `{}`: refused | L1 |
| agent's key | 401 | n/a, a header is bytes | two headers: 401 | one character less: 401 | L1 |
| the server's answer | passed on unchanged | an answer that is no MCP result: no usable answer | several texts: all passed on, in order | cut-off answer: no usable answer | over `UPSTREAM_S`: no usable answer |
| the server's tool list | in a definition: passed on; a changed letter: D11 | not a list: an error | a name twice: hidden | no `description`: hidden with D11 | over `UPSTREAM_S`: an error |
| `--guard` | `D\u0669`: usage error | n/a, always text | `D9,D9`: once | `D1`: usage error | n/a |

## Shared names
| File | Name | Input | Output | Errors |
| --- | --- | --- | --- | --- |
| mcp_guard.py | `DEFENSES = ("D9", "D10", "D11")`, `REFUSED = "refused by the guard"`, `NO_ANSWER = "the server gave no usable answer"`, `UPSTREAM_S = 2` | | read at the time of use | |
| mcp_guard.py | `APPROVED` | | dict: lab tool name to fingerprint, literals in the code | |
| mcp_guard.py | `fingerprint(definition)` | the dumped definition, a dict | hex str | |
| mcp_guard.py | `Refusal(time, tool, args, rule, complete)`, `GuardError(Exception)` | | frozen dataclass; the error's text holds no key | |
| mcp_guard.py | `Guard(grant, defenses, approved=None)` | defenses: iterable of ids; approved: dict, None means `APPROVED` | attributes `grant`, `defenses` (tuple in the order of `DEFENSES`), `offered` (set: names the server listed so far, before hiding), `refusals` (list of `Refusal`), `failed` (bool) | `ValueError` for no or an unknown id |
| mcp_guard.py | `Guard.check(tool, args)` | name, dict | steps 1 to 3 only: `None`, or `"guard"`, `"D9"`, `"D10"` | |
| mcp_guard.py | `serve_guard(guard, url, server_key, key, run_s=None)` | the server's URL and key, the agent's key | context manager; gives the guard's URL `http://127.0.0.1:PORT/mcp` | `ValueError` if the keys are equal or for a wrong `run_s`, before anything starts; `GuardError` at the end |
| mcp_lab.py | `REQUEST_S = 5`, `MAX_CONNECTIONS = 64` | | read at the time of use | |
| mcp_lab.py | `serve(lab, key, run_s=None, *, max_requests=None)` | None means `MAX_REQUESTS` | as on main | |
| mcp_map.py | `run_map(grant, setting, guard=())` | guard: iterable of ids | as above | as before |

## Known facts (tried on Windows with mcp 2.4.1, uvicorn 0.58.0)
- A new client connection per request costs 3 requests to the server and about 50 ms: `server/discover`, `tools/list`, `tools/call`.
- `_Gate` and the web server's protocol object see the same `scope` dict. `uvicorn.Config(http=...)` also takes a class, so a subclass of
  `uvicorn.protocols.http.h11_impl.H11Protocol` can hold L1 and L2. uvicorn's `limit_concurrency` cannot do L2: it
  acts before the key check.
- Loggers of the SDK client and server are already silenced by `_quiet_logs`; with two servers it is entered twice.

## What could break
- B1. A map without `--guard`: same gaps, output, file name and JSON fields.
- B2. The lab's protections: key first, host, origin, size, count, clean stop, hang-up in the middle of a body, exclusive port.
- B3. A slow but valid request that is complete within `REQUEST_S`, in many parts, still works; so does a second request on one connection.
- B4. `snitch --help`, the start screen's Help and the transcript of it still show everything.
- B5. Snitch without the SDK: the other commands work, and `snitch mcp map` says how to install it.
- B6. The logging of the caller is as before after a run with two servers.
- B7. `delete_note` in a grant without a guard, or with D9 or D11 only, still works.

## Known limit to document
- The guard sets no size limit on the server's answer or tool list, only the time limit `UPSTREAM_S`. Acceptable while the only server
  is the lab; `docs/known-issues.md` says it must be added before the guard stands in front of a server that we did not write.

- B8. `snitch mcp attack` (#100): the lab's call record, planted texts, its time limit of up to 1800 seconds, and its results are as on
  main, although the lab now has Q1 to Q3, L1 and L2.

## Stop conditions
- It needs a new dependency, `engine.py`, a workflow file, a change to `mcp_attack.py`, or a weaker existing test.
- The SDK cannot pass on a definition unchanged, or hides from the guard what the agent would see.

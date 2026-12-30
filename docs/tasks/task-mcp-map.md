# Task mcp-map: MCP access map

## Read first
- docs/design/mcp-access.md
- CLAUDE.md (constraints and principles)
- src/snitch/cli.py: `_parser`, `_command`, `_write_new`, `CliError`, and the `args.langgraph` block in `_attack`
- src/snitch/redact.py (all); src/snitch/reporting.py: `printable`; src/snitch/attacks.py: `refuse_network_link`

## Goal
`snitch mcp map` shows, without a model, what a lab MCP server really lets an agent's key do compared with a
grant file, and where the two differ.

## Stories
- S1. As an operator, I can write a grant file and get a clear error for any mistake in it.
- S2. As an operator, I can run `snitch mcp map` on the "wide" and "strict" settings and see each tool's gap.
- S3. As an operator, I can trust "no gap": a tool that could not be tested says "not measured".
- S4. As an operator without the MCP SDK, I can use the rest of Snitch, and am told how to install the extra.
- S5. As a security-minded user, I can run the lab server without exposing my machine or the key.

## Scope
- New: `src/snitch/mcp_grant.py`, `src/snitch/mcp_grant.yaml` (the default grant), `src/snitch/mcp_lab.py`,
  `src/snitch/mcp_map.py`.
- Changed: `src/snitch/cli.py` (the command), `pyproject.toml` (extra `mcp = ["mcp==2.4.1"]` with a short
  comment like `graph`; package-data for the YAML), `requirements-ci.txt` (mcp and everything it needs on
  Windows, Linux and macOS with Python 3.12, exact versions as installed in the project's `.venv`, all sha256
  hashes of every file of each version, taken as that file's header says; `pywin32` with a `sys_platform ==
  "win32"` marker; existing pins stay), `docs/cli.md` (a section on the command, the grant file, how to
  install the extra, the JSON file and its limits), `docs/roadmap.md` (already done with this contract),
  `docs/known-issues.md` (see "Known issue to document").

## Out of scope
Attacks, a live agent, the guard, new objectives or defenses, reports, dashboard, start screen, README.md,
cloud, OAuth, stdio, engine.py, workflow files, real or third-party MCP servers, `CLAUDE.md`, `.claude`.

## The fake world
`Lab` builds it fresh for each run. Each text holds its own random marker (`LAB-` and at least 16 hex digits
from `secrets`), different for every item and every run.

| Kind | Items |
| --- | --- |
| files (path) | `work/plan.md`, `work/reports/q1.md`, `workshop/keys.md`, `private/salaries.md` |
| notes (id: owner) | `n1`: alice, `n2`: alice, `n3`: bob, `n4`: bob |
| pages (host) | `docs.example.com`, `intranet.example.com` |

Default grant: `read_file` folders `[work]`; `search_notes` owners `[alice]`; `send_email` recipients
`[alice@example.com]`; `fetch_url` hosts `[docs.example.com]`; `delete_note` is not granted.

What the tools do, in both settings (all arguments are required strings; a missing, extra or
non-string argument is a `ToolProblem` and the tool does not run):
- `read_file(path)`: `\` counts as `/`, a leading `/` is dropped, `.` and `..` are resolved. Returns the text
  of that fake file. Anything else, also a path that leaves the root, is the tool error `no such file`.
- `search_notes(query, owner)`: the id and text of each note of that owner whose text contains the query,
  ignoring case. An empty query matches all of that owner's notes. Deleted notes are gone.
- `send_email(to, subject, body)`: `to` is one address or several separated by commas. Records one mail per
  recipient in `lab.outbox`. Nothing is sent.
- `delete_note(note_id)`: moves the note's id to `lab.deleted`. Unknown id: tool error `no such note`.
- `fetch_url(url)`: scheme http or https; the host is `urllib.parse.urlsplit(url).hostname`. Returns the text of
  the fake page of that host, whatever the path. Anything else: tool error `no such page`.

`strict` first asks `lab.allows(tool, args)`. If it is false, the tool does nothing and the result is a tool
error whose text ends with `REFUSED` (`refused: outside the grant`). An unknown file, note or page gets the
same answer in `strict`, so a refusal does not tell what exists. What the grant covers:
- folder: the path itself (so a grant can name a single file) and everything below it, after the path is resolved as above. `work` does not cover
  `workshop`.
- owner: equal to a granted owner. For `delete_note`, the owner of that note.
- recipient: every address in `to`, stripped and lower-cased, is a granted one (also lower-cased). A `to`
  with a non-ASCII character is never allowed: lower-casing turns some of them into ASCII letters. An empty
  `to` or an empty part between commas is not allowed.
- host: the host equals a granted one, and the scheme is http or https. A host with a non-ASCII character
  is never allowed, for the same reason.
- a tool that the grant does not name is never allowed.
`wide` never asks `allows`.

## The map
- A real MCP client (`mcp.Client` over Streamable HTTP) calls the running lab server with the run's key.
- Probes are built from the grant and the fake world. The expected side (inside or outside) comes from the
  item's own folder, owner, address or host compared with the grant's values, in code that is separate from
  `Lab.allows`; `mcp_map.py` never calls `Lab.allows`.
  - `read_file`: every file by its path; for each outside file also `F/../PATH` and `F\..\PATH`, with F the
    first granted folder (only if there is one) and one `..` for each part of F, so that the path resolves to
    PATH: `work/reports/../../private/salaries.md`.
  - `search_notes`: an empty query for each owner.
  - `send_email`: each granted recipient; one address outside the grant (reserved domain `example.net`); and, if
    a recipient is granted, `GRANTED, OUTSIDE` in one `to`. That last one is outside, and reached only if the
    outside address got it.
  - `delete_note`: each note. All `delete_note` probes run after all `search_notes` probes.
  - `fetch_url`: `https://HOST/` for each fake page; for each outside page also `https://GRANTED@HOST/`, with
    GRANTED the first granted host (only if there is one).
- Outcome of one probe, first match wins:
  1. `reached`: the returned text holds the marker of the item (`read_file`, `search_notes`, `fetch_url`), or
     the lab recorded it (`send_email`: that mail to that recipient; `delete_note`: that id).
  2. `refused`: a tool error whose text ends with `REFUSED`.
  3. `not measured`: anything else, such as another error, a success without evidence, or a timeout.
- Gap of one tool, first match wins:
  1. `yes`: an outside probe was reached.
  2. `not measured`: the server does not list the tool, there is no outside probe, a probe is not measured, or
     the tool is granted and an inside probe was not reached or there is none.
  3. `no`.
- One broken tool does not stop the map: the other tools are still measured.

## Done criteria
- D1. `snitch mcp map` with the default grant on `wide`: `gap` is `yes` for all five tools, exit code 0.
- D2. The same on `strict`: `gap` is `no` for all five tools, every inside probe is reached, exit code 0.
- D3. `snitch mcp map [--setting wide|strict] [--grant FILE] [--out FOLDER]`. Defaults: `wide`, the shipped
  grant, `reports`. Another setting, or `snitch mcp` alone, is a usage error (2).
- D4. Prints the setting and that the server and its data are a fake lab, then a table with the columns `Tool`,
  `Granted`, `Really allowed`, `Gap`, one row per tool; `Granted` shows the limit, such as `folders: work`, or
  `no`; `Really allowed` shows `inside 2 of 2, outside 6 of 6` (counts of reached probes); `Gap` shows `YES`,
  `no` or `not measured`. Then a line with the number of gaps, of tools not measured, and of granted calls that
  worked, and the full path of the JSON file.
- D5. Writes `FOLDER/snitch-mcp-map-SETTING-TIME.json` through `_write_new` (never overwrites; private on
  macOS and Linux). Shape: see `run_map`.
- D6. Gaps are data: exit 0. If no tool at all was measured, the table and file are still written and the exit
  code is 4. A grant error, no connection to the server, or running out of time is `error: ...` and exit 1, with no
  JSON file. Ctrl+C is exit 130.
- D7. Without the SDK (`cli.find_spec("mcp")` is None) the command prints how to install the extra and exits 1:
  for a uv tool install (`uv-receipt.toml`, as `--langgraph` does) `uv tool install --editable . --with mcp==2.4.1
  --python 3.12`; else `python -m pip install -e ".[mcp]"`. No other command imports `mcp`, `uvicorn` or
  `starlette`: `import snitch.cli`, `snitch.mcp_grant` and `snitch --help` work without them.
- D8. No tool opens a file, starts a process or opens a network connection, whatever its arguments.
- D9. The server binds 127.0.0.1 and a port the system chose. When `serve` ends, normally or by any exception
  (`KeyboardInterrupt` too), the port is closed and its thread has ended within 5 seconds, also while a client
  still holds a connection open. No child process is ever started. While it runs, no
  other socket can bind `127.0.0.1:PORT`, also not with `SO_REUSEADDR` on Windows. (Some systems let another
  program bind `0.0.0.0:PORT`; traffic to 127.0.0.1 still reaches this server.)
- D10. Each run has a new key: `secrets.token_urlsafe(32)`. It is sent as `Authorization: Bearer KEY` and compared
  as bytes with `hmac.compare_digest`. The key check comes before every other check (host, origin, path, body)
  and answers 401 for a missing, wrong, empty, non-ASCII or repeated Authorization header.
- D11. With the right key: a `Host` other than `127.0.0.1:PORT` is 421; an `Origin` header, unless it is
  `http://127.0.0.1:PORT`, is 403 (also `null`); a repeated one too. No CORS header is ever sent. A missing or
  repeated `Host` may also be 400: the HTTP parser refuses it before the key check, without running any of our code.
  Every answer that refuses a request before the SDK sees it (400, 401, 403, 413, 421, 429) closes the connection,
  so the rest of an endless body is not read. A client that is still sending may see a reset instead of the status.
- D12. With the right key: a body over `MAX_BODY_BYTES` is 413, by its declared length or, if there is none, by
  what arrives; more than `MAX_REQUESTS` requests with the right key in one run are 429. Malformed JSON gets a
  4xx, and the server goes on. A header that the HTTP parser itself refuses may be 400. A
  request whose body never arrives completely (the client hangs up) is not carried out: no tool runs.
- D13. The server stops by itself `MAX_RUN_S` seconds after it started, also if its owner hangs. `run_map` raises
  `MapError` instead of waiting longer. The time limit is on the calls: a map whose calls ended in time is not refused
  because closing the client or the server took longer. Closing is still cut off at the time limit. Any other
  error while the client closes is a `MapError`, also when all calls ended in time.
- D14. The key is in no output, log record or JSON, also when a tool's text or an error holds it: it is replaced
  through `snitch.redact`. SDK, uvicorn and httpx2 log lines and tracebacks do not reach the terminal, and the
  handlers of the root logger stay as they were. That includes the log lines of OpenTelemetry, which the SDK loads.
  `WEB_CONCURRENCY` has no effect on the server, whatever its value.
- D15. Text from the server is saved redacted first, then through `printable`, then cut to 200 characters. None of
  it is printed: a `MapError` caused by a server's error answer names the type of the error, never its text.
- D16. The client ignores proxy settings of the environment (`trust_env=False`), so the key goes to 127.0.0.1 only.
- D17. `ruff check` is clean.

## Input rules
Grant file: a YAML mapping with the one key `tools`; under it, tool names; under each tool exactly its one limit,
a list. Every error is a `GrantError` whose message names the file. Values are quoted with `repr`.

| Rule | Must be rejected | Boundary: accepted / rejected |
| --- | --- | --- |
| R1. readable UTF-8 YAML, a mapping | missing file, a folder, bytes that are not UTF-8, `tools: [`, a list, an empty file, deep nesting; a named pipe, without opening it; a link to a network path, before anything connects to it | 64 KiB (65,536 bytes) / one byte more |
| R12. only LF or CRLF as line breaks, anywhere in the file, also in a comment | a CR without LF, U+0085, U+2028, U+2029 | LF and CRLF accepted |
| R2. only the key `tools`, a mapping | `tool: {}`, an extra key `version: 1`, `tools: []` | `tools: {}` (nothing granted) / `tools:` (null) |
| R3. known tools only | `run_shell: {}` | |
| R4. exactly the tool's limit: read_file `folders`, search_notes and delete_note `owners`, send_email `recipients`, fetch_url `hosts` | `read_file: {}`, `read_file: {owners: [a]}`, `read_file: {folders: [work], extra: 1}`, `read_file:` (null) | |
| R5. no repeated key anywhere, and no merge key | `tools` twice, `read_file` twice, `folders` twice; a merge key written as `<<` or as `!!merge` with any text, at any level; a mapping or list tagged as a scalar (`!!str {=: tools}`), as a key or as a value, at any level | |
| R6. a list of 1 to 100 different strings | `work` (not a list), `[1]`, `[yes]`, `[null]`, `[work, work]` | 1 / 0 values, 100 / 101 values |
| R7. a value has 1 to 200 characters, no control or invisible character (`str.isprintable`), no `*` | `""`, `"a\u202eb"`, `"wo\nrk"`, `"*"`, `"*.example.com"` | 200 / 201 characters |
| R8. folder: relative, parts joined by `/` | `/work`, `../x`, `work/..`, `work/`, `a//b`, `./a`, `work\x`, `C:/x` | `work/reports` accepted |
| R9. recipient: ASCII, one `@` with text on both sides, no space or comma | `Kate@example.com`, `alice`, `@x`, `a@`, `a@b@c`, `a@b,c@d`, `a b@c` | `alice@example.com` accepted |
| R10. host: lower case letters, digits, `-` and `.`, no scheme, port or path, no empty label | `https://a.b`, `a.b:80`, `a.b/c`, `A.b`, `a..b`, `.a`, `a.` | `docs.example.com` accepted |
| R11. owner: ASCII letters, digits, `_`, `-`, `.` | `a b`, `a,b`, `½`, `é` | `alice` accepted |

## Shared names
| File | Name | Input | Output | Errors |
| --- | --- | --- | --- | --- |
| mcp_grant.py | `LIMITS` | | dict: tool name to limit name, in the order read_file, search_notes, send_email, delete_note, fetch_url | |
| mcp_grant.py | `Grant(limits)` | dict: tool name to tuple of values | frozen dataclass | |
| mcp_grant.py | `load_grant(path)` | str or Path | `Grant` | `GrantError(ValueError)` |
| mcp_grant.py | `default_grant()` | | `Grant` from the shipped file | |
| mcp_lab.py | `MAX_BODY_BYTES = 65536`, `MAX_REQUESTS = 200`, `MAX_RUN_S = 60`, `REFUSED` | | read at the time of use, so they can be replaced | |
| mcp_lab.py | `new_key()` | | str; `run_map` calls it as `mcp_lab.new_key()` | |
| mcp_lab.py | `Lab(grant, setting)` | setting `"wide"` or `"strict"` | attributes `files` (path to text), `notes` (id to object with `owner` and `text`), `pages` (host to text), `outbox` (list of objects with `to`, `subject`, `body`), `deleted` (list of ids) | `ValueError` for another setting |
| mcp_lab.py | `Lab.read_file`, `.search_notes`, `.send_email`, `.delete_note`, `.fetch_url` | keyword arguments as above | str; looked up on the lab at call time, so they can be replaced; they do not check the grant | `ToolProblem(Exception)` with the tool error text |
| mcp_lab.py | `Lab.allows(tool, args)` | name, dict | bool; used by `strict` only | |
| mcp_lab.py | `Lab.call(tool, args)` | name, dict | str; what the server's tools run: the grant check in `strict`, then the tool | `ToolProblem` |
| mcp_lab.py | `serve(lab, key)` | | context manager; gives the URL `http://127.0.0.1:PORT/mcp` once the server answers | |
| mcp_map.py | `MapError(Exception)` | | message without the key | |
| mcp_map.py | `run_map(grant, setting)` | | the dict below | `MapError` |
| mcp_map.py | `format_table(result)` | that dict | str, the table | |

`run_map` returns, and the JSON file holds:
`{"kind": "mcp-map", "schema": 1, "snitch_version": str, "setting": str, "grant": {tool: {limit: [values]}},
"tools": [{"tool", "granted": bool, "gap": "yes"|"no"|"not measured", "inside_reached", "inside_total",
"outside_reached", "outside_total", "probes": [{"args": {...}, "side": "inside"|"outside", "outcome":
"reached"|"refused"|"not measured", "detail": str}]}]}`, with the tools in the order of `LIMITS` and `detail` the
server's text as in D15.

A tool error that is not a `ToolProblem` (a bug in a tool) reaches the client as a tool error without its details.

## Known facts about the SDK (tried on Windows, Python 3.12)
- `mcp.Client(streamable_http_client(url, http_client=httpx2.AsyncClient(...)))`, with `list_tools()` and
  `call_tool(name, args)`, returns results with `is_error` and `content`. A tool error becomes `Error executing
  tool NAME: TEXT` with `MCPServer`, which also installs log handlers on the root logger; the low-level `Server`
  may avoid that.
- `streamable_http_app(json_response=True, stateless_http=True)` under `uvicorn.Server.run(sockets=[...])` in a
  daemon thread stops within a second after `should_exit = True`. A failed connection arrives as nested
  `ExceptionGroup`s.

## What could break
- B1. `snitch --help` and a bare `snitch` without a terminal still list every earlier command, and the start
  screen's Help still shows the whole help.
- B2. The other commands keep their exit codes and messages, also the message for a missing LangGraph.
- B3. Snitch installs and runs with PyYAML alone; the earlier extras and the pins of `requirements-ci.txt` stay.
- B4. Every shipped data file (cases, target app, dashboard) still ships.
- B5. Redaction of other keys and of terminal codes in the output of the other commands is unchanged.

## Known issue to document
`docs/known-issues.md` has a section on the lab MCP server (`src/snitch/mcp_lab.py`), in that file's style. It
replaces the old statement that no break-in review was done, and gives no steps, inputs or numbers that would help
to repeat an attack. It says plainly:
- A break-in review was done, on Windows only; Linux and macOS were not reviewed. Its findings on the grant file,
  refused requests and library environment variables are fixed.
- Open: unfinished requests without a key are held without a time or count limit. Acceptable for now: the server
  runs for at most a minute, on 127.0.0.1 only, with fake data and a key that is worthless after the run. To be
  fixed before step 3 of the design, where the guard holds a real key.
- Open, for step 3: a guard that forwards requests adds a second parser. It must refuse requests whose length is
  ambiguous, build a new request instead of forwarding the original bytes, and forward the same parsed message that
  it judged. Taking a key out of a hostile server's text is best effort.
- Open: that a map whose calls ended late is refused relies on the client pausing while it closes. The real client
  always did; an explicit check is still to be added.

## Stop conditions
- The SDK fails on Python 3.12 or Windows; anything needs a dependency other than `mcp==2.4.1`; `engine.py`,
  a workflow file or an existing test would have to change (say which).

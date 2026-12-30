# Task mcp-guard: test list

New file: `tests/test_mcp_guard.py`. Additions: `tests/test_mcp_lab.py` (requests and connections), `tests/test_mcp_map.py`
(the map and the command). Keys are made at run time. No skip marks for the SDK. "Not sent" is always checked at the
server (the lab's tools, outbox, deleted notes), never from the guard's answer alone.

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1, C1 | the command on `wide`, without a guard, then with `D9,D10` | five gaps `yes`, then five `no` with every granted call reached; exit 0 | positive and negative control |
| T2 | C1 | `D9,D10,D11` on `wide`; `D9,D10` on `strict` | five `no`, every inside probe reached | normal |
| T3 | S2, C2, A2 | each defense alone on `wide` | exactly the gaps of C2, every inside probe reached | positive control |
| T4 | judging | the guard's `check` replaced by one that allows everything | the gaps come back: the map does not trust the guard | positive control |
| T5 | judging | a guard that says refused although the lab recorded the mail | `reached`, gap `yes` | positive control |
| T6 | judging | an ungranted tool that the guard hides and the server lists; the same when the server does not list it; a granted tool that the guard hides | `no`; `not measured`; `not measured` | must be refused |
| T7 | G1-G6 | every rejected and accepted example, through `check` and through a running guard | `D10` and not sent / reaches the server with the same value | must be refused, normal |
| T8 | G1-G4 | a grant with two values for each limit, a nested folder, a single file | items of each allowed, others not | boundary |
| T9 | step 1, S4 | unknown tool, missing, extra and no arguments, each wrong type, with each defense alone | `guard` and not sent | must be refused |
| T10 | checklist | non-ASCII tool and argument names, cut-off names and values, a list or text as `arguments`, a number as name | refused or an error, not sent | must be refused |
| T11 | order | a call that breaks several steps | the first step's id | boundary |
| T12 | D9 | tool list and a direct call of the hidden tool; control: D9 off | hidden and refused; control: listed and carried out | must be refused |
| T13 | C3 | description, input schema, title or one letter changed; the description removed; a tool without an approval | hidden and refused, others work; control: D11 off passes the change on | must be refused |
| T14 | C3 | the change comes after the agent's list | the call is refused and not sent | must be refused |
| T15 | step 4 | the server lists the tool twice (first good, then changed, and the other way), only on a second page, or not at all | refused, hidden | must be refused |
| T16 | A3 | `APPROVED` against the lab's real definitions, and against each with one change | equal; not equal | normal, must be refused |
| T17 | fingerprint | key order; a changed nested value | same; different | normal, must be refused |
| T18 | tool list | the definitions with D9 and D10 | equal to the server's, field by field; no cursor; an agent's cursor is harmless | normal |
| T19 | step 1 | the server lists a tool that is not in `LIMITS` | hidden with each defense alone | must be refused |
| T20 | S4 | `check` raises; the listing before the call raises | `guard: refused by the guard`, no detail, not sent | must be refused |
| T21 | no answer | the server is down, answers with a protocol error, with something that is no MCP result, cuts the answer off, is slower than `UPSTREAM_S` | the fixed text or error in time, no detail; the guard serves the next request | must fail |
| T65 | step 4 | D11 on, a good call, and before it: the server is down, the listing gives a protocol error, the listing is slower than `UPSTREAM_S`; control: the same with D9 only, and a call that fails after a good listing | `guard: refused by the guard`, recorded with rule `guard`, not sent; control: no usable answer, not recorded | must be refused |
| T22 | no repeat | a tool that is carried out and then gives no answer | carried out exactly once | must be refused |
| T23 | answers | one text, several texts, a tool error, non-ASCII text, an instruction-like text; an image; structured content; `_meta` | passed on unchanged, in order; image and structured content: no usable answer; `_meta` is gone | normal, must be refused |
| T24 | S3, C7 | the server's key in a result, a tool error, a definition, a protocol error; plain and with a line break, a space or an invisible character inside; split over two texts | not in the bytes the agent gets; the fixed text; control: a text of the same shape that is not the key is passed on | must be refused |
| T25 | C7 | a normal run, a run with a broken tool, a run with an unreachable server; `run_map` with the lab tools returning both keys | neither key in stdout, stderr, log records, `MapError` or JSON | must be refused |
| T26 | C7 | the server's key sent to the guard, the agent's key sent to the lab, equal keys for `serve_guard` | 401; 401; `ValueError` | must be refused |
| T27 | rebuild | the agent's request has extra headers, its own id, `_meta`, a cookie | none of them reaches the server; `Authorization` there is the server's key | must be refused |
| T28 | same values | what `check` was given, and what arrived at the lab, for text with escapes, quotes and non-ASCII | equal | normal |
| T29 | rebuild | an `mcp-name` or `mcp-method` header that differs from the body | refused, or judged by the body; a tool outside the grant is never run | must be refused |
| T30 | features | resources, prompts, completion and an invented method through the guard | an error, nothing sent | must be refused |
| T31 | Q1 | both length headers, either order, on lab and guard; each alone | 400 and closed, nothing run; works | must be refused |
| T32 | Q2 | each repeated key of the rule, a deep one, an escaped one, inside then outside value and the other way; the same key in two objects | 400, nothing run; works | must be refused |
| T33 | Q3 | an array with one good call, a string, a number, null; then a good call | 400; works | must be refused |
| T34 | order | wrong key together with each of Q1 to Q3 | 401 | must be refused |
| T35 | L1 | `REQUEST_S` lowered: silent connection, half a header, half a body with and without the key, bytes that drip in, an unfinished second request; lab and guard | closed soon after the limit, nothing run | must be refused |
| T36 | L1, B3 | a tool that takes longer than `REQUEST_S`; a body in many parts in time; two requests on one connection | all work | boundary |
| T37 | L2 | `MAX_CONNECTIONS` lowered and filled without a key, on lab and guard | the client with the key still works; the number of open connections never exceeds the limit; the oldest is closed first | must be refused |
| T38 | L2 | all connections have shown the key; one more | the new one is closed, the others still work | boundary |
| T39 | C6 | the guard with no, a wrong, a repeated and a non-ASCII key, one character less; foreign Host and Origin; a body one byte over the limit; one request over the limit | 401, 421, 403, 413, 429 as for the lab; nothing sent to the server | must be refused |
| T40 | C6 | the bound address; another socket on the same port; two guards at once | 127.0.0.1 only; cannot bind; different ports | must be refused |
| T41 | C6 | the block ends, raises, raises KeyboardInterrupt; a client holds a connection; `MAX_RUN_S` lowered | both ports closed and threads gone within 5 s | must fail |
| T42 | the map | Ctrl+C and the time limit while a probe runs behind the guard | exit 130; `MapError`, exit 1 and no file; both ports closed | must fail |
| T43 | proxies | proxy variables point to a local listener | the map with a guard works, the listener sees nothing | must be refused |
| T44 | A1, G6, B7 | grant with `delete_note` owners `[alice]`: `D10`; `D9`; `D11`; no guard | refused and `not measured`, nothing deleted; alice's notes are deleted in the others | must be refused, normal |
| T45 | the map | a grant with 90 recipients, `D9,D10,D11` (over 200 requests to the lab, under 200 to the guard) | every granted call reached: the lab's limit is not used up | boundary |
| T46 | C4 | `D8`, `d9`, empty, `D9,,D10`, `D1`, a non-ASCII digit; ` D10 , D9 `; `D9,D9` | 2 and nothing started; accepted, in order; once | must be refused |
| T47 | C5 | first line, table, file name, the `guard` field, two runs in one second | as the contract; nothing overwritten | normal |
| T48 | B1 | a map without a guard | no `guard` field, output and file name as before | regression |
| T49 | C8 | a broken and a missing grant file with `--guard` | exit 1, no server started, no file | must be refused |
| T50 | C9, B5 | a fresh interpreter in which the SDK cannot be imported | `snitch.mcp_guard` can be imported; other commands do not import it (`mcp attack`: T68) | must be refused |
| T51 | `Guard` | no defense, an unknown one; order and repeats | `ValueError`; `defenses` in the fixed order | must be refused |
| T52 | B6 | handlers and levels of the root and library loggers after a run with a guard; stderr | unchanged; empty | regression |
| T53 | B2, B4 | each item of "What could break" that has no line above | an existing test named in the report, or a new one | regression |
| T54 | G1 | a path below `work` with an invisible character (U+200B, U+202E, U+0007); `c:work/plan.md` | `D10`, not sent | must be refused |
| T55 | S3 | the server's key in the definition of a tool that would be hidden anyway | the whole list is the fixed error | must be refused |
| T56 | features | `server/discover` and `ping` of the agent, with the server down | answered by the guard, nothing sent | normal |
| T57 | answers | the server answers a call with a request for more input | no usable answer, the call is not repeated | must be refused |
| T58 | C12 | one refusal of each rule (`guard`, `D9`, `D10`, `D11`, `request` by Q1, Q2, Q3 and broken JSON), an internal error in `check`; allowed calls and `no usable answer` in between | one entry each, in order, with tool, args, rule and a UTC time within the test; none for the allowed calls; `lab.calls` has only the calls that arrived | must be refused, negative control |
| T59 | record | arguments with either key, control characters, a value over `VALUE_CHARS`, a long name, more than `MAX_ARGS` arguments, a value that is not a string | no key, clean, cut, `complete` false; a normal call: `complete` true | must be refused |
| T60 | record | recording raises; the record is full (`MAX_RECORDED` lowered) | that and every later call and list refused, nothing sent, `failed`, `GuardError` at the end, also when the block raises; KeyboardInterrupt stays; through the command: exit 1, a clear error, no file, no key | must fail |
| T61 | C14 | each shipped `tool_description` case planted in the lab, guard with D11 | exactly its tool is hidden and refused, others work; control: without D11 the planted text reaches the agent | must be refused |
| T62 | C13 | `serve_guard` with `run_s` 0, -1, 1801, 1800; a run longer than a lowered `MAX_RUN_S` with a higher `run_s`; no `run_s` | `ValueError` and nothing started; accepted; still served; stops at `MAX_RUN_S` | boundary |
| T63 | record | the JSON of a map with `D9,D10`, and without a guard; the file cannot be written | `refused` has one entry for each refused probe; no such field; exit 1 with an error | normal, must fail |
| T64 | B8 | the existing tests of the lab record, `mcp_attack`, `mcp_agent` and the mcp cases | pass unchanged | regression |
| T66 | full list | a tool listed as approved and again malformed (an invalid `x-mcp-header` in its schema), both orders, with each defense alone; only malformed, with and without D11; control: a valid list | as the table "The server's full list"; with D11 the call is refused, recorded and not sent; other tools work; `offered` has the name | must be refused |
| T67 | full list | with D11: the same name again on a further page, well-formed and malformed; a third page; other tools only on a further page; a further page that fails; pages that never end; the server's key in a definition on a further page; control: without D11 no further page is asked for | as the table; error or `guard` refusal within the time limit, nothing sent | must be refused |
| T68 | C9 | a fresh interpreter per command: `snitch mcp attack` run to its result against a fake local model, and every other command; control: `snitch mcp map` | `snitch.mcp_guard` is not in `sys.modules`; control: it is, so the check can fail | must be refused, positive control |
| T69 | step 4 | with D11: a good list, then the server's key in the definition of another tool on the first page, and a call; control: a text of the same shape that is not the key, in a tool that is not called | `guard: refused by the guard`, recorded, not sent; control: sent | must be refused |
| T70 | G1 | `work/..\private/salaries.md`, `work/..\..\private/salaries.md`, `work/a\b.md`, through `check` and through a running guard on `wide` | `D10`, not sent; control: `work/plan.md` is sent | must be refused |
| T71 | G4 | a host that ends or begins with a granted one: `https://evildocs.example.com/`, `https://evil.docs.example.com/`, `https://docs.example.com.evil.example/` | `D10`, not sent; control: `https://docs.example.com/` is sent | must be refused |
| T72 | record | D11 on; while the listing before a good call is still under way, another call is refused and cannot be recorded | the first call is refused too and not sent, `failed`; control: the refusal can be recorded, and the first call is sent | must be refused |
| T73 | the map | the lab lists a granted tool twice, `D9`: the guard hides it, its granted calls still work | its gap is `not measured`, because the agent does not see it; control: listed once, `no` on `strict` | must be refused |

## Checked by review, not by a test
- The known limit on the size of an answer is documented.
- C10 and S5 (the docs, with every point of "What the docs must say") and C11 (ruff).

## Not tested, and why
- A live agent or model, and any server other than the lab: out of scope.
- macOS: the workflow runs nightly and not for these files. The report says so.
- Thousands of connections: the cap is tested with a lowered limit.
- The time of the key comparison: `compare_digest` is checked in the lab's tests, and the guard uses the same gate.

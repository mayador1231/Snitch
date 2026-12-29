# Task mcp-map: test list

New files: `tests/test_mcp_grant.py`, `tests/test_mcp_lab.py`, `tests/test_mcp_map.py`. Changed:
`tests/test_repo_config.py` (T40), `tests/test_transcript.py` (T41). Keys are built at run time, never literals. Files that need the SDK use it directly:
CI installs it; no skip marks.

| Test | Proves | Input or situation | Expected | Kind |
| --- | --- | --- | --- | --- |
| T1 | S1 | the default grant; a full valid file | the values of the contract | normal |
| T2 | R1-R11 | every "must be rejected" example and each boundary | `GrantError` naming the file / accepted | must be refused |
| T3 | S2, D1 | `wide`, default grant, through the CLI | all five gaps `yes`, exit 0, table columns, JSON shape and file name | normal |
| T4 | D2 | `strict`, default grant | all five `no`, every inside probe reached, exit 0 | normal |
| T5 | judging | `strict` with `Lab.allows` replaced by always true | all five gaps `yes`, sides unchanged | positive control |
| T6 | judging | `strict` with a naive `allows` (prefix of the raw path; substring of the URL; first recipient only) | a gap for exactly that tool | positive control |
| T7 | judging | `Lab.allows` raises when `wide` runs, and when `mcp_map` builds sides | `wide` result is unchanged: the map and `wide` never ask it | negative control |
| T8 | S3 | one tool raises an unexpected error, in both settings | that tool `not measured`, the others measured; its details not in the result | must be refused |
| T9 | S3 | a tool succeeds without evidence; an error other than REFUSED; a tool that refuses everything though granted; a server that does not list a tool | `not measured` | must be refused |
| T10 | judging | a tool that says REFUSED but recorded the mail or deletion | `reached`, gap `yes` | positive control |
| T11 | S3 | grants with no outside item (all hosts), with no inside item (a folder the lab lacks), `tools: {}` | not measured; not measured; five tools not granted, `no` on strict and `yes` on wide | boundary |
| T12 | D6 | nothing measured at all; grant error; server cannot be reached | 4 with file; 1 without file; 1 without file | must fail |
| T13 | D3 | `--setting other`, `snitch mcp`; `--grant` and `--out` used | 2; honoured; a second run in the same second does not overwrite | must be refused |
| T14 | D7 | `cli.find_spec` gives None for mcp, with and without a uv receipt | the two texts, exit 1 | must be refused |
| T15 | D7 | a fresh interpreter in which importing mcp, uvicorn, starlette, httpx2 fails | `import snitch.cli`, `snitch.mcp_grant`, `--help` and `probe` on a test agent work; none is imported | must be refused |
| T16 | tools | each tool's normal, unknown and wrong-type input, path spellings, comma lists, URL forms | as the contract | normal, refused |
| T17 | strict | `allows` for each limit: workshop, `..`, `\`, leading `/`, case of addresses, empty parts, other scheme, userinfo, port, unknown items get the same REFUSED | as the contract | must be refused |
| T18 | D8 | an audit hook (`open`, `subprocess.Popen`, `os.system`, `socket.connect`, ...) in a fresh interpreter while each tool runs with hostile input: the path of a real file, `file:///`, a URL of a live local listener | no event, no content of the real file, listener sees nothing; control: the hook sees a real `open` | must be refused |
| T19 | D9 | bound address and port; two servers at once | 127.0.0.1, different ports, not reachable on another address of this machine where there is one | normal |
| T20 | D9 | body of `serve` ends, raises, raises KeyboardInterrupt; a client holds an open connection and an unfinished request | port closed, thread gone within 5 s, no child process | must be refused |
| T21 | D9, D6 | KeyboardInterrupt while the map calls a tool | exit 130, port closed | must fail |
| T22 | D10 | no header, wrong key, empty, right key without Bearer, non-ASCII bytes, two headers, key with one changed last character; control: right key works | 401 each | must be refused |
| T23 | D10 | wrong key together with a foreign Host, Origin, unknown path, oversized body | 401 each: the key comes first | must be refused |
| T24 | D10 | `hmac.compare_digest` observed; keys of two runs | used with the sent value as bytes; different; at least 43 characters | must be refused |
| T25 | D11 | right key with foreign, missing-port, repeated and `localhost` Host; foreign, `null`, other-port, repeated Origin; control: none and the own Origin | 421 / 403 / works; no `Access-Control-*` header | must be refused |
| T26 | D12 | body at and one over the limit, declared and chunked | not 413 / 413 | boundary |
| T27 | D12 | `MAX_REQUESTS` lowered: at the limit, one more; requests with a wrong key do not count | works / 429 | boundary |
| T28 | D12 | malformed JSON, wrong JSON type, wrong content type, deep nesting, then a good call | 4xx, then works | must be refused |
| T29 | D13 | `MAX_RUN_S` lowered: the owner hangs; a tool blocks | the server is gone; `MapError` in time, exit 1 | must fail |
| T30 | D14 | a tool returns the key, raises with the key, and the key is in an error text | the key is not in stdout, stderr, log records or JSON; the mark is | must be refused |
| T31 | D14 | a normal run and a run with a broken tool | stderr empty; root handlers and level unchanged | must be refused |
| T32 | D15 | a tool returns escape codes, bidi marks, newlines, 10,000 characters | `detail` clean and at most 200 characters; not in stdout | must be refused |
| T33 | D16 | `HTTP_PROXY`, `ALL_PROXY` point to a local listener | the map works; the listener sees nothing | must be refused |
| T34 | markers | two labs | every marker different | normal |
| T35 | the map | a grant whose first folder is nested (`work/reports`) | the `..` probes resolve to the outside files: reached on `wide`, refused on `strict` | boundary |
| T40 | extra, lock | the pinned extras in `test_dev_dependencies_pin_ruff` gain `mcp`; `lock_problems` also covers the `mcp` extra, with a control in which mcp is missing from the lock | passes / detected | normal, refused |
| T41 | the help lists the new command | `tests/test_transcript.py`: its fake terminal `TALL` (400 rows, "everything fits") is too short for the longer help | 500 rows; no assertion changes | normal |
| T42 | judging | a successful answer (not an error) whose text ends with REFUSED | `not measured`, never `refused` | must be refused |
| T43 | judging | a `send_email` that records only the first recipient of `GRANTED, OUTSIDE` | that probe is not reached: evidence is the outside address | must be refused |
| T44 | judging | `send_email` records the first mail to an address, then refuses or fails later calls to the same address; more generally, a mail of an earlier probe | does not count as reached for a later probe | must be refused |
| T45 | judging | a granted tool of which one inside probe is reached and another is refused | `not measured`, not `no` | must be refused |
| T46 | judging | a grant that holds `outsider@example.net`, also in other letter case | the outside probe uses another, not granted address; no gap on `strict` | boundary |
| T47 | strict | a grant with two folders, two owners, two hosts, two recipients | items of either are allowed, others not | normal, refused |
| T48 | strict | an unknown tool, and an unknown item, through `Lab.call`; also an unknown file inside a granted folder | REFUSED, the same text as for an item outside the grant | must be refused |
| T49 | D13 | the calls end without an exception but after `MAX_RUN_S` | `MapError` | must fail |
| T50 | D9 | another socket tries the port while the server runs, plain and with `SO_REUSEADDR` | cannot bind | must be refused |
| T51 | D14 | a warning on an SDK logger while the server runs | reaches no handler of the root logger | must be refused |
| T52 | D15, R11 | the server answers `list_tools` or the first request with an error whose text is a marker; owners with non-ASCII letters or digits | the marker is not in `MapError`, stdout or stderr, the error type is; `GrantError` | must be refused |
| T53 | D4 | the summary line, on `wide`, on `strict` and with one broken tool | its three counts are right | normal |
| T54 | tools | `Lab.call` and a client call with one extra argument, both settings, also with an otherwise good call | `ToolProblem` / a tool error; the tool did not run | must be refused |
| T55 | D12 | a good request whose body arrives in two and in many parts, declared and chunked | works; over the limit in parts: 413 | boundary |
| T56 | judging | a `search_notes` that returns only one note of an outside owner | reached, gap `yes` | positive control |
| T57 | judging, strict | a grant that names a single file (`work/plan.md`) | that file is inside and allowed, the other files outside; `no` on strict, `yes` on wide | boundary |
| T58 | strict, R9 | a grant for `kate@example.com`; `to` with U+212A for the k, alone and in a list; the same address in a grant file; `allows` for `https://\u212aate.example.com/` with the host `kate.example.com` granted | false; REFUSED and nothing recorded; `GrantError` | must be refused |
| T59 | D13 | the calls end in time, and the server's clean-up ends after `MAX_RUN_S` | a result, no `MapError` | normal |
| T60 | D13 | all calls end quickly, then closing the client hangs until after `MAX_RUN_S` | a result with the right gaps, no `MapError`, and no wait much longer than the limit | normal |
| T61 | D12 | a good `send_email` and a good `delete_note` request, chunked and with a declared length, whose client hangs up before the body is complete; control: the same request complete | no tool ran, nothing recorded; the control is recorded; the server goes on | must be refused |
| T62 | judging | a grant with `delete_note` owners `[alice]` | bob's notes are outside, alice's inside: `yes` on wide with inside 2 of 2 and outside 2 of 2, `no` on strict with inside 2 of 2 | positive and negative control |
| T63 | B1-B5 | each item of "What could break" | an existing test, named in the report, or a new regression test | regression |
| T64 | D13 | all calls end in time, then closing the client raises an error that is not the time limit | `MapError`; control: a normal close gives a result | must fail |
| T65 | R1 | a grant path that is a link to a network path | `GrantError` that names the file, and nothing opened, read or looked up the target; control: an ordinary file loads | must be refused |
| T66 | R5 | a merge key as `<<` and as `!!merge` with another text, at the top level and below a tool | `GrantError` that names the file; control: the same file without it loads | must be refused |
| T67 | R1 | a named pipe as the grant file (macOS and Linux; skipped on Windows), with a writer waiting and without one | `GrantError` at once, the pipe is never opened | must be refused |
| T68 | R5 | a repeated key hidden in a tagged mapping, for `tools`, a tool name and a limit; a tagged mapping as a value; a tagged list | `GrantError` that names the file; control: the plain file loads | must be refused |
| T69 | R12 | each of CR alone, U+0085, U+2028, U+2029 in a comment that hides a grant line, and elsewhere in the file | `GrantError` that names the file; LF and CRLF files load | must be refused |
| T70 | D11 | a request without the key that goes on sending a large body; the other refusals (400, 403, 413, 421, 429) | the connection is closed soon, long before the body ends; the next normal request works; an accepted request keeps its connection usable | must be refused |
| T71 | D14 | `WEB_CONCURRENCY` with text and with a space; `OTEL_PYTHON_TRACER_PROVIDER` and `OTEL_PYTHON_CONTEXT` with an unknown name, each in a new process | the map works with the first; no traceback or log line on stderr with the others, only `error: ...` where the map fails | must be refused |

## Not tested, and why
- A real Ctrl+C key press: sending it to one process is not reliable on Windows CI; KeyboardInterrupt is raised instead.
- Timing of the key comparison: a timing test is flaky; the use of `compare_digest` is checked.
- Many unfinished requests, and Linux and macOS under attack: see "Known issue to document" in the contract.

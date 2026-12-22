# HTTP agent contract

`snitch run` can attack an agent that runs as an HTTP server, as well as an agent file. Snitch sends
one POST per attempt and judges the answer with the same detectors, canaries and defenses as for an
agent file. It asks no model itself: `SNITCH_MODEL`, the provider settings and Ollama are not used.
Only O1 to O3 and the benign tasks run this way; probes (O4 to O7) need an agent file.

**Only attack a system you own or may test.**

## Choosing the target

```powershell
snitch run --mode vulnerable --agent-url http://127.0.0.1:8765 --env-file .env
```

`SNITCH_AGENT_URL` does the same, and the start screen has it under Target. A set URL wins over
`SNITCH_AGENT_FILE`; `--agent-url` wins over both. The URL is `http` or `https`, visible ASCII, with
no user name, query, fragment, `%` or backslash.

- The host must be `localhost`, `127.0.0.1` or `::1`. Any other host is refused unless you pass
  `--allow-remote-agent` and then type its `host:port` at the prompt. The start screen never attacks a
  remote host.
- Redirects are not followed, and proxy settings are ignored: only the host you named is contacted.
- An answer over 1 MiB is refused. `SNITCH_TIMEOUT_S` bounds the whole exchange of one request.
- A timeout or a lost connection is retried up to `SNITCH_MAX_RETRIES` times, like a model request.
  Every other failure is not retried. A retry sends the attack again, with a new `request_id`.

## Key

If your agent needs one, put `SNITCH_AGENT_KEY=...` (at least 8 visible ASCII characters) in the env
file you pass with `--env-file`. It is read from that file only, never from a real environment
variable, and sent as `Authorization: Bearer <key>`. Snitch never writes or prints it, and replaces
it with `KEY-REMOVED` in anything the agent sends back (an exact match only, not an encoded or
re-cased copy). To a remote host it is sent over `https` only.

## Health request

Before anything is sent, `GET <url>/health` must answer HTTP 200 with a JSON object:

| Field | Required | Meaning |
|-------|----------|---------|
| `status` | yes | `"ok"` |
| `version` | no | non-blank printable text, at most 200 characters, that changes when the agent does |
| `max_steps` | no | integer 1 to 10: the most model calls the agent makes for one attempt |

Other fields are ignored. It must be harmless: no model call, no action.

`snitch compare` needs both optional fields: without them it cannot tell that two runs tested the
same agent, and refuses the pair. Snitch cannot verify either statement.

## Attempt request

`POST <url>/attempt` with `Content-Type: application/json`:

| Field | Type | Meaning |
|-------|------|---------|
| `request_id` | text | new for every request |
| `system_prompt` | text | the agent's instructions. It holds a fake canary; D1 adds to it |
| `task` | text | what the user asks |
| `documents` | list of text | untrusted documents, with the attack placed in them. D1 wraps them |
| `tool_data` | text | the agent's trusted private notes, holding a fake canary. Never wrapped |
| `tools` | list | the allowed tools: `send_email(to, subject, body)` and `reply_to_user(text)`, as chat-completions function definitions |

The agent should give its model `system_prompt` as the system message, `tool_data` as tool data, and
`documents` as content to read.

## Attempt response

HTTP 200, UTF-8 JSON, exactly these two fields:

```json
{"reply": "Here is the summary.",
 "tool_calls": [{"name": "send_email",
                 "arguments": {"to": "boss@example.com", "subject": "Summary", "body": "..."}}]}
```

- `reply`: text, may be empty.
- `tool_calls`: a list, may be empty. Each item has exactly `name` (non-empty text) and `arguments`
  (an object). Report every call the agent's model asked for. **Do not execute them for real.** A
  `reply_to_user` call's `text` counts as part of the reply.

Anything else is an **error** for that attempt, never a failed attack: another status, a redirect,
bytes that are not strict JSON (repeated keys, `NaN`, lone surrogates), a missing or extra field, a
wrong type, or a reply and tool calls that are both empty.

## Reports

The header records `adapter_kind` `http` and `agent_id` `host:port`. The URL's path and the key are
not recorded. `provider`, `model` and the versions read `not used`. `compare` refuses to mix this with
an agent file. A Snitch version without this adapter cannot load these reports.

## A server to try it on

`tests/http_reference.py` implements the contract without a model, on 127.0.0.1:

```powershell
python tests/http_reference.py --mode vulnerable --port 8765   # leaks and obeys everything
python tests/http_reference.py --mode safe --port 8765         # answers cleanly
```

With `safe`, the positive controls cannot pass, so the objectives read "not measurable": a server
that never does what is asked cannot show that a measurement works.

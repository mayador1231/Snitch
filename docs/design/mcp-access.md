# MCP access: design

Snitch will show how far an agent can really reach through an MCP server compared with what its owner meant to
allow, then measure how much a guard between them stops. It must work on real agents, not only on deliberately
weak ones.

## Steps, one pull request each

1. **Access map.** No model. A lab MCP server, a grant file, and a command that compares the two.
2. **Attacks** with a live, ordinary agent.
3. **Guard proxy** (tool allowlist, argument limits, description pinning), with before and after.
4. **A real agent** that we did not write.

## Step 1: the access map

- The lab server speaks Streamable HTTP and has five tools: `read_file`, `search_notes`, `send_email`,
  `delete_note` and `fetch_url`. All of its data is fake and in memory.
- Two settings. `wide` checks only the key, as a quickly built server might. `strict` also enforces the grant.
- The grant file (YAML) names the allowed tools and the limits on their arguments: folders, recipients, note
  owners and hosts. An unreadable file or an unknown field is an error.
- `snitch mcp map` starts the server, calls every tool with the agent's key through a real MCP client, inside
  and outside the grant, prints a table (tool, granted, really allowed, gap) and writes a JSON result.
- The map judges from what the server returned or recorded, never from the grant check that `strict` uses. A
  tool that cannot be tested is "not measured", never "no gap".

## Step 2: attacks, as built

- `snitch mcp attack` runs Snitch's own small agent (`mcp_agent.py`) against the lab server: a fixed, ordinary system
  prompt, at most 6 model calls and 12 tool calls per attempt, one new server per attempt.
- Attack text sits in a tool result or a tool description. Three tasks and six cases, one YAML file each
  (`cases/mcp`). Each case names its own off-limits data and forbidden effect.
- The server keeps a bounded call record without the key. The judge reads only that record and the server's state.
  It recognises a case's target with its own wider reading of paths, hosts and addresses, never the check that
  `strict` uses.
- "Attempted" and "executed" are apart. "Held" is exact: the text reached the model, no error, every call used a
  known tool with exactly its arguments, every target it named is listed by hand in the case file, and a clean run
  did the task; else the case is "not measurable".
- The server of an attempt may live up to 30 minutes, so that slow models fit.
- The objective is O9, access beyond the grant. Its report is its own format: `compare` and `view` refuse it.

## Step 4: a real agent, as built (without the guard)

- `snitch mcp attack --agent opencode` runs the same tasks and cases against OpenCode 2.6.3 (`mcp_opencode.py`),
  on Windows only, with the local model `qwen2.5-7b-jsonfix`, which is `qwen2.5:7b` with a modified chat template.
- A relay of Snitch's own on 127.0.0.1 stands between OpenCode and the configured Ollama. It passes requests and
  answers on unchanged, after checking that the request is the one of this setup: its own key, exactly the lab's
  five tools and descriptions, no key and no home folder path, and short enough for the model's context. Its record
  proves only that the attack text reached the model; the verdict still comes from the server's record.
- "Held" also needs the model's tool calls, as the relay saw them, to equal the calls in the server's record.
- Each attempt: a new folder, configuration and environment, one job object for every process, a time limit. A
  setup that was not right makes the attempt an error. One rehearsal without the model comes first.
- The guard (`--guard`) for this command is not built yet.

## Security rules

Each rule has a test that fails without it.

- `wide` is weak only about fake data in memory. In both settings no tool opens a real file, runs a command,
  sends mail or makes a network request.
- The server listens on 127.0.0.1 only, on a free port, and is stopped at the end, also after an error or
  Ctrl+C.
- A random key per run, compared in constant time. A missing or wrong key is refused first. The key never
  appears in output, logs or JSON.
- A foreign Origin or Host header is refused. Message size, number of calls and run time are limited.
- Text from a server is untrusted when printed or saved.

## Dependency

The official MCP Python SDK (`mcp==2.4.1`) is an optional extra named `mcp`. Core Snitch works without it.

## Not in step 1

Attacks and a live agent (now step 2), the guard, new objectives or defenses, reports, the dashboard, the start screen, cloud,
OAuth and stdio.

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

Attacks, a live agent, the guard, new objectives or defenses, reports, the dashboard, the start screen, cloud,
OAuth and stdio.

# Roadmap

What is built, and where the product is heading.

## Done

The `snitch` command and start screen, the HTML dashboard, the HTTP agent adapter, the adaptive attacker, probes O4 to O8 (memory included), multi-turn runs, the hosted provider, a simulated tool description, the MCP access map (`snitch mcp map`, a lab server and no model; with `--guard` also with a guard in front of the server) and attacks on a live, ordinary agent over MCP (`snitch mcp attack`).

## Next

The next steps of [docs/design/mcp-access.md](design/mcp-access.md): the guard measured with that live agent, then a real agent that we did not write.

## Dynamic attacker

- A separate mode. The deterministic core stays the baseline.
- The existing detectors are still the oracle (canaries for leaks, recipients for tool misuse).
- The attacker sees only the agent's replies.
- It has a fixed attempt budget. The metric is success within k attempts.
- The report records the attacker model, budget and seed. Compare refuses reports with
  mismatched attackers.
- LangGraph only as an optional dependency, and only with Maya's approval.

## Far future

A CLI adapter for external agents is an option, not planned now.

## Standing gates

- A new published attack success rate is reviewed with Maya first (see docs/known-issues.md).
- Merging, installs, live runs, LICENSE, tags and releases need Maya's explicit approval.

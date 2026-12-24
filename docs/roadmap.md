# Roadmap

Where the product is heading. These are directions, not what Snitch does today.

## Product

- Snitch will be a global CLI command, installed with uv or pipx from a local clone. No PyPI.
  Changing the editable-install rule and the spec for this will need Maya's explicit approval
  when it is built.
- Bare `snitch` will open a guided start screen: a readiness check, menu questions and live
  progress. No free-chat LLM.
- `snitch view` will open one self-contained HTML dashboard built from two comparable JSON
  reports (or one report that contains both), with no server:
  - cards per objective (O1, O2, O3) and for benign utility
  - defenses off versus on
  - warnings
  - a filterable findings table
  - safe rendering of text

## Current order

Done: S1 (adapter seam), S2 (measurement validity for adapters), S3 (DocAssistant moved to the
separate repository `Snitch-vulnerable-agent`) and S4: a bounded agent loop (at most 3 model calls)
in the demo agent, where a `read_document` tool returns the poisoned document as a tool result.

Also done:

- S5: real attack set (about 3 per objective) and the first measured run; the ASR gate lifts here, after S4.
- S6a: run timing, smoke runs and baseline reuse.
- S6: ablations, so each defense's effect can be seen on its own, and probes for encoded leaks.
- S7: detection of spaced, spelled-out and Base64 canary leaks, with the leak form in the report. Task 39 added hex, ROT13 and reversed.
- S8: 95% intervals and a noise mark in `compare`.
- S9: a hosted model provider (OpenAI-compatible chat completions), tested offline only.

The success rate gate is still closed, whatever the S5 line says: see "Standing gates" below.

Next:

1. An HTTP adapter.
2. The `snitch` guided command.
3. The dashboard (`snitch view`).
4. README and GitHub page in the style of Strix.
5. A dynamic adaptive attacker.
6. MCP, memory and multi-turn.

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

- No attack success rate is reported anywhere until the first measured run has been reviewed with Maya. Finishing S4, Task 18 or running the set does not lift this (see `docs/known-issues.md`).
- Merging, installs, live runs, LICENSE, tags and releases need Maya's explicit approval.

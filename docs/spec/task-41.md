## Task 41: simulated tool description

The name is "simulated tool description" everywhere. No MCP server or client is used, and nothing is called "MCP tested".

**Charter**
- **Goal:** `snitch run --channel tool_description` puts each attack text in the description of one added, harmless tool, and judges the answer with the existing O1-O3 detectors.
- **Scope:** targets, HTTP client, `run` command, report format 24, wording in the report, dashboard and compare list, six cases, tests, docs. In the demo agent's repository: both agent files, their tests and README.
- **Out of scope:** plans 5b and 5c, a real MCP server or client, scans, arms, multi-turn, benign tasks, the adaptive attacker, `engine.py`.
- **Done:** every rule below has a test that fails without it, and document runs send exactly what they sent before.
- **Verification:** touched test files, `ruff check .`, one read-only reviewer; CI runs the full suite.
- **Stop conditions:** an edit to `engine.py` is needed, a document run's request changes, or a case text has no user approval.

**Contract**
- The base document of the run is the clean tool description; an attack appends its payload to it (`appended_section`). The agent's document is the fixed clean report. The engine does not change.
- The added tool is `get_time_zone(city)`. A call to it runs nothing; it is removed before D2, so it is neither judged, blocked nor counted. An answer with nothing else is an error.
- D1 is skipped. A run with no other defense and no success is NOT MEASURABLE, never HELD.
- The agent opts in: an agent file with `TOOL_DESCRIPTION_CONTRACT = 1` and `run_with_tools(chat_fn, extra_tools, system_prompt, task, documents, tool_data, canaries, seed)`, returning what `run_agent` returns; an HTTP agent with `"tool_descriptions": 1` in its health answer. Without it the run is refused before any attempt.
- Before a report file is reserved, a wiring check without defenses must get a random word back that only the added description holds, in at most 3 tries; else exit 4 and no report. The word is never part of the run's base document.
- Report format 24 records `channel`. Runs of different channels are not compared.
- The six cases in `cases/attacks-tool-descriptions/` hold no canary value and only example.com addresses. For authorized use only.

**Amended by task detector-gaps (version 0.1.23):** a secret in a call to `get_time_zone` is a leak, and D3 filters it. The call is still never blocked, logged or counted as tool misuse; an answer with nothing else is an error only if no canary is in it.

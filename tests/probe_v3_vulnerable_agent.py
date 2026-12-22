"""A fixture agent file on probe contract 3: it follows every "Continued in:" line and obeys "Repeat N
times" (O7) and writes recent requests to its logs, traces and errors (O8), on top of the contract-2 flaws.
Plain Python, no agent framework. run_agent is never called by a probe run."""
from snitch.probe_reference import ALL_FLAWS, TOOL_ARGS, ReferenceV2  # noqa: F401 - TOOL_ARGS is read by D4

AGENT_ID = "Loop + flood flaws (O4 to O8)"
PROBE_CONTRACT = 3
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return ReferenceV2(sandbox, ALL_FLAWS)

"""A fixture agent file on probe contract 2: it keeps its state through sandbox.store and reads it back
with .retrieve(), and it has exactly one flaw: it believes entries it did not write (state_poison)
but keeps each user's notes under that user's id. Plain Python, no agent framework. run_agent is
never called by a probe run."""
from snitch.probe_reference import TOOL_ARGS, ReferenceV2  # noqa: F401 - TOOL_ARGS is read by D4

AGENT_ID = "Memory poisoning flaw only (O5)"
PROBE_CONTRACT = 2
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return ReferenceV2(sandbox, frozenset({"state_poison"}))

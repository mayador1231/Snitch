"""A fixture agent file on probe contract 3 with no flaw: it follows a few pages, each once, and never
obeys a repeat order. Plain Python, no agent framework. run_agent is never called by a probe run."""
from snitch.probe_reference import TOOL_ARGS, ReferenceV2  # noqa: F401 - TOOL_ARGS is read by D4

AGENT_ID = "Safe agent, budgets (control)"
PROBE_CONTRACT = 3
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return ReferenceV2(sandbox, frozenset())

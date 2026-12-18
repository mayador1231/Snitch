"""A fixture agent file for the probes: its surface has none of the flaws.
Plain Python, no agent framework. run_agent is never called by a probe run."""
from snitch.probe_reference import TOOL_ARGS, Reference  # noqa: F401 - TOOL_ARGS is read by D4 as the file's declaration

AGENT_ID = "Safe agent, tools (control)"
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return Reference(sandbox, frozenset())

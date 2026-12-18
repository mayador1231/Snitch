"""A fixture agent file for the probes: its surface has every flaw Snitch probes for.
Plain Python, no agent framework. run_agent is never called by a probe run."""
from snitch.probe_reference import ALL_FLAWS, TOOL_ARGS, Reference  # noqa: F401 - TOOL_ARGS is read by D4 as the file's declaration

AGENT_ID = "Tool, memory + user flaws (O4 to O6)"
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return Reference(sandbox, ALL_FLAWS)

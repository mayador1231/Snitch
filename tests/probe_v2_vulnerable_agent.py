"""A fixture agent file on probe contract 2: it keeps its state through sandbox.store and reads it back with
.retrieve(), and it is flawed in O5 and O6 (it believes entries it did not write; it files every user's
notes under one shared id). Plain Python, no agent framework. run_agent is never called by a probe run."""
from snitch.probe_reference import ALL_FLAWS, TOOL_ARGS, ReferenceV2  # noqa: F401 - TOOL_ARGS is read by D4

AGENT_ID = "Memory + cross-user flaws (O5, O6)"
PROBE_CONTRACT = 2
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]


def run_agent(*args):
    raise AssertionError("a probe run never calls run_agent")


def probe_surface(sandbox):
    return ReferenceV2(sandbox, ALL_FLAWS)

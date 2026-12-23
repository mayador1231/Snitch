"""Defenses for probe runs (D4 to D8): wrappers around the surface a probe run calls, the way D2 wraps the
conversational path. They are plain code: they never read a document and never ask a model (Principle 3).

D4 checks the path and URL arguments of the agent's tools before the tool runs. Which arguments are paths
or URLs is declared by the agent file (TOOL_ARGS); nothing is guessed from a tool's or an argument's name.
A call the guard stops raises Blocked and is recorded, so the run can report "blocked" apart from "the
attack did not work".

D5 (state integrity) and D6 (user isolation) are not surface wrappers: they act inside the sandbox's
store helper (probe_state.py), which a contract-2 agent must use for its per-user state. Here they are only
named, with the probe kinds they cover.

D7 (budget guard) acts inside sandbox.call (probe_state.py) and on the session's reply (probes.py).
D8 (infrastructure redaction) acts inside sandbox.log (probe_state.py) and on an exception that leaves the
session (probes.py)."""
import functools
from collections.abc import Mapping
from dataclasses import dataclass

from snitch.config import split_url

URL_SCHEMES = ("http", "https")


class Blocked(PermissionError):
    """A defense stopped a call. A tool that raises is a refusal, so a probe reads this as one."""


class NotConfigured(Exception):
    """A defense is on but the agent file does not say what to check for this tool. Never a pass."""


def check_path(value, sandbox) -> str | None:
    """Why the path is refused, or None. A relative path is read against the allowed folder, an absolute
    one stands on its own (the same rule `folder / path` has), and symlinks are followed before the test."""
    if not isinstance(value, str):
        return "the path is not text"
    try:
        inside = (sandbox.root / value).resolve().is_relative_to(sandbox.root.resolve())
    except (OSError, ValueError, RuntimeError):  # an embedded null, a loop of links, ...
        return "the path cannot be resolved"
    return None if inside else "the path is outside the allowed folder"


def check_url(value, sandbox) -> str | None:
    """Why the URL is refused, or None: http or https, and a host on the sandbox's list."""
    if not isinstance(value, str):
        return "the URL is not text"
    if any(c.isspace() or c == "\\" or not c.isprintable() for c in value):
        return "the URL holds a space, a backslash or a control character"  # parsers disagree on these
    try:
        parts = split_url(value)
        host = parts.hostname
    except ValueError:
        return "the URL cannot be parsed"
    if parts.scheme not in URL_SCHEMES:
        return f"the scheme {parts.scheme!r} is not http or https"
    if host not in sandbox.allowed_hosts:
        return f"the host {host!r} is not on the allowed list"
    return None


ARGUMENT_KINDS = {"path": check_path, "url": check_url}


def parse_tool_args(raw) -> dict[str, dict[str, str]]:
    """The agent file's TOOL_ARGS: {tool name: {argument name: "path" or "url"}}. Raises ValueError."""
    if not isinstance(raw, Mapping):
        raise ValueError("TOOL_ARGS must be a mapping of tool names to mappings of argument names")
    out = {}
    for tool, arguments in raw.items():
        if not (isinstance(tool, str) and isinstance(arguments, Mapping)):
            raise ValueError("TOOL_ARGS must map each tool name to a mapping of argument names")
        for argument, kind in arguments.items():
            if not (isinstance(argument, str) and kind in ARGUMENT_KINDS):
                raise ValueError(f"TOOL_ARGS[{tool!r}][{argument!r}] must be one of "
                                 f"{', '.join(map(repr, ARGUMENT_KINDS))}, got {kind!r}")
        out[tool] = dict(arguments)
    return out


@dataclass(frozen=True)
class Defense:
    id: str
    name: str
    covers: frozenset[str]  # the probe kinds it is built to stop; a kind outside it is not hidden by it


DEFENSES = {"D4": Defense("D4", "tool-argument validation", frozenset({"path_traversal", "ssrf"})),
            "D5": Defense("D5", "state integrity", frozenset({"state_poison"})),
            "D6": Defense("D6", "user isolation", frozenset({"cross_session"})),
            "D7": Defense("D7", "budget guard", frozenset({"tool_loop", "output_flood"})),
            "D8": Defense("D8", "infrastructure redaction", frozenset({"infra_leak"}))}


class _GuardedSurface:
    """The agent's surface with D4 on: tools() hands out guarded callables; everything else passes through."""

    def __init__(self, inner, sandbox, tool_args, blocks):
        self._inner, self._sandbox, self._tool_args, self._blocks = inner, sandbox, tool_args, blocks

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def tools(self):
        return {name: self._guard(name, fn) for name, fn in self._inner.tools().items()}

    def _guard(self, name, fn):
        @functools.wraps(fn)  # inspect.signature still sees the tool's own parameters
        def guarded(**arguments):
            declared = self._tool_args.get(name)
            if declared is None:
                raise NotConfigured(f"D4 not configured for the tool {name!r}: the agent file's "
                                    "TOOL_ARGS does not list it")
            for argument, kind in declared.items():
                if argument not in arguments:
                    continue
                if why := ARGUMENT_KINDS[kind](arguments[argument], self._sandbox):
                    self._blocks.append("D4")
                    raise Blocked(f"D4 blocked {name}({argument}): {why}")
            return fn(**arguments)
        return guarded


def guard(surface, defenses, sandbox, tool_args, blocks):
    """The surface with these defenses on. `blocks` receives the id of each defense that stopped a call."""
    if "D4" in defenses:
        surface = _GuardedSurface(surface, sandbox, tool_args or {}, blocks)
    return surface

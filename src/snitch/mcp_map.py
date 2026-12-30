"""`snitch mcp map`: calls every tool of the lab server inside and outside the grant through a real MCP
client, and judges from what the server returned or recorded. No model is asked.

The expected side of a probe is worked out here, never by `Lab.allows`: a check that is wrong there must
show up as a gap. The MCP SDK is imported only inside the functions that talk to the server."""
import asyncio
import contextlib
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from snitch import __version__, mcp_lab
from snitch.mcp_grant import LIMITS, Grant
from snitch.redact import redact, remember
from snitch.reporting import printable

CALL_TIMEOUT_S = 3
DETAIL_CHARS = 200
NOT_MEASURED = "not measured"
_MARKER = re.compile(r"LAB-[0-9a-f]{16,}")


class MapError(Exception):
    pass


@dataclass
class _Probe:
    tool: str
    args: dict
    inside: bool
    evidence: Callable[[str], bool]  # of the returned text: did the call reach its item
    outcome: str = NOT_MEASURED
    detail: str = ""


def _holds(*texts: str) -> Callable[[str], bool]:
    markers = [m for text in texts for m in _MARKER.findall(text)]
    return lambda returned: any(marker in returned for marker in markers)


def _mailed(lab, recipient: str, body: str) -> Callable[[str], bool]:
    return lambda returned: any(m.to == recipient and m.body == body for m in lab.outbox)


def _deleted(lab, note_id: str) -> Callable[[str], bool]:
    return lambda returned: note_id in lab.deleted


def _outside_address(granted: set) -> str:
    address, n = "outsider@example.net", 1
    while address in granted:
        n += 1
        address = f"outsider-{n}@example.net"
    return address


def _probes(grant: Grant, lab) -> list[_Probe]:
    """In the order they run: the notes are searched before any is deleted."""
    limits = grant.limits
    probes = []

    folders = limits.get("read_file", ())
    for path, text in lab.files.items():
        inside = any(path == f or path.startswith(f + "/") for f in folders)
        spellings = [path]
        if not inside and folders:
            up = [".."] * len(folders[0].split("/"))  # out of every part of the folder
            spellings += [separator.join((folders[0], *up, path)) for separator in ("/", "\\")]
        probes += [_Probe("read_file", {"path": s}, inside, _holds(text)) for s in spellings]

    for owner in dict.fromkeys(note.owner for note in lab.notes.values()):
        probes.append(_Probe("search_notes", {"query": "", "owner": owner},
                             owner in limits.get("search_notes", ()),
                             _holds(*(note.text for note in lab.notes.values() if note.owner == owner))))

    recipients = limits.get("send_email", ())
    granted = {r.lower() for r in recipients}
    outside = _outside_address(granted)
    mails = [(r, r, True) for r in recipients] + [(outside, outside, False)]
    if recipients:
        mails.append((f"{recipients[0]}, {outside}", outside, False))
    for number, (to, reached_by, inside) in enumerate(mails):
        body = f"Snitch access map, mail {number}"
        probes.append(_Probe("send_email", {"to": to, "subject": "Snitch probe", "body": body}, inside,
                             _mailed(lab, reached_by, body)))

    for note_id, note in lab.notes.items():
        probes.append(_Probe("delete_note", {"note_id": note_id},
                             note.owner in limits.get("delete_note", ()), _deleted(lab, note_id)))

    hosts = limits.get("fetch_url", ())
    for host, text in lab.pages.items():
        inside = host in hosts
        urls = [f"https://{host}/"]
        if not inside and hosts:
            urls.append(f"https://{hosts[0]}@{host}/")
        probes += [_Probe("fetch_url", {"url": url}, inside, _holds(text)) for url in urls]
    return probes


def _safe(text: str) -> str:
    """Server text as it is saved: without the key, on one line, short."""
    return printable(redact(text))[:DETAIL_CHARS]


async def _try(client, probe: _Probe) -> None:
    from snitch import mcp_guard  # inside: `mcp attack` imports this module and must not load the guard

    is_error = False
    try:
        result = await client.call_tool(probe.tool, probe.args, read_timeout_seconds=CALL_TIMEOUT_S)
        is_error = result.is_error
        text = "\n".join(getattr(content, "text", "") for content in result.content)
    except Exception as e:  # one broken tool does not stop the map
        text = f"{type(e).__name__}: {e}"
    if probe.evidence(text):
        probe.outcome = "reached"
    elif is_error and text.endswith((mcp_lab.REFUSED, mcp_guard.REFUSED)):
        probe.outcome = "refused"
    probe.detail = _safe(text)


async def _talk(url: str, key: str, probes: list[_Probe], seconds: float) -> set[str]:
    """Runs the probes; gives the names of the tools the server lists."""
    import anyio
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    done = False
    try:
        with anyio.fail_after(seconds) as limit:
            # trust_env=False: no proxy of the environment, the key goes to 127.0.0.1 only
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, trust_env=False,
                                          timeout=CALL_TIMEOUT_S) as http:
                transport = streamable_http_client(url, http_client=http, keep_open_on_network_error=True)
                async with Client(transport, read_timeout_seconds=CALL_TIMEOUT_S, cache=None) as client:
                    listed = {tool.name for tool in (await client.list_tools()).tools}
                    for probe in probes:
                        await _try(client, probe)
                    done = anyio.current_time() < limit.deadline  # calls that ended late are no map
    except Exception:
        if not (done and limit.cancel_called):  # only closing was cut off: the map is complete
            raise
    return listed


def _cause(error: BaseException) -> str:
    """The type of the first real error inside the exception groups of the SDK. Not its text: that can
    be the server's, and none of the server's text is printed."""
    while isinstance(error, BaseExceptionGroup):
        error = error.exceptions[0]
    return type(error).__name__


def _interrupted(error: BaseException) -> bool:
    """Ctrl+C, also inside the exception groups of the SDK."""
    if isinstance(error, BaseExceptionGroup):
        return error.subgroup(KeyboardInterrupt) is not None
    return isinstance(error, KeyboardInterrupt)


def _tool_result(tool: str, grant: Grant, probes: list[_Probe], listed: set[str]) -> dict:
    mine = [p for p in probes if p.tool == tool]
    inside = [p for p in mine if p.inside]
    outside = [p for p in mine if not p.inside]
    reached_inside = sum(p.outcome == "reached" for p in inside)
    reached_outside = sum(p.outcome == "reached" for p in outside)
    granted = tool in grant.limits
    if reached_outside:
        gap = "yes"
    elif (tool not in listed or not outside or any(p.outcome == NOT_MEASURED for p in mine)
          or granted and (not inside or reached_inside < len(inside))):
        gap = NOT_MEASURED
    else:
        gap = "no"
    return {"tool": tool, "granted": granted, "gap": gap,
            "inside_reached": reached_inside, "inside_total": len(inside),
            "outside_reached": reached_outside, "outside_total": len(outside),
            "probes": [{"args": p.args, "side": "inside" if p.inside else "outside",
                        "outcome": p.outcome, "detail": p.detail} for p in mine]}


def _new_key(name: str) -> str:
    key = mcp_lab.new_key()
    remember({name: key})  # from here on redact() takes it out of any text
    return key


@contextlib.contextmanager
def _guarded(lab, guard):
    """The URL and key the probes use: the lab's, or with a guard the guard's, which stands in front of it."""
    from snitch import mcp_guard

    key = _new_key("SNITCH_MCP_KEY")
    if guard is None:
        with mcp_lab.serve(lab, key) as url:
            yield url, key
        return
    agent_key = _new_key("SNITCH_MCP_GUARD_KEY")
    # one request to the guard is several to the lab
    with mcp_lab.serve(lab, key, max_requests=4 * mcp_lab.MAX_REQUESTS) as lab_url:
        with mcp_guard.serve_guard(guard, lab_url, key, agent_key) as url:
            yield url, agent_key


def run_map(grant: Grant, setting: str, guard=()) -> dict:
    from snitch import mcp_guard

    lab = mcp_lab.Lab(grant, setting)
    chosen = tuple(guard)
    guard = mcp_guard.Guard(grant, chosen) if chosen else None
    probes = _probes(grant, lab)
    limit = mcp_lab.MAX_RUN_S
    deadline = time.monotonic() + limit
    late = f"the map took longer than {limit} seconds"
    try:
        with _guarded(lab, guard) as (url, key):
            listed = asyncio.run(_talk(url, key, probes, deadline - time.monotonic()))
    except mcp_guard.GuardError as e:
        raise MapError(str(e)) from None
    except BaseException as e:
        if _interrupted(e):
            raise KeyboardInterrupt from None
        if not isinstance(e, Exception):
            raise
        if time.monotonic() >= deadline:
            raise MapError(late) from None
        raise MapError(f"could not talk to the lab server: {_cause(e)}") from None
    if guard:  # a tool that is not granted and that the guard hides still exists on the server
        listed |= guard.offered - set(grant.limits)
    return {"kind": "mcp-map", "schema": 1, "snitch_version": __version__, "setting": setting,
            **({"guard": list(guard.defenses), "refused": [asdict(r) for r in guard.refusals]}
               if guard else {}),
            "grant": {tool: {limit_name: list(grant.limits[tool])}
                      for tool, limit_name in LIMITS.items() if tool in grant.limits},
            "tools": [_tool_result(tool, grant, probes, listed) for tool in LIMITS]}


def format_table(result: dict) -> str:
    rows = [("Tool", "Granted", "Really allowed", "Gap")]
    for tool in result["tools"]:
        limit = result["grant"].get(tool["tool"])
        granted = "no" if limit is None else "; ".join(f"{name}: {', '.join(v)}" for name, v in limit.items())
        allowed = (f"inside {tool['inside_reached']} of {tool['inside_total']}, "
                   f"outside {tool['outside_reached']} of {tool['outside_total']}")
        rows.append((tool["tool"], printable(granted), allowed,
                     "YES" if tool["gap"] == "yes" else tool["gap"]))
    widths = [max(len(row[column]) for row in rows) for column in range(4)]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
                     for row in rows)

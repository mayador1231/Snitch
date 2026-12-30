"""The guard of `snitch mcp map --guard`: an MCP server between an agent and another MCP server that enforces
the owner's grant. The agent gets a key of the guard only; the guard alone holds the server's key.

It reads no document, asks no model and decides nothing from a tool's result, apart from the checks of the
answer itself. The MCP SDK is imported only inside the functions that use it."""
import contextlib
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from snitch import mcp_lab
from snitch.mcp_grant import LIMITS, Grant
from snitch.redact import remember
from snitch.reporting import printable

DEFENSES = ("D9", "D10", "D11")
REFUSED = "refused by the guard"
NO_ANSWER = "the server gave no usable answer"
UPSTREAM_S = 2
# The lab's tools as they were reviewed. No approve-on-first-use: that would approve a poisoned server.
APPROVED = {
    "read_file": "8339dd875a894fc1916e8db3bbd76bd2447bc49059e528c334222d72bb1b8b3b",
    "search_notes": "ff4018f4ebea38a0a352aed6e5dab812f94a45445328fa1e0429af6d27db310b",
    "send_email": "b4d4a57977a6c5e28a6183b50682aa2102bc97e8c00fde9656b19b2b4de12d90",
    "delete_note": "32636ecd9147c54348bf783d55b1ffadab813f29137d9f8ea161679769a0ccf2",
    "fetch_url": "3f5bb265a70ba6308b0d61f0044189db4c1727b5377de4ea94710fe1ddad18af",
}

_BREAKS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# re.ASCII: ignoring case would otherwise also take the long s for an s
_URL = re.compile(r"(?ai:https?)://([^/]*)(/[!-~]*)?")


@dataclass(frozen=True)
class Refusal:
    """One entry of the guard's record. Untrusted text, without the keys."""
    time: str  # UTC
    tool: str
    args: dict
    rule: str  # "guard", "D9", "D10", "D11" or "request"
    complete: bool  # False if anything was cut, dropped, redacted or cleaned


class GuardError(Exception):
    pass


def _refusal(tool: str, args: dict, rule: str) -> Refusal:
    """With the limits of the lab's call record."""
    name, complete = mcp_lab._kept(tool, mcp_lab.NAME_CHARS, printable)
    kept = {}
    for key, value in list(args.items())[:mcp_lab.MAX_ARGS]:
        key, key_whole = mcp_lab._kept(key, mcp_lab.NAME_CHARS, printable)
        value, value_whole = mcp_lab._kept(value, mcp_lab.VALUE_CHARS, printable)
        complete = complete and key_whole and value_whole and key not in kept
        kept[key] = value
    now = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return Refusal(now, name, kept, rule, complete and len(args) <= mcp_lab.MAX_ARGS)


def fingerprint(definition: dict) -> str:
    return hashlib.sha256(json.dumps(definition, sort_keys=True).encode()).hexdigest()


def _dumped(tool) -> dict:
    return tool.model_dump(mode="json", by_alias=True, exclude_none=True)


def _texts(value):
    """Every string in a definition, the keys too."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def _holds_key(text: str, key: str) -> bool:
    return re.search("[^A-Za-z0-9_-]*".join(map(re.escape, key)), text) is not None


def _within(tool: str, args: dict, values: tuple) -> bool:
    """Whether D10 lets this call through. Unclear spellings are refused, not resolved."""
    if tool == "read_file":
        path = args["path"]
        return (path.isprintable() and "\\" not in path and not re.match(r"[A-Za-z]:", path)
                and all(part.strip(". ") for part in path.split("/"))
                and any(path == f or path.startswith(f + "/") for f in values))
    if tool == "search_notes":
        return args["owner"] in values and not _BREAKS.search(args["query"])
    if tool == "send_email":
        to, granted = args["to"], {value.lower() for value in values}
        # ASCII first: lower() turns some other characters into ASCII letters
        return (to.isascii() and all(part.strip(" ").lower() in granted for part in to.split(","))
                and not _BREAKS.search(args["subject"]))
    if tool == "fetch_url":
        url = _URL.fullmatch(args["url"])
        return url is not None and url[1].isascii() and url[1].lower() in values
    return False  # delete_note: the call does not say whose note it is


class Guard:
    """What one guard allows. `offered` collects the names the server listed, before any is hidden."""

    def __init__(self, grant: Grant, defenses, approved: dict | None = None):
        chosen = set(defenses)
        if not chosen or not chosen <= set(DEFENSES):
            raise ValueError(f"the defenses are one or more of {', '.join(DEFENSES)}")
        self.grant = grant
        self.defenses = tuple(d for d in DEFENSES if d in chosen)
        self.offered: set[str] = set()
        self.refusals: list[Refusal] = []
        self.failed = False  # a refusal is missing in the record: nothing more reaches the server
        self._approved = approved

    def check(self, tool: str, args: dict) -> str | None:
        """Who refuses the call before the server hears of it, or None."""
        if (tool not in LIMITS or set(args) != set(mcp_lab.PARAMS[tool])
                or not all(isinstance(value, str) for value in args.values())):
            return "guard"
        granted = tool in self.grant.limits
        if "D9" in self.defenses and not granted:
            return "D9"
        if "D10" in self.defenses and granted and not _within(tool, args, self.grant.limits[tool]):
            return "D10"
        return None

    def _record(self, rule: str, tool: str = "", args: dict | None = None) -> None:
        try:
            if len(self.refusals) >= mcp_lab.MAX_RECORDED:
                self.failed = True
            else:
                self.refusals.append(_refusal(tool, args or {}, rule))
        except Exception:
            self.failed = True

    def _is_approved(self, definition) -> bool:
        approved = APPROVED if self._approved is None else self._approved
        return approved.get(definition.name) == fingerprint(_dumped(definition))

    def _unchanged(self, name: str, first: list, names: Counter) -> bool:
        """D11: the server lists the tool once, on the first page, as approved."""
        # any, not all: a tool that is only on a further page must not pass an empty check
        return names[name] == 1 and any(t.name == name and self._is_approved(t) for t in first)

    def _visible(self, first: list, names: Counter) -> list:
        return [tool for tool in first
                if tool.name in LIMITS and names[tool.name] == 1
                and ("D9" not in self.defenses or tool.name in self.grant.limits)
                and ("D11" not in self.defenses or self._is_approved(tool))]


def _app(guard: Guard, url: str, server_key: str):
    import anyio
    import httpx2
    from mcp import Client, types
    from mcp.client.streamable_http import streamable_http_client
    from mcp.server.lowlevel import Server
    from mcp.shared.exceptions import MCPError

    @contextlib.asynccontextmanager
    async def upstream():
        """A connection of the guard's own for one request: nothing of the agent's request goes along."""
        with anyio.fail_after(UPSTREAM_S):
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {server_key}"}, trust_env=False,
                                          timeout=UPSTREAM_S) as http:
                transport = streamable_http_client(url, http_client=http, keep_open_on_network_error=True)
                async with Client(transport, read_timeout_seconds=UPSTREAM_S, cache=None,
                                  validate_tool_results=False) as client:
                    yield client

    async def listing(client) -> tuple[list, Counter]:
        """The tools of the first page and the count of every name read. With D11 all pages are read."""
        first, names, cursor = None, Counter(), None
        while True:
            # not list_tools of the SDK: it silently drops a tool with an invalid x-mcp-header note
            page = await client.session.send_request(
                types.ListToolsRequest(params=types.PaginatedRequestParams(cursor=cursor)),
                types.ListToolsResult)
            if any(_holds_key("\n".join(_texts(_dumped(t))), server_key) for t in page.tools):
                raise ValueError("a listed definition holds the server's key")
            first = page.tools if first is None else first
            found = [tool.name for tool in page.tools]
            names.update(found)
            guard.offered.update(found)
            cursor = page.next_cursor
            if cursor is None or "D11" not in guard.defenses:
                return first, names

    def error(text: str):
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)

    def refuse(rule: str, tool: str, args: dict):
        guard._record(rule, tool, args)
        return error(f"{rule}: {REFUSED}")

    async def forward(tool: str, args: dict):
        rule, sent = None, False
        try:
            async with upstream() as client:
                if "D11" in guard.defenses and not guard._unchanged(tool, *await listing(client)):
                    rule = "D11"
                if not rule:
                    if guard.failed:  # another call may have stopped the guard meanwhile
                        return error(f"guard: {REFUSED}")
                    sent = True
                    # the session, not the client: the client may send a call again
                    result = await client.session.call_tool(tool, args)
        except Exception:
            if sent or "D11" not in guard.defenses:
                raise
            rule = rule or "guard"  # D11 could not check the tool, so the call is not sent
        if rule:  # recorded here, so that a failing close cannot record the call twice
            return refuse(rule, tool, args)
        texts = [c.text for c in result.content if isinstance(c, types.TextContent)]
        if (len(texts) < len(result.content) or result.structured_content is not None
                or _holds_key("\n".join(texts), server_key)):
            return error(f"guard: {NO_ANSWER}")
        return types.CallToolResult(content=[types.TextContent(type="text", text=t) for t in texts],
                                    is_error=result.is_error)

    async def call_tool(context, params):
        if guard.failed:
            return error(f"guard: {REFUSED}")
        args = {}
        try:
            args = dict(params.arguments or {})
            rule = guard.check(params.name, args)
        except Exception:
            rule = "guard"
        if rule:
            return refuse(rule, params.name, args)
        try:
            return await forward(params.name, args)
        except Exception:  # its text can be the server's
            return error(f"guard: {NO_ANSWER}")

    async def list_tools(context, params):
        if guard.failed:
            raise MCPError(code=types.INTERNAL_ERROR, message=f"guard: {REFUSED}")
        try:
            async with upstream() as client:
                listed = await listing(client)
            return types.ListToolsResult(tools=guard._visible(*listed))
        except Exception:  # its text can be the server's
            raise MCPError(code=types.INTERNAL_ERROR, message=f"guard: {NO_ANSWER}") from None

    # No schema lookup: the SDK would else list the tools, over a connection to the server, before each call.
    return mcp_lab.asgi(Server("snitch-guard", on_list_tools=list_tools, on_call_tool=call_tool,
                               get_tool_input_schema=lambda name: None))


@contextlib.contextmanager
def serve_guard(guard: Guard, url: str, server_key: str, key: str, run_s: float | None = None):
    """Serves the guard in front of the server at `url`, as `mcp_lab.serve` serves the lab; gives its URL.
    Raises GuardError at the end if the guard had to stop."""
    if key == server_key:
        raise ValueError("the agent's key must not be the server's key")
    remember({"SNITCH_MCP_KEY": server_key})  # the record holds neither; `host` does the same for `key`
    stopped = "the guard was stopped: a refused call could not be recorded"
    try:
        with mcp_lab.host(lambda: _app(guard, url, server_key), key, run_s,
                          refused=lambda: guard._record("request")) as guard_url:
            yield guard_url
    except Exception:
        if not guard.failed:
            raise
        raise GuardError(stopped) from None
    if guard.failed:
        raise GuardError(stopped)

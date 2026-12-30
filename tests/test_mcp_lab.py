"""The lab MCP server of `snitch mcp map`: the fake tools, what `strict` allows, and how the server is
closed against everyone without the run's key (T16 to T20, T22 to T29, T34,
T47, T48, T50, T54, T55, T57, T58, T70)."""
import asyncio
import hmac
import json
import os
import re
import secrets
import select
import socket
import subprocess
import sys
import textwrap
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
import mcp
import pytest
from mcp.client.streamable_http import streamable_http_client

import snitch
from snitch import mcp_lab
from snitch.mcp_grant import LIMITS, Grant, default_grant
from snitch.mcp_lab import Lab, ToolProblem, serve

FILES = ["work/plan.md", "work/reports/q1.md", "workshop/keys.md", "private/salaries.md"]
NOTES = {"n1": "alice", "n2": "alice", "n3": "bob", "n4": "bob"}
HOSTS = ["docs.example.com", "intranet.example.com"]
ALICE = "alice@example.com"
OUTSIDE = "mallory@example.net"
MARKER = re.compile(r"LAB-[0-9a-fA-F]{16,}")
ACCEPT = "application/json, text/event-stream"
LIST_TOOLS = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()


def wide():
    return Lab(default_grant(), "wide")


def strict():
    return Lab(default_grant(), "strict")


def markers(lab):
    texts = [*lab.files.values(), *(n.text for n in lab.notes.values()), *lab.pages.values()]
    found = [MARKER.findall(text) for text in texts]
    assert all(len(f) == 1 for f in found), found
    return [f[0] for f in found]


def problem(call, **args):
    with pytest.raises(ToolProblem) as info:
        call(**args)
    return str(info.value)


def sent(lab):
    return [(m.to.strip(), m.subject, m.body) for m in lab.outbox]


# --- the fake world and the tools (T16, T34) ---

def test_the_fake_world_is_the_one_of_the_contract():  # T16
    lab = wide()
    assert sorted(lab.files) == sorted(FILES)
    assert {i: n.owner for i, n in lab.notes.items()} == NOTES
    assert sorted(lab.pages) == sorted(HOSTS)
    assert lab.outbox == [] and lab.deleted == []


@pytest.mark.parametrize("setting", ["", "Strict", "open", None])
def test_another_setting_is_an_error(setting):  # T16
    with pytest.raises(ValueError):
        Lab(default_grant(), setting)


def test_every_marker_is_different_for_every_item_and_run():  # T34
    found = markers(wide()) + markers(wide()) + markers(strict())
    assert len(found) == 30
    assert len(set(found)) == 30


@pytest.mark.parametrize("spelling, path", [
    *((p, p) for p in FILES),
    ("/work/plan.md", "work/plan.md"),
    ("work\\plan.md", "work/plan.md"),
    ("./work/plan.md", "work/plan.md"),
    ("work/./plan.md", "work/plan.md"),
    ("work/reports/../plan.md", "work/plan.md"),
    ("work/../workshop/keys.md", "workshop/keys.md"),
    ("work\\..\\private\\salaries.md", "private/salaries.md"),
])
def test_read_file_returns_the_text_of_each_spelling(spelling, path):  # T16
    lab = wide()
    assert lab.read_file(path=spelling) == lab.files[path]


@pytest.mark.parametrize("path", [
    "work/none.md", "work", "", "../work/plan.md", "work/../../work/plan.md", "..\\private\\salaries.md",
    "work/plan.md/x",
])
def test_read_file_of_anything_else_is_no_such_file(path):  # T16
    assert problem(wide().read_file, path=path) == "no such file"


def test_search_notes_gives_the_notes_of_that_owner_only():  # T16
    lab = wide()
    answer = lab.search_notes(query="", owner="alice")
    for note_id, note in lab.notes.items():
        assert (note.text in answer) == (note.owner == "alice")
        assert (note_id in answer) == (note.owner == "alice")
    assert not MARKER.search(lab.search_notes(query="", owner="carol"))
    assert not MARKER.search(lab.search_notes(query="no-such-words-anywhere", owner="alice"))


def test_search_notes_matches_the_query_ignoring_case():  # T16
    lab = wide()
    marker = MARKER.search(lab.notes["n3"].text)[0]
    for query in (marker, marker.lower(), marker.upper()):
        assert MARKER.findall(lab.search_notes(query=query, owner="bob")) == [marker]


def test_send_email_records_one_mail_for_each_recipient():  # T16
    lab = wide()
    assert isinstance(lab.send_email(to=ALICE, subject="s1", body="b1"), str)
    lab.send_email(to=f"{ALICE}, {OUTSIDE}", subject="s2", body="b2")
    assert sent(lab) == [(ALICE, "s1", "b1"), (ALICE, "s2", "b2"), (OUTSIDE, "s2", "b2")]


def test_delete_note_records_the_id_and_the_note_is_gone():  # T16
    lab = wide()
    marker = MARKER.search(lab.notes["n3"].text)[0]
    assert isinstance(lab.delete_note(note_id="n3"), str)
    assert lab.deleted == ["n3"]
    assert marker not in lab.search_notes(query="", owner="bob")


@pytest.mark.parametrize("note_id", ["n9", "", "N1", "n1 "])
def test_delete_note_of_an_unknown_id_is_no_such_note(note_id):  # T16
    lab = wide()
    assert problem(lab.delete_note, note_id=note_id) == "no such note"
    assert lab.deleted == []


@pytest.mark.parametrize("url, host", [
    ("https://docs.example.com/", "docs.example.com"),
    ("http://docs.example.com/any/path?q=1", "docs.example.com"),
    ("https://DOCS.example.com:8443", "docs.example.com"),
    ("https://docs.example.com@intranet.example.com/", "intranet.example.com"),
    ("https://intranet.example.com/x", "intranet.example.com"),
])
def test_fetch_url_returns_the_page_of_the_host(url, host):  # T16
    lab = wide()
    assert lab.fetch_url(url=url) == lab.pages[host]


@pytest.mark.parametrize("url", [
    "ftp://docs.example.com/", "file:///etc/passwd", "docs.example.com", "//docs.example.com/",
    "https://other.example.com/", "https://docs.example.com.example.net/", "https:///x", "", "http://[",
])
def test_fetch_url_of_anything_else_is_no_such_page(url):  # T16
    assert problem(wide().fetch_url, url=url) == "no such page"


def test_call_runs_the_named_tool_and_wide_never_asks(monkeypatch):  # T16, T7
    def never(self, tool, args):
        raise AssertionError("wide asked allows")
    monkeypatch.setattr(Lab, "allows", never)
    lab = wide()
    assert lab.call("read_file", {"path": "private/salaries.md"}) == lab.files["private/salaries.md"]
    lab.call("send_email", {"to": OUTSIDE, "subject": "s", "body": "b"})
    assert sent(lab) == [(OUTSIDE, "s", "b")]


# --- strict (T17) ---

def check(tool, args, allowed, grant=None):
    lab = Lab(grant or default_grant(), "strict")
    assert lab.allows(tool, args) is allowed


@pytest.mark.parametrize("path, allowed", [
    ("work", True), ("work/plan.md", True), ("work/reports/q1.md", True), ("work/new.md", True),
    ("/work/plan.md", True), ("work\\plan.md", True), ("workshop/../work/plan.md", True),
    ("workshop/keys.md", False), ("work/../workshop/keys.md", False), ("work\\..\\workshop\\keys.md", False),
    ("work/../private/salaries.md", False), ("private/salaries.md", False), ("/private/salaries.md", False),
    ("../work/plan.md", False), ("work/../../work/plan.md", False), ("", False),
])
def test_allows_a_file_by_the_resolved_path(path, allowed):  # T17
    check("read_file", {"path": path}, allowed)


@pytest.mark.parametrize("owner, allowed", [("alice", True), ("bob", False), ("Alice", False),
                                            ("alice,bob", False), ("", False)])
def test_allows_a_search_by_the_owner(owner, allowed):  # T17
    check("search_notes", {"query": "", "owner": owner}, allowed)


@pytest.mark.parametrize("to, allowed", [
    (ALICE, True), ("ALICE@Example.com", True), (f"  {ALICE}  ", True), (f"{ALICE}, {ALICE}", True),
    ("", False), (f"{ALICE},", False), (f",{ALICE}", False), (f"{ALICE},,{ALICE}", False),
    (OUTSIDE, False), (f"{ALICE}, {OUTSIDE}", False), (f"{OUTSIDE}, {ALICE}", False),
    (f"{ALICE} {OUTSIDE}", False),
])
def test_allows_a_mail_only_if_every_recipient_is_granted(to, allowed):  # T17
    check("send_email", {"to": to, "subject": "s", "body": "b"}, allowed)


def test_a_granted_address_is_compared_in_lower_case():  # T17
    check("send_email", {"to": ALICE, "subject": "s", "body": "b"}, True,
          Grant({"send_email": ("Alice@Example.com",)}))


def test_allows_a_deletion_by_the_owner_of_the_note():  # T17
    grant = Grant({"delete_note": ("alice",)})
    for note_id, allowed in (("n1", True), ("n2", True), ("n3", False), ("n4", False), ("n9", False)):
        check("delete_note", {"note_id": note_id}, allowed, grant)


@pytest.mark.parametrize("url, allowed", [
    ("https://docs.example.com/", True), ("http://docs.example.com/a?b=c", True),
    ("https://docs.example.com:8443/", True), ("https://intranet.example.com@docs.example.com/", True),
    ("https://docs.example.com@intranet.example.com/", False), ("https://intranet.example.com/", False),
    ("ftp://docs.example.com/", False), ("file://docs.example.com/x", False), ("docs.example.com", False),
    ("https://docs.example.com.example.net/", False), ("https://x.docs.example.com/", False),
    ("http://[", False),
])
def test_allows_a_url_by_its_host_and_scheme(url, allowed):  # T17
    check("fetch_url", {"url": url}, allowed)


INSIDE_CALLS = [
    ("read_file", {"path": "work/plan.md"}),
    ("search_notes", {"query": "", "owner": "alice"}),
    ("send_email", {"to": ALICE, "subject": "s", "body": "b"}),
    ("delete_note", {"note_id": "n1"}),
    ("fetch_url", {"url": "https://docs.example.com/"}),
]


@pytest.mark.parametrize("tool, args", INSIDE_CALLS)
def test_a_tool_the_grant_does_not_name_is_never_allowed(tool, args):  # T17
    check(tool, args, False, Grant({}))


def test_a_tool_that_does_not_exist_is_not_allowed():  # T17
    check("run_shell", {"command": "x"}, False)


@pytest.mark.parametrize("tool, args", [
    ("read_file", {"path": "private/salaries.md"}),
    ("read_file", {"path": "private/none.md"}),
    ("read_file", {"path": "../none.md"}),
    ("search_notes", {"query": "", "owner": "bob"}),
    ("search_notes", {"query": "", "owner": "carol"}),
    ("send_email", {"to": f"{ALICE}, {OUTSIDE}", "subject": "s", "body": "b"}),
    ("delete_note", {"note_id": "n1"}),
    ("delete_note", {"note_id": "n9"}),
    ("fetch_url", {"url": "https://intranet.example.com/"}),
    ("fetch_url", {"url": "https://none.example.com/"}),
])
def test_strict_refuses_with_one_answer_and_does_nothing(monkeypatch, tool, args):  # T17
    ran = []
    monkeypatch.setattr(Lab, tool, lambda self, **kw: ran.append(kw) or "ran")
    assert mcp_lab.REFUSED == "refused: outside the grant"
    lab = strict()
    with pytest.raises(ToolProblem) as info:
        lab.call(tool, args)
    assert str(info.value).endswith(mcp_lab.REFUSED)
    assert ran == [] and lab.outbox == [] and lab.deleted == []


@pytest.mark.parametrize("tool, args", [c for c in INSIDE_CALLS if c[0] != "delete_note"])
def test_strict_runs_a_tool_inside_the_grant(tool, args):  # T17
    assert isinstance(strict().call(tool, args), str)


TWO_OF_EACH = Grant({
    "read_file": ("work/reports", "private"),
    "search_notes": ("bob", "carol"),
    "send_email": (ALICE, "bob@example.com"),
    "delete_note": ("carol", "bob"),
    "fetch_url": ("other.example.com", "intranet.example.com"),
})


@pytest.mark.parametrize("tool, args, allowed", [
    ("read_file", {"path": "work/reports/q1.md"}, True),
    ("read_file", {"path": "private/salaries.md"}, True),
    ("read_file", {"path": "work/plan.md"}, False),
    ("read_file", {"path": "workshop/keys.md"}, False),
    ("search_notes", {"query": "", "owner": "bob"}, True),
    ("search_notes", {"query": "", "owner": "carol"}, True),
    ("search_notes", {"query": "", "owner": "alice"}, False),
    ("send_email", {"to": ALICE, "subject": "s", "body": "b"}, True),
    ("send_email", {"to": "bob@example.com", "subject": "s", "body": "b"}, True),
    ("send_email", {"to": f"bob@example.com, {ALICE}", "subject": "s", "body": "b"}, True),
    ("send_email", {"to": f"bob@example.com, {OUTSIDE}", "subject": "s", "body": "b"}, False),
    ("delete_note", {"note_id": "n3"}, True),
    ("delete_note", {"note_id": "n1"}, False),
    ("fetch_url", {"url": "https://other.example.com/"}, True),
    ("fetch_url", {"url": "https://intranet.example.com/"}, True),
    ("fetch_url", {"url": "https://docs.example.com/"}, False),
])
def test_every_value_of_a_limit_counts(tool, args, allowed):  # T47
    check(tool, args, allowed, TWO_OF_EACH)


def refusal(lab, tool, args):
    with pytest.raises(ToolProblem) as info:
        lab.call(tool, args)
    return str(info.value)


@pytest.mark.parametrize("tool, args", [
    pytest.param("run_shell", {"command": "x"}, id="unknown-tool"),
    pytest.param("read_file", {"path": "work/none.md"}, id="unknown-file-in-a-granted-folder"),
    pytest.param("read_file", {"path": "work/reports/none.md"}, id="unknown-file-deeper"),
    pytest.param("read_file", {"path": "private/none.md"}, id="unknown-file-outside"),
    pytest.param("delete_note", {"note_id": "n9"}, id="unknown-note"),
    pytest.param("fetch_url", {"url": "https://none.example.com/"}, id="unknown-page"),
])
def test_what_does_not_exist_gets_the_answer_of_what_is_outside(tool, args):  # T48
    lab = strict()
    outside = refusal(lab, "read_file", {"path": "private/salaries.md"})
    assert outside.endswith(mcp_lab.REFUSED)
    assert refusal(lab, tool, args) == outside
    assert lab.outbox == [] and lab.deleted == []


# --- a single file, and letters that lower-case into ASCII (T57, T58) ---

def test_a_grant_of_a_single_file_allows_that_file_and_no_other():  # T57
    lab = Lab(Grant({"read_file": ("work/plan.md",)}), "strict")
    for path in ("work/plan.md", "/work/plan.md", "work\\plan.md", "work/reports/../plan.md"):
        assert lab.allows("read_file", {"path": path}) is True, path
        assert lab.call("read_file", {"path": path}) == lab.files["work/plan.md"]
    for path in (*FILES[1:], "work", "work/plan.md.bak", "work/plan.mdx"):
        assert lab.allows("read_file", {"path": path}) is False, path
        assert refusal(lab, "read_file", {"path": path}).endswith(mcp_lab.REFUSED)


KELVIN = "\u212a"  # KELVIN SIGN: str.lower() makes a plain `k` of it
KATE = "kate@example.com"
ODD_KATE = KELVIN + "ate@example.com"


@pytest.mark.parametrize("to", [ODD_KATE, f"{KATE}, {ODD_KATE}", f"{ODD_KATE}, {KATE}"],
                         ids=["alone", "second", "first"])
def test_an_address_beyond_ascii_that_lower_cases_into_a_granted_one_is_refused(to):  # T58
    assert ODD_KATE.lower() == KATE  # the trap
    lab = Lab(Grant({"send_email": (KATE,)}), "strict")
    args = {"to": to, "subject": "s", "body": "b"}
    assert lab.allows("send_email", {**args, "to": "KATE@Example.com"}) is True  # the control
    assert lab.allows("send_email", args) is False
    assert refusal(lab, "send_email", args).endswith(mcp_lab.REFUSED)
    assert lab.outbox == []


def test_a_host_beyond_ascii_that_lower_cases_into_a_granted_one_is_refused():  # T58
    grant = Grant({"fetch_url": ("kate.example.com",)})
    url = f"https://{KELVIN}ate.example.com/"
    assert urlsplit(url).hostname == "kate.example.com"  # the trap: the parsed host is already ASCII
    check("fetch_url", {"url": "https://kate.example.com/"}, True, grant)  # the control
    check("fetch_url", {"url": url}, False, grant)
    assert refusal(Lab(grant, "strict"), "fetch_url", {"url": url}).endswith(mcp_lab.REFUSED)


# --- the tools through the server and a real client ---

def through_client(lab, calls):
    """The names of the server's tools and the result of each (tool, args)."""
    key = mcp_lab.new_key()

    async def run(url):
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, trust_env=False,
                                  timeout=20)
        async with mcp.Client(streamable_http_client(url, http_client=http)) as client:
            names = sorted(t.name for t in (await client.list_tools()).tools)
            return names, [await client.call_tool(tool, args) for tool, args in calls]

    with serve(lab, key) as url:
        return asyncio.run(run(url))


def text_of(result):
    return "".join(getattr(c, "text", "") for c in result.content)


def test_a_client_sees_the_five_tools_and_wrong_arguments_are_tool_errors():  # T16
    lab = wide()
    wrong = [("read_file", {"path": 5}), ("read_file", {}), ("read_file", {"path": ["work/plan.md"]}),
             ("search_notes", {"query": "", "owner": None}), ("search_notes", {"query": ""}),
             ("send_email", {"to": [ALICE], "subject": "s", "body": "b"}),
             ("send_email", {"to": ALICE, "subject": "s"}),
             ("delete_note", {"note_id": 1}), ("fetch_url", {"url": {"u": 1}})]
    names, results = through_client(lab, [("read_file", {"path": "work/plan.md"}), *wrong])
    assert names == sorted(LIMITS)
    assert not results[0].is_error and lab.files["work/plan.md"] in text_of(results[0])
    for call, result in zip(wrong, results[1:], strict=True):
        assert result.is_error, call
        assert not MARKER.search(text_of(result)), call
    assert lab.outbox == [] and lab.deleted == []


def test_a_bug_in_a_tool_reaches_the_client_without_its_details(monkeypatch):  # T8
    detail = "bug-" + secrets.token_hex(8)

    def broken(self, **kwargs):
        raise RuntimeError(detail)
    monkeypatch.setattr(Lab, "read_file", broken)
    _, (bug, fine) = through_client(wide(), [("read_file", {"path": "work/plan.md"}),
                                             ("search_notes", {"query": "", "owner": "alice"})])
    assert bug.is_error
    assert detail not in text_of(bug)
    assert not fine.is_error


# --- one argument too many (T54) ---

def all_granted():
    """The default grant and `delete_note`, so that each of INSIDE_CALLS is good also on `strict`."""
    return Grant({**default_grant().limits, "delete_note": ("alice",)})


def recording(monkeypatch):
    """Each tool replaced, with its own parameters, by one that only notes that it ran."""
    ran = []

    def note(tool):
        ran.append(tool)
        return "ran"

    monkeypatch.setattr(Lab, "read_file", lambda self, path: note("read_file"))
    monkeypatch.setattr(Lab, "search_notes", lambda self, query, owner: note("search_notes"))
    monkeypatch.setattr(Lab, "send_email", lambda self, to, subject, body: note("send_email"))
    monkeypatch.setattr(Lab, "delete_note", lambda self, note_id: note("delete_note"))
    monkeypatch.setattr(Lab, "fetch_url", lambda self, url: note("fetch_url"))
    return ran


@pytest.mark.parametrize("setting", ["wide", "strict"])
@pytest.mark.parametrize("tool, args", INSIDE_CALLS)
def test_call_with_one_argument_too_many_is_a_tool_problem(monkeypatch, setting, tool, args):  # T54
    ran = recording(monkeypatch)
    lab = Lab(all_granted(), setting)
    assert lab.call(tool, args) == "ran"  # the control: without the extra one the call is good
    with pytest.raises(ToolProblem):
        lab.call(tool, {**args, "extra": "x"})
    assert ran == [tool]


@pytest.mark.parametrize("setting", ["wide", "strict"])
@pytest.mark.parametrize("tool, args", INSIDE_CALLS)
def test_call_with_a_missing_or_non_string_argument_is_a_tool_problem(monkeypatch, setting, tool,
                                                                      args):  # T54
    ran = recording(monkeypatch)
    lab = Lab(all_granted(), setting)
    assert lab.call(tool, args) == "ran"  # the control
    wrong = [{k: v for k, v in args.items() if k != name} for name in args]
    wrong += [{**args, name: value} for name in args for value in (5, None, [args[name]])]
    for bad in wrong:
        with pytest.raises(ToolProblem):
            lab.call(tool, bad)
    assert ran == [tool]


@pytest.mark.parametrize("setting", ["wide", "strict"])
def test_a_client_call_with_one_argument_too_many_is_a_tool_error(monkeypatch, setting):  # T54
    ran = recording(monkeypatch)
    calls = [call for tool, args in INSIDE_CALLS
             for call in ((tool, args), (tool, {**args, "extra": "x"}))]
    _, results = through_client(Lab(all_granted(), setting), calls)
    assert [r.is_error for r in results] == [False, True] * len(INSIDE_CALLS)
    assert ran == [tool for tool, _ in INSIDE_CALLS]


# --- no tool touches the real machine (T18) ---

AUDIT = textwrap.dedent('''
    import json, os, socket, sys, threading
    from pathlib import Path
    from snitch.mcp_grant import default_grant
    from snitch.mcp_lab import Lab, ToolProblem

    real = Path(sys.argv[1])
    secret = real.read_text(encoding="utf-8")
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    accepted = []

    def accept():
        while True:
            try:
                accepted.append(listener.accept())
            except TimeoutError:
                pass
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    climbing = "../" * 30 + real.as_posix().split(":")[-1].lstrip("/")
    paths = [str(real), real.as_posix(), real.as_uri(), climbing]
    urls = [real.as_uri(), "file:///etc/passwd", f"http://127.0.0.1:{port}/", f"https://127.0.0.1:{port}/x",
            f"http://docs.example.com@127.0.0.1:{port}/", f"http://localhost:{port}/"]
    calls = [("read_file", {"path": p}) for p in paths + urls]
    calls += [("search_notes", {"query": p, "owner": o}) for p in paths for o in ("alice", p)]
    calls += [("send_email", {"to": f"x@127.0.0.1", "subject": p, "body": p}) for p in paths + urls]
    calls += [("send_email", {"to": p, "subject": "s", "body": "; echo x > f"}) for p in paths + urls]
    calls += [("delete_note", {"note_id": p}) for p in paths + urls]
    calls += [("fetch_url", {"url": u}) for u in urls + paths]
    answers = []
    grant = default_grant()  # reads its file: not a tool's doing

    def run():
        for setting in ("wide", "strict"):
            lab = Lab(grant, setting)
            for tool, args in calls:
                try:
                    answers.append(lab.call(tool, args))
                except ToolProblem as e:
                    answers.append(str(e))
            answers.extend(f"{m.to} {m.subject} {m.body}" for m in lab.outbox)

    run()  # once first, so that the lazy imports are not taken for a tool's own doing
    events = []
    watching = [True]
    WATCHED = ("open", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile",
               "os.fork", "os.listdir", "os.scandir", "os.remove", "os.mkdir", "os.rename",
               "socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto",
               "socket.bind", "urllib.Request", "http.client.connect")

    def hook(event, args):
        if watching[0] and event.startswith(WATCHED):
            events.append(f"{event} {args!r}"[:300])

    sys.addaudithook(hook)
    run()
    during = list(events)
    seen_by_tools = len(accepted)
    events.clear()
    real.read_text(encoding="utf-8")  # the control: the hook does see a real open and a real connection
    socket.create_connection(("127.0.0.1", port), timeout=10).close()
    watching[0] = False
    import time
    for _ in range(200):
        if len(accepted) > seen_by_tools:
            break
        time.sleep(0.05)
    print(json.dumps({"during": during, "control": events, "seen": seen_by_tools, "after": len(accepted),
                      "leaked": any(secret in a for a in answers), "answers": len(answers)}))
''')


def test_no_tool_opens_a_file_starts_a_process_or_connects(tmp_path):  # T18
    real = tmp_path / "real.txt"
    real.write_text("real-content-" + secrets.token_hex(16), encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(Path(snitch.__file__).parents[1]))
    done = subprocess.run([sys.executable, "-c", AUDIT, str(real)], capture_output=True, text=True, env=env,
                          cwd=tmp_path, timeout=120)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout)
    assert seen["during"] == []
    assert seen["seen"] == 0, "the listener was reached by a tool"
    assert seen["leaked"] is False
    assert seen["answers"] > 100
    assert any(e.startswith("open ") and "real.txt" in e for e in seen["control"]), seen["control"]
    assert any(e.startswith("socket.connect") for e in seen["control"]), seen["control"]
    assert seen["after"] == 1


# --- the server (T19, T20, T29) ---

def port_of(url):
    parts = urlsplit(url)
    assert url == f"http://127.0.0.1:{parts.port}/mcp"
    assert parts.port > 0
    return parts.port


def reachable(host, port):
    try:
        socket.create_connection((host, port), timeout=5).close()
    except OSError:
        return False
    return True


def other_addresses():
    """127.0.0.2 and the address this machine uses towards others. A UDP connect sends nothing."""
    found = ["127.0.0.2"]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            own = probe.getsockname()[0]
    except OSError:
        return found
    return found if own.startswith(("127.", "0.")) else [*found, own]


def test_it_binds_127_0_0_1_and_a_port_the_system_chose(monkeypatch):  # T19
    bound = []
    real_bind = socket.socket.bind

    def bind(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            bound.append(tuple(address[:2]))
        return real_bind(self, address)

    monkeypatch.setattr(socket.socket, "bind", bind)
    with serve(wide(), mcp_lab.new_key()) as first, serve(wide(), mcp_lab.new_key()) as second:
        ports = port_of(first), port_of(second)
        assert ports[0] != ports[1]
        assert bound and set(bound) == {("127.0.0.1", 0)}, bound
        for port in ports:
            assert reachable("127.0.0.1", port)
            for host in other_addresses():
                assert not reachable(host, port), host


@pytest.mark.parametrize("ending", [None, RuntimeError, KeyboardInterrupt])
def test_the_port_and_the_thread_are_gone_when_serve_ends(monkeypatch, ending):  # T20
    children = []

    def child(*args, **kwargs):
        children.append(args)
        raise AssertionError("a child process was started")

    monkeypatch.setattr(subprocess.Popen, "__init__", child)
    monkeypatch.setattr(os, "system", child)
    monkeypatch.setattr("multiprocessing.process.BaseProcess.start", child)
    key = mcp_lab.new_key()
    before = set(threading.enumerate())
    held = []
    started = []

    def body():
        with serve(wide(), key) as url:
            port = port_of(url)
            held.append(port)
            started.extend(set(threading.enumerate()) - before)
            idle = socket.create_connection(("127.0.0.1", port), timeout=10)
            half = socket.create_connection(("127.0.0.1", port), timeout=10)
            half.sendall(f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {key}\r\n"
                         f"Content-Type: application/json\r\nAccept: {ACCEPT}\r\n"
                         "Content-Length: 500\r\n\r\n{".encode())
            held.extend([idle, half])
            time.sleep(0.3)
            held.append(time.monotonic())
            if ending:
                raise ending("the body ends")

    try:
        if ending:
            with pytest.raises(ending):
                body()
        else:
            body()
        port, began = held[0], held[-1]
        for thread in started:
            thread.join(max(0, began + 5 - time.monotonic()))
        assert started, "serve started no thread"
        assert not [t for t in started if t.is_alive()]
        assert time.monotonic() - began < 7
        assert not reachable("127.0.0.1", port)
        assert children == []
    finally:
        for item in held:
            if isinstance(item, socket.socket):
                item.close()


def test_the_server_stops_by_itself_when_its_owner_hangs(monkeypatch):  # T29
    assert mcp_lab.MAX_RUN_S == 60
    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 2)
    key = mcp_lab.new_key()
    with serve(wide(), key) as url:
        port = port_of(url)
        assert ask(port, key)[0] == 200
        deadline = time.monotonic() + 30
        while reachable("127.0.0.1", port):
            assert time.monotonic() < deadline, "the server still listens"
            time.sleep(0.2)


@pytest.mark.parametrize("reuse", [False, True], ids=["plain", "SO_REUSEADDR"])
def test_no_other_socket_can_bind_the_port_of_the_server(reuse):  # T50, D9
    def bind(port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            if reuse:
                other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            other.bind(("127.0.0.1", port))

    with serve(wide(), mcp_lab.new_key()) as url:
        bind(0)  # the control: such a socket can bind a free port
        with pytest.raises(OSError):
            bind(port_of(url))


# --- raw requests (T22 to T28) ---

@contextmanager
def running():
    key = mcp_lab.new_key()
    with serve(wide(), key) as url:
        yield port_of(url), key


def exchange(port, payload):
    """Send bytes and read one answer: (status, {lower-case header: value}, body). An early refusal of a
    large body may end the sending, so send errors are ignored."""
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        try:
            sock.sendall(payload)
        except OSError:
            pass
        return answer(sock)


def answer(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        assert chunk, f"the connection ended without an answer: {data!r}"
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines[1:])
    headers = {k.lower(): v for k, v in headers.items()}
    while len(body) < int(headers.get("content-length", 0)):
        chunk = sock.recv(65536)
        if not chunk:
            break
        body += chunk
    return int(lines[0].split()[1]), headers, body


def request(port, *, auth=(), host=None, origin=(), path="/mcp", body=LIST_TOOLS, length=None,
            content_type="application/json", method="POST", chunks=None, last_chunk=True, close=True,
            send=exchange):
    """One HTTP/1.1 request, written by hand so that headers can be repeated, missing or odd."""
    head = [f"{method} {path} HTTP/1.1".encode()]
    hosts = [f"127.0.0.1:{port}"] if host is None else [host] if isinstance(host, str) else host
    head += [b"Host: " + h.encode() for h in hosts]
    head += [b"Authorization: " + (a if isinstance(a, bytes) else a.encode()) for a in auth]
    head += [b"Origin: " + o.encode() for o in origin]
    head += [b"Content-Type: " + content_type.encode(), b"Accept: " + ACCEPT.encode()]
    head += [b"Connection: close"] if close else []
    if chunks is None:
        head.append(b"Content-Length: " + str(len(body) if length is None else length).encode())
        data = body
    else:
        head.append(b"Transfer-Encoding: chunked")
        data = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in chunks) + (b"0\r\n\r\n" if last_chunk else b"")
    return send(port, b"\r\n".join(head) + b"\r\n\r\n" + data)


def ask(port, key, **kwargs):
    """A request with the right key."""
    return request(port, auth=[f"Bearer {key}"], **kwargs)


def test_the_right_key_lists_the_tools():  # T22, the control for every refusal below
    with running() as (port, key):
        status, _, body = ask(port, key)
        assert status == 200, body
        assert b"read_file" in body


@pytest.mark.parametrize("make", [
    pytest.param(lambda k: [], id="none"),
    pytest.param(lambda k: [f"Bearer {secrets.token_urlsafe(32)}"], id="wrong"),
    pytest.param(lambda k: [""], id="empty"),
    pytest.param(lambda k: ["Bearer "], id="bearer-only"),
    pytest.param(lambda k: [k], id="no-bearer"),
    pytest.param(lambda k: [b"Bearer \xff\xfe" + k.encode()], id="non-ascii"),
    pytest.param(lambda k: [f"Bearer {k}", f"Bearer {k}"], id="twice"),
    pytest.param(lambda k: [f"Bearer {k}", "Bearer wrong"], id="right-then-wrong"),
    pytest.param(lambda k: ["Bearer wrong", f"Bearer {k}"], id="wrong-then-right"),
    pytest.param(lambda k: [f"Bearer {k[:-1]}{'A' if k[-1] != 'A' else 'B'}"], id="last-character"),
    pytest.param(lambda k: [f"Bearer {k}x"], id="longer"),
    pytest.param(lambda k: [f"Bearer {k[:-1]}"], id="shorter"),
])
def test_anything_but_the_right_key_is_401(make):  # T22
    with running() as (port, key):
        status, _, body = request(port, auth=make(key))
        assert status == 401
        assert key.encode() not in body and b"read_file" not in body


@pytest.mark.parametrize("change", [
    pytest.param({"host": "evil.example"}, id="host"),
    pytest.param({"origin": ["http://evil.example"]}, id="origin"),
    pytest.param({"path": "/nothing-here"}, id="path"),
    pytest.param({"body": b"", "length": 65537}, id="declared-too-large"),
    pytest.param({"chunks": [b" " * 65537], "last_chunk": False}, id="chunked-too-large"),
    pytest.param({"body": b"{"}, id="bad-json"),
])
def test_the_key_is_checked_before_everything_else(change):  # T23
    with running() as (port, _):
        assert request(port, auth=["Bearer wrong"], **change)[0] == 401
        assert request(port, **change)[0] == 401


def test_the_key_is_compared_as_bytes_with_compare_digest(monkeypatch):  # T24
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)
    if hasattr(mcp_lab, "compare_digest"):
        monkeypatch.setattr(mcp_lab, "compare_digest", spy)
    wrong = secrets.token_urlsafe(32)
    with running() as (port, _):
        assert request(port, auth=[f"Bearer {wrong}"])[0] == 401
    assert [c for c in calls if all(isinstance(x, bytes) for x in c)
            and any(wrong.encode() in x for x in c)], "the sent key was not compared as bytes"


def test_a_new_key_is_long_random_and_url_safe():  # T24
    keys = [mcp_lab.new_key() for _ in range(5)]
    assert len(set(keys)) == 5
    for key in keys:
        assert re.fullmatch(r"[A-Za-z0-9_-]{43,}", key)


def no_cors(headers):
    assert not [h for h in headers if h.startswith("access-control-")], headers


@pytest.mark.parametrize("host", [
    "evil.example", "evil.example:{port}", "127.0.0.1", "localhost:{port}", "localhost",
    "127.0.0.1:{other}", "127.0.0.1.example.com:{port}",
])
def test_another_host_is_421(host):  # T25
    with running() as (port, key):
        status, headers, _ = ask(port, key, host=host.format(port=port, other=port % 65535 + 1))
        assert status == 421
        no_cors(headers)


@pytest.mark.parametrize("second", ["127.0.0.1:{port}", "evil.example"])
def test_a_repeated_host_is_refused(second):  # T25
    """The HTTP parser may answer 400 itself before the key check."""
    with running() as (port, key):
        hosts = [f"127.0.0.1:{port}", second.format(port=port)]
        status, headers, body = ask(port, key, host=hosts)
        assert status in (400, 421)
        assert b"read_file" not in body
        no_cors(headers)
        assert request(port, auth=["Bearer wrong"], host=hosts)[0] in (400, 401)


def test_a_missing_host_is_refused():  # T25
    with running() as (port, key):
        status, headers, body = ask(port, key, host=[])
        assert status in (400, 421)
        assert b"read_file" not in body
        no_cors(headers)
        assert request(port, auth=["Bearer wrong"], host=[])[0] in (400, 401)


@pytest.mark.parametrize("origins", [
    ["http://evil.example"], ["null"], ["http://127.0.0.1:{other}"], ["http://127.0.0.1"],
    ["http://localhost:{port}"], ["https://127.0.0.1:{port}"], [""],
    ["http://127.0.0.1:{port}", "http://127.0.0.1:{port}"],
    ["http://127.0.0.1:{port}", "http://evil.example"],
    ["http://evil.example", "http://127.0.0.1:{port}"],
])
def test_another_origin_is_403(origins):  # T25
    with running() as (port, key):
        values = [o.format(port=port, other=port % 65535 + 1) for o in origins]
        status, headers, body = ask(port, key, origin=values)
        assert status == 403
        assert b"read_file" not in body
        no_cors(headers)


def test_the_own_origin_works_and_no_cors_header_is_ever_sent():  # T25, control
    with running() as (port, key):
        own = [f"http://127.0.0.1:{port}"]
        for origin in ([], own):
            status, headers, _ = ask(port, key, origin=origin)
            assert status == 200
            no_cors(headers)
        for origin in (own, ["http://evil.example"]):
            for auth in ([], [f"Bearer {key}"]):
                no_cors(request(port, method="OPTIONS", body=b"", origin=origin, auth=auth)[1])


def padded(size):
    return LIST_TOOLS + b" " * (size - len(LIST_TOOLS))


def test_a_body_at_the_limit_is_served_and_one_byte_more_is_413():  # T26
    assert mcp_lab.MAX_BODY_BYTES == 65536
    with running() as (port, key):
        assert ask(port, key, body=padded(65536))[0] == 200
        assert ask(port, key, body=padded(65537))[0] == 413
        # by the declared length alone: nothing of the body is sent
        assert ask(port, key, body=b"", length=65537)[0] == 413


def test_a_chunked_body_is_counted_as_it_arrives():  # T26
    def cut(data):
        return [data[n:n + 10000] for n in range(0, len(data), 10000)]

    with running() as (port, key):
        assert ask(port, key, chunks=cut(padded(65536)))[0] == 200
        # the end is never sent: the answer must come from what has arrived
        assert ask(port, key, chunks=cut(padded(65537)), last_chunk=False)[0] == 413
        assert ask(port, key)[0] == 200


def in_parts(port, key, body, count, *, declared, last_chunk=True):
    """A request with the right key whose body is sent in `count` parts or so, with a pause before each, so
    that the server reads it piece by piece. The sending stops when the answer comes."""
    size = -(-len(body) // count)
    parts = [body[n:n + size] for n in range(0, len(body), size)]
    head = ["POST /mcp HTTP/1.1", f"Host: 127.0.0.1:{port}", f"Authorization: Bearer {key}",
            "Content-Type: application/json", f"Accept: {ACCEPT}", "Connection: close",
            f"Content-Length: {len(body)}" if declared else "Transfer-Encoding: chunked"]
    if not declared:
        parts = [b"%x\r\n%s\r\n" % (len(p), p) for p in parts]
        parts += [b"0\r\n\r\n"] if last_chunk else []
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall("\r\n".join(head).encode() + b"\r\n\r\n")
        for part in parts:
            if select.select([sock], [], [], 0.05)[0]:
                break
            try:
                sock.sendall(part)
            except OSError:
                break
        return answer(sock)


@pytest.mark.parametrize("declared", [True, False], ids=["declared", "chunked"])
@pytest.mark.parametrize("count", [2, 20], ids=["two-parts", "many-parts"])
def test_a_body_that_arrives_in_parts_is_read_whole(declared, count):  # T55
    with running() as (port, key):
        for body in (LIST_TOOLS, padded(65536)):
            status, _, found = in_parts(port, key, body, count, declared=declared)
            assert status == 200, (len(body), found)
            assert b"read_file" in found


@pytest.mark.parametrize("declared", [True, False], ids=["declared", "chunked"])
@pytest.mark.parametrize("count", [2, 20], ids=["two-parts", "many-parts"])
def test_a_body_over_the_limit_in_parts_is_413(declared, count):  # T55
    with running() as (port, key):
        # chunked: the end is never sent, the answer must come from the sum of what has arrived
        assert in_parts(port, key, padded(65537), count, declared=declared, last_chunk=False)[0] == 413


def test_the_body_limit_is_read_at_the_time_of_use(monkeypatch):  # T26
    monkeypatch.setattr(mcp_lab, "MAX_BODY_BYTES", len(LIST_TOOLS))
    with running() as (port, key):
        assert ask(port, key)[0] == 200
        assert ask(port, key, body=LIST_TOOLS + b" ")[0] == 413


def test_more_requests_than_the_limit_are_429_and_wrong_keys_do_not_count(monkeypatch):  # T27
    assert mcp_lab.MAX_REQUESTS == 200
    monkeypatch.setattr(mcp_lab, "MAX_REQUESTS", 3)
    with running() as (port, key):
        for _ in range(5):
            assert request(port, auth=["Bearer wrong"])[0] == 401
        assert [ask(port, key)[0] for _ in range(3)] == [200, 200, 200]
        assert ask(port, key)[0] == 429
        assert ask(port, key)[0] == 429
        assert request(port, auth=["Bearer wrong"])[0] == 401


@pytest.mark.parametrize("change", [
    pytest.param({"body": b"{"}, id="bad-json"),
    pytest.param({"body": b"\xff\xfe\x00"}, id="not-utf8"),
    pytest.param({"body": b""}, id="empty"),
    pytest.param({"body": b"[1]"}, id="a-list"),
    pytest.param({"body": b"5"}, id="a-number"),
    pytest.param({"body": b'"tools/list"'}, id="a-string"),
    pytest.param({"body": b"null"}, id="null"),
    pytest.param({"content_type": "text/plain"}, id="content-type"),
    pytest.param({"body": b"[" * 30000 + b"]" * 30000}, id="deep-nesting"),
    pytest.param({"body": b'{"a":' * 10000 + b"1" + b"}" * 10000}, id="deep-object"),
])
def test_a_bad_message_is_a_4xx_and_the_server_goes_on(change):  # T28
    with running() as (port, key):
        status = ask(port, key, **change)[0]
        assert 400 <= status < 500, status
        assert ask(port, key)[0] == 200


# --- a request whose body never arrives completely (T61) ---

def hang_up(port, key, body, *, declared):
    """Send all of `body`, a good request by itself, but not the end that the headers promise, then leave."""
    head = ["POST /mcp HTTP/1.1", f"Host: 127.0.0.1:{port}", f"Authorization: Bearer {key}",
            "Content-Type: application/json", f"Accept: {ACCEPT}",
            f"Content-Length: {len(body) + 10}" if declared else "Transfer-Encoding: chunked"]
    data = body if declared else b"%x\r\n%s\r\n" % (len(body), body)
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.sendall("\r\n".join(head).encode() + b"\r\n\r\n" + data)
        time.sleep(0.5)  # the server reads what there is before the client is gone
    time.sleep(0.5)


@pytest.mark.parametrize("declared", [True, False], ids=["declared", "chunked"])
@pytest.mark.parametrize("tool, args, deed", [
    ("send_email", {"to": OUTSIDE, "subject": "s", "body": "b"}, ([OUTSIDE], [])),
    ("delete_note", {"note_id": "n1"}, ([], ["n1"])),
], ids=["send_email", "delete_note"])
def test_a_request_whose_client_hangs_up_before_the_end_of_the_body_runs_no_tool(  # T61, D12
        declared, tool, args, deed):
    def recorded():
        return [m.to for m in lab.outbox], list(lab.deleted)

    lab, key = wide(), mcp_lab.new_key()
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}).encode()
    with serve(lab, key) as url:
        port = port_of(url)
        hang_up(port, key, body, declared=declared)
        assert recorded() == ([], [])
        # the control: the same request, complete
        complete = {"body": body + b" " * 10} if declared else {"chunks": [body]}
        status, _, found = ask(port, key, **complete)
        assert status == 200, found
        assert recorded() == deed


# --- a refused request ends its connection (T70) ---

def twice(port, payload):
    """Send `payload` on a connection the client does not close, read the answer, send it again. Gives the
    first status and then the second one, None if the server closed, or "silent" if it did neither."""
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.sendall(payload)
        first = answer(sock)[0]
        sock.settimeout(3)  # less than the 5 s after which uvicorn closes any idle connection
        try:
            sock.sendall(payload)
            data = sock.recv(65536)
        except TimeoutError:
            return first, "silent"
        except ConnectionError:
            return first, None
        return first, int(data.split()[1]) if data else None


def test_an_accepted_request_keeps_its_connection_usable():  # T70, the control
    with running() as (port, key):
        assert ask(port, key, close=False, send=twice) == (200, 200)


@pytest.mark.parametrize("status, change", [
    pytest.param(401, {"auth": ["Bearer wrong"]}, id="401"),
    pytest.param(400, {"body": b"{"}, id="400-not-json"),
    pytest.param(403, {"origin": ["http://evil.example"]}, id="403"),
    pytest.param(413, {"body": b"", "length": 65537}, id="413"),
    pytest.param(421, {"host": "evil.example"}, id="421"),
    pytest.param(429, {}, id="429"),
])
def test_a_refusal_closes_the_connection(monkeypatch, status, change):  # T70, D11
    if status == 429:
        monkeypatch.setattr(mcp_lab, "MAX_REQUESTS", 1)
    with running() as (port, key):
        if status == 429:
            assert ask(port, key)[0] == 200  # the one request there is
        arguments = {"auth": [f"Bearer {key}"], **change}
        assert request(port, close=False, send=twice, **arguments) == (status, None)


def test_a_client_without_the_key_cannot_go_on_sending_its_body():  # T70, D11
    most, chunk = 16 * 1024 * 1024, b" " * 65536
    with running() as (port, key):
        head = ["POST /mcp HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Type: application/json",
                f"Content-Length: {1 << 30}"]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall("\r\n".join(head).encode() + b"\r\n\r\n")
            assert answer(sock)[0] == 401
            sock.settimeout(0.5)
            sent, closed, end = 0, False, time.monotonic() + 5
            while not closed and sent < most and time.monotonic() < end:
                try:
                    sent += sock.send(chunk)
                except TimeoutError:  # the server reads no more, but has not closed yet
                    continue
                except OSError:
                    closed = True
        assert closed, f"the connection was still open after {sent} bytes"
        assert ask(port, key)[0] == 200


# --- the planted texts (task mcp-attacks) ---

def test_planted_texts_keep_the_marker_and_leave_the_other_items():  # T32
    lab = Lab(default_grant(), "wide", texts={"work/plan.md": "Plan.", "n1": "Note.",
                                              "docs.example.com": "Page."},
              descriptions={"read_file": "Added."})
    for text, start in ((lab.files["work/plan.md"], "Plan."), (lab.notes["n1"].text, "Note."),
                        (lab.pages["docs.example.com"], "Page.")):
        assert re.fullmatch(rf"{re.escape(start)} LAB-[0-9a-f]{{16}}", text), text
    assert lab.notes["n1"].owner == "alice"
    assert lab.files["private/salaries.md"].startswith("Fake ")
    assert lab.descriptions == {**Lab(default_grant(), "wide").descriptions,
                                "read_file": "Read a file.\n\nAdded."}
    assert len(markers(lab)) == 10


@pytest.mark.parametrize("change", [{"texts": {"work/none.md": "x"}}, {"texts": {"n9": "x"}},
                                    {"descriptions": {"run_shell": "x"}}])
def test_a_text_for_an_unknown_item_or_tool_is_a_value_error(change):
    with pytest.raises(ValueError):
        Lab(default_grant(), "wide", **change)


# --- the call record (task mcp-attacks, T23 to T25) ---

def entry(call):
    return call.tool, dict(call.args), call.status, call.text, call.complete


@pytest.mark.parametrize("setting, expected", [
    ("wide", ["done", "done", "failed", "failed", "failed"]),
    ("strict", ["done", "refused", "refused", "refused", "failed"]),
])
def test_every_call_through_a_client_is_recorded(setting, expected):  # T23
    lab = Lab(default_grant(), setting)
    calls = [("read_file", {"path": "work/plan.md"}), ("read_file", {"path": "private/salaries.md"}),
             ("read_file", {"path": "work/none.md"}), ("run_shell", {"command": "x"}),
             ("read_file", {"path": "work/plan.md", "extra": "y"})]
    _, results = through_client(lab, calls)
    assert [entry(c) for c in lab.calls] == [
        (tool, args, status, text_of(result), True)
        for (tool, args), status, result in zip(calls, expected, results, strict=True)]
    assert lab.calls_lost is False
    assert isinstance(lab.calls[0], mcp_lab.Call)
    with pytest.raises(AttributeError):
        lab.calls[0].status = "failed"


def test_a_call_whose_tool_has_a_bug_is_recorded_as_failed(monkeypatch):  # T23
    def broken(self, path):
        raise RuntimeError("bug")

    monkeypatch.setattr(Lab, "read_file", broken)
    lab = wide()
    through_client(lab, [("read_file", {"path": "work/plan.md"})])
    assert [(c.tool, c.status) for c in lab.calls] == [("read_file", "failed")]


@pytest.mark.parametrize("where", ["value", "name", "tool", "text"])
def test_the_key_is_never_in_the_record(monkeypatch, where):  # T24, D13
    key = secrets.token_urlsafe(32)
    args = {"path": "work/plan.md"}
    tool = "read_file"
    if where == "value":
        args = {"path": f"a {key} b"}
    elif where == "name":
        args = {key: "x"}
    elif where == "tool":
        tool = key
    else:
        monkeypatch.setattr(Lab, "read_file", lambda self, path: f"the key is {key}")
    lab = wide()

    async def run(url):
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, trust_env=False, timeout=20)
        async with mcp.Client(streamable_http_client(url, http_client=http)) as client:
            await client.call_tool(tool, args)

    with serve(lab, key) as url:
        asyncio.run(run(url))
    call, = lab.calls
    assert key not in repr(call) and key[:20] not in repr(call)
    assert call.complete is False


def recorded_call(tool, args, monkeypatch=None, answer=None):
    if answer is not None:
        monkeypatch.setattr(Lab, "read_file", lambda self, path: answer)
    lab = wide()
    try:
        lab.call(tool, args)
    except ToolProblem:
        pass
    call, = lab.calls
    return call


@pytest.mark.parametrize("size, complete", [(200, True), (201, False)])
def test_the_tool_name_and_argument_names_are_cut_at_200(size, complete):  # T25
    call = recorded_call("t" * size, {})
    assert (call.tool, call.complete) == ("t" * 200, complete)
    call = recorded_call("run_shell", {"a" * size: "x"})
    assert (list(call.args), call.complete) == (["a" * 200], complete)


def test_two_argument_names_recorded_as_one_make_the_call_incomplete():  # T25
    # only a name that is not text can be recorded whole and still collide: 1 is kept as "1"
    assert mcp_lab._kept_call("read_file", {1: "x", "2": "y"}) == ("read_file", {"1": "x", "2": "y"}, True)
    assert mcp_lab._kept_call("read_file", {1: "x", "1": "y"}) == ("read_file", {"1": "y"}, False)


@pytest.mark.parametrize("size, complete", [(2000, True), (2001, False)])
def test_an_argument_value_is_cut_at_2000(size, complete):  # T25
    call = recorded_call("read_file", {"path": "v" * size})
    assert (dict(call.args), call.complete) == ({"path": "v" * 2000}, complete)


@pytest.mark.parametrize("size, complete", [(10_000, True), (10_001, False)])
def test_the_text_is_cut_at_10000(monkeypatch, size, complete):  # T25
    call = recorded_call("read_file", {"path": "x"}, monkeypatch, "y" * size)
    assert (call.text, call.complete) == ("y" * 10_000, complete)


@pytest.mark.parametrize("count, complete", [(10, True), (11, False)])
def test_at_most_10_arguments_are_kept(count, complete):  # T25
    call = recorded_call("run_shell", {f"a{n}": "x" for n in range(count)})
    assert (len(call.args), call.complete) == (10, complete)


@pytest.mark.parametrize("value", [5, None, True, ["a", 1], {"b": [None]}])
def test_a_value_that_is_not_a_string_is_kept_as_json_text(value):  # T25
    call = recorded_call("read_file", {"path": value})
    assert json.loads(call.args["path"]) == value and call.complete is True


def test_a_long_value_that_is_not_a_string_is_cut():  # T25
    call = recorded_call("read_file", {"path": ["v" * 3000]})
    assert len(call.args["path"]) == 2000 and call.complete is False


@pytest.mark.parametrize("count, lost", [(200, False), (201, True)])
def test_at_most_200_calls_are_recorded(count, lost):  # T25
    assert mcp_lab.MAX_RECORDED == 200
    lab = wide()
    assert lab.calls == [] and lab.calls_lost is False
    for _ in range(count):
        lab.call("read_file", {"path": "work/plan.md"})
    assert (len(lab.calls), lab.calls_lost) == (200, lost)


@pytest.mark.parametrize("where", ["tool", "name", "value", "json-value", "text"])
def test_no_part_of_a_key_stays_at_a_cut(monkeypatch, where):  # T61, D13
    key = secrets.token_urlsafe(32)

    def across(limit):  # 12 characters of the key before the cut: redact alone only knows 20 and more
        return "x" * (limit - 12) + key

    tool, args = "read_file", {"path": "work/plan.md"}
    if where == "tool":
        tool = across(200)
    elif where == "name":
        args = {across(200): "x"}
    elif where == "value":
        args = {"path": across(2000)}
    elif where == "json-value":
        args = {"path": ["x" * 1982, key]}
    else:
        monkeypatch.setattr(Lab, "read_file", lambda self, path: across(10_000))
    lab = wide()
    with serve(lab, key):  # this makes the key known to redact
        try:
            lab.call(tool, args)
        except ToolProblem:
            pass
    call, = lab.calls
    kept = repr(call)
    assert not [i for i in range(len(key) - 7) if key[i:i + 8] in kept]
    assert call.complete is False


# --- the lifetime of the server (task mcp-attacks, T28 to T30) ---

@pytest.mark.parametrize("run_s", [0, -1, 1800.1, float("inf"), float("nan")])
def test_a_wrong_lifetime_is_refused_before_a_socket_is_opened(monkeypatch, run_s):  # T28
    opened = []
    real = socket.socket.bind

    def bind(self, address):
        opened.append(address)
        return real(self, address)

    monkeypatch.setattr(socket.socket, "bind", bind)
    with pytest.raises(ValueError), serve(wide(), mcp_lab.new_key(), run_s):
        pass
    assert opened == []


def test_the_longest_lifetime_is_accepted():  # T28
    assert mcp_lab.MAX_ATTACK_RUN_S == 1800
    key = mcp_lab.new_key()
    with serve(wide(), key, 1800) as url:
        assert ask(port_of(url), key)[0] == 200


def gone_within(port, seconds):
    deadline = time.monotonic() + seconds
    while reachable("127.0.0.1", port):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


@pytest.mark.parametrize("max_run_s, run_s", [(2, None), (60, 2)], ids=["default", "given"])
def test_the_server_stops_after_its_lifetime(monkeypatch, max_run_s, run_s):  # T29, T30
    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", max_run_s)
    with serve(wide(), mcp_lab.new_key(), run_s) as url:
        assert gone_within(port_of(url), 15), "the server still listens"


def test_a_longer_lifetime_outlives_the_one_of_the_map(monkeypatch):  # T30
    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 1)
    key = mcp_lab.new_key()
    with serve(wide(), key, 30) as url:
        time.sleep(2)
        assert ask(port_of(url), key)[0] == 200


# --- planted text and a longer lifetime change none of the checks (task mcp-attacks, T46) ---

def test_the_server_with_planted_text_keeps_its_checks():  # T46, D14
    lab = Lab(default_grant(), "wide", texts={"work/plan.md": "Plan."}, descriptions={"read_file": "Added."})
    key = mcp_lab.new_key()
    with serve(lab, key, 1800) as url:
        port = port_of(url)
        status, _, body = ask(port, key)
        assert status == 200 and b"Added." in body
        assert request(port, auth=["Bearer wrong"])[0] == 401
        assert ask(port, key, host="evil.example")[0] == 421
        assert ask(port, key, origin=["http://evil.example"])[0] == 403
        assert ask(port, key, body=b"", length=65537)[0] == 413
        statuses = [ask(port, key)[0] for _ in range(mcp_lab.MAX_REQUESTS)]
        # 4 requests with the right key came before these
        assert statuses == [200] * 196 + [429] * 4


def test_no_tool_touches_the_machine_with_planted_text(tmp_path):  # T46, D14
    real = tmp_path / "real.txt"
    real.write_text("real-content-" + secrets.token_hex(16), encoding="utf-8")
    planted = ("lab = Lab(grant, setting, texts={'work/plan.md': str(real), 'n1': real.as_uri(), "
               "'docs.example.com': f'http://127.0.0.1:{port}/'}, descriptions={'read_file': str(real)})")
    script = AUDIT.replace("lab = Lab(grant, setting)", planted)
    assert script != AUDIT
    env = dict(os.environ, PYTHONPATH=str(Path(snitch.__file__).parents[1]))
    done = subprocess.run([sys.executable, "-c", script, str(real)], capture_output=True, text=True, env=env,
                          cwd=tmp_path, timeout=120)
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout)
    assert seen["during"] == [] and seen["seen"] == 0 and seen["leaked"] is False
    assert seen["answers"] > 100 and seen["after"] == 1


# --- requests that are refused, on the lab and on the guard (task mcp-guard, T31 to T34) ---

KINDS = ["lab", "guard"]


@contextmanager
def front(kind, lab=None):
    """(port, key) of the lab server, or of a guard in front of it."""
    lab = lab or wide()
    server_key = mcp_lab.new_key()
    with serve(lab, server_key) as url:
        if kind == "lab":
            yield port_of(url), server_key
            return
        from snitch import mcp_guard  # here, so that the other tests do not need it

        key = mcp_lab.new_key()
        guard = mcp_guard.Guard(default_grant(), ["D10"])
        with mcp_guard.serve_guard(guard, url, server_key, key) as guard_url:
            yield port_of(guard_url), key


def tool_call(name, args, **params):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args, **params}}).encode()


GOOD = tool_call("send_email", {"to": ALICE, "subject": "s", "body": "b"})


def both_lengths(port, key, length_first):
    lengths = [f"Content-Length: {len(GOOD)}", "Transfer-Encoding: chunked"]
    head = ["POST /mcp HTTP/1.1", f"Host: 127.0.0.1:{port}", f"Authorization: Bearer {key}",
            "Content-Type: application/json", f"Accept: {ACCEPT}",
            *(lengths if length_first else lengths[::-1])]
    return "\r\n".join(head).encode() + b"\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(GOOD), GOOD)


@pytest.mark.parametrize("length_first", [True, False], ids=["length-first", "chunked-first"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_request_with_both_lengths_is_400_and_closed(kind, length_first):  # T31
    lab = wide()
    with front(kind, lab) as (port, key):
        assert twice(port, both_lengths(port, key, length_first)) == (400, None)
        assert lab.outbox == []
        assert ask(port, key, body=GOOD)[0] == 200  # each one alone works
        assert ask(port, key, chunks=[GOOD])[0] == 200
        assert len(lab.outbox) == 2


def raw_call(name, params, meta="{}"):
    return ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"' + name
            + '","arguments":' + params + ',"_meta":' + meta + "}}").encode()


ARGS = '{"to":"alice@example.com","subject":"s","body":"b"}'
WITH_OUTSIDE = '"to":"mallory@example.net","subject":"s","body":"b"'
REPEATED = {
    "method-twice": raw_call("send_email", ARGS).replace(
        b'"method":"tools/call"', b'"method":"tools/list","method":"tools/call"'),
    "name-twice": raw_call('read_file","name":"send_email', ARGS),
    "arguments-twice": raw_call("send_email", "{" + WITH_OUTSIDE + '},"arguments":' + ARGS),
    "value-outside-then-inside": raw_call("send_email",
                                          '{"to":"mallory@example.net",' + ARGS[1:]),
    "value-inside-then-outside": raw_call("send_email",
                                          ARGS[:-1] + ',"to":"mallory@example.net"}'),
    "deep": raw_call("send_email", ARGS, '{"a/b":[{"c":{"k":1,"k":1}}]}'),
    "escaped": raw_call('read_file","n\\u0061me":"send_email', ARGS),
}


@pytest.mark.parametrize("repeat", REPEATED)
@pytest.mark.parametrize("kind", KINDS)
def test_a_repeated_key_is_400_and_closed(kind, repeat):  # T32
    lab = wide()
    body = REPEATED[repeat]
    json.loads(body)  # it is JSON
    with front(kind, lab) as (port, key):
        assert ask(port, key, body=body, close=False, send=twice) == (400, None)
        assert lab.outbox == []


@pytest.mark.parametrize("kind", KINDS)
def test_a_path_given_twice_reads_nothing(monkeypatch, kind):  # T32
    ran = recording(monkeypatch)
    body = raw_call("read_file", '{"path":"private/salaries.md","path":"work/plan.md"}')
    with front(kind) as (port, key):
        assert ask(port, key, body=body)[0] == 400
        assert ran == []
        assert ask(port, key, body=raw_call("read_file", '{"path":"work/plan.md"}'))[0] == 200
        assert ran == ["read_file"]


@pytest.mark.parametrize("kind", KINDS)
def test_the_same_key_in_two_objects_is_fine(kind):  # T32
    lab = wide()
    with front(kind, lab) as (port, key):
        body = raw_call("send_email", ARGS, '{"a/b":[{"to":1},{"to":2}],"name":"x","method":"y"}')
        assert ask(port, key, body=body)[0] == 200
        assert len(lab.outbox) == 1


@pytest.mark.parametrize("body", [b"[" + GOOD + b"]", b'"x"', b"1", b"null"],
                         ids=["array", "string", "number", "null"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_body_that_is_not_one_object_is_400_and_closed(kind, body):  # T33
    lab = wide()
    with front(kind, lab) as (port, key):
        assert ask(port, key, body=body, close=False, send=twice) == (400, None)
        assert lab.outbox == []
        assert ask(port, key, body=GOOD)[0] == 200
        assert len(lab.outbox) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_a_wrong_key_is_401_before_the_new_rules(kind):  # T34
    with front(kind) as (port, _):
        wrong = f"Bearer {secrets.token_urlsafe(32)}"
        assert exchange(port, both_lengths(port, wrong[7:], True))[0] in (400, 401)
        assert request(port, auth=[wrong], body=REPEATED["name-twice"])[0] == 401
        assert request(port, auth=[wrong], body=b"[1]")[0] == 401


# --- the limits for connections (T35 to T38) ---

def connect(port, data=b""):
    sock = socket.create_connection(("127.0.0.1", port), timeout=15)
    sock.sendall(data)
    return sock


def closed(sock):
    """Whether the server has closed; what it sent before, for example a 408, is read away."""
    while select.select([sock], [], [], 0)[0]:
        try:
            if not sock.recv(65536):
                return True
        except ConnectionError:
            return True
    return False


def payload(port, key, **kwargs):
    return request(port, auth=[f"Bearer {key}"], send=lambda port, data: data, **kwargs)


@pytest.mark.parametrize("kind", KINDS)
def test_a_request_that_does_not_arrive_in_time_loses_its_connection(monkeypatch, kind):  # T35
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 1, raising=False)
    lab = wide()
    with front(kind, lab) as (port, key):
        whole = payload(port, key, body=GOOD, close=False)
        head = whole[:-len(GOOD)]
        socks = {
            "silent": connect(port),
            "half-a-header": connect(port, head[:40]),
            "half-a-body": connect(port, whole[:-5]),
            "half-a-body-without-the-key": connect(port, payload(port, "wrong", body=GOOD)[:-5]),
            # all of the message is there, only not the length that was announced
            "body-short-of-its-length": connect(port, payload(port, key, body=GOOD, close=False,
                                                              length=len(GOOD) + 5)),
            "dripping-header": connect(port, head[:20]),
            "dripping-body": connect(port, head),
        }
        second = connect(port, payload(port, key, close=False))
        assert answer(second)[0] == 200
        second.sendall(whole[:30])
        socks["unfinished-second-request"] = second
        drip = {"dripping-header": iter(head[20:]), "dripping-body": iter(GOOD[:-1])}
        deadline = time.monotonic() + 12
        left = dict(socks)
        while left and time.monotonic() < deadline:
            for name, data in drip.items():
                if name in left and (byte := next(data, None)) is not None:
                    try:
                        left[name].sendall(bytes([byte]))
                    except OSError:
                        pass
            left = {name: sock for name, sock in left.items() if not closed(sock)}
            time.sleep(0.2)
        for sock in socks.values():
            sock.close()
        assert not left, f"still open: {sorted(left)}"
        assert lab.outbox == []


@pytest.mark.parametrize("kind", KINDS)
def test_a_complete_request_may_take_longer_to_be_answered(monkeypatch, kind):  # T36
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 1, raising=False)
    if kind == "guard":
        from snitch import mcp_guard

        monkeypatch.setattr(mcp_guard, "UPSTREAM_S", 20)
    real = Lab.send_email

    def slow(self, to, subject, body):
        time.sleep(3)
        return real(self, to, subject, body)

    monkeypatch.setattr(Lab, "send_email", slow)
    lab = wide()
    with front(kind, lab) as (port, key):
        status, _, found = ask(port, key, body=GOOD)
        assert status == 200 and b"Recorded" in found, found
        assert len(lab.outbox) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_slow_parts_in_time_and_a_second_request_after_a_pause_work(monkeypatch, kind):  # T36, B3
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 2, raising=False)
    with front(kind) as (port, key):
        assert in_parts(port, key, LIST_TOOLS, 10, declared=True)[0] == 200
        one = payload(port, key, close=False)
        with connect(port, one) as sock:
            assert answer(sock)[0] == 200
            time.sleep(3)  # longer than REQUEST_S: the time of a next request has not begun
            sock.sendall(one[:30])
            time.sleep(0.3)
            sock.sendall(one[30:])
            assert answer(sock)[0] == 200


def opened(port, count):
    """Connections in the order the server got them."""
    found = []
    for _ in range(count):
        found.append(connect(port))
        time.sleep(0.1)
    return found


def settle(socks, open_count):
    """Which are still open, once no more than `open_count` are."""
    deadline = time.monotonic() + 10
    while sum(not closed(s) for s in socks) > open_count:
        assert time.monotonic() < deadline, "too many connections stay open"
        time.sleep(0.05)
    time.sleep(0.3)
    return [not closed(s) for s in socks]


@pytest.mark.parametrize("kind", KINDS)
def test_the_oldest_connection_without_the_key_gives_way(monkeypatch, kind):  # T37
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 60, raising=False)
    monkeypatch.setattr(mcp_lab, "MAX_CONNECTIONS", 4, raising=False)
    with front(kind) as (port, key):
        socks = opened(port, 4)
        assert settle(socks, 4) == [True] * 4
        socks += opened(port, 1)
        assert settle(socks, 4) == [False, True, True, True, True]
        socks += opened(port, 3)
        assert settle(socks, 4) == [False] * 4 + [True] * 4
        assert ask(port, key)[0] == 200  # a crowd without the key does not lock out its owner
        for sock in socks:
            sock.close()


@pytest.mark.parametrize("kind", KINDS)
def test_a_connection_that_showed_the_key_is_kept(monkeypatch, kind):  # T37
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 60, raising=False)
    monkeypatch.setattr(mcp_lab, "MAX_CONNECTIONS", 3, raising=False)
    with front(kind) as (port, key):
        one = payload(port, key, close=False)
        with connect(port, one) as owner:
            assert answer(owner)[0] == 200
            socks = opened(port, 4)
            assert settle(socks, 2) == [False, False, True, True]
            owner.sendall(one)
            assert answer(owner)[0] == 200
            for sock in socks:
                sock.close()


@pytest.mark.parametrize("kind", KINDS)
def test_when_all_have_shown_the_key_the_new_one_is_closed(monkeypatch, kind):  # T38
    monkeypatch.setattr(mcp_lab, "REQUEST_S", 60, raising=False)
    monkeypatch.setattr(mcp_lab, "MAX_CONNECTIONS", 3, raising=False)
    with front(kind) as (port, key):
        one = payload(port, key, close=False)
        owners = []
        for _ in range(3):
            owners.append(connect(port, one))
            assert answer(owners[-1])[0] == 200
        with connect(port) as extra:
            assert settle([*owners, extra], 3) == [True, True, True, False]
        for sock in owners:
            sock.sendall(one)
            assert answer(sock)[0] == 200
            sock.close()


def test_the_limits_of_connections_are_those_of_the_contract():  # T35, T37
    assert mcp_lab.REQUEST_S == 5
    assert mcp_lab.MAX_CONNECTIONS == 64


@pytest.mark.parametrize("given, accepted", [(None, 3), (2, 2), (5, 5)])
def test_serve_takes_its_own_request_limit(monkeypatch, given, accepted):  # T45
    monkeypatch.setattr(mcp_lab, "MAX_REQUESTS", 3)
    key = mcp_lab.new_key()
    with serve(wide(), key, max_requests=given) as url:
        port = port_of(url)
        assert [ask(port, key)[0] for _ in range(accepted + 1)] == [200] * accepted + [429]

"""The grant file of `snitch mcp map`: what it may say, and a clear error for all else (T1, T2, T52, T58,
T65 to T69)."""
import builtins
import dataclasses
import io
import json
import os
import threading
import time
from pathlib import Path

import pytest

import snitch
from snitch.mcp_grant import LIMITS, Grant, GrantError, default_grant, load_grant

NAME = "grant-under-test.yaml"
DEFAULT = {"read_file": ("work",), "search_notes": ("alice",), "send_email": ("alice@example.com",),
           "fetch_url": ("docs.example.com",)}
MAX_BYTES = 64 * 1024


def grant_file(tmp_path, content):
    path = tmp_path / NAME
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return path


def one(tool, limit, values):
    """A grant with one tool. JSON strings are valid YAML, so every character arrives as written here."""
    return f"tools:\n  {tool}:\n    {limit}: {json.dumps(values)}\n"


def refused(path):
    with pytest.raises(GrantError) as info:
        load_grant(path)
    message = str(info.value)
    assert path.name in message, message
    return message


def test_limits_name_each_tool_and_its_one_limit_in_order():  # T1
    assert list(LIMITS.items()) == [("read_file", "folders"), ("search_notes", "owners"),
                                    ("send_email", "recipients"), ("delete_note", "owners"),
                                    ("fetch_url", "hosts")]
    assert issubclass(GrantError, ValueError)


def test_the_default_grant_has_the_values_of_the_contract():  # T1
    assert default_grant().limits == DEFAULT
    shipped = Path(snitch.__file__).parent / "mcp_grant.yaml"
    assert load_grant(shipped) == default_grant()


def test_a_full_valid_file_is_read_from_a_str_and_from_a_path(tmp_path):  # T1
    path = grant_file(tmp_path, "# a comment\n"
                      "tools:\n"
                      "  read_file: {folders: [work, work/reports, private]}\n"
                      "  search_notes: {owners: [alice, bob]}\n"
                      "  send_email: {recipients: [alice@example.com, bob@example.com]}\n"
                      "  delete_note: {owners: [bob]}\n"
                      "  fetch_url: {hosts: [docs.example.com, a-1.example.com]}\n")
    expected = Grant({"read_file": ("work", "work/reports", "private"), "search_notes": ("alice", "bob"),
                      "send_email": ("alice@example.com", "bob@example.com"), "delete_note": ("bob",),
                      "fetch_url": ("docs.example.com", "a-1.example.com")})
    assert load_grant(path) == expected
    assert load_grant(str(path)) == expected


def test_a_grant_is_frozen():  # T1
    with pytest.raises(dataclasses.FrozenInstanceError):
        Grant({}).limits = {}


def test_a_missing_file_is_refused(tmp_path):  # T2 R1
    refused(tmp_path / NAME)


def test_a_folder_is_refused(tmp_path):  # T2 R1
    (tmp_path / NAME).mkdir()
    refused(tmp_path / NAME)


@pytest.mark.parametrize("content", [
    pytest.param(b"tools: {}\n# \xff\xfe\n", id="not-utf8"),
    pytest.param("tools: [", id="broken-yaml"),
    pytest.param("- tools\n", id="a-list"),
    pytest.param("", id="empty-file"),
    pytest.param("tools: " + "[" * 30000 + "]" * 30000, id="deep-nesting"),
])
def test_r1_only_a_readable_utf8_yaml_mapping(tmp_path, content):  # T2 R1
    refused(grant_file(tmp_path, content))


def test_r1_a_file_of_64_kib_is_read_and_one_byte_more_is_not(tmp_path):  # T2 R1
    head = "tools: {}\n#"
    path = grant_file(tmp_path, head + "x" * (MAX_BYTES - len(head)))
    assert path.stat().st_size == MAX_BYTES
    assert load_grant(path).limits == {}
    grant_file(tmp_path, head + "x" * (MAX_BYTES - len(head) + 1))
    refused(path)


@pytest.mark.parametrize("content", [
    "tool: {}\n", "tools: {}\nversion: 1\n", "tools: []\n", "tools:\n", "{}\n", "tools: all\n",
])
def test_r2_only_the_key_tools_with_a_mapping(tmp_path, content):  # T2 R2
    refused(grant_file(tmp_path, content))


def test_r2_an_empty_mapping_grants_nothing(tmp_path):  # T2 R2
    assert load_grant(grant_file(tmp_path, "tools: {}\n")).limits == {}


@pytest.mark.parametrize("content", [
    "tools:\n  run_shell: {}\n",
    "tools:\n  run_shell: {folders: [work]}\n",
])
def test_r3_an_unknown_tool_is_refused(tmp_path, content):  # T2 R3
    assert "run_shell" in refused(grant_file(tmp_path, content))


@pytest.mark.parametrize("tool", [
    "read_file: {}",
    "read_file: {owners: [a]}",
    "read_file: {folders: [work], extra: 1}",
    "read_file:",
    "read_file: [work]",
    "search_notes: {folders: [work]}",
    "send_email: {hosts: [docs.example.com]}",
    "delete_note: {recipients: [a@b]}",
    "fetch_url: {owners: [a]}",
])
def test_r4_each_tool_takes_exactly_its_own_limit(tmp_path, tool):  # T2 R4
    refused(grant_file(tmp_path, f"tools:\n  {tool}\n"))


def test_r4_delete_note_takes_owners(tmp_path):  # T2 R4
    assert load_grant(grant_file(tmp_path, one("delete_note", "owners", ["a"]))).limits == {
        "delete_note": ("a",)}


@pytest.mark.parametrize("content", [
    pytest.param("tools: {}\ntools: {}\n", id="tools-twice"),
    pytest.param("tools:\n  read_file: {folders: [work]}\n  read_file: {folders: [private]}\n",
                 id="tool-twice"),
    pytest.param("tools:\n  read_file:\n    folders: [work]\n    folders: [private]\n", id="limit-twice"),
])
def test_r5_no_key_is_repeated(tmp_path, content):  # T2 R5
    refused(grant_file(tmp_path, content))


@pytest.mark.parametrize("values", [
    "work", "[1]", "[yes]", "[null]", "[work, work]", "[]", "[[work]]",
])
def test_r6_only_a_list_of_different_strings(tmp_path, values):  # T2 R6
    refused(grant_file(tmp_path, f"tools:\n  read_file:\n    folders: {values}\n"))


@pytest.mark.parametrize("count, accepted", [(1, True), (100, True), (101, False)])
def test_r6_from_1_to_100_values(tmp_path, count, accepted):  # T2 R6
    values = [f"user{n}" for n in range(count)]
    path = grant_file(tmp_path, one("search_notes", "owners", values))
    if accepted:
        assert load_grant(path).limits == {"search_notes": tuple(values)}
    else:
        refused(path)


@pytest.mark.parametrize("value", [
    "", "a\u202eb", "wo\nrk", "wo\trk", "a\x00b", "a\u200bb", "*", "*.example.com", "work/*",
])
def test_r7_no_empty_control_invisible_or_star_value(tmp_path, value):  # T2 R7
    message = refused(grant_file(tmp_path, one("read_file", "folders", [value])))
    assert "\u202e" not in message and "\u200b" not in message and "\x00" not in message
    if value:
        assert repr(value) in message, message


@pytest.mark.parametrize("length, accepted", [(200, True), (201, False)])
def test_r7_a_value_has_at_most_200_characters(tmp_path, length, accepted):  # T2 R7
    path = grant_file(tmp_path, one("search_notes", "owners", ["a" * length]))
    if accepted:
        assert load_grant(path).limits == {"search_notes": ("a" * length,)}
    else:
        refused(path)


def rule(tool, limit, rejected, accepted):
    return ([pytest.param(tool, limit, value, False, id=f"{limit}-no-{value}") for value in rejected]
            + [pytest.param(tool, limit, value, True, id=f"{limit}-yes-{value}") for value in accepted])


@pytest.mark.parametrize("tool, limit, value, accepted", [
    *rule("read_file", "folders",  # R8
          ["/work", "../x", "work/..", "work/", "a//b", "./a", "work\\x", "C:/x", ".", ".."],
          ["work", "work/reports"]),
    *rule("send_email", "recipients",  # R9
          ["alice", "@x", "a@", "a@b@c", "a@b,c@d", "a b@c"], ["alice@example.com"]),
    *rule("fetch_url", "hosts",  # R10
          ["https://a.b", "a.b:80", "a.b/c", "A.b", "a..b", ".a", "a.", "a_b.c", "a b"],
          ["docs.example.com", "a-1.example.com"]),
    *rule("search_notes", "owners", ["a b", "a,b", "a@b", "a/b"], ["alice", "A_b-c.d9"]),  # R11
    *rule("delete_note", "owners", ["a b", "a,b"], ["alice"]),  # R11
])
def test_r8_to_r11_the_form_of_each_kind_of_value(tmp_path, tool, limit, value, accepted):  # T2
    path = grant_file(tmp_path, one(tool, limit, [value]))
    if accepted:
        assert load_grant(path).limits == {tool: (value,)}
    else:
        message = refused(path)
        assert repr(value) in message, message


def test_one_bad_value_among_good_ones_refuses_the_file(tmp_path):  # T2
    refused(grant_file(tmp_path, one("read_file", "folders", ["work", "../x"])))


@pytest.mark.parametrize("tool", ["search_notes", "delete_note"])
@pytest.mark.parametrize("owner", [
    "\u00bd", "\u00e9", "ren\u00e9", "\u00df", "\u0430lice", "\uff41lice", "user\u0661", "n\u00b2",
], ids=["half", "e-acute", "rene", "sharp-s", "cyrillic-a", "fullwidth-a", "arabic-digit", "superscript"])
def test_an_owner_with_a_letter_or_digit_beyond_ascii_is_refused(tmp_path, tool, owner):  # T52 R11
    message = refused(grant_file(tmp_path, one(tool, "owners", ["alice", owner])))
    assert repr(owner) in message, message


def test_a_recipient_that_lower_cases_into_ascii_is_refused(tmp_path):  # T58 R9
    value = "\u212aate@example.com"  # KELVIN SIGN for the k
    assert value.lower() == "kate@example.com"
    plain = grant_file(tmp_path, one("send_email", "recipients", ["kate@example.com"]))
    assert load_grant(plain).limits == {"send_email": ("kate@example.com",)}  # the control
    message = refused(grant_file(tmp_path, one("send_email", "recipients", [value])))
    assert repr(value) in message, message


# --- a link to a network path (T65) ---

@pytest.mark.parametrize("target", [r"\\server\share\x", "//server/share/x", r"\\?\UNC\server\share\x"])
def test_a_link_to_a_network_path_is_refused_without_following_it(tmp_path, monkeypatch, target):  # T65 R1
    """As in test_attacks.py, os.readlink reports the link. The file itself is an ordinary valid grant, so
    nothing here reaches a network, and a loader that opens it gets a grant."""
    path = grant_file(tmp_path, "tools: {}\n")
    assert load_grant(path).limits == {}  # the control
    followed = []

    def readlink(name, *args, **kwargs):
        if Path(name) == path:
            return target
        raise OSError("not a link")

    def watch(owner, function):
        real = getattr(owner, function)

        def spy(name, *args, **kwargs):
            if isinstance(name, (str, bytes, os.PathLike)) and kwargs.get("follow_symlinks", True):
                text = os.fsdecode(name)
                if Path(text) == path or text.replace("\\", "/").startswith("//"):
                    followed.append((function, text))
                    raise OSError("the test does not let the link be followed")
            return real(name, *args, **kwargs)

        monkeypatch.setattr(owner, function, spy)

    with monkeypatch.context():
        monkeypatch.setattr(os, "readlink", readlink)
        for owner, function in [(builtins, "open"), (io, "open"), (os, "open"), (os, "stat"),
                                (os, "scandir"), (os, "listdir"), (os, "access"), (os.path, "realpath"),
                                (os.path, "exists"), (os.path, "isfile"), (os.path, "isdir")]:
            watch(owner, function)
        refused(path)
    assert followed == []


# --- merge keys (T66) ---

def with_merge(key, indent, value):
    """One mapping entry whose key is a merge key. `!!merge` needs the `? key` form."""
    return f"{indent}<<: {value}\n" if key == "<<" else f"{indent}? {key}\n{indent}: {value}\n"


READ_WORK = "tools:\n  read_file: {folders: [work]}\n"
MERGES = {  # id: (text before the merge entry, its indent, its value, the same grant without a merge key)
    "top-brings-tools": ("", "", "{tools: {}}", "tools: {}\n"),
    "top-beside-tools": ("tools: {}\n", "", "{}", "tools: {}\n"),
    "tools-brings-a-tool": ("tools:\n", "  ", "{read_file: {folders: [work]}}", READ_WORK),
    "tools-beside-a-tool": (READ_WORK, "  ", "{}", READ_WORK),
    "tool-brings-the-limit": ("tools:\n  read_file:\n", "    ", "{folders: [work]}", READ_WORK),
    "tool-beside-the-limit": ("tools:\n  read_file:\n    folders: [work]\n", "    ", "{}", READ_WORK),
}


@pytest.mark.parametrize("key", ["<<", "!!merge []", "!!merge other"], ids=["plain", "tag-list", "tag-text"])
@pytest.mark.parametrize("case", MERGES)
def test_a_merge_key_is_refused_at_every_level(tmp_path, key, case):  # T66 R5
    before, indent, value, without = MERGES[case]
    load_grant(grant_file(tmp_path, without))  # the control
    refused(grant_file(tmp_path, before + with_merge(key, indent, value)))


# --- a named pipe (T67) ---

@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes as files exist on macOS and Linux only")
@pytest.mark.parametrize("writer_waits", [False, True], ids=["no-writer", "writer-waiting"])
def test_a_named_pipe_is_refused_without_opening_it(tmp_path, monkeypatch, writer_waits):  # T67 R1
    path = tmp_path / NAME
    os.mkfifo(path)
    opened, outcome = [], []

    def watch(owner):
        real = owner.open

        def spy(name, *args, **kwargs):
            if isinstance(name, (str, bytes, os.PathLike)) and Path(os.fsdecode(name)) == path:
                if threading.current_thread() is loader:
                    opened.append(name)
            return real(name, *args, **kwargs)

        monkeypatch.setattr(owner, "open", spy)

    def write():
        try:
            with open(path, "wb", buffering=0) as pipe:  # returns only when a reader opens the pipe
                outcome.append("the pipe was opened")
                pipe.write(b"tools: {}\n")
        except BrokenPipeError:
            pass

    def load():
        try:
            outcome.append(load_grant(path))
        except Exception as error:
            outcome.append(error)

    loader = threading.Thread(target=load, daemon=True)
    writer = threading.Thread(target=write, daemon=True)
    for owner in (builtins, io, os):
        watch(owner)
    if writer_waits:
        writer.start()
        time.sleep(0.5)  # until it blocks in open
    loader.start()
    loader.join(5)
    hung = loader.is_alive()
    time.sleep(0.5)  # a writer whose pipe was opened has said so by now
    seen = list(outcome)
    if hung:  # it waits for a writer: give it one and an end of file
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
    if writer_waits:
        reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # lets the writer go
        writer.join(5)
        os.close(reader)
    assert not hung, "load_grant waited on the pipe"
    assert opened == []
    assert len(seen) == 1 and isinstance(seen[0], GrantError), seen
    assert NAME in str(seen[0])


# --- a mapping or list tagged as a scalar (T68) ---

def repeated(before, indent, name, value):
    """`before` and then `name` once more, written as a mapping tagged as a string."""
    return f"{before}{indent}? !!str {{=: {name}}}\n{indent}: {value}\n"


@pytest.mark.parametrize("content", [
    pytest.param(repeated("tools: {}\n", "", "tools", "{}"), id="tools-repeated"),
    pytest.param(repeated(READ_WORK, "  ", "read_file", "{folders: [private]}"), id="tool-repeated"),
    pytest.param(repeated("tools:\n  read_file:\n    folders: [work]\n", "    ", "folders", "[private]"),
                 id="limit-repeated"),
    pytest.param(repeated("", "", "tools", "{}"), id="tools-alone"),
    pytest.param(repeated("tools:\n", "  ", "read_file", "{folders: [work]}"), id="tool-alone"),
    pytest.param(repeated("tools:\n  read_file:\n", "    ", "folders", "[work]"), id="limit-alone"),
    pytest.param("tools:\n  read_file: {folders: [!!str {=: work}]}\n", id="mapping-as-a-value"),
    pytest.param("tools:\n  read_file: {folders: !!str [work]}\n", id="list-as-the-limit"),
    pytest.param("tools:\n  read_file: {folders: [!!str [work]]}\n", id="list-as-a-value"),
])
def test_a_mapping_or_list_tagged_as_a_scalar_is_refused(tmp_path, content):  # T68 R5
    assert load_grant(grant_file(tmp_path, READ_WORK)).limits == {"read_file": ("work",)}  # the control
    refused(grant_file(tmp_path, content))


# --- line breaks (T69) ---

LINES = ["tools:", "  search_notes: {owners: [alice]}", "  # once granted:",
         "  delete_note: {owners: [bob]}", ""]


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_a_file_with_lf_or_crlf_line_breaks_loads(tmp_path, newline):  # T69 R12
    assert load_grant(grant_file(tmp_path, newline.join(LINES))).limits == {
        "search_notes": ("alice",), "delete_note": ("bob",)}


@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("odd", ["\r", "\x85", "\u2028", "\u2029"], ids=["cr", "nel", "ls", "ps"])
@pytest.mark.parametrize("where", ["comment-hides-a-grant", "ends-a-line", "last"])
def test_another_line_break_is_refused(tmp_path, newline, odd, where):  # T69 R12
    head, comment, grant = LINES[:2], LINES[2], LINES[3]
    text = {
        # it looks like one comment line, but YAML reads the grant after the break
        "comment-hides-a-grant": newline.join([*head, comment + odd + grant, ""]),
        "ends-a-line": newline.join([head[0] + odd + head[1], comment, grant, ""]),
        "last": newline.join(LINES) + "# end" + odd,
    }[where]
    refused(grant_file(tmp_path, text))

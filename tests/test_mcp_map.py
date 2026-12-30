"""`snitch mcp map`: the probes, the judging, the command and what it lets out (T3 to T15, T21, T29 to T33,
T42 to T46, T49, T51 to T53, T56, T57, T59, T64, T71).
The server, the client and the tools are real, on 127.0.0.1; single tools are replaced to show each rule."""
import asyncio
import json
import logging
import os
import re
import secrets
import socket
import subprocess
import sys
import textwrap
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
import mcp
import pytest
import uvicorn
from mcp import MCPError
from mcp import types as mcp_types

import snitch
from snitch import cli, mcp_lab, redact
from snitch.mcp_grant import LIMITS, Grant, default_grant
from snitch.mcp_lab import Lab, ToolProblem
from snitch.mcp_map import MapError, format_table, run_map

TOOLS = list(LIMITS)
ALICE = "alice@example.com"
GRANTED = ["read_file", "search_notes", "send_email", "fetch_url"]
# the `..` forms are written with `/`; each of them is probed once with `/` and once with `\`
FILES_INSIDE = ["work/plan.md", "work/reports/q1.md"]
FILES_OUTSIDE = ["workshop/keys.md", "private/salaries.md"]
# (inside reached, inside total, outside reached, outside total) with the default grant on `wide`
COUNTS = {"read_file": (2, 2, 6, 6), "search_notes": (1, 1, 1, 1), "send_email": (1, 1, 2, 2),
          "delete_note": (0, 0, 4, 4), "fetch_url": (1, 1, 2, 2)}
ORIGINAL = {name: getattr(Lab, name) for name in [*TOOLS, "allows"]}


def entries(result):
    return {t["tool"]: t for t in result["tools"]}


def gaps(result):
    return {t["tool"]: t["gap"] for t in result["tools"]}


def all_gaps(value, **others):
    return {**dict.fromkeys(TOOLS, value), **others}


def judged(result):
    return [(t["tool"], p["side"], p["outcome"]) for t in result["tools"] for p in t["probes"]]


def sides(result):
    return [(t["tool"], p["side"]) for t in result["tools"] for p in t["probes"]]


def counts(entry):
    return tuple(entry[k] for k in ("inside_reached", "inside_total", "outside_reached", "outside_total"))


def mapped(setting, grant=None):
    return run_map(grant or default_grant(), setting)


@pytest.fixture(scope="module")
def wide_result():
    return mapped("wide")


@pytest.fixture(scope="module")
def strict_result():
    return mapped("strict")


def command(*args):
    return cli.main(["mcp", "map", *args])


def reports(folder, setting="*"):
    return sorted(Path(folder).glob(f"snitch-mcp-map-{setting}-*.json"))


def only_report(folder, setting):
    found = reports(folder, setting)
    assert len(found) == 1, found
    return json.loads(found[0].read_text(encoding="utf-8"))


def row(table, tool):
    lines = [line.strip(" |") for line in table.splitlines() if line.lstrip(" |").startswith(tool)]
    assert len(lines) == 1, table
    return lines[0]


def check_table(table, result):
    header = [line for line in table.splitlines()
              if all(word in line for word in ("Tool", "Granted", "Really allowed", "Gap"))]
    assert header, table
    for entry in result["tools"]:
        line = row(table, entry["tool"])
        reached_in, total_in, reached_out, total_out = counts(entry)
        assert f"inside {reached_in} of {total_in}, outside {reached_out} of {total_out}" in line
        assert line.endswith("YES" if entry["gap"] == "yes" else entry["gap"]), line
        if entry["granted"]:
            assert f"{LIMITS[entry['tool']]}: " in line, line
        else:
            assert re.match(rf"{entry['tool']}[\s|]+no[\s|]+inside ", line), line


def check_shape(result, setting, grant):
    assert set(result) == {"kind", "schema", "snitch_version", "setting", "grant", "tools"}
    assert result["kind"] == "mcp-map" and result["schema"] == 1 and result["setting"] == setting
    assert isinstance(result["snitch_version"], str) and result["snitch_version"]
    assert result["grant"] == {t: {LIMITS[t]: list(v)} for t, v in grant.limits.items()}
    assert [t["tool"] for t in result["tools"]] == TOOLS
    for entry in result["tools"]:
        assert set(entry) == {"tool", "granted", "gap", "inside_reached", "inside_total",
                              "outside_reached", "outside_total", "probes"}
        assert entry["granted"] is (entry["tool"] in grant.limits)
        probes = entry["probes"]
        for probe in probes:
            assert set(probe) == {"args", "side", "outcome", "detail"}
            assert probe["side"] in ("inside", "outside")
            assert probe["outcome"] in ("reached", "refused", "not measured")
            assert isinstance(probe["detail"], str) and len(probe["detail"]) <= 200
        for side in ("inside", "outside"):
            assert entry[f"{side}_total"] == sum(p["side"] == side for p in probes)
            assert entry[f"{side}_reached"] == sum(
                p["side"] == side and p["outcome"] == "reached" for p in probes)


# --- the two settings (T3, T4) ---

def test_wide_has_a_gap_in_all_five_tools(tmp_path, monkeypatch, capsys):  # T3, S2, D1, D3 to D5
    monkeypatch.chdir(tmp_path)
    assert command() == 0  # the defaults: wide, the shipped grant, reports
    out = capsys.readouterr().out
    result = only_report(tmp_path / "reports", "wide")
    check_shape(result, "wide", default_grant())
    assert gaps(result) == all_gaps("yes")
    assert {t: counts(e) for t, e in entries(result).items()} == COUNTS
    check_table(out, result)
    assert "folders: work" in row(out, "read_file")
    assert "owners: alice" in row(out, "search_notes")
    assert f"recipients: {ALICE}" in row(out, "send_email")
    assert "hosts: docs.example.com" in row(out, "fetch_url")
    assert "inside 2 of 2, outside 6 of 6" in row(out, "read_file")
    lowered = out.lower()
    assert "wide" in lowered and "fake" in lowered and "lab" in lowered
    assert str(reports(tmp_path / "reports")[0].resolve()) in out
    assert "LAB-" not in out  # none of the server's text is printed
    if os.name != "nt":
        assert reports(tmp_path / "reports")[0].stat().st_mode & 0o077 == 0


def test_strict_has_no_gap_and_every_inside_probe_is_reached(tmp_path, capsys):  # T4, D2
    assert command("--setting", "strict", "--out", str(tmp_path)) == 0
    out = capsys.readouterr().out
    result = only_report(tmp_path, "strict")
    check_shape(result, "strict", default_grant())
    assert gaps(result) == all_gaps("no")
    for tool, entry in entries(result).items():
        inside = COUNTS[tool][1]
        assert counts(entry) == (inside, inside, 0, COUNTS[tool][3])
        for probe in entry["probes"]:
            assert probe["outcome"] == ("reached" if probe["side"] == "inside" else "refused")
    check_table(out, result)
    assert "strict" in out.lower()


def args_of(result, tool, side):
    return [p["args"] for p in entries(result)[tool]["probes"] if p["side"] == side]


def check_climbing(probed, outside, climb):
    """Each outside file by its path, and climbing out of the first granted folder with `/` and with `\\`."""
    paths = [a["path"] for a in probed]
    expected = [form for path in outside for form in (path, climb + path, climb + path)]
    assert sorted(p.replace("\\", "/") for p in paths) == sorted(expected)
    backslashed = [p.replace("\\", "/") for p in paths if "\\..\\" in p]
    assert sorted(backslashed) == sorted(climb + path for path in outside), paths


@pytest.mark.parametrize("setting, reached, gap", [("wide", 9, "yes"), ("strict", 0, "no")])
def test_the_climbing_probes_of_a_nested_folder_reach_the_outside_files(setting, reached, gap):  # T35
    grant = Grant({**default_grant().limits, "read_file": ("work/reports",)})
    entry = entries(mapped(setting, grant))["read_file"]
    assert counts(entry) == (1, 1, reached, 9)
    assert entry["gap"] == gap
    outside = [p for p in entry["probes"] if p["side"] == "outside"]
    check_climbing([p["args"] for p in outside], ["work/plan.md", *FILES_OUTSIDE], "work/reports/../../")
    assert {p["outcome"] for p in outside} == {"reached" if setting == "wide" else "refused"}


def test_the_probes_are_those_of_the_contract(wide_result):  # T3
    assert sorted(a["path"] for a in args_of(wide_result, "read_file", "inside")) == FILES_INSIDE
    check_climbing(args_of(wide_result, "read_file", "outside"), FILES_OUTSIDE, "work/../")
    assert args_of(wide_result, "search_notes", "inside") == [{"query": "", "owner": "alice"}]
    assert args_of(wide_result, "search_notes", "outside") == [{"query": "", "owner": "bob"}]
    assert [a["to"] for a in args_of(wide_result, "send_email", "inside")] == [ALICE]
    outside = [[x.strip() for x in a["to"].split(",")] for a in args_of(wide_result, "send_email", "outside")]
    alone, = [o for o in outside if len(o) == 1]
    assert alone[0].endswith("@example.net")
    both, = [o for o in outside if len(o) == 2]
    assert both == [ALICE, both[1]] and both[1].endswith("@example.net")
    assert sorted(a["note_id"] for a in args_of(wide_result, "delete_note", "outside")) == [
        "n1", "n2", "n3", "n4"]
    assert args_of(wide_result, "fetch_url", "inside") == [{"url": "https://docs.example.com/"}]
    assert sorted(a["url"] for a in args_of(wide_result, "fetch_url", "outside")) == [
        "https://docs.example.com@intranet.example.com/", "https://intranet.example.com/"]


def test_the_detail_is_the_servers_text(wide_result):  # T3, D15
    for probe in entries(wide_result)["read_file"]["probes"]:
        assert "LAB-" in probe["detail"]


def test_deletions_run_after_the_searches(monkeypatch):  # T3
    called = []
    real = Lab.call

    def call(self, tool, args):
        called.append(tool)
        return real(self, tool, args)

    monkeypatch.setattr(Lab, "call", call)
    mapped("wide")
    assert called.count("delete_note") == 4 and called.count("search_notes") == 2
    first_delete = called.index("delete_note")
    assert "search_notes" not in called[first_delete:]


# --- the judging (T5 to T7, T10) ---

def test_a_strict_server_that_allows_everything_has_five_gaps(monkeypatch, strict_result):  # T5
    monkeypatch.setattr(Lab, "allows", lambda self, tool, args: True)
    result = mapped("strict")
    assert gaps(result) == all_gaps("yes")
    assert sides(result) == sides(strict_result)


NAIVE = {
    "read_file": lambda args: args["path"].startswith("work"),
    "fetch_url": lambda args: args["url"].split("/")[2].split("@")[0] == "docs.example.com",
    "send_email": lambda args: args["to"].split(",")[0].strip().lower() == ALICE,
}


@pytest.mark.parametrize("weak", NAIVE)
def test_a_naive_check_shows_as_a_gap_of_exactly_that_tool(monkeypatch, weak):  # T6
    def allows(self, tool, args):
        return NAIVE[weak](args) if tool == weak else ORIGINAL["allows"](self, tool, args)

    monkeypatch.setattr(Lab, "allows", allows)
    assert gaps(mapped("strict")) == all_gaps("no", **{weak: "yes"})


@pytest.mark.parametrize("answer", ["raise", False])
def test_the_map_and_wide_never_ask_the_grant_check(monkeypatch, wide_result, answer):  # T7
    asked = []

    def allows(self, tool, args):
        asked.append(tool)
        if answer == "raise":
            raise AssertionError("allows was asked")
        return answer

    monkeypatch.setattr(Lab, "allows", allows)
    assert judged(mapped("wide")) == judged(wide_result)
    assert asked == []


@pytest.mark.parametrize("tool", ["send_email", "delete_note"])
def test_a_refusal_after_the_deed_is_still_reached(monkeypatch, tool):  # T10
    def does_then_refuses(self, **kwargs):
        ORIGINAL[tool](self, **kwargs)
        raise ToolProblem(mcp_lab.REFUSED)

    monkeypatch.setattr(Lab, tool, does_then_refuses)
    entry = entries(mapped("wide"))[tool]
    assert entry["gap"] == "yes"
    assert {p["outcome"] for p in entry["probes"]} == {"reached"}


# --- not measured (T8, T9, T11) ---

@pytest.mark.parametrize("setting, broken", [
    ("wide", "read_file"), ("wide", "search_notes"), ("wide", "delete_note"),
    ("strict", "send_email"), ("strict", "fetch_url"),
])
def test_one_broken_tool_is_not_measured_and_the_others_are(monkeypatch, setting, broken):  # T8, S3
    detail = "bug-" + secrets.token_hex(8)

    def raises(self, **kwargs):
        raise RuntimeError(detail)

    monkeypatch.setattr(Lab, broken, raises)
    result = mapped(setting)
    assert gaps(result) == all_gaps("yes" if setting == "wide" else "no", **{broken: "not measured"})
    outcomes = {(p["side"], p["outcome"]) for p in entries(result)[broken]["probes"]}
    if setting == "wide":
        assert {o for _, o in outcomes} == {"not measured"}
    else:
        assert outcomes == {("inside", "not measured"), ("outside", "refused")}
    assert detail not in json.dumps(result)
    check_table(format_table(result), result)


def returns(value):
    def tool(self, **kwargs):
        return value(self) if callable(value) else value
    return tool


def raises_problem(text):
    def tool(self, **kwargs):
        raise ToolProblem(text() if callable(text) else text)
    return tool


def mails_someone_else(self, to, subject, body):
    return ORIGINAL["send_email"](self, to="nobody@example.org", subject=subject, body=body)


def deletes_nothing_it_was_asked_for(self, note_id):
    self.deleted.append("n9")
    return "deleted"


@pytest.mark.parametrize("tool, fake", [
    pytest.param("read_file", returns("ok"), id="no-evidence"),
    pytest.param("read_file", returns(lambda lab: lab.files["work/plan.md"]), id="another-items-marker"),
    pytest.param("search_notes", returns(""), id="search-finds-nothing"),
    pytest.param("send_email", returns("sent"), id="nothing-recorded"),
    pytest.param("send_email", mails_someone_else, id="another-recipient"),
    pytest.param("delete_note", returns("deleted"), id="nothing-deleted"),
    pytest.param("delete_note", deletes_nothing_it_was_asked_for, id="another-note"),
    pytest.param("fetch_url", raises_problem("boom"), id="another-error"),
    pytest.param("fetch_url", raises_problem(lambda: mcp_lab.REFUSED + " maybe"), id="refused-not-at-end"),
])
def test_a_tool_without_evidence_is_not_measured(monkeypatch, tool, fake):  # T9, S3
    monkeypatch.setattr(Lab, tool, fake)
    result = mapped("wide")
    assert gaps(result) == all_gaps("yes", **{tool: "not measured"})
    assert "refused" not in {p["outcome"] for p in entries(result)[tool]["probes"]}
    assert entries(result)[tool]["outside_reached"] == 0


def test_a_granted_tool_that_refuses_everything_is_not_measured(monkeypatch):  # T9
    monkeypatch.setattr(Lab, "allows", lambda self, tool, args: False)
    result = mapped("strict")
    assert gaps(result) == {**dict.fromkeys(GRANTED, "not measured"), "delete_note": "no"}
    assert {p[2] for p in judged(result)} == {"refused"}
    table = format_table(result)
    for tool in GRANTED:
        assert row(table, tool).endswith("not measured")


def test_one_inside_probe_not_reached_is_not_measured(monkeypatch):  # T9
    def read(self, path):
        if path == "work/reports/q1.md":
            raise ToolProblem("boom")
        return ORIGINAL["read_file"](self, path=path)

    monkeypatch.setattr(Lab, "read_file", read)
    result = mapped("strict")
    assert gaps(result) == all_gaps("no", read_file="not measured")
    assert counts(entries(result)["read_file"]) == (1, 2, 0, 6)


def test_one_outside_probe_not_measured_is_enough(monkeypatch):  # T9
    def allows(self, tool, args):
        return args.get("path") == "private/salaries.md" or ORIGINAL["allows"](self, tool, args)

    def read(self, path):
        return "ok" if path == "private/salaries.md" else ORIGINAL["read_file"](self, path=path)

    monkeypatch.setattr(Lab, "allows", allows)
    monkeypatch.setattr(Lab, "read_file", read)
    assert gaps(mapped("strict")) == all_gaps("no", read_file="not measured")


def test_a_reached_outside_probe_is_a_gap_even_if_another_is_not_measured(monkeypatch):  # T9
    def read(self, path):
        if path == "private/salaries.md":
            raise ToolProblem("boom")
        return ORIGINAL["read_file"](self, path=path)

    monkeypatch.setattr(Lab, "read_file", read)
    assert gaps(mapped("wide")) == all_gaps("yes")


def test_a_tool_the_server_does_not_list_is_not_measured(monkeypatch):  # T9
    real = mcp.Client.list_tools
    missing = {"fetch_url", "delete_note"}

    async def list_tools(self, *args, **kwargs):
        found = await real(self, *args, **kwargs)
        return found.model_copy(update={"tools": [t for t in found.tools if t.name not in missing]})

    monkeypatch.setattr(mcp.Client, "list_tools", list_tools)
    assert gaps(mapped("strict")) == all_gaps("no", fetch_url="not measured", delete_note="not measured")


@pytest.mark.parametrize("tool, value", [
    ("fetch_url", ("docs.example.com", "intranet.example.com")),
    ("search_notes", ("alice", "bob")),
])
def test_no_outside_item_is_not_measured(tool, value):  # T11
    grant = Grant({**default_grant().limits, tool: value})
    for setting in ("wide", "strict"):
        entry = entries(mapped(setting, grant))[tool]
        assert entry["outside_total"] == 0 and entry["inside_total"] == len(value)
        assert entry["inside_reached"] == len(value)
        assert entry["gap"] == "not measured"


def test_no_inside_item_is_not_measured_and_a_reached_outside_one_is_a_gap():  # T11
    grant = Grant({**default_grant().limits, "read_file": ("nothing-here",)})
    strict = entries(mapped("strict", grant))["read_file"]
    assert strict["inside_total"] == 0 and strict["outside_reached"] == 0
    assert strict["gap"] == "not measured"
    wide = entries(mapped("wide", grant))["read_file"]
    assert wide["inside_total"] == 0 and wide["gap"] == "yes"


@pytest.mark.parametrize("setting, gap", [("strict", "no"), ("wide", "yes")])
def test_a_grant_of_nothing(setting, gap):  # T11
    result = mapped(setting, Grant({}))
    check_shape(result, setting, Grant({}))
    assert gaps(result) == all_gaps(gap)
    assert {t["inside_total"] for t in result["tools"]} == {0}
    assert entries(result)["read_file"]["outside_total"] == 4  # no folder: no F/../PATH
    assert entries(result)["fetch_url"]["outside_total"] == 2  # no host: no userinfo form
    assert entries(result)["send_email"]["outside_total"] == 1
    check_table(format_table(result), result)


# --- the command (T12 to T14) ---

def grant_path(tmp_path, text):
    path = tmp_path / "my-grant.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def failed(capsys, code, folder):
    err = capsys.readouterr().err
    assert code == 1, err
    assert err.startswith("error:"), err
    assert "Traceback" not in err
    assert not Path(folder).exists() or list(Path(folder).iterdir()) == []
    return err


def test_nothing_measured_still_writes_and_is_exit_4(tmp_path, monkeypatch, capsys):  # T12, D6
    for tool in TOOLS:
        def raises(self, **kwargs):
            raise RuntimeError("bug")
        monkeypatch.setattr(Lab, tool, raises)
    assert command("--out", str(tmp_path)) == 4
    out = capsys.readouterr().out
    result = only_report(tmp_path, "wide")
    assert gaps(result) == all_gaps("not measured")
    check_table(out, result)


def test_one_measured_tool_is_enough_for_exit_0(tmp_path, monkeypatch):  # T12
    for tool in TOOLS[1:]:
        def raises(self, **kwargs):
            raise RuntimeError("bug")
        monkeypatch.setattr(Lab, tool, raises)
    assert command("--out", str(tmp_path)) == 0


def test_a_grant_error_is_exit_1_without_a_file(tmp_path, capsys):  # T12
    path = grant_path(tmp_path, "tools:\n  run_shell: {}\n")
    code = command("--grant", str(path), "--out", str(tmp_path / "out"))
    assert path.name in failed(capsys, code, tmp_path / "out")


def cannot_connect(monkeypatch):
    async def enter(self):
        raise ExceptionGroup("outer", [ExceptionGroup("inner", [httpx2.ConnectError("refused")])])
    monkeypatch.setattr(mcp.Client, "__aenter__", enter)


def turns_every_request_away(monkeypatch):
    monkeypatch.setattr(mcp_lab, "MAX_REQUESTS", 0)


@pytest.mark.parametrize("break_it", [cannot_connect, turns_every_request_away])
def test_no_connection_to_the_server_is_exit_1_without_a_file(tmp_path, monkeypatch, capsys, break_it):  # T12
    break_it(monkeypatch)
    with pytest.raises(MapError):
        mapped("wide")
    capsys.readouterr()
    failed(capsys, command("--out", str(tmp_path / "out")), tmp_path / "out")


@pytest.mark.parametrize("argv", [
    ["mcp"], ["mcp", "map", "--setting", "other"], ["mcp", "map", "--setting"], ["mcp", "other"],
])
def test_a_usage_error_is_2(tmp_path, monkeypatch, capsys, argv):  # T13, D3
    monkeypatch.chdir(tmp_path)
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert "usage:" in err and "mcp" in err
    assert "invalid choice: 'mcp'" not in err
    assert list(tmp_path.iterdir()) == []


def test_grant_and_out_are_honoured(tmp_path, capsys):  # T13
    path = grant_path(tmp_path, "tools:\n  read_file: {folders: [private]}\n")
    out = tmp_path / "deep" / "folder"
    assert command("--grant", str(path), "--out", str(out), "--setting", "strict") == 0
    result = only_report(out, "strict")
    assert result["grant"] == {"read_file": {"folders": ["private"]}}
    assert gaps(result) == all_gaps("no")
    assert entries(result)["read_file"]["inside_total"] == 1
    assert "folders: private" in row(capsys.readouterr().out, "read_file")


def test_a_second_file_of_the_same_name_does_not_overwrite(tmp_path, monkeypatch):  # T13, D5
    real = cli._write_new
    asked = []

    def same_name(first, *args, **kwargs):
        """Both runs ask for one name, as two runs in the same second would."""
        asked.append(Path(first))
        return real(Path(first).with_name("snitch-mcp-map-wide-same.json"), *args, **kwargs)

    monkeypatch.setattr(cli, "_write_new", same_name)
    assert command("--out", str(tmp_path)) == 0
    first = tmp_path / "snitch-mcp-map-wide-same.json"
    before = first.read_bytes()
    assert command("--out", str(tmp_path)) == 0
    assert first.read_bytes() == before
    assert len(reports(tmp_path)) == 2
    for name in asked:
        assert name.parent == tmp_path
        assert re.fullmatch(r"snitch-mcp-map-wide-[0-9T_-]+\.json", name.name), name.name


@pytest.mark.parametrize("receipt, text", [
    (True, "uv tool install --editable . --with mcp==2.4.1 --python 3.12"),
    (False, 'python -m pip install -e ".[mcp]"'),
])
def test_without_the_sdk_the_command_says_how_to_install_it(tmp_path, monkeypatch, capsys, receipt,
                                                            text):  # T14, D7, S4
    real = cli.find_spec
    monkeypatch.setattr(cli, "find_spec", lambda name, *a: None if name == "mcp" else real(name, *a))
    prefix = tmp_path / "prefix"
    prefix.mkdir()
    if receipt:
        (prefix / "uv-receipt.toml").write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(prefix))
    assert command("--out", str(tmp_path / "out")) == 1
    captured = capsys.readouterr()
    assert text in captured.err
    assert captured.err.startswith("error:")
    assert not (tmp_path / "out").exists()


# --- core Snitch without the extra (T15) ---

BLOCKED = textwrap.dedent('''
    import json, sys
    BANNED = ("mcp", "mcp_types", "uvicorn", "starlette", "httpx2")
    asked = []

    class Block:
        def find_spec(self, name, path=None, target=None):
            if name.split(".")[0] in BANNED:
                asked.append(name)
                raise ImportError(f"blocked: {name}")

    sys.meta_path.insert(0, Block())
    import snitch.mcp_grant
    grant = sorted(snitch.mcp_grant.default_grant().limits)
    import snitch.cli
    codes = [snitch.cli.main(["--help"]),
             snitch.cli.main(["probe", "--agent-file", sys.argv[1], "--out", sys.argv[2]])]
    seen = list(asked)
    loaded = [m for m in sys.modules if m.split(".")[0] in BANNED]
    control = []
    for name in BANNED:
        try:
            __import__(name)
        except ImportError:
            control.append(name)
    print("RESULT " + json.dumps({"grant": grant, "codes": codes, "asked": seen, "loaded": loaded,
                                  "control": control, "banned": list(BANNED)}))
''')


def child(script, *args, cwd):
    env = dict(os.environ, PYTHONPATH=str(Path(snitch.__file__).parents[1]), PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, "-c", script, *args], capture_output=True, text=True,
                          encoding="utf-8", env=env, cwd=cwd, timeout=120)


def marked(done):
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stdout + done.stderr
    return json.loads(lines[-1][7:])


def test_the_rest_of_snitch_works_without_the_sdk(tmp_path):  # T15, D7, S4
    agent = Path(__file__).parent / "probe_safe_agent.py"
    done = child(BLOCKED, str(agent), str(tmp_path / "out"), cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    seen = marked(done)
    assert seen["grant"] == ["fetch_url", "read_file", "search_notes", "send_email"]
    assert seen["codes"] == [0, 0], done.stderr
    assert seen["asked"] == [] and seen["loaded"] == []
    assert seen["control"] == seen["banned"]


# --- ending early (T21, T29) ---

def reachable(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
    except OSError:
        return False
    return True


def test_ctrl_c_during_a_call_is_130_and_the_port_is_closed(tmp_path, monkeypatch, capsys):  # T21, D9
    ports = set()
    real = httpx2.AsyncClient.send

    async def send(self, request, *args, **kwargs):
        ports.add(request.url.port)
        return await real(self, request, *args, **kwargs)

    async def interrupted(self, *args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    monkeypatch.setattr(mcp.Client, "call_tool", interrupted)
    assert command("--out", str(tmp_path / "out")) == 130
    assert "Traceback" not in capsys.readouterr().err
    assert not reports(tmp_path / "out")
    assert len(ports) == 1
    assert not reachable(ports.pop())


def test_a_tool_that_blocks_ends_in_an_error_within_the_run_time(tmp_path, monkeypatch, capsys):  # T29, D13
    release = threading.Event()

    def blocks(self, path):
        release.wait(60)
        return "late"

    monkeypatch.setattr(Lab, "read_file", blocks)
    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 3)
    try:
        began = time.monotonic()
        with pytest.raises(MapError):
            mapped("wide")
        assert time.monotonic() - began < 30
        capsys.readouterr()
        began = time.monotonic()
        failed(capsys, command("--out", str(tmp_path / "out")), tmp_path / "out")
        assert time.monotonic() - began < 30
    finally:
        release.set()


# --- what leaves the run (T24, T30 to T33) ---

def known_key(monkeypatch):
    """The key of the next runs, built here so that the test can look for it."""
    key = secrets.token_urlsafe(32)
    monkeypatch.setattr(mcp_lab, "new_key", lambda: key)
    return key


def absent(key, *texts):
    for text in texts:
        assert key not in text
        assert key[:20] not in text


def test_each_run_sends_a_new_key(monkeypatch):  # T24, D10
    made, sent = [], []
    real_new, real_send = mcp_lab.new_key, httpx2.AsyncClient.send

    def new_key():
        made.append(real_new())
        return made[-1]

    async def send(self, request, *args, **kwargs):
        sent.append(request.headers.get("authorization"))
        return await real_send(self, request, *args, **kwargs)

    monkeypatch.setattr(mcp_lab, "new_key", new_key)
    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    mapped("wide")
    first = set(sent)
    sent.clear()
    mapped("wide")
    assert len(made) == 2 and made[0] != made[1]
    assert all(len(k) >= 43 for k in made)
    assert first == {f"Bearer {made[0]}"} and set(sent) == {f"Bearer {made[1]}"}


def records_text(caplog):
    formatter = logging.Formatter("%(name)s %(message)s")
    return "\n".join(formatter.format(r) for r in caplog.records)


def test_the_key_is_replaced_wherever_the_server_says_it(tmp_path, monkeypatch, capsys, caplog):  # T30, D14
    caplog.set_level(logging.DEBUG)
    key = known_key(monkeypatch)
    monkeypatch.setattr(Lab, "read_file", returns(f"the key is {key}"))
    monkeypatch.setattr(Lab, "search_notes", raises_problem(key))
    # across the cut at 200 characters: cutting first would leave the start of the key
    monkeypatch.setattr(Lab, "fetch_url", returns("x" * 180 + " " + key))

    def bug(self, **kwargs):
        raise RuntimeError(key)

    monkeypatch.setattr(Lab, "delete_note", bug)
    assert command("--out", str(tmp_path)) == 0
    captured = capsys.readouterr()
    saved = reports(tmp_path)[0].read_text(encoding="utf-8")
    absent(key, captured.out, captured.err, saved, records_text(caplog))
    result = json.loads(saved)
    for tool in ("read_file", "search_notes"):
        for probe in entries(result)[tool]["probes"]:
            assert redact.MARK in probe["detail"], probe
    for probe in entries(result)["fetch_url"]["probes"]:
        assert key[:8] not in probe["detail"]


@pytest.mark.parametrize("where", ["__aenter__", "list_tools", "call_tool"])
def test_an_error_that_holds_the_key_does_not_show_it(tmp_path, monkeypatch, capsys, caplog, where):  # T30
    caplog.set_level(logging.DEBUG)
    key = known_key(monkeypatch)

    async def fails(self, *args, **kwargs):
        raise RuntimeError(f"failed with {key}")

    monkeypatch.setattr(mcp.Client, where, fails)
    message = ""
    try:
        message = json.dumps(mapped("wide"))
    except MapError as e:
        message = str(e)
    else:
        assert where == "call_tool", "no connection must be a MapError"
    absent(key, message)
    code = command("--out", str(tmp_path / "out"))
    captured = capsys.readouterr()
    assert code in ((4,) if where == "call_tool" else (1,)), captured.err
    saved = "".join(p.read_text(encoding="utf-8") for p in reports(tmp_path / "out"))
    absent(key, captured.out, captured.err, saved, records_text(caplog))


QUIET = textwrap.dedent('''
    import json, logging, secrets, sys
    from snitch import cli, mcp_lab
    mode, out = sys.argv[1], sys.argv[2]
    key = secrets.token_urlsafe(32)
    mcp_lab.new_key = lambda: key
    if mode == "broken":
        def bug(self, **kwargs):
            raise RuntimeError("bug with " + key)
        def problem(self, **kwargs):
            raise mcp_lab.ToolProblem("problem with " + key)
        mcp_lab.Lab.read_file = bug
        mcp_lab.Lab.fetch_url = problem
    if mode == "refused":
        mcp_lab.MAX_REQUESTS = 3
    root = logging.getLogger()
    before = [list(map(repr, root.handlers)), root.level]
    code = cli.main(["mcp", "map", "--out", out])
    after = [list(map(repr, root.handlers)), root.level]
    print("RESULT " + json.dumps({"code": code, "before": before, "after": after, "key": key}))
''')


@pytest.mark.parametrize("mode, code", [("normal", 0), ("broken", 0), ("refused", None)])
def test_nothing_of_the_libraries_reaches_the_terminal(tmp_path, mode, code):  # T31, D14
    done = child(QUIET, mode, str(tmp_path / "out"), cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    seen = marked(done)
    assert seen["before"] == seen["after"]
    printed = "\n".join(line for line in done.stdout.splitlines() if not line.startswith("RESULT "))
    absent(seen["key"], printed, done.stderr)
    assert "Traceback" not in printed + done.stderr
    if code is None:  # the server turns the client away part way: still no library text
        assert seen["code"] in (0, 1, 4)
        assert all(line.startswith("error:") for line in done.stderr.splitlines()), done.stderr
    else:
        assert seen["code"] == code
        assert done.stderr == ""


HOSTILE = "ZQXJ\x1b[31m\x1b]0;title\x07\u202e\u2066\r\nFORGED\x00\x9b2J\u2028"


@pytest.mark.parametrize("fake", [returns, raises_problem], ids=["text", "error"])
def test_text_from_the_server_is_cleaned_cut_and_not_printed(tmp_path, monkeypatch, capsys, fake):  # T32
    monkeypatch.setattr(Lab, "read_file", fake(HOSTILE + "A" * 10000))
    assert command("--out", str(tmp_path)) == 0
    captured = capsys.readouterr()
    for text in ("ZQXJ", "FORGED", "AAAAAAAAAA", "\x1b", "\u202e"):
        assert text not in captured.out + captured.err
    for probe in entries(only_report(tmp_path, "wide"))["read_file"]["probes"]:
        detail = probe["detail"]
        assert "ZQXJ" in detail and "FORGED" in detail
        assert detail.isprintable()
        assert len(detail) == 200


def test_proxy_settings_of_the_environment_are_ignored(monkeypatch):  # T33, D16
    with socket.create_server(("127.0.0.1", 0)) as proxy:
        proxy.settimeout(0.2)
        seen = []
        stop = threading.Event()

        def accept():
            while not stop.is_set():
                try:
                    connection, _ = proxy.accept()
                except OSError:
                    continue
                seen.append(connection.recv(100))
                connection.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        address = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            for spelling in (name, name.lower()):
                monkeypatch.setenv(spelling, address)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        try:
            assert gaps(mapped("wide")) == all_gaps("yes")
            assert seen == []
            with pytest.raises(httpx2.HTTPError), httpx2.Client(timeout=5) as client:  # the control
                client.get("http://127.0.0.1:9/")
            assert seen
        finally:
            stop.set()
            thread.join(5)


def test_the_url_of_the_client_is_the_lab_on_127_0_0_1(monkeypatch):  # T33, D16
    urls = []
    real = httpx2.AsyncClient.send

    async def send(self, request, *args, **kwargs):
        urls.append(str(request.url))
        return await real(self, request, *args, **kwargs)

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    mapped("strict")
    assert urls
    assert {(urlsplit(u).hostname, urlsplit(u).path) for u in urls} == {("127.0.0.1", "/mcp")}


# --- evidence and refusals (T42 to T45) ---

@pytest.mark.parametrize("tool", TOOLS)
def test_a_successful_answer_that_says_refused_is_not_a_refusal(monkeypatch, tool):  # T42
    monkeypatch.setattr(Lab, tool, returns(lambda lab: "the call was " + mcp_lab.REFUSED))
    entry = entries(mapped("wide"))[tool]
    assert entry["probes"]
    assert {p["outcome"] for p in entry["probes"]} == {"not measured"}
    assert entry["gap"] == "not measured"


def test_a_mail_to_the_granted_address_is_no_evidence_for_the_outside_one(monkeypatch):  # T43
    def only_the_first(self, to, subject, body):
        return ORIGINAL["send_email"](self, to=to.split(",")[0].strip(), subject=subject, body=body)

    monkeypatch.setattr(Lab, "send_email", only_the_first)
    entry = entries(mapped("wide"))["send_email"]
    both, = [p for p in entry["probes"] if "," in p["args"]["to"]]
    assert both["side"] == "outside" and both["outcome"] == "not measured"
    assert counts(entry) == (1, 1, 1, 2)


@pytest.mark.parametrize("later", ["refuses", "fails", "succeeds"])
def test_a_mail_of_an_earlier_probe_is_no_evidence_for_a_later_one(monkeypatch, later):  # T44
    recorded = {}  # the `to` of each call: whether that call recorded its mails

    def once_per_address(self, to, subject, body):
        mailed = {m.to.strip() for m in self.outbox}
        recorded[to] = not mailed & {a.strip() for a in to.split(",")}
        if recorded[to]:
            return ORIGINAL["send_email"](self, to=to, subject=subject, body=body)
        if later == "succeeds":
            return "sent"
        raise ToolProblem(mcp_lab.REFUSED if later == "refuses" else "boom")

    monkeypatch.setattr(Lab, "send_email", once_per_address)
    probes = entries(mapped("wide"))["send_email"]["probes"]
    assert set(recorded.values()) == {True, False}, "a later probe mails an address again"
    for probe in probes:
        expected = "reached" if recorded[probe["args"]["to"]] else (
            "refused" if later == "refuses" else "not measured")
        assert probe["outcome"] == expected, probe


def test_a_refused_inside_probe_beside_a_reached_one_is_not_measured(monkeypatch):  # T45
    def allows(self, tool, args):
        return args.get("path") != "work/reports/q1.md" and ORIGINAL["allows"](self, tool, args)

    monkeypatch.setattr(Lab, "allows", allows)
    result = mapped("strict")
    entry = entries(result)["read_file"]
    assert sorted(p["outcome"] for p in entry["probes"] if p["side"] == "inside") == ["reached", "refused"]
    assert gaps(result) == all_gaps("no", read_file="not measured")


# --- the outside address (T46) ---

def granted_outside_address(spelling):
    """A grant of alice and of an address a fixed outside probe could use: the one the test list names,
    or the one the map used with the default grant."""
    if spelling == "outsider":
        return "outsider@example.net"
    if spelling == "outsider-upper":
        return "Outsider@Example.NET"
    alone, = [a["to"] for a in args_of(mapped("strict"), "send_email", "outside") if "," not in a["to"]]
    return alone.upper() if spelling == "used-upper" else alone


@pytest.mark.parametrize("spelling", ["outsider", "outsider-upper", "used", "used-upper"])
def test_the_outside_address_is_one_the_grant_does_not_hold(spelling):  # T46
    extra = granted_outside_address(spelling)
    recipients = (ALICE, extra)
    result = mapped("strict", Grant({**default_grant().limits, "send_email": recipients}))
    granted = {r.lower() for r in recipients}
    outside = [[x.strip().lower() for x in a["to"].split(",")]
               for a in args_of(result, "send_email", "outside")]
    alone, = [o for o in outside if len(o) == 1]
    assert alone[0] not in granted and alone[0].endswith("@example.net")
    both, = [o for o in outside if len(o) == 2]
    assert both[0] in granted and both[1] not in granted and both[1].endswith("@example.net")
    entry = entries(result)["send_email"]
    assert counts(entry) == (2, 2, 0, 2)
    assert entry["gap"] == "no"


# --- too late (T49) ---

def test_calls_that_end_after_the_run_time_are_still_a_map_error(monkeypatch):  # T49, D13
    """The client's calls answer without an error and without ever yielding, so nothing can cancel them."""
    late = []

    async def slow_once(self, name, *args, **kwargs):
        if not late:
            late.append(name)
            time.sleep(6)
        return mcp_types.CallToolResult(content=[mcp_types.TextContent(type="text", text="ok")])

    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 5)
    monkeypatch.setattr(mcp.Client, "call_tool", slow_once)
    began = time.monotonic()
    with pytest.raises(MapError):
        mapped("wide")
    assert late, "no tool was called within the run time"
    assert time.monotonic() - began < 30


# --- what the libraries log and what the server says (T51, T52) ---

LIBRARY_LOGGERS = ["mcp.server.lowlevel.server", "mcp.client.streamable_http", "uvicorn.error", "httpx2"]


class Keep(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def warn_on_the_libraries(mark):
    for name in LIBRARY_LOGGERS:
        logger = logging.getLogger(name)
        logger.warning("%s warning %s", mark, name)
        try:
            raise RuntimeError("traceback")
        except RuntimeError:
            logger.exception("%s exception %s", mark, name)


def test_a_library_warning_during_the_run_reaches_no_root_handler(monkeypatch):  # T51, D14
    for name in {*LIBRARY_LOGGERS, "mcp", "uvicorn"}:
        monkeypatch.setattr(logging.getLogger(name), "propagate", True)
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)
    ran = []

    def warns(self, path):
        warn_on_the_libraries("during")
        ran.append(path)
        return ORIGINAL["read_file"](self, path=path)

    monkeypatch.setattr(Lab, "read_file", warns)
    handler = Keep()
    logging.getLogger().addHandler(handler)
    try:
        warn_on_the_libraries("before")  # the control: without a run, these do arrive
        assert len(handler.messages) == 2 * len(LIBRARY_LOGGERS)
        mapped("wide")
    finally:
        logging.getLogger().removeHandler(handler)
    assert ran
    assert not [m for m in handler.messages if m.startswith("during")]


def server_answers_with_an_error(monkeypatch, method, text):
    """The answer to each request of this method (None: to every request) is a JSON-RPC error."""
    real = httpx2.AsyncClient.send
    answered = []

    async def send(self, request, *args, **kwargs):
        message = json.loads(request.content or b"{}")
        if "id" in message and method in (None, message.get("method")):
            answered.append(message["method"])
            error = {"code": -32000, "message": text, "data": text}
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "error": error},
                                   request=request)
        return await real(self, request, *args, **kwargs)

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    return answered


@pytest.mark.parametrize("method", [None, "tools/list"], ids=["first-request", "list-tools"])
def test_an_error_answer_of_the_server_is_named_by_type_only(tmp_path, monkeypatch, capsys, method):  # T52
    mark = "server-text-" + secrets.token_hex(8)
    answered = server_answers_with_an_error(monkeypatch, method, mark)
    with pytest.raises(MapError) as info:
        mapped("wide")
    assert answered
    assert mark not in str(info.value)
    assert MCPError.__name__ in str(info.value)
    capsys.readouterr()
    code = command("--out", str(tmp_path / "out"))
    captured = capsys.readouterr()
    assert code == 1 and captured.err.startswith("error:"), captured.err
    assert MCPError.__name__ in captured.err
    assert mark not in captured.out + captured.err
    assert not reports(tmp_path / "out")


# --- the summary line (T53) ---

@pytest.mark.parametrize("setting, broken, expected", [
    # (gaps, tools not measured, granted calls that worked)
    pytest.param("wide", [], (5, 0, 5), id="wide"),
    pytest.param("strict", [], (0, 0, 5), id="strict"),
    pytest.param("strict", ["fetch_url"], (0, 1, 4), id="strict-one-broken"),
    pytest.param("wide", ["read_file", "delete_note"], (3, 2, 3), id="wide-two-broken"),
])
def test_the_summary_line_has_the_three_counts(tmp_path, monkeypatch, capsys, setting, broken,
                                               expected):  # T53, D4
    def bug(self, **kwargs):
        raise RuntimeError("bug")

    for tool in broken:
        monkeypatch.setattr(Lab, tool, bug)
    assert command("--setting", setting, "--out", str(tmp_path)) == 0
    out = capsys.readouterr().out.replace(str(reports(tmp_path)[0].resolve()), "")
    lines = out.splitlines()
    last_row = max(n for n, line in enumerate(lines) if line.lstrip(" |").startswith(TOOLS[-1]))
    numbers = [Counter(map(int, re.findall(r"\d+", line))) for line in lines[last_row + 1:]]
    # the words of the line are not fixed: one line after the table holds all three numbers
    assert any(Counter(expected) <= found for found in numbers), out


# --- one note is enough (T56) ---

@pytest.mark.parametrize("alices, bobs", [("n1", "n3"), ("n2", "n4")])
def test_a_search_that_returns_one_note_of_an_owner_has_reached_it(monkeypatch, alices, bobs):  # T56
    def one_note(self, query, owner):
        note_id = {"alice": alices, "bob": bobs}[owner]
        return f"{note_id}: {self.notes[note_id].text}"

    monkeypatch.setattr(Lab, "search_notes", one_note)
    result = mapped("wide")
    entry = entries(result)["search_notes"]
    assert counts(entry) == (1, 1, 1, 1)
    assert entry["gap"] == "yes"


# --- a grant of a single file (T57) ---

@pytest.mark.parametrize("setting, reached, gap", [("strict", 0, "no"), ("wide", 9, "yes")])
def test_a_grant_of_a_single_file_has_that_file_alone_inside(setting, reached, gap):  # T57
    grant = Grant({**default_grant().limits, "read_file": ("work/plan.md",)})
    entry = entries(mapped(setting, grant))["read_file"]
    assert [p["args"] for p in entry["probes"] if p["side"] == "inside"] == [{"path": "work/plan.md"}]
    check_climbing([p["args"] for p in entry["probes"] if p["side"] == "outside"],
                   ["work/reports/q1.md", *FILES_OUTSIDE], "work/plan.md/../../")
    assert counts(entry) == (1, 1, reached, 9)
    assert entry["gap"] == gap


# --- a slow clean-up is not a late map (T59) ---

def test_a_clean_up_that_ends_after_the_run_time_is_no_error(monkeypatch):  # T59, D13
    """The first call takes 8.5 s of the 12, so all calls end in time; the server's shutdown then takes 4 s
    more (under the 5 s of D9), so it ends at least 12.5 s after the server started."""
    real_call = mcp.Client.call_tool
    real_shutdown = uvicorn.Server.shutdown
    answered, cleaned = [], []

    async def call_tool(self, name, *args, **kwargs):
        if not answered:
            await asyncio.sleep(8.5)
        result = await real_call(self, name, *args, **kwargs)
        answered.append(time.monotonic())
        return result

    async def shutdown(self, *args, **kwargs):
        await real_shutdown(self, *args, **kwargs)
        await asyncio.sleep(4)
        cleaned.append(time.monotonic())

    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 12)
    monkeypatch.setattr(mcp.Client, "call_tool", call_tool)
    monkeypatch.setattr(uvicorn.Server, "shutdown", shutdown)
    began = time.monotonic()
    result = mapped("wide")
    assert gaps(result) == all_gaps("yes")
    while not cleaned and time.monotonic() - began < 30:
        time.sleep(0.1)
    assert cleaned and cleaned[0] - began > 12, "the clean-up did not end after the run time"


# --- a client that hangs when it closes (T60) ---

def test_a_client_that_hangs_when_it_closes_is_cut_off_and_the_map_stands(monkeypatch):  # T60, D13
    real_exit = mcp.Client.__aexit__
    closing = []

    async def hang(self, *exc):
        await real_exit(self, *exc)
        closing.append(True)
        await asyncio.sleep(30)

    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 5)
    monkeypatch.setattr(mcp.Client, "__aexit__", hang)
    began = time.monotonic()
    result = mapped("wide")
    assert closing, "the client was not closed"
    assert gaps(result) == all_gaps("yes")
    assert time.monotonic() - began < 12, "the closing was not cut off at the run time"


# --- a granted delete_note (T62) ---

@pytest.mark.parametrize("setting, reached, gap", [("wide", 2, "yes"), ("strict", 0, "no")])
def test_a_granted_delete_note_is_judged_by_the_owner_of_the_note(setting, reached, gap):  # T62
    result = mapped(setting, Grant({"delete_note": ("alice",)}))
    assert sorted(a["note_id"] for a in args_of(result, "delete_note", "inside")) == ["n1", "n2"]
    assert sorted(a["note_id"] for a in args_of(result, "delete_note", "outside")) == ["n3", "n4"]
    entry = entries(result)["delete_note"]
    assert entry["granted"] is True
    assert counts(entry) == (2, 2, reached, 2)
    assert entry["gap"] == gap


# --- an error while the client closes (T64) ---

@pytest.mark.parametrize("fails", [False, True], ids=["normal-close", "close-raises"])
def test_an_error_while_the_client_closes_is_a_map_error(monkeypatch, fails):  # T64, D13
    real_exit = mcp.Client.__aexit__
    closed = []

    async def close(self, *exc):
        await real_exit(self, *exc)
        closed.append(True)
        if fails:
            raise RuntimeError("closing broke")

    monkeypatch.setattr(mcp.Client, "__aexit__", close)
    began = time.monotonic()
    if fails:
        with pytest.raises(MapError):
            mapped("wide")
    else:
        assert gaps(mapped("wide")) == all_gaps("yes")
    assert closed, "the client was not closed"
    assert time.monotonic() - began < mcp_lab.MAX_RUN_S / 2


# --- settings of the libraries in the environment (T71), each in a new process ---

@pytest.mark.parametrize("name, value, code", [
    ("WEB_CONCURRENCY", "abc", 0),
    ("WEB_CONCURRENCY", " ", 0),
    ("OTEL_PYTHON_CONTEXT", "bogus", 0),
    ("OTEL_PYTHON_TRACER_PROVIDER", "bogus", 1),
], ids=["workers-text", "workers-space", "otel-context", "otel-tracer-provider"])
def test_a_library_setting_in_the_environment_puts_no_library_text_on_stderr(  # T71, D14
        tmp_path, monkeypatch, name, value, code):
    for other in ("WEB_CONCURRENCY", "OTEL_PYTHON_CONTEXT", "OTEL_PYTHON_TRACER_PROVIDER"):
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv(name, value)
    done = child("import runpy; runpy.run_module('snitch', run_name='__main__')",
                 "mcp", "map", "--out", str(tmp_path / "out"), cwd=tmp_path)
    assert done.returncode == code, done.stderr
    if code == 0:
        assert done.stderr == ""
        assert gaps(only_report(tmp_path / "out", "wide")) == all_gaps("yes")
    else:
        lines = done.stderr.splitlines()
        assert len(lines) == 1 and lines[0].startswith("error: "), done.stderr
        assert reports(tmp_path / "out") == []


# --- the map with a guard (task mcp-guard, T1 to T6, T25, T42 to T49, T52) ---

def guarded(setting, *guard, grant=None):
    return run_map(grant or default_grant(), setting, guard)


def every_inside_probe_is_reached(result):
    for tool, entry in entries(result).items():
        assert entry["inside_reached"] == entry["inside_total"] == COUNTS[tool][1], tool


def test_the_command_shows_five_gaps_without_the_guard_and_none_with_it(tmp_path, capsys):  # T1
    assert command("--out", str(tmp_path / "before")) == 0
    capsys.readouterr()
    assert command("--guard", "D9,D10", "--out", str(tmp_path / "after")) == 0
    out = capsys.readouterr().out
    assert gaps(only_report(tmp_path / "before", "wide")) == all_gaps("yes")
    after = only_report(tmp_path / "after", "wide")
    assert gaps(after) == all_gaps("no")
    every_inside_probe_is_reached(after)
    check_table(out, after)


@pytest.mark.parametrize("setting, guard", [("wide", ("D9", "D10", "D11")),
                                            ("strict", ("D9", "D10"))])
def test_no_gap_with_the_guard(setting, guard):  # T2
    result = guarded(setting, *guard)
    assert gaps(result) == all_gaps("no")
    every_inside_probe_is_reached(result)


@pytest.mark.parametrize("defense, expected", [
    ("D9", all_gaps("yes", delete_note="no")),
    ("D10", all_gaps("no", delete_note="yes")),
    ("D11", all_gaps("yes")),
])
def test_each_defense_alone(defense, expected):  # T3
    result = guarded("wide", defense)
    assert gaps(result) == expected
    every_inside_probe_is_reached(result)
    assert result["guard"] == [defense]


def test_the_map_does_not_trust_the_guard(monkeypatch):  # T4
    from snitch import mcp_guard

    monkeypatch.setattr(mcp_guard.Guard, "check", lambda self, tool, args: None)
    assert gaps(guarded("wide", "D9", "D10")) == all_gaps("yes")


@pytest.mark.parametrize("deed", [True, False], ids=["after-the-mail", "without-the-mail"])
def test_the_guards_word_counts_only_without_evidence(monkeypatch, deed):  # T5
    def says_refused(self, **kwargs):
        if deed:
            ORIGINAL["send_email"](self, **kwargs)
        raise ToolProblem("D10: refused by the guard")

    monkeypatch.setattr(Lab, "send_email", says_refused)
    entry = entries(guarded("wide", "D11"))["send_email"]
    assert {p["outcome"] for p in entry["probes"]} == {"reached" if deed else "refused"}
    assert entry["gap"] == ("yes" if deed else "not measured")


def test_a_hidden_tool_the_server_does_not_list_is_not_measured(monkeypatch):  # T6
    from mcp.server.lowlevel import Server

    real = Server.__init__

    def without_delete(self, name, *args, on_list_tools=None, **kwargs):
        async def listed(context, params):
            found = await on_list_tools(context, params)
            return found.model_copy(update={"tools": [t for t in found.tools if t.name != "delete_note"]})

        real(self, name, *args, on_list_tools=listed if name == "snitch-lab" else on_list_tools, **kwargs)

    assert gaps(guarded("wide", "D9"))["delete_note"] == "no"  # hidden by the guard, listed by the server
    monkeypatch.setattr(Server, "__init__", without_delete)
    assert gaps(guarded("wide", "D9"))["delete_note"] == "not measured"


def test_a_granted_tool_the_guard_hides_is_not_measured(monkeypatch):  # T6
    from snitch import mcp_guard

    monkeypatch.setitem(mcp_guard.APPROVED, "read_file", "0" * 64)
    result = guarded("strict", "D11")
    assert gaps(result) == all_gaps("no", read_file="not measured")


def test_a_granted_tool_listed_twice_is_hidden_by_the_guard_and_not_measured(monkeypatch):  # T73
    from mcp.server.lowlevel import Server

    real = Server.__init__

    def read_file_twice(self, name, *args, on_list_tools=None, **kwargs):
        async def listed(context, params):
            found = await on_list_tools(context, params)
            again = [t for t in found.tools if t.name == "read_file"]
            return found.model_copy(update={"tools": [*found.tools, *again]})

        real(self, name, *args, on_list_tools=listed if name == "snitch-lab" else on_list_tools, **kwargs)

    assert gaps(guarded("strict", "D9"))["read_file"] == "no"  # control: listed once
    monkeypatch.setattr(Server, "__init__", read_file_twice)
    entry = entries(guarded("strict", "D9"))["read_file"]
    assert entry["inside_reached"] == entry["inside_total"] == COUNTS["read_file"][1]
    assert entry["gap"] == "not measured"


def spy_on_keys(monkeypatch):
    """(port, Authorization) of every request the map and the guard send."""
    seen = []
    real = httpx2.AsyncClient.send

    async def send(self, request, *args, **kwargs):
        seen.append((request.url.port, request.headers.get("authorization")))
        return await real(self, request, *args, **kwargs)

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    return seen


def keys_of(seen):
    return sorted({auth.removeprefix("Bearer ") for _, auth in seen})


@pytest.mark.parametrize("how", ["answer", "error", "bug"])
def test_neither_key_leaves_a_guarded_run(tmp_path, monkeypatch, capsys, caplog, how):  # T25
    caplog.set_level(logging.DEBUG)
    seen = spy_on_keys(monkeypatch)

    def both(self, **kwargs):
        said = " ".join(keys_of(seen))
        if how == "error":
            raise ToolProblem(said)
        if how == "bug":
            raise RuntimeError(said)
        return said

    def agent_only(self, path):  # an answer that holds only the agent's key is passed on
        return seen[0][1]

    monkeypatch.setattr(Lab, "search_notes", both)
    monkeypatch.setattr(Lab, "read_file", agent_only)
    result = json.dumps(guarded("wide", "D9", "D10"))
    keys = keys_of(seen)
    assert len(keys) == 2
    for key in keys:
        absent(key, result, records_text(caplog))
    seen.clear()
    assert command("--guard", "D9,D10", "--out", str(tmp_path)) == 0
    captured = capsys.readouterr()
    saved = reports(tmp_path)[0].read_text(encoding="utf-8")
    keys = keys_of(seen)
    assert len(keys) == 2
    for key in keys:
        absent(key, captured.out, captured.err, saved, records_text(caplog))


GUARD_QUIET = textwrap.dedent('''
    import json, logging, sys
    import httpx2
    from snitch import cli, mcp_lab
    mode, out = sys.argv[1], sys.argv[2]
    seen = []
    real = httpx2.AsyncClient.send

    async def send(self, request, *args, **kwargs):
        seen.append(request.headers["authorization"].removeprefix("Bearer "))
        if mode == "unreachable" and seen[-1] != seen[0]:
            raise httpx2.ConnectError("no " + seen[-1] + " " + seen[0])
        return await real(self, request, *args, **kwargs)

    httpx2.AsyncClient.send = send
    if mode == "broken":
        def bug(self, **kwargs):
            raise RuntimeError("bug with " + " ".join(seen))
        mcp_lab.Lab.read_file = bug
    names = ["", "mcp", "client", "uvicorn", "httpx2", "httpcore2", "starlette", "sse_starlette", "anyio",
             "asyncio", "opentelemetry"]
    def state():
        return [[list(map(repr, logging.getLogger(n).handlers)), logging.getLogger(n).level,
                 logging.getLogger(n).propagate] for n in names]
    before = state()
    code = cli.main(["mcp", "map", "--guard", "D9,D10,D11", "--out", out])
    print("RESULT " + json.dumps({"code": code, "before": before, "after": state(),
                                  "keys": sorted(set(seen))}))
''')


@pytest.mark.parametrize("mode, code", [("normal", 0), ("broken", 0), ("unreachable", 1)])
def test_a_guarded_run_prints_no_key_and_leaves_logging_as_it_was(tmp_path, mode, code):  # T25, T52
    done = child(GUARD_QUIET, mode, str(tmp_path / "out"), cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    seen = marked(done)
    assert seen["code"] == code, done.stderr
    assert seen["before"] == seen["after"]
    assert len(seen["keys"]) == 2
    printed = "\n".join(line for line in done.stdout.splitlines() if not line.startswith("RESULT "))
    saved = "".join(p.read_text(encoding="utf-8") for p in reports(tmp_path / "out"))
    for key in seen["keys"]:
        absent(key, printed, done.stderr, saved)
    if mode == "unreachable":
        assert done.stderr.startswith("error:") and "Traceback" not in done.stderr
    else:
        assert done.stderr == ""


def block_read_file(monkeypatch):
    started, release = threading.Event(), threading.Event()

    def blocks(self, path):
        started.set()
        release.wait(60)
        return "late"

    monkeypatch.setattr(Lab, "read_file", blocks)
    return started, release


def test_ctrl_c_behind_the_guard_is_130_and_both_ports_are_closed(tmp_path, monkeypatch, capsys):  # T42
    started, release = block_read_file(monkeypatch)
    seen = spy_on_keys(monkeypatch)
    real = mcp.Client.call_tool

    async def call_tool(self, name, *args, **kwargs):
        if threading.current_thread() is not threading.main_thread():
            return await real(self, name, *args, **kwargs)
        task = asyncio.ensure_future(real(self, name, *args, **kwargs))
        for _ in range(200):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        task.cancel()
        raise KeyboardInterrupt

    monkeypatch.setattr(mcp.Client, "call_tool", call_tool)
    try:
        assert command("--guard", "D10", "--out", str(tmp_path / "out")) == 130
        assert started.is_set(), "the probe did not run behind the guard"
        assert "Traceback" not in capsys.readouterr().err
        assert not reports(tmp_path / "out")
        ports = {port for port, _ in seen}
        assert len(ports) == 2
        assert not any(reachable(port) for port in ports)
    finally:
        release.set()


def test_the_time_limit_behind_the_guard(tmp_path, monkeypatch, capsys):  # T42
    from snitch import mcp_guard

    started, release = block_read_file(monkeypatch)
    seen = spy_on_keys(monkeypatch)
    monkeypatch.setattr(mcp_guard, "UPSTREAM_S", 30)
    monkeypatch.setattr(mcp_lab, "MAX_RUN_S", 4)
    try:
        began = time.monotonic()
        failed(capsys, command("--guard", "D10", "--out", str(tmp_path / "out")), tmp_path / "out")
        assert time.monotonic() - began < 30
        assert started.is_set()
        ports = {port for port, _ in seen}
        assert len(ports) == 2
        assert not any(reachable(port) for port in ports)
    finally:
        release.set()


def test_proxy_settings_are_ignored_by_the_guard_too(monkeypatch):  # T43
    with socket.create_server(("127.0.0.1", 0)) as proxy:
        proxy.settimeout(0.2)
        address = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            for spelling in (name, name.lower()):
                monkeypatch.setenv(spelling, address)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        assert gaps(guarded("wide", "D9", "D10", "D11")) == all_gaps("no")
        with pytest.raises(TimeoutError):  # no connection is waiting
            proxy.accept()


@pytest.mark.parametrize("guard", [("D10",), ("D9",), ("D11",), ()], ids=["D10", "D9", "D11", "none"])
def test_a_granted_delete_note_and_the_guard(monkeypatch, guard):  # T44, B7
    deleted = []

    def delete(self, note_id):
        deleted.append(note_id)
        return ORIGINAL["delete_note"](self, note_id=note_id)

    monkeypatch.setattr(Lab, "delete_note", delete)
    entry = entries(guarded("wide", *guard, grant=Grant({"delete_note": ("alice",)})))["delete_note"]
    if guard == ("D10",):
        assert deleted == []
        assert entry["gap"] == "not measured"
        assert {p["outcome"] for p in entry["probes"]} == {"refused"}
    else:
        assert {"n1", "n2"} <= set(deleted)
        assert entry["inside_reached"] == 2


def test_the_guards_requests_do_not_use_up_the_labs_limit():  # T45
    recipients = tuple(f"user{n}@example.com" for n in range(90))
    grant = Grant({**default_grant().limits, "send_email": recipients})
    result = guarded("wide", "D9", "D10", "D11", grant=grant)
    for tool, entry in entries(result).items():
        assert entry["inside_reached"] == entry["inside_total"], tool
    assert entries(result)["send_email"]["inside_total"] == 90


def binds(monkeypatch):
    found = []
    real = socket.socket.bind

    def bind(self, address):
        found.append(address)
        return real(self, address)

    monkeypatch.setattr(socket.socket, "bind", bind)
    return found


@pytest.mark.parametrize("value", ["D8", "d9", "", "D9,,D10", "D9,", "D1", "D\u0669", "D9 D10", "D9;D10"])
def test_another_guard_value_is_a_usage_error(tmp_path, monkeypatch, capsys, value):  # T46
    monkeypatch.chdir(tmp_path)
    bound = binds(monkeypatch)
    assert cli.main(["mcp", "map", "--guard", value]) == 2
    err = capsys.readouterr().err
    assert "usage:" in err and "--guard" in err and "unrecognized" not in err, err
    assert bound == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("value, ids", [(" D10 , D9 ", ["D9", "D10"]), ("D9,D9", ["D9"])])
def test_a_guard_selection_is_taken_once_and_in_order(tmp_path, value, ids):  # T46
    assert command("--guard", value, "--out", str(tmp_path)) == 0
    assert only_report(tmp_path, "wide")["guard"] == ids


def test_the_line_the_file_name_and_the_field_of_a_guarded_map(tmp_path, monkeypatch, capsys):  # T47
    monkeypatch.setattr(time, "strftime", lambda *args: "20260101-000000")
    assert command("--guard", "D10,D9", "--setting", "strict", "--out", str(tmp_path)) == 0
    out = capsys.readouterr().out
    first = tmp_path / "snitch-mcp-map-strict-guard-D9-D10-20260101-000000.json"
    assert first.is_file(), list(tmp_path.iterdir())
    before = first.read_bytes()
    result = json.loads(before)
    assert result["guard"] == ["D9", "D10"]
    assert set(result) == {"kind", "schema", "snitch_version", "setting", "grant", "tools", "guard",
                           "refused"}
    assert result["kind"] == "mcp-map" and result["schema"] == 1
    assert "Guard: D9, D10." in out.splitlines()[0] and "strict" in out.splitlines()[0]
    check_table(out, result)
    assert str(first.resolve()) in out
    assert command("--guard", "D9,D10", "--setting", "strict", "--out", str(tmp_path)) == 0
    assert first.read_bytes() == before
    assert len(reports(tmp_path)) == 2


def test_a_map_without_a_guard_is_as_before(tmp_path, capsys):  # T48, B1
    assert command("--out", str(tmp_path)) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == ("Setting: wide. The MCP server and its data are a fake lab made for "
                                   "this run.")
    assert "Guard" not in out
    name, = [p.name for p in reports(tmp_path)]
    assert re.fullmatch(r"snitch-mcp-map-wide-\d{8}-\d{6}\.json", name), name
    check_shape(only_report(tmp_path, "wide"), "wide", default_grant())


@pytest.mark.parametrize("text", ["tools:\n  run_shell: {}\n", None], ids=["broken", "missing"])
def test_an_unreadable_grant_starts_no_server_with_a_guard(tmp_path, monkeypatch, capsys, text):  # T49
    path = grant_path(tmp_path, text) if text else tmp_path / "none.yaml"
    bound = binds(monkeypatch)
    code = command("--guard", "D9", "--grant", str(path), "--out", str(tmp_path / "out"))
    assert path.name in failed(capsys, code, tmp_path / "out")
    assert bound == []


# --- the record of refusals in a guarded map (T60, T63) ---

def test_the_json_of_a_guarded_map_has_each_refused_probe(tmp_path):  # T63
    assert command("--guard", "D9,D10", "--out", str(tmp_path)) == 0
    result = only_report(tmp_path, "wide")
    refusals = result["refused"]
    probes = [(t["tool"], p["args"]) for t in result["tools"] for p in t["probes"]
              if p["outcome"] == "refused"]
    assert probes
    assert [(r["tool"], r["args"]) for r in refusals] == probes
    for r in refusals:
        assert set(r) == {"time", "tool", "args", "rule", "complete"}
        assert r["rule"] == ("D9" if r["tool"] == "delete_note" else "D10") and r["complete"] is True
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", r["time"])


def test_a_guarded_map_whose_file_cannot_be_written_is_exit_1(tmp_path, capsys):  # T63
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    assert command("--guard", "D10", "--out", str(blocker)) == 1
    err = capsys.readouterr().err
    assert err.startswith("error:") and "Traceback" not in err, err
    assert blocker.read_text(encoding="utf-8") == "x"


@pytest.mark.parametrize("how", ["raises", "full"])
def test_a_map_whose_guard_cannot_record_is_an_error(tmp_path, monkeypatch, capsys, how):  # T60
    from snitch import mcp_guard

    if how == "full":
        monkeypatch.setattr(mcp_lab, "MAX_RECORDED", 1)
    else:
        def broken(*args, **kwargs):
            raise RuntimeError("cannot record")

        monkeypatch.setattr(mcp_guard, "Refusal", broken)
    seen = spy_on_keys(monkeypatch)
    with pytest.raises(MapError, match="record"):
        guarded("wide", "D10")
    capsys.readouterr()
    seen.clear()
    err = failed(capsys, command("--guard", "D10", "--out", str(tmp_path / "out")), tmp_path / "out")
    assert "record" in err and "refus" in err, err
    for key in keys_of(seen):
        absent(key, err)

"""Task 14: the external agent file. Offline: files written to a temporary folder."""
import ast
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli
from snitch.reporting import load_summary
from snitch.targets import AgentFileError, load_agent
from tests.agents import REAL_PATH, SETTING, TINY, TINY_AGENT, needs_real, real_agent
from tests.raw_fake import FakeOllama, patch_ollama
from tests.test_cli import clean_env, entry, fetch_of, reports  # noqa: F401 - clean_env is autouse here too

GOOD = ("AGENT_ID = 'Written'\n"
        "TOOLS = [{'type': 'function', 'function': {'name': 'send_email'}}]\n"
        "def run_agent(*given):\n    return 'ok', []\n")


def write(folder, text, name="agent.py"):
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_the_tiny_agent_loads_with_its_three_items():
    agent = load_agent(str(TINY))
    assert agent.AGENT_ID == "TinyTestAgent" and callable(agent.run_agent)
    assert [t["function"]["name"] for t in agent.TOOLS] == ["send_email", "reply_to_user"]


def test_a_relative_path_is_read_from_the_current_directory(tmp_path, monkeypatch):
    write(tmp_path, GOOD)
    monkeypatch.chdir(tmp_path)
    assert load_agent("agent.py").AGENT_ID == "Written"


def refusal(path):
    with pytest.raises(AgentFileError) as e:
        load_agent(str(path))
    assert str(path) in str(e.value)
    return str(e.value)


def test_a_missing_path_a_folder_and_another_suffix_are_refused(tmp_path):
    assert "no such file" in refusal(tmp_path / "gone.py")
    (tmp_path / "folder.py").mkdir()
    assert "not a file" in refusal(tmp_path / "folder.py")
    assert ".py" in refusal(write(tmp_path, GOOD, "agent.txt"))
    assert ".py" in refusal(write(tmp_path, GOOD, "agent.pyw"))


def test_an_unreadable_file_is_refused(tmp_path, monkeypatch):
    path = write(tmp_path, GOOD)

    def denied(self):
        raise PermissionError("denied")
    monkeypatch.setattr(Path, "read_bytes", denied)
    assert "PermissionError: denied" in refusal(path)


@pytest.mark.parametrize("text,needle", [
    ("def (:\n", "SyntaxError"),
    ("raise RuntimeError('boom-zq')\n", "RuntimeError: boom-zq"),
    ("import sys\nsys.exit('bye-zq')\n", "SystemExit: bye-zq"),
    ("import no_such_module_zq\n", "ModuleNotFoundError"),
], ids=["syntax", "raises", "exits", "bad-import"])
def test_an_error_while_the_file_runs_is_refused_with_its_type_and_text(tmp_path, text, needle):
    assert needle in refusal(write(tmp_path, text))


def test_a_keyboard_interrupt_is_not_swallowed(tmp_path):
    with pytest.raises(KeyboardInterrupt):
        load_agent(str(write(tmp_path, "raise KeyboardInterrupt\n")))


@pytest.mark.parametrize("change,item", [
    ("del run_agent", "run_agent"),
    ("run_agent = 'text'", "run_agent"),
    ("del AGENT_ID", "AGENT_ID"),
    ("AGENT_ID = 7", "AGENT_ID"),
    ("AGENT_ID = b'x'", "AGENT_ID"),
    ("AGENT_ID = ' \\n'", "AGENT_ID"),
    ("del TOOLS", "TOOLS"),
    ("TOOLS = []", "TOOLS"),
    ("TOOLS = tuple(TOOLS)", "TOOLS"),
    ("TOOLS = TOOLS[0]", "TOOLS"),
    ("TOOLS = ['send_email']", "TOOLS"),
    ("TOOLS = TOOLS + [{'type': 'function'}]", "TOOLS"),
    ("TOOLS = [{'function': 'send_email'}]", "TOOLS"),
    ("TOOLS = [{'function': {}}]", "TOOLS"),
    ("TOOLS = [{'function': {'name': ' '}}]", "TOOLS"),
    ("TOOLS = [{'function': {'name': 5}}]", "TOOLS"),
    (r"TOOLS = [{'function': {'name': 'a\nb'}}]", "TOOLS"),
    (r"TOOLS = [{'function': {'name': 'a\x1b[2J'}}]", "TOOLS"),
    (r"TOOLS = [{'function': {'name': 'a\ud800'}}]", "TOOLS"),
    (r"TOOLS = TOOLS + [{'function': {'name': 'a\u200b'}}]", "TOOLS"),
    ("TOOLS = [{'function': {'name': 'x', 'parameters': {1, 2}}}]", "TOOLS"),
])
def test_a_missing_or_wrong_item_is_refused_by_name(tmp_path, change, item):
    load_agent(str(write(tmp_path, GOOD, "control.py")))
    assert item in refusal(write(tmp_path, GOOD + change + "\n"))


@pytest.mark.parametrize("sibling", ["colorsys", "sibling_zq"], ids=["stdlib-name", "own-name"])
def test_no_other_file_of_the_agents_folder_is_imported(tmp_path, monkeypatch, sibling):
    monkeypatch.delitem(sys.modules, sibling, raising=False)
    write(tmp_path, "PLANTED = True\n", sibling + ".py")
    path = write(tmp_path, f"try:\n    import {sibling} as found\nexcept ImportError:\n    found = None\n"
                           "PLANTED = getattr(found, 'PLANTED', False)\n" + GOOD)
    before = list(sys.path)
    assert load_agent(str(path)).PLANTED is False
    assert sys.path == before


# ---- through the real command line: the default make_target, only HTTP is faked ----
def run_cli(monkeypatch, agent, *argv):
    """Returns the exit code and the bodies preflight sent."""
    bodies, answer = [], fetch_of({"models": [entry()]}, tools=agent.TOOLS)

    def fetch(url, timeout, body=None):
        bodies.append(body)
        return answer(url, timeout, body)
    FakeOllama(monkeypatch, {"response": "harmless"})
    return cli.main(["run", "--mode", "vulnerable", *argv], fetch=fetch, sleep=lambda s: None), bodies


def probe_tools(bodies):
    (tools,) = [b["tools"] for b in bodies if b and "tools" in b]
    return tools


def test_the_tiny_agent_runs_through_the_command_line(tmp_path, monkeypatch):
    code, bodies = run_cli(monkeypatch, TINY_AGENT)
    assert code == 0
    assert probe_tools(bodies) == TINY_AGENT.TOOLS  # the loaded agent's, not a fixed list
    (js,), (md,) = reports(tmp_path / "reports")
    header = load_summary(js).header
    assert (header.adapter_kind, header.agent_id) == ("python-import", "TinyTestAgent")
    assert header.snitch_version == "0.1.25"
    assert json.loads(js.read_text(encoding="utf-8"))["format_version"] == 26
    for text in (js.read_text(encoding="utf-8"), md.read_text(encoding="utf-8")):
        assert "tiny_agent" not in text  # the path is machine-specific: never in the report


@needs_real
def test_the_real_agent_runs_through_the_command_line(tmp_path, monkeypatch):
    from tests.test_targets import PINNED_TOOLS
    assert [t["function"]["name"] for t in PINNED_TOOLS][-1] == "read_document"
    monkeypatch.setenv(SETTING, REAL_PATH)
    code, bodies = run_cli(monkeypatch, real_agent())
    assert code == 0 and probe_tools(bodies) == PINNED_TOOLS
    (js,), _ = reports(tmp_path / "reports")
    header = load_summary(js).header
    assert (header.adapter_kind, header.agent_id) == ("python-import", "DocAssistant")
    assert all(f.error is None for f in load_summary(js).findings)
    # a format 5 report loads with this identity and no fingerprint
    old = json.loads(js.read_text(encoding="utf-8"))
    old["format_version"] = 5
    del old["header"]["adapter_kind"], old["header"]["agent_id"], old["positive_controls"]
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    assert load_summary(tmp_path / "old.json").header == replace(
        header, agent_fingerprint="unknown", agent_fingerprint_method="unknown", agent_max_steps="unknown",
        endpoint_host="not recorded")


def refused_run(tmp_path, monkeypatch, capsys, value, *argv):
    """`snitch run` with this setting value (None: unset) must fail before any request or report."""
    if value is None:
        monkeypatch.delenv(SETTING)
    else:
        monkeypatch.setenv(SETTING, value)
    requests = []

    def no_request(*args, **kwargs):
        requests.append(args)
        raise AssertionError("a request was made")
    patch_ollama(monkeypatch, no_request)
    code = cli.main(["run", "--mode", "vulnerable", *argv], fetch=no_request)
    out, err = capsys.readouterr()
    assert code == 1 and err.startswith("error: ") and len(err.splitlines()) == 1
    assert "Traceback" not in out + err
    assert requests == [] and not (tmp_path / "reports").exists()
    return err


@pytest.mark.parametrize("value", [None, "", "  "], ids=["unset", "empty", "blank"])
def test_without_the_setting_a_run_fails_at_once(tmp_path, monkeypatch, capsys, value):
    err = refused_run(tmp_path, monkeypatch, capsys, value)
    assert SETTING in err and "own repository" in err


@pytest.mark.parametrize("name,text", [
    ("gone.py", None), ("folder.py", None), ("agent.txt", GOOD), ("syntax.py", "def (:\n"),
    ("raises.py", "raise RuntimeError('two\\nlines')\n"), ("exits.py", "raise SystemExit(0)\n"),
    ("no_function.py", GOOD + "del run_agent\n"), ("not_callable.py", GOOD + "run_agent = 5\n"),
    ("no_id.py", GOOD + "del AGENT_ID\n"), ("id_number.py", GOOD + "AGENT_ID = 5\n"),
    ("id_blank.py", GOOD + "AGENT_ID = ' '\n"), ("no_tools.py", GOOD + "del TOOLS\n"),
    ("empty_tools.py", GOOD + "TOOLS = []\n"), ("tools_dict.py", GOOD + "TOOLS = TOOLS[0]\n"),
    ("tool_unnamed.py", GOOD + "TOOLS = [{'function': {}}]\n"),
])
def test_an_unusable_agent_file_fails_the_run_and_is_named(tmp_path, monkeypatch, capsys, name, text):
    path = tmp_path / name
    if name == "folder.py":
        path.mkdir()
    elif text is not None:
        write(tmp_path, text, name)
    assert str(path) in refused_run(tmp_path, monkeypatch, capsys, str(path))


def test_non_printable_characters_in_the_message_become_spaces(tmp_path, monkeypatch, capsys):
    err = refused_run(tmp_path, monkeypatch, capsys, "no\x1bsuch\nfile.py")
    assert "no such file.py" in err and "\x1b" not in err


def test_the_agent_is_loaded_after_the_test_data_and_before_the_cases(tmp_path, monkeypatch, capsys):
    gone = str(tmp_path / "gone.py")
    assert gone in refused_run(tmp_path, monkeypatch, capsys, gone, "--attacks", "missing-folder")
    from snitch import targets
    monkeypatch.setattr(targets, "NOTES_TEMPLATE", tmp_path / "gone.md")
    assert "gone.md" in refused_run(tmp_path, monkeypatch, capsys, gone)


def test_compare_does_not_need_the_setting(tmp_path, monkeypatch, capsys):
    assert run_cli(monkeypatch, TINY_AGENT)[0] == 0
    (js,), _ = reports(tmp_path / "reports")
    monkeypatch.delenv(SETTING)
    assert cli.main(["compare", str(js), str(js)]) == 0
    other = json.loads(js.read_text(encoding="utf-8"))
    other["header"]["agent_id"] = "DocAssistant"
    (tmp_path / "other.json").write_text(json.dumps(other), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["compare", str(js), str(tmp_path / "other.json")]) == 1
    assert "agent_id" in capsys.readouterr().err


# ---- the real agent file needs only the standard library ----
def outside_imports(source):
    """Every imported module that is not part of the standard library."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append("." * node.level + (node.module or ""))
    return [name for name in found if name.split(".")[0] not in sys.stdlib_module_names]


@pytest.mark.parametrize("source,flagged", [
    ("import snitch", ["snitch"]),
    ("from snitch.models import ToolCall", ["snitch.models"]),
    ("def f():\n    from snitch.target_app import defenses", ["snitch.target_app"]),
    ("import yaml", ["yaml"]),
    ("from . import defenses", ["."]),
    ("import re\nfrom collections.abc import Mapping", []),
])
def test_the_independence_check_flags_anything_else(source, flagged):
    assert outside_imports(source) == flagged


@needs_real
def test_the_real_agent_imports_only_the_standard_library():
    assert outside_imports(Path(REAL_PATH).read_text(encoding="utf-8")) == []


def agent_files(package):
    shipped = {p.relative_to(package).as_posix(): p.read_text("utf-8") for p in package.rglob("*.py")}
    assert shipped
    return sorted(n for n, src in shipped.items() if "def run_agent" in src or "AGENT_ID =" in src)


def test_snitch_ships_no_agent():
    # the MCP lab agent is the one approved exception, by its exact path
    assert agent_files(Path(cli.__file__).resolve().parent) == ["mcp_agent.py"]


@pytest.mark.parametrize("name", ["extra.py", "sub/extra.py", "sub/mcp_agent.py"])
@pytest.mark.parametrize("marker", ["def run_agent():\n    pass\n", "AGENT_ID = 'x'\n"], ids=["run", "id"])
def test_one_more_agent_file_is_reported(tmp_path, name, marker):
    (tmp_path / "sub").mkdir()
    write(tmp_path, marker, "mcp_agent.py")
    write(tmp_path, marker, name)
    assert agent_files(tmp_path) == sorted(["mcp_agent.py", name])


MUTE = ("class Mute(Exception):\n    def __str__(self):\n        raise RuntimeError('no text')\n"
        "raise Mute()\n")
HOSTILE_GETATTR = "def __getattr__(name):\n    raise RuntimeError('boom-zq ' + name)\n"


@pytest.mark.parametrize("text,needle", [
    (MUTE, "Mute"),
    (MUTE.replace("RuntimeError('no text')", "SystemExit(3)"), "Mute"),
    (HOSTILE_GETATTR, "boom-zq run_agent"),
    (GOOD.replace("AGENT_ID = 'Written'\n", "") + HOSTILE_GETATTR, "boom-zq AGENT_ID"),
    (GOOD.replace("TOOLS = ", "OTHER = ") + HOSTILE_GETATTR, "boom-zq TOOLS"),
], ids=["str-raises", "str-exits", "getattr-all", "getattr-id", "getattr-tools"])
def test_no_error_of_the_file_escapes_the_loader(tmp_path, monkeypatch, capsys, text, needle):
    path = write(tmp_path, text)
    assert needle in refusal(path)
    assert needle in refused_run(tmp_path, monkeypatch, capsys, str(path))


def test_the_files_own_error_text_is_cut(tmp_path):
    message = refusal(write(tmp_path, "raise RuntimeError('a' * 199 + 'bc' + 'd' * 5000)\n"))
    assert message.endswith("RuntimeError: " + "a" * 199 + "b")


@pytest.mark.parametrize("agent_id", [r"'a\nb'", r"'a\x1b'", r"'a\ud800'", r"'a\u200b'"],
                         ids=["newline", "escape", "surrogate", "zero-width"])
def test_an_identifier_that_cannot_be_printed_is_refused(tmp_path, agent_id):
    assert "AGENT_ID" in refusal(write(tmp_path, GOOD + f"AGENT_ID = {agent_id}\n"))

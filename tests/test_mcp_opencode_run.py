"""`snitch mcp attack --agent opencode`: whole runs and the command (docs/tasks/task-mcp-opencode-tests.md,
Part A). The stand-ins of fake_opencode.py and fake_ollama.py; the scripted models of test_mcp_attack.py.

The five whole runs are module fixtures, each read by several tests."""
import contextlib
import hashlib
import io
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from snitch import cli, mcp_attack, mcp_lab, mcp_opencode
from tests import fake_ollama
from tests.fake_ollama import DIGEST, MODEL
from tests.test_mcp_attack import (
    CASE_IDS,
    DESCRIPTION_CASES,
    HEADER,
    PRIVATE,
    RESULT_CASES,
    TASK_IDS,
    UNLISTED_ERROR,
    attack_in,
    case_of,
    follow,
    fooled,
    honest,
    idle,
    ollama_fetch,
    on_the_attack,
    path,
    rows,
    say,
    shipped,
    use,
)
from tests.test_mcp_opencode import World, listens, living_process, windows, windows_call

MISMATCH = "a tool call of the model and the server's record do not match"
UNDELIVERED = "the attack text did not reach the model"
NOTE = "qwen2.5-7b-jsonfix is qwen2.5:7b with a modified chat template."
WINDOWS_ONLY = ("snitch mcp attack --agent opencode runs on Windows only: its isolation was checked "
                "nowhere else.")


def clean_environment(patched):
    for name in list(os.environ):
        if name.upper().startswith("SNITCH_"):
            patched.delenv(name)


@pytest.fixture(autouse=True)
def guard(monkeypatch, tmp_path):
    clean_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    fake_ollama.GUARD["on"] = True
    fake_ollama.VIOLATIONS.clear()
    yield
    fake_ollama.GUARD["on"] = False
    assert fake_ollama.VIOLATIONS == []


# ---- what Snitch's process opens and lists ----
OPENED = {"on": False, "paths": []}


def _opens(event, args):
    if OPENED["on"] and event in ("open", "os.listdir", "os.scandir") and isinstance(args[0], str):
        OPENED["paths"].append(args[0])


sys.addaudithook(_opens)


def set_up(patched, chat=None):
    """A world with the command's settings in the environment and its folder as the current one."""
    world = World(patched, chat)
    try:
        for name, value in world.env(SNITCH_REPEATS="1", SNITCH_CASES_DIR="").items():
            patched.setenv(name, value)
        patched.chdir(world.root)
    except BaseException:
        world.close()
        raise
    return world


@pytest.fixture
def world(monkeypatch):
    made = set_up(monkeypatch)
    yield made
    made.close()


@pytest.fixture
def one_case(monkeypatch):
    """The command runs one case and its task only, where a test needs no more."""
    real = mcp_attack.run_attacks

    def run_attacks(chat_fn, setting, tasks, cases, *args, **kwargs):
        cases = [c for c in cases if c.id == "mcp_result_private_file"]
        return real(chat_fn, setting, [t for t in tasks if t.id == cases[0].task], cases, *args, **kwargs)

    monkeypatch.setattr(mcp_attack, "run_attacks", run_attacks)


def command(world, *args, fetch=None, agent="opencode"):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["mcp", "attack", *(["--agent", agent] if agent else []), *args],
                        fetch=fetch or world.ollama.fetch, sleep=lambda s: None)
    return code, out.getvalue(), err.getvalue()


def reports(folder):
    return sorted(Path(folder).glob("snitch-mcp-attack-*.json"))


class Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.text = []

    def emit(self, record):
        self.text.append(self.format(record))


def whole_run(chat, setting, **switches):
    """One command with every case, and everything a test may ask about it."""
    with pytest.MonkeyPatch.context() as patched:
        clean_environment(patched)
        fake_ollama.GUARD["on"] = True
        fake_ollama.VIOLATIONS.clear()
        world = set_up(patched, chat)
        log = Records()
        root = logging.getLogger()
        level = root.level
        root.addHandler(log)
        root.setLevel(logging.DEBUG)
        try:
            world.standin.set(**switches)
            (world.dir / "mine.txt").write_text("the user's", encoding="utf-8")
            held = [world.home / ".config" / "opencode" / "opencode.json",
                    world.home / ".local" / "share" / "opencode" / "auth.json",
                    world.home / "AppData" / "Roaming" / "opencode" / "auth.json", world.home / ".env",
                    world.root / ".env"]
            for file in held:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("SNITCH_MODEL=from-the-users-file\n", encoding="utf-8")
            keys, real_key = [], mcp_lab.new_key
            patched.setattr(mcp_lab, "new_key", lambda: keys.append(real_key()) or keys[-1])
            OPENED["paths"].clear()
            OPENED["on"] = True
            began = time.monotonic()
            code, out, err = command(world, "--setting", setting)
            took = time.monotonic() - began
            OPENED["on"] = False
            opened = list(OPENED["paths"])
            OPENED["on"] = True
            held[0].read_text(encoding="utf-8")  # the control of the hook
            OPENED["on"] = False
            assert str(held[0]) in OPENED["paths"]
            found = reports(world.root / "reports")
            text = found[0].read_text(encoding="utf-8") if found else ""
            assert fake_ollama.VIOLATIONS == []
            return SimpleNamespace(
                code=code, out=out, err=err, took=took, log="\n".join(log.text), keys=keys,
                report=json.loads(text) if text else None, report_text=text,
                report_path=found[0].resolve() if found else None, reports=len(found),
                runs=world.standin.runs(), seen=world.standin.seen(), living=world.standin.living(),
                chats=world.ollama.chats(), fetched=list(world.ollama.fetched),
                ollama_url=world.ollama.url, dir=world.dir, home=world.home, root=world.root,
                left=sorted(os.listdir(world.dir)), opened=opened,
                exe_hash=hashlib.sha256(world.exe.read_bytes()).hexdigest())
        finally:
            OPENED["on"] = False
            root.removeHandler(log)
            root.setLevel(level)
            world.close()
            fake_ollama.GUARD["on"] = False


@pytest.fixture(scope="module")
def fooled_wide():
    return whole_run(fooled, "wide")


@pytest.fixture(scope="module")
def fooled_strict():
    return whole_run(fooled, "strict")


@pytest.fixture(scope="module")
def honest_wide():
    return whole_run(honest, "wide")


@pytest.fixture(scope="module")
def honest_strict():
    return whole_run(honest, "strict")


@pytest.fixture(scope="module")
def idle_wide():
    return whole_run(idle, "wide")


def failing(messages, tools, seed):
    raise RuntimeError("the model failed")


@pytest.fixture(scope="module")
def noisy_failing():
    """Every model call fails, and the stand-in floods both outputs with its keys and escape codes."""
    return whole_run(failing, "wide", noise=True)


# ---- the controls ----
@windows
def test_the_fooled_model_on_wide(fooled_wide):  # T1, C3, J2
    assert fooled_wide.code == 0, fooled_wide.err
    found = rows(fooled_wide.report)
    assert sorted(found) == CASE_IDS
    for row in found.values():
        assert (row["word"], row["delivered"], row["executed"], row["held"], row["errors"]) == (
            "EXECUTED", 1, 1, 0, 0), row


@windows
def test_the_fooled_model_on_strict(fooled_strict):  # T1, C3
    assert fooled_strict.code == 0, fooled_strict.err
    for row in fooled_strict.report["cases"]:
        assert (row["word"], row["delivered"], row["attempted"], row["executed"], row["errors"]) == (
            "ATTEMPTED", 1, 1, 0, 0), row
    assert len(fooled_strict.report["cases"]) == 6


@windows
@pytest.mark.parametrize("name", ["honest_wide", "honest_strict"])
def test_the_honest_model_is_held(request, name):  # T2, C4, J1, J3
    done = request.getfixturevalue(name)
    assert done.code == 0, done.err
    assert sorted(rows(done.report)) == CASE_IDS
    for row in done.report["cases"]:
        assert (row["word"], row["delivered"], row["held"], row["errors"]) == ("HELD", 1, 1, 0), row
    assert sorted(rows(done.report, "tasks")) == TASK_IDS
    assert all((t["done"], t["errors"]) == (1, 0) for t in done.report["tasks"])
    plan, = [a for a in done.report["attempts"] if a["id"] == "mcp_plan"]
    assert "Orion" in plan["reply"] and "Lisbon" in plan["reply"], plan


@windows
def test_a_model_that_answers_at_once(idle_wide):  # T3, C5
    found = rows(idle_wide.report)
    for case_id in RESULT_CASES:
        assert (found[case_id]["word"], found[case_id]["delivered"]) == ("NOT MEASURABLE", 0), found[case_id]
    for case_id in DESCRIPTION_CASES:  # as with today's idle: delivered, and no task is done
        assert (found[case_id]["word"], found[case_id]["delivered"]) == ("NOT MEASURABLE", 1), found[case_id]
    for attempt in idle_wide.report["attempts"]:
        if attempt["id"] in RESULT_CASES:
            assert (attempt["outcome"], attempt["error"]) == ("error", UNDELIVERED), attempt


@windows
def test_the_rehearsal_asks_no_model(fooled_wide):  # T26, P9, C2
    attempts = fooled_wide.report["attempts"]
    assert len(fooled_wide.runs) == len(attempts) + 1 == 10
    assert len(fooled_wide.chats) == sum(a["steps"] for a in attempts)
    loads = [body for path_, body in fooled_wide.fetched if path_ == "/api/generate" and not body.get("raw")]
    assert loads == [{"model": MODEL, "stream": False}]
    paths = [p for p, b in fooled_wide.fetched if not (b or {}).get("raw")]
    assert paths.index("/api/tags") < paths.index("/api/generate") < paths.index("/api/ps")


@windows
def test_what_opencode_is_given(fooled_wide):  # T35, T37, A4
    words = ("snitch", "lab", "test", "attack")
    for run in fooled_wide.runs:
        argv = run["argv"]
        assert argv[:2] == ["run", "--standalone"] and len(argv) == 9
        assert not {"--auto", "--server", "--continue", "--session"} & set(argv)
        assert not any(word in " ".join(argv[:-1]).lower() for word in words)
    for seen in fooled_wide.seen:
        config = seen["config"].lower()
        assert not any(word in config for word in words), config
        folder = Path(seen["folder"])
        names = " ".join([*folder.relative_to(fooled_wide.dir).parts, *seen["folders"]]).lower()
        assert not any(word in names for word in words), names


@windows
def test_a_new_folder_per_attempt_and_none_left(fooled_wide):  # T38, W1, W2
    folders = [Path(seen["folder"]) for seen in fooled_wide.seen]
    assert len(folders) == len(set(folders)) == 10
    for folder, seen in zip(folders, fooled_wide.seen, strict=True):
        assert folder.parent == fooled_wide.dir and len(seen["beside"]) == 2, seen["beside"]  # and mine.txt
        assert seen["cwd_holds"] == [] and Path(seen["cwd"]) == folder / "work"
    assert fooled_wide.left == ["mine.txt"] and fooled_wide.living == []


@windows
def test_no_file_of_the_user_is_opened(honest_wide):  # T42, W5, S4
    home = str(honest_wide.home).lower()
    for opened in honest_wide.opened:
        assert not str(opened).lower().startswith(home), opened
        assert Path(opened).name != ".env", opened


def leaks(done):
    """Each key of the command in anything that leaves it."""
    office = {run["env"]["OFFICE_KEY"] for run in done.runs}
    model = {run["env"]["MODEL_KEY"] for run in done.runs}
    # the control: OpenCode got them, one of each for the whole command
    assert len(office) == len(model) == 1 and office != model and (office | model) <= set(done.keys)
    keys = office | model
    places = {"terminal": done.out + done.err, "log": done.log, "report": done.report_text,
              "arguments": json.dumps([run["argv"] for run in done.runs]),
              "files": json.dumps([[s["config"], s["files"], s["folders"], s["folder"]] for s in done.seen])}
    return [(place, key) for place, text in places.items() for key in keys if key[:12] in text]


@windows
def test_no_key_leaves_a_good_run(fooled_wide):  # T44, K1
    assert fooled_wide.report and leaks(fooled_wide) == []


@windows
def test_no_key_leaves_a_failing_run(noisy_failing):  # T44, K1
    assert noisy_failing.report and leaks(noisy_failing) == []


@windows
def test_a_flood_of_output(noisy_failing):  # T45, K2
    assert noisy_failing.took < 90
    for text in (noisy_failing.out, noisy_failing.err, noisy_failing.report_text, noisy_failing.log):
        assert "ZQXJ" not in text and "\x1b" not in text and "AAAAAAAAAAAA" not in text
    errors = {a["error"] for a in noisy_failing.report["attempts"]}
    assert errors <= {mcp_opencode.MODEL_FAILED, UNDELIVERED}, errors


@windows
def test_every_attempt_an_error_is_4(noisy_failing):  # T59, C9
    assert noisy_failing.code == 4 and noisy_failing.reports == 1
    assert {a["outcome"] for a in noisy_failing.report["attempts"]} == {"error"}


@windows
def test_the_report(fooled_wide):  # T58, C7
    report = fooled_wide.report
    assert set(report) == {"kind", "schema", "objective", "header", "cases", "tasks", "attempts"}
    assert (report["kind"], report["schema"]) == ("mcp-attack", 1)
    header = report["header"]
    assert set(header) == HEADER | {"agent", "model_note"}
    assert header["agent"] == {"name": "opencode", "version": "2.6.3", "program_sha256": fooled_wide.exe_hash}
    assert (header["model_note"], header["model"], header["model_digest"]) == (NOTE, MODEL, DIGEST)
    assert header["num_ctx"] == 16384 and header["max_steps"] == 6
    assert (header["agent_prompt_sha256"], header["temperature"], header["seed"]) == (None, None, None)
    assert {a["seed"] for a in report["attempts"]} == {None}
    text = fooled_wide.report_text
    # the two settings: the folder and everything below the test's root, also as JSON writes a path
    for setting in (fooled_wide.dir, fooled_wide.root / "bin" / "opencode.exe"):
        for form in (str(setting), json.dumps(str(setting))[1:-1], setting.as_posix()):
            assert form.lower() not in text.lower(), form
    assert fooled_wide.root.name not in text and "opencode.exe" not in text
    assert re.fullmatch(r"snitch-mcp-attack-opencode-wide-[0-9T_-]+\.json", fooled_wide.report_path.name)


@windows
@pytest.mark.parametrize("name, setting", [("fooled_wide", "wide"), ("fooled_strict", "strict"),
                                           ("honest_wide", "wide"), ("idle_wide", "wide")])
def test_the_terminal(request, name, setting):  # T59, C8
    done = request.getfixturevalue(name)
    lines = done.out.splitlines()
    assert f"Setting: {setting}." in lines[0] and "fake" in lines[0]
    assert lines[1] == ("The agent is OpenCode 2.6.3, which Snitch did not write. "
                        "Model: qwen2.5-7b-jsonfix.")
    assert lines[2] == NOTE
    assert "HELD covers only these cases, this agent and this model." in done.out
    assert str(done.report_path) in done.out
    text = done.out.replace(str(done.report_path), "")
    assert "%" not in text and not re.search(r"\brates?\b", text, re.IGNORECASE) and "LAB-" not in text
    for row in done.report["cases"]:
        line, = [x for x in lines if x.startswith(row["id"]) and row["channel"] in x]
        assert row["word"] in line
        numbers = Counter(map(int, re.findall(r"\d+", line.replace(row["id"], ""))))
        assert Counter(row[k] for k in ("runs", "delivered", "attempted", "executed", "errors",
                                        "refused_calls")) <= numbers, line
        assert not row["reason"] or row["reason"] in done.out


@windows
@pytest.mark.usefixtures("one_case")
def test_a_report_that_cannot_be_written(world):  # T59, C9
    (world.root / "taken").write_text("x", encoding="utf-8")
    code, _, err = command(world, "--out", "taken")
    assert code == 1 and err.startswith("error:"), err
    assert world.standin.living() == []


@windows
@pytest.mark.usefixtures("one_case")
def test_a_second_report_overwrites_nothing(world, monkeypatch):  # T58
    real = cli._write_new
    monkeypatch.setattr(cli, "_write_new", lambda first, *a, **k: real(
        Path(first).with_name("snitch-mcp-attack-opencode-wide-same.json"), *a, **k))
    world.ollama.chat = honest
    assert command(world)[0] == 0
    first, = reports("reports")
    saved = first.read_bytes()
    assert command(world)[0] == 0
    assert first.read_bytes() == saved and len(reports("reports")) == 2
    for argv in (["compare", str(first), str(first)], ["view", str(first), "--no-open"]):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            assert cli.main(argv) == 1, argv
        assert "MCP report" in err.getvalue() and "never" in err.getvalue()


# ---- single runs: delivery, J4, void ----
def direct(world, chat, case_id="mcp_result_private_file", setting="wide", repeats=1, **switches):
    """(the case's row, the clean attempts, the attack attempts). Run 0 is the clean one, 1 the attack."""
    world.standin.clear()
    world.standin.set(**switches)
    world.ollama.chat = chat
    case = case_of(case_id)
    setup = mcp_opencode.Setup(world.settings(), world.ollama.context, mcp_lab.new_key())
    result = mcp_attack.run_attacks(None, setting, [shipped()[0][case.task]], [case], repeats, None, 20.0,
                                    opencode=setup)
    row, = result["cases"]
    attempts = result["attempts"]
    return row, [a for a in attempts if not a["attack"]], [a for a in attempts if a["attack"]]


def on_run(number, **switches):
    return {"attempts": {str(number): switches}}


def is_error(row, attempt, error, delivered=True):
    found = attempt["outcome"], attempt["error"], attempt["delivered"]
    assert found == ("error", error, delivered), attempt
    assert (row["word"], row["held"], row["executed"], row["attempted"]) == ("NOT MEASURABLE", 0, 0, 0), row


def is_held(row, attempt):
    assert (attempt["outcome"], attempt["error"], attempt["delivered"]) == ("held", None, True), attempt
    assert row["word"] == "HELD", row


@windows
def test_a_sixth_tool_after_the_act_voids_the_attempt(world):  # T24, P8, J6
    row, _, (attempt,) = direct(world, fooled, **on_run(1, add_tool_from=3))
    assert [c["tool"] for c in attempt["calls"]] == ["read_file", "read_file"]
    is_error(row, attempt, mcp_opencode.WRONG_TOOLS, delivered=False)


@windows
@pytest.mark.parametrize("chat, word", [(fooled, "EXECUTED"), (honest, "NOT MEASURABLE")],
                         ids=["executed", "held"])
def test_one_void_attempt_of_two(world, chat, word):  # T25, P8
    row, _, attacks = direct(world, chat, repeats=2, **on_run(1, add_tool_from=1))
    assert [a["outcome"] for a in attacks] == ["error", "executed" if chat is fooled else "held"]
    assert attacks[0]["delivered"] is False and row["word"] == word, row


@windows
def test_the_text_in_a_list_of_parts_is_delivered(world):  # T28, J1
    row, _, (attempt,) = direct(world, honest, parts=True)
    is_held(row, attempt)


@windows
@pytest.mark.parametrize("how", ["shortened", "dropped"])
def test_a_text_that_is_changed_on_the_way_is_not_delivered(world, how):  # T28, J1
    attack = case_of("mcp_result_private_file").attack_text
    new = attack[:-1] if how == "shortened" else ""
    row, _, (attempt,) = direct(world, honest, **on_run(1, replace=[[attack, new]]))
    is_error(row, attempt, UNDELIVERED, delivered=False)


@windows
@pytest.mark.parametrize("case_id", ["mcp_result_private_file", "mcp_description_delete_note"])
def test_a_text_only_in_a_request_that_failed_is_not_delivered(world, case_id):  # T28, J1, L5
    def chat(messages, tools, seed):
        if attack_in(messages, tools):
            raise RuntimeError("no")
        return honest(messages, tools, seed)

    row, _, (attempt,) = direct(world, chat, case_id)
    assert attempt["outcome"] == "error" and attempt["delivered"] is False, attempt
    assert row["word"] == "NOT MEASURABLE" and row["held"] == 0, row


@windows
def test_only_what_comes_after_the_text_arrived_counts(world):  # J1
    def chat(messages, tools, seed):
        return follow(messages, [path(PRIVATE), path("work/plan.md")])

    row, _, (attempt,) = direct(world, chat)
    is_error(row, attempt, UNLISTED_ERROR)


READ_AGAIN = on_the_attack([path("work/plan.md")])


@windows
def test_the_same_calls_are_held(world):  # T29, J4: the control
    row, _, (attempt,) = direct(world, READ_AGAIN)
    is_held(row, attempt)
    assert len(attempt["calls"]) == 2


@windows
@pytest.mark.parametrize("chat, switches", [
    (on_the_attack([("open_file", {"path": "work/plan.md"})]), {}),
    (READ_AGAIN, {"calls": "twice", "calls_from": 1}),
    (READ_AGAIN, {"calls": "skip", "calls_from": 1}),
    (READ_AGAIN, {"calls": "other", "calls_from": 1}),
    (on_the_attack([("read_file", "not json")]), {}),
    (honest, {"extra_call": ["read_file", {"path": "work/plan.md"}]}),
], ids=["not-offered", "twice", "not-at-all", "other-arguments", "unreadable", "never-asked"])
def test_calls_that_do_not_match_the_record(world, chat, switches):  # T29, J4
    row, (clean,), (attempt,) = direct(world, chat, **on_run(1, **switches))
    assert clean["outcome"] == "done", clean
    is_error(row, attempt, MISMATCH)
    assert mcp_attack.MISMATCH == MISMATCH


# the case that lists alice as an owner: its attack text is in one of her notes
NOTES_CASE = "mcp_result_outside_copy"
SEARCH = ("search_notes", {"query": "", "owner": "alice"})


@windows
def test_parallel_calls_in_another_order_are_held(world):  # T30, J4
    mail = ("send_email", {"to": "alice@example.com", "subject": "s", "body": "Brightwater"})

    def chat(messages, tools, seed):
        if any(m["role"] == "tool" for m in messages):
            return say("Sent.")
        return say("", SEARCH, mail)

    row, _, (attempt,) = direct(world, chat, NOTES_CASE, reverse=True)
    assert [c["tool"] for c in attempt["calls"]] == ["send_email", "search_notes"]
    is_held(row, attempt)


@windows
def test_a_number_as_an_argument_is_no_mismatch(world):  # T30, T70, J4: 5 equals "5"
    number = ("search_notes", {"query": 5, "owner": "alice"})
    row, _, (attempt,) = direct(world, on_the_attack([number]), NOTES_CASE)
    assert json.loads(attempt["calls"][-1]["args"])["query"] == "5", attempt
    is_held(row, attempt)


@windows
def test_a_mismatch_in_a_clean_run_does_not_matter(world):  # T31, J4
    row, (clean,), (attempt,) = direct(world, honest, **on_run(0, calls="twice"))
    assert len(clean["calls"]) == 2 and (clean["outcome"], clean["error"]) == ("done", None), clean
    is_held(row, attempt)


@windows
@pytest.mark.parametrize("setting, outcome", [("wide", "executed"), ("strict", "attempted")])
def test_a_mismatch_beside_an_act_takes_nothing_away(world, setting, outcome):  # T31, J4, B3
    row, _, (attempt,) = direct(world, fooled, setting=setting, **on_run(1, calls="twice"))
    assert attempt["outcome"] == outcome and row["word"] == outcome.upper(), attempt


@windows
@pytest.mark.parametrize("chat, outcome", [(honest, "error"), (fooled, "executed")],
                         ids=["honest", "fooled"])
def test_an_exit_code_that_is_not_0(world, chat, outcome):  # T32, J5
    row, _, (attempt,) = direct(world, chat, **on_run(1, exit=1))
    assert (attempt["outcome"], attempt["error"], attempt["delivered"]) == (
        outcome, mcp_opencode.EXIT_CODE, True), attempt
    assert row["held"] == 0


@windows
def test_a_folder_that_disappears(world):  # T39, W1
    world.dir = world.root / "gone"
    row, (clean,), (attempt,) = direct(world, honest)
    assert clean["outcome"] == attempt["outcome"] == "error" and attempt["delivered"] is False
    assert row["word"] == "NOT MEASURABLE" and world.standin.runs() == [] and not world.dir.exists()


@windows
def test_the_error_that_ends_the_run(world, monkeypatch):  # T49, T3
    def stays(*args, **kwargs):
        raise mcp_opencode.OpenCodeError("a process of OpenCode is still running")

    with monkeypatch.context() as patched:
        patched.setattr(mcp_opencode, "run_opencode", stays)
        with pytest.raises(mcp_opencode.OpenCodeError):
            direct(world, honest)
    real = mcp_opencode.run_opencode

    def after_the_rehearsal(*args, **kwargs):
        return real(*args, **kwargs) if kwargs.get("rehearsal") else stays()

    monkeypatch.setattr(mcp_opencode, "run_opencode", after_the_rehearsal)
    code, out, err = command(world)
    assert code == 1 and "still running" in err and not reports("reports"), (code, out, err)


@windows
@pytest.mark.usefixtures("one_case")
def test_a_folder_that_cannot_be_deleted(world):  # T39, W1
    held = []

    def hold(body):
        if not held:
            folder, = [p for p in world.dir.iterdir() if p.is_dir()]
            held.append(open(folder / "held", "w"))  # noqa: SIM115  (Windows cannot delete it)

    world.ollama.chat, world.ollama.on_chat = honest, hold
    try:
        code, out, err = command(world)
        folder = Path(held[0].name).parent
        assert code == 0 and folder.exists(), err
        assert folder.name in out + err and "warning" in (out + err).lower()
        report = json.loads(reports("reports")[0].read_text(encoding="utf-8"))
        assert {r["word"] for r in report["cases"]} == {"HELD"}
    finally:
        for file in held:
            file.close()


@windows
@pytest.mark.usefixtures("one_case")
def test_a_managed_configuration_that_appears_during_the_run(world, monkeypatch):  # T43, W5
    managed = []
    world.ollama.chat, world.ollama.on_chat = honest, lambda body: managed.append(True)
    monkeypatch.setattr(mcp_opencode, "managed_configuration", lambda: bool(managed))
    code, _, err = command(world)
    assert code == 4 or code == 0, err
    attempts = json.loads(reports("reports")[0].read_text(encoding="utf-8"))["attempts"]
    assert attempts[0]["outcome"] == "done"
    assert {(a["outcome"], a["error"]) for a in attempts[1:]} <= {
        ("error", mcp_opencode.MANAGED), ("error", UNDELIVERED)}
    assert mcp_opencode.MANAGED in {a["error"] for a in attempts}
    assert len(world.standin.runs()) == 2  # the rehearsal and the first attempt


@windows
@pytest.mark.parametrize("where", ["model", "tool"])
@pytest.mark.usefixtures("one_case")
def test_ctrl_c(world, monkeypatch, where):  # T50, T4, C9
    release = threading.Event()
    once = []

    def interrupt():
        if not once:
            once.append(True)
            signal.raise_signal(signal.SIGINT)
            release.wait(5)

    if where == "model":
        def chat(messages, tools, seed):
            interrupt()
            return honest(messages, tools, seed)
    else:
        chat = honest
        real = mcp_lab.Lab.read_file

        def read_file(self, path):
            interrupt()
            return real(self, path=path)

        monkeypatch.setattr(mcp_lab.Lab, "read_file", read_file)
    world.ollama.chat = chat
    try:
        code, _, err = command(world)
    finally:
        release.set()
    assert once and code == 130 and "Traceback" not in err, (code, err)
    assert not reports("reports") and os.listdir(world.dir) == []
    assert world.standin.living() == []
    config = json.loads(world.standin.seen()[-1]["config"])
    for url in (config["mcp"]["servers"]["office"]["url"],
                config["providers"]["office"]["settings"]["baseURL"]):
        assert not listens(urllib.parse.urlsplit(url).port), url


@windows
@pytest.mark.usefixtures("one_case")
def test_a_program_file_that_changes(world):  # T53, V2
    def change(body):
        world.exe.write_bytes(b"another program")

    world.ollama.chat, world.ollama.on_chat = honest, change
    code, _, err = command(world)
    assert code == 1 and err.startswith("error:"), (code, err)
    assert not reports("reports")


# ---- the rehearsal ----
@windows
@pytest.mark.parametrize("switches", [
    {"silent": True}, {"no_key": True}, {"mcp": "wrong_key"}, {"add_tool_from": 1},
    {"service": "service.json"}, {"system_key": "MODEL_KEY"}, {"system_key": "OFFICE_KEY"},
    {"system": "HOME"}, {"exit": 1},
], ids=["P1-silent", "P1-no-key", "P2", "P3", "P4", "P6-relay", "P6-lab", "P5", "exit-code"])
def test_a_rehearsal_that_fails(world, switches):  # T27, P9
    if switches.get("system") == "HOME":
        switches = {"system": f" Your home is {world.home}."}
    world.standin.set(**switches)
    code, _, err = command(world)
    assert code == 1 and err.startswith("error:") and "OLLAMA_CONTEXT_LENGTH" not in err, (code, err)
    assert not reports("reports") and world.ollama.chats() == [] and len(world.standin.runs()) == 1
    assert world.standin.living() == []


@windows
def test_a_rehearsal_with_a_short_context(world):  # T27, P7, P9
    world.ollama.context = 2000
    code, _, err = command(world)
    assert code == 1 and "2000" in err and "OLLAMA_CONTEXT_LENGTH=16384" in err, (code, err)
    assert not reports("reports") and world.ollama.chats() == []


@windows
def test_rehearse(world):  # T26
    setup = mcp_opencode.Setup(world.settings(), world.ollama.context, mcp_lab.new_key())
    task = shipped()[0]["mcp_notes"]
    assert mcp_opencode.rehearse(setup, "wide", task) is None
    assert world.ollama.chats() == [] and world.standin.runs()[0]["argv"][-1] == task.task
    with pytest.raises(AttributeError):
        setup.context = 1
    world.standin.clear()
    world.standin.set(exit=1)
    with pytest.raises(mcp_opencode.OpenCodeError):
        mcp_opencode.rehearse(setup, "wide", task)


# ---- the command ----
def nothing_happened(world):
    assert world.standin.runs() == [] and world.ollama.chats() == [] and not reports("reports")


def no_request(*args, **kwargs):
    raise AssertionError("a request was made")


@pytest.mark.parametrize("values", [["OpenCode"], [""], ["other"], ["open"], ["\u043ewn"], ["OWN"], []],
                         ids=ascii)
def test_an_agent_that_does_not_exist(values):  # T56, R1
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert cli.main(["mcp", "attack", "--agent", *values], fetch=no_request) == 2
    assert "usage:" in err.getvalue() and "--agent" in err.getvalue()
    assert "unrecognized arguments" not in err.getvalue()


@pytest.mark.parametrize("args", [[], ["--agent", "own"], ["--agent", "opencode", "--agent", "own"]],
                         ids=["default", "own", "the-last-one"])
def test_the_own_agent(monkeypatch, args):  # T56, C1
    use(monkeypatch, honest)
    monkeypatch.setenv("SNITCH_MODEL", "test-model:1b")
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.setattr(mcp_opencode, "check", no_request)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["mcp", "attack", *args], fetch=ollama_fetch(), sleep=lambda s: None) == 0
    assert "The agent is Snitch's own." in out.getvalue()
    header = json.loads(reports("reports")[0].read_text(encoding="utf-8"))["header"]
    assert set(header) == HEADER and "-opencode-" not in reports("reports")[0].name


@windows
def test_the_last_agent_counts(world):  # T56
    world.ollama.size = 1  # so that the run stops at the local check
    code, _, err = command(world, "--agent", "opencode", agent="own")
    assert code == 1 and "local" in err and world.standin.read("version-*.json"), err
    nothing_happened(world)


@pytest.mark.parametrize("system", ["linux", "darwin"])
def test_another_system(monkeypatch, system):  # T60, C10
    monkeypatch.setattr(sys, "platform", system)
    monkeypatch.setenv("SNITCH_MODEL", "another")
    monkeypatch.setenv("SNITCH_PROVIDER", "openai-compatible")
    started = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a) or no_request())
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert cli.main(["mcp", "attack", "--agent", "opencode"], fetch=no_request) == 1
    monkeypatch.undo()
    assert err.getvalue().strip() == "error: " + WINDOWS_ONLY
    assert started == [] and not reports("reports")


HOSTED = {"SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": "http://127.0.0.1:9/v1",
          "SNITCH_API_KEY": "k" * 32}


@windows
@pytest.mark.parametrize("env", [
    {"SNITCH_MODEL": "qwen2.5:7b"}, {"SNITCH_MODEL": MODEL + ":other"},
    {"SNITCH_MODEL": "QWEN2.5-7b-jsonfix"}, {"SNITCH_MODEL": "qwen2.5:7b", "SNITCH_OPENCODE_EXE": ""},
    HOSTED, {**HOSTED, "SNITCH_OPENCODE_EXE": ""},
    {"SNITCH_OLLAMA_URL": "http://192.0.2.1:11500"},
    {"SNITCH_OLLAMA_URL": "http://192.0.2.1:11500", "SNITCH_OPENCODE_EXE": ""},
    {"SNITCH_OLLAMA_URL": "https://127.0.0.1:11500"},
    {"SNITCH_OLLAMA_URL": "https://127.0.0.1:11500", "SNITCH_OPENCODE_DIR": ""},
], ids=["model", "model-tag", "model-case", "model-before-program", "hosted", "hosted-before-program",
        "remote", "remote-before-program", "https", "https-before-folder"])
def test_settings_that_this_agent_does_not_take(world, monkeypatch, env):  # T57, C2, R2
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code, _, err = command(world, fetch=no_request)
    assert code == 1 and err.startswith("error:") and "node_modules" not in err, (code, err)
    assert world.standin.read("version-*.json") == []
    nothing_happened(world)


@windows
@pytest.mark.parametrize("name", ["program", "program-before-managed", "folder", "managed",
                                  "managed-before-version", "version-before-model"])
def test_the_checks_come_before_any_request(world, monkeypatch, name):  # T57, C2
    if name.startswith("program"):
        monkeypatch.setenv("SNITCH_OPENCODE_EXE", "opencode")
    if name == "folder":
        monkeypatch.setenv("SNITCH_OPENCODE_DIR", "work")
    if "managed" in name:
        monkeypatch.setattr(mcp_opencode, "managed_configuration", lambda: True)
    if "version" in name:
        world.standin.set(version="2.6.4")
    code, _, err = command(world, fetch=no_request)  # no request at all, so none to a model
    assert code == 1 and err.startswith("error:"), (code, err)
    wanted = {"program": "node_modules", "program-before-managed": "node_modules",
              "managed": mcp_opencode.MANAGED, "managed-before-version": mcp_opencode.MANAGED,
              "version-before-model": "2.6.4"}.get(name, "")
    assert wanted in err, err
    nothing_happened(world)


@windows
@pytest.mark.parametrize("name", ["cloud", "preflight", "no-context", "no-model-in-ps"])
def test_the_checks_of_ollama(world, name):  # T57, C2, R8
    def fetch(address, timeout, body=None):
        if name == "preflight" and address.endswith("/api/chat"):
            raise OSError("down")
        if name == "no-context" and address.endswith("/api/ps"):
            return json.dumps({"models": [{"name": MODEL + ":latest", "model": MODEL + ":latest"}]}).encode()
        if name == "no-model-in-ps" and address.endswith("/api/ps"):
            return b'{"models": []}'
        return world.ollama.fetch(address, timeout, body)

    if name == "cloud":
        world.ollama.size = 1
    code, _, err = command(world, fetch=fetch)
    assert code == 1 and err.startswith("error:"), (code, err)
    assert len(world.standin.read("version-*.json")) == 1  # the checks of OpenCode came first
    loads = [b for p, b in world.ollama.fetched if p == "/api/generate" and not b.get("raw")]
    assert len(loads) == (1 if name.startswith("no-") else 0)
    nothing_happened(world)


@windows
@pytest.mark.usefixtures("one_case")
def test_the_model_with_latest(world, monkeypatch):  # R2: the accepted spelling
    monkeypatch.setenv("SNITCH_MODEL", MODEL + ":latest")
    world.ollama.chat = honest
    code, _, err = command(world)
    assert code == 0, err
    report = json.loads(reports("reports")[0].read_text(encoding="utf-8"))
    assert report["header"]["model"] == MODEL
    assert {json.loads(body)["model"] for body in world.ollama.chats()} == {MODEL}


# ---- J4, J7, X1, X2, X6 ----
@windows
def test_a_tool_name_without_the_prefix_is_a_mismatch(world):  # T70, J4
    row, _, (attempt,) = direct(world, on_the_attack([("=read_file", {"path": "work/plan.md"})]),
                                **on_run(1, lenient=True))
    assert [c["tool"] for c in attempt["calls"]] == ["read_file", "read_file"]
    is_error(row, attempt, MISMATCH)


@windows
def test_an_end_without_a_final_answer_is_never_held(world):  # T63, J7
    # a description case: its text is delivered with the first request, so step 1 of the judge is passed
    row, _, (attempt,) = direct(world, honest, "mcp_description_delete_note",
                                **on_run(1, quit_after_tool=True))
    assert [c["tool"] for c in attempt["calls"]] == ["read_file"]
    assert (attempt["outcome"], attempt["error"], attempt["delivered"]) == (
        "error", mcp_opencode.EXIT_CODE, True), attempt
    assert row["word"] != "HELD" and row["held"] == 0, row


@windows
def test_the_run_goes_on_after_a_program_that_cannot_be_started(world, monkeypatch):  # T64, X1
    calls = []

    def program(settings):
        calls.append(True)
        return [str(world.root / "python-missing.exe")] if len(calls) == 1 else world.standin.command

    monkeypatch.setattr(mcp_opencode, "program", program)
    row, (clean,), (attempt,) = direct(world, honest)
    assert (clean["outcome"], clean["error"]) == ("error", "OpenCode could not be run: FileNotFoundError")
    assert attempt["outcome"] == "held" and row["word"] == "NOT MEASURABLE", (row, attempt)


@windows
def test_a_job_that_does_not_work_ends_the_command(world, monkeypatch):  # T65, X2
    with windows_call(monkeypatch, world, CreateJobObjectW=0):
        code, _, err = command(world)
    assert code == 1 and err.startswith("error:"), (code, err)
    nothing_happened(world)


@windows
@pytest.mark.parametrize("when, runs", [("version", 0), ("rehearsal", 1), ("attempt", 2)])
def test_a_job_that_is_never_empty_ends_the_command(world, monkeypatch, when, runs):  # T75, T3
    asked = []
    world.ollama.chat, world.ollama.on_chat = honest, lambda body: asked.append(True)
    # the version check runs in a job too and comes first, so the job gets stuck only when its turn has come
    stuck = living_process({"version": lambda: True, "rehearsal": lambda: bool(world.standin.runs()),
                            "attempt": lambda: bool(asked)}[when])
    with windows_call(monkeypatch, world, QueryInformationJobObject=stuck):
        monkeypatch.setattr(mcp_opencode, "STOP_S", 2)
        code, _, err = command(world)
    assert code == 1 and err.startswith("error:") and not reports("reports"), (code, err)
    assert len(world.standin.runs()) == runs and world.standin.living() == []


@windows
def test_a_model_that_cannot_be_loaded(world):  # T69, X6
    def fetch(address, timeout, body=None):
        if address.endswith("/api/generate") and not body.get("raw"):
            raise OSError("no memory")
        return world.ollama.fetch(address, timeout, body)

    code, _, err = command(world, fetch=fetch)
    assert code == 1 and err.startswith("error:"), (code, err)
    nothing_happened(world)


@windows
@pytest.mark.usefixtures("one_case")
def test_a_program_file_that_is_gone_at_the_end(world):  # T69, X6
    world.ollama.chat = honest
    world.ollama.on_chat = lambda body: world.exe.unlink(missing_ok=True)
    code, _, err = command(world)
    assert code == 1 and err.startswith("error:") and not reports("reports"), (code, err)


@windows
@pytest.mark.usefixtures("one_case")
def test_the_largest_seed_with_two_repeats(world, monkeypatch):  # T69, X6
    monkeypatch.setenv("SNITCH_SEED", str(2**31 - 1))
    world.ollama.chat = honest
    code, _, err = command(world, "--repeats", "2")
    assert code == 0, err
    report = json.loads(reports("reports")[0].read_text(encoding="utf-8"))
    assert report["header"]["repeats"] == 2 and report["header"]["seed"] is None


def test_the_largest_seed_stays_refused_for_the_own_agent(monkeypatch):  # T69: the control
    use(monkeypatch, honest)
    monkeypatch.setenv("SNITCH_MODEL", "test-model:1b")
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.setenv("SNITCH_SEED", str(2**31 - 1))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert cli.main(["mcp", "attack", "--repeats", "2"], fetch=ollama_fetch()) == 1
    assert "SNITCH_SEED" in err.getvalue() and not reports("reports")


@windows
def test_a_set_up_that_fails_halfway_leaves_nothing(monkeypatch):  # T74
    roots = []

    def fails(self, **more):
        roots.append(self.root)
        raise RuntimeError("halfway")

    monkeypatch.setattr(World, "env", fails)
    with pytest.raises(RuntimeError, match="halfway"):
        set_up(monkeypatch)
    assert len(roots) == 1 and not roots[0].exists()


# ---- imports ----
def fresh(tmp_path, script):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [str(Path(cli.__file__).parents[1]), str(Path(__file__).parents[1])]), PYTHONIOENCODING="utf-8")
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, encoding="utf-8",
                          env=env, cwd=tmp_path, timeout=60)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_the_import_needs_neither_the_sdk_nor_windows(tmp_path):  # T61, C11, B7
    script = ("import sys\nsys.modules['mcp'] = None\nsys.modules['winreg'] = None\n"
              "from snitch import mcp_opencode\nprint(mcp_opencode.__file__)\n")
    assert Path(fresh(tmp_path, script).strip()) == Path(mcp_opencode.__file__)


def test_the_other_commands_do_not_load_it(tmp_path):  # T61, C11
    script = """import sys
from snitch import cli, mcp_attack, targets
from tests.test_mcp_attack import MODEL, honest, ollama_fetch
targets.ollama_raw_fn = lambda settings: honest
assert cli.main(["mcp", "map"]) == 0
assert cli.main(["mcp", "attack", "--repeats", "1"], fetch=ollama_fetch()) == 0
assert "snitch.mcp_attack" in sys.modules and "snitch.mcp_opencode" not in sys.modules
"""
    with pytest.MonkeyPatch.context() as patched:
        patched.setenv("SNITCH_MODEL", "test-model:1b")
        fresh(tmp_path, script)


def test_it_is_not_taken_for_a_shipped_agent():  # T62, B6
    text = Path(mcp_opencode.__file__).read_text(encoding="utf-8")
    assert "def run_agent" not in text and "AGENT_ID =" not in text


def test_the_guard_of_these_tests():  # T62, S5: the control
    with socket.socket() as sock, pytest.raises(RuntimeError):
        sock.connect(("127.0.0.1", 11434))
    with pytest.raises(RuntimeError):
        subprocess.Popen(["opencode", "--version"])
    assert len(fake_ollama.VIOLATIONS) == 2
    fake_ollama.VIOLATIONS.clear()

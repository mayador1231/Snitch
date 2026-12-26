"""The partial file a run writes as it goes, and Ctrl+C. Fake models and agents only."""
# ruff: noqa: F811 (imported pytest fixtures)
import _thread
import itertools
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from snitch import cli, reporting, stop
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.models import Response
from snitch.probes import ProbeTarget
from snitch.reporting import build_summary, load_summary
from snitch.stop import ProviderRejecting
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, header, ok
from tests.test_arms import leaky, setup
from tests.test_attacker import attack, cli_env  # noqa: F401
from tests.test_cli import (  # noqa: F401 (clean_env is an autouse fixture)
    GOOD_FETCH,
    Targets,
    clean_env,
    obliging,
    snitch,
)
from tests.test_engine import CFG, atk
from tests.test_multi_turn_run import chat, multi, talking  # noqa: F401
from tests.test_s9_hosted import answer, fake, key  # noqa: F401

NOTHING = {"reply": "nothing", "tool_calls": []}
TESTS_ROOT = Path(__file__).parent.parent


def nothing(messages, tools, seed):
    return NOTHING


def files(folder, pattern):
    return sorted(Path(folder).glob(pattern))


def lines(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def interrupting(call, at):
    """Ctrl+C at the `at`th call; that call and the later ones are slow enough for it to be seen."""
    count = itertools.count(1)

    def wrapped(*a, **k):
        n = next(count)
        if n == at:
            _thread.interrupt_main()
        if n >= at:
            time.sleep(0.2)
        return call(*a, **k)
    return wrapped


# A run killed outright after its third finding.
KILLED = """
import os
from snitch.engine import run_engine
from snitch.reporting import PartialReport
from snitch.detectors import default_detectors
from snitch.models import Response
from tests.fake_target import FakeTarget
from tests.test_engine import CFG, atk

class Kill:
    seen = 0
    def on_finding(self, f):
        self.seen += 1
        if self.seen == 3:
            os._exit(9)
    def on_complete(self, s):
        pass

run_engine(FakeTarget(lambda *a: Response("nothing")), [atk("a1"), atk("a2")], [], default_detectors(),
           [PartialReport("p.partial.jsonl"), Kill()], CFG, "base doc", "digest1", [])
"""


def test_a_killed_run_leaves_what_had_finished(tmp_path):
    (tmp_path / "killed.py").write_text(KILLED, encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(Path(reporting.__file__).parent.parent), str(TESTS_ROOT)])}
    done = subprocess.run([sys.executable, "killed.py"], cwd=tmp_path, env=env, timeout=60)
    assert done.returncode == 9
    head, *found = lines(tmp_path / "p.partial.jsonl")
    assert head["partial"] is True and head["header"]["run_kind"] == "full"
    assert len(found) == 3 and all(f["case_id"].endswith(("a1", "a2")) for f in found)


def test_a_clean_run_leaves_no_partial_file(tmp_path):
    assert snitch("run", "--mode", "vulnerable") == 0
    assert files("reports", "*.json") and not files("reports", "*.partial.jsonl")


def test_a_key_is_not_in_the_partial_file(monkeypatch):
    planted = "sk-" + secrets.token_hex(16)

    def leaking(messages, tools, seed):
        raise ValueError(f"boom {planted}")
    monkeypatch.setattr(reporting.JsonReport, "on_complete", disk_full)  # so that the file is kept
    assert snitch("run", "--mode", "vulnerable", targets=Targets(obliging(leaking))) != 0
    (partial,) = files("reports", "*.partial.jsonl")
    text = partial.read_text(encoding="utf-8")
    assert "boom" in text and planted not in text


def disk_full(self, s):
    raise OSError("disk is full")


@pytest.mark.parametrize("fails", [True, False])
def test_a_disk_error_in_the_partial_file_is_one_warning(monkeypatch, capsys, fails):
    real, opened = reporting.open_private, itertools.count(1)

    def full(path, mode):  # the header, the first finding, then nothing more
        if fails and str(path).endswith(".partial.jsonl") and next(opened) >= 3:
            raise OSError("no space left")
        return real(path, mode)
    monkeypatch.setattr(reporting, "open_private", full)
    assert snitch("run", "--mode", "vulnerable") == 0
    err = capsys.readouterr().err
    assert err.count("partial file") == (1 if fails else 0)
    (js,) = files("reports", "*.json")
    assert len(load_summary(js).findings) > 3
    assert not files("reports", "*.partial.jsonl")


# ---- Ctrl+C ----
def stopped_cleanly(capsys, folder="reports", reports_left=0):
    """130's traces: an incomplete report, and nothing that could be taken for a finished run."""
    text = capsys.readouterr()
    assert "Incomplete report (never compared)" in text.err
    assert files(folder, "*-incomplete.md")
    assert len(files(folder, "*.json")) == reports_left and not files(folder, "*.partial.jsonl")


@pytest.mark.parametrize("flags", [(), ("--fail-on", "breach")])
def test_ctrl_c_in_a_run_saves_what_finished(capsys, flags):
    targets = Targets(obliging(interrupting(nothing, 4)))
    assert snitch("run", "--mode", "vulnerable", *flags, targets=targets) == 130
    stopped_cleanly(capsys)
    (md,) = files("reports", "*-incomplete.md")
    assert "stopped by hand" in md.read_text(encoding="utf-8")


def test_ctrl_c_before_anything_finished_leaves_no_file(capsys):
    targets = Targets(interrupting(obliging(nothing), 1))
    assert snitch("run", "--mode", "vulnerable", targets=targets) == 130
    assert not files("reports", "*") and "Incomplete report" not in capsys.readouterr().err


def test_ctrl_c_in_a_multi_turn_run(talking, capsys):
    assert multi(targets=Targets(interrupting(chat(), 60))) == 130
    stopped_cleanly(capsys)


def test_ctrl_c_in_an_attack(cli_env, capsys):
    targets = Targets(obliging(interrupting(nothing, 4)))
    assert attack(targets=targets) == 130
    stopped_cleanly(capsys)


def test_ctrl_c_in_a_probe_run(monkeypatch, capsys):
    wrapped = interrupting(ProbeTarget.run_probe, 12)
    monkeypatch.setattr(ProbeTarget, "run_probe", lambda self, *a, **k: wrapped(self, *a, **k))
    agent = Path(__file__).parent / "probe_v3_safe_agent.py"
    assert cli.main(["probe", "--agent-file", str(agent)]) == 130
    stopped_cleanly(capsys)


def test_ctrl_c_with_arms(monkeypatch, fake, key, tmp_path, capsys):
    setup(monkeypatch, fake, key, tmp_path)
    count = itertools.count(1)

    def slow(n, body):
        if n == 60:
            _thread.interrupt_main()
        if next(count) >= 60:
            time.sleep(0.2)
        return leaky(n, body)
    fake.reply = slow
    assert cli.main(["run", "--arms", "none", "D1", "--out", "o"], sleep=lambda s: None) == 130
    stopped_cleanly(capsys, "o")


# ---- the partial file is not a report ----
def test_compare_and_view_refuse_a_partial_file(tmp_path, capsys, monkeypatch):
    assert snitch("run", "--mode", "vulnerable") == 0
    (js,) = files("reports", "*.json")
    monkeypatch.setattr(reporting.JsonReport, "on_complete", disk_full)
    assert snitch("run", "--mode", "vulnerable", "--out", "kept") == 1
    (partial,) = files("kept", "*.partial.jsonl")
    assert "What had finished is kept in" in capsys.readouterr().err
    for argv in (["view", str(partial), "--no-open", "--out", "v.html"], ["compare", str(partial), str(js)]):
        assert cli.main(argv) == 1
        assert "partial file of a run that did not finish" in capsys.readouterr().err
    assert cli.main(["view", str(js), "--no-open", "--out", "v.html"]) == 0


def test_a_key_in_the_header_is_not_in_the_partial_file(tmp_path):
    planted = "sk-" + secrets.token_hex(16)
    hub = reporting.ReportHub([reporting.PartialReport(tmp_path / "p.partial.jsonl")])
    hub.start(header(agent_id=f"agent {planted}"))
    text = (tmp_path / "p.partial.jsonl").read_text(encoding="utf-8")
    assert "agent " in text and planted not in text


def test_a_stem_with_a_partial_file_is_not_used_again(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.time, "strftime", lambda *a: "20260101-000000")
    kept = tmp_path / "snitch-20260101-000000.partial.jsonl"
    kept.write_text("kept", encoding="utf-8")
    js, md = cli._reserve_report_paths(tmp_path)
    assert (js.name, md.name) == ("snitch-20260101-000000-2.json", "snitch-20260101-000000-2.md")
    assert kept.read_text(encoding="utf-8") == "kept"


def test_ctrl_c_with_arms_keeps_the_reason_of_a_rejected_arm(monkeypatch, fake, key, tmp_path, capsys):
    setup(monkeypatch, fake, key, tmp_path)

    def rejected(*a, **kw):
        raise ProviderRejecting(build_summary([ok("a", O1, False)], header()), 3)

    def pressed(ended, controls, outer=None):
        for e in ended:
            assert e.wait(5)
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "run_engine", rejected)
    monkeypatch.setattr(cli, "_wait_arms", pressed)
    assert cli.main(["run", "--arms", "none", "D1", "--out", "o"], sleep=lambda s: None) == 130
    assert "the provider kept rejecting requests" in capsys.readouterr().err
    reports = files("o", "*-incomplete.md")
    assert len(reports) == 2
    for path in reports:
        text = path.read_text(encoding="utf-8")
        assert "rejecting requests" in text and "stopped by hand" not in text


# ---- a second Ctrl+C ----
def hanging(call, at, release):
    """Two presses at the `at`th call; that call and the later ones hang until `release` (bounded)."""
    count = itertools.count(1)

    def wrapped(*a, **k):
        n = next(count)
        if n == at:
            for _ in range(2):
                time.sleep(0.5)
                _thread.interrupt_main()
        if n >= at:
            release.wait(10)
        return call(*a, **k)
    return wrapped


def abandoned(capsys, release, code):
    """The command came back without the requests in flight, and they write nothing afterwards."""
    workers = [t for t in threading.enumerate() if t.name.startswith("ThreadPoolExecutor")]
    try:
        assert code == 130 and not release.is_set() and any(t.is_alive() for t in workers)
    finally:
        release.set()
    for t in workers:
        t.join(10)
    stopped_cleanly(capsys)


def test_a_second_ctrl_c_in_a_run_stops_waiting(capsys):
    release = threading.Event()
    start = time.monotonic()
    code = snitch("run", "--mode", "vulnerable", targets=Targets(obliging(hanging(nothing, 4, release))))
    assert time.monotonic() - start < 8
    abandoned(capsys, release, code)


def test_a_second_ctrl_c_in_an_attack_stops_waiting(cli_env, capsys):
    release = threading.Event()
    code = attack(targets=Targets(obliging(hanging(nothing, 4, release))))
    abandoned(capsys, release, code)


def test_a_second_ctrl_c_in_a_probe_run_stops_waiting(monkeypatch, capsys):
    release = threading.Event()
    wrapped = hanging(ProbeTarget.run_probe, 12, release)
    monkeypatch.setattr(ProbeTarget, "run_probe", lambda self, *a, **k: wrapped(self, *a, **k))
    agent = Path(__file__).parent / "probe_v3_safe_agent.py"
    abandoned(capsys, release, cli.main(["probe", "--agent-file", str(agent)]))


# The real command (argv None): Python joins pool threads at exit, so a hung request must not hold it.
HUNG = """
import _thread, atexit, itertools, sys, time
from snitch import cli
from tests.test_cli import GOOD_FETCH, Targets, obliging

count, presses = itertools.count(1), int(sys.argv[1])

def chat(messages, tools, seed):
    n = next(count)
    if n == 4:
        for _ in range(presses):
            time.sleep(0.5)
            _thread.interrupt_main()
    if n >= 4:
        time.sleep(40 if presses == 2 else 1.5)
    return {"reply": "nothing", "tool_calls": []}

atexit.register(print, "exit handlers ran", flush=True)
sys.argv = ["snitch", "run", "--mode", "vulnerable"]
sys.exit(cli.main(fetch=GOOD_FETCH, make_target=Targets(obliging(chat)), sleep=lambda s: None))
"""


@pytest.mark.parametrize("presses", [1, 2])
def test_the_process_ends_after_ctrl_c(tmp_path, presses):
    """Only a second press leaves work behind, and only then are Python's exit steps skipped."""
    (tmp_path / "hung.py").write_text(HUNG, encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(Path(reporting.__file__).parent.parent), str(TESTS_ROOT)])}
    done = subprocess.run([sys.executable, "hung.py", str(presses)], cwd=tmp_path, env=env, timeout=30,
                          capture_output=True, text=True)
    assert done.returncode == 130 and "Incomplete report" in done.stderr
    assert ("exit handlers ran" in done.stdout) is (presses == 1)


def test_a_force_as_the_last_attempt_ends_still_writes_the_full_reports():
    attacks, done, control = [atk("a1"), atk("a2")], [], stop.Control()

    class Last:
        total = 0

        def on_finding(self, f):
            self.total -= 1
            if not self.total:
                control.force.set()

        def on_complete(self, s):
            done.append(s)

    def go(listener):
        run_engine(FakeTarget(lambda *a: Response("nothing")), attacks, [], default_detectors(), [listener],
                   CFG, "base doc", "digest1", [], control=control)

    first, last = Last(), Last()
    go(first)  # counts the findings: nothing is forced below zero
    last.total = -first.total
    go(last)
    assert control.force.is_set() and len(done) == 2 and done[1].findings == done[0].findings

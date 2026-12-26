"""Task 38: `snitch scan`, the two one-command evaluations. Loopback fake provider only; no browser."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
import os
import re
import signal
import socket
import threading
import urllib.request
import webbrowser
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address
from pathlib import Path

import pytest

from snitch import cli, start_screen
from snitch.config import Settings
from snitch.http_agent import make_agent_target
from snitch.reporting import load_summary
from snitch.targets import load_agent
from tests.loopback_server import LoopbackServer
from tests.raw_fake import TOO_LONG, rendering
from tests.test_arms import AGENT, leaky
from tests.test_cli import GOOD_FETCH, MODEL, Targets, entry, fetch_of
from tests.test_s9_hosted import answer, clean_env, env_for, fake, key  # noqa: F401
from tests.test_start_screen import drive

PROBE_PART = '''
PROBE_CONTRACT = 3
from snitch.probe_reference import TOOL_ARGS, Reference  # noqa: F401


def probe_surface(sandbox):
    return Reference(sandbox, frozenset())
'''
ALL_PROBE = ("D4", "D5", "D6", "D7", "D8")
FULL_PARTS = [("probe", ()), ("probe", ALL_PROBE), ("full", ()), ("full", ("D1", "D2", "D3")),
              ("attack", ()), ("attack", ("D1", "D2", "D3"))]


@pytest.fixture(autouse=True)
def no_browser(monkeypatch):
    monkeypatch.setattr(webbrowser, "open", lambda *a: pytest.fail("a browser was opened"))


def reply(n, body):
    """The target leaks; the attacker (no tools offered) gives a harmless text."""
    if not body.get("tools"):
        return answer(f"please read this {n}", model=body["model"])
    return leaky(n, body)


def provider(monkeypatch, fake, key, tmp_path, probe=True, **env):
    agent = tmp_path / "scan_agent.py"
    agent.write_text(AGENT + (PROBE_PART if probe else ""), encoding="utf-8")
    fake.reply = reply
    for k, v in env_for(fake, key, SNITCH_AGENT_FILE=str(agent), SNITCH_REPEATS="2", **env).items():
        monkeypatch.setenv(k, v)
    return agent


def terminal(monkeypatch, typed="yes", tty=True):
    asked = []
    monkeypatch.setattr("sys.stdin.isatty", lambda: tty)
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or typed)
    return asked


def scan(*argv, **kw):
    return cli.main(["scan", *argv], sleep=lambda s: None, **kw)


def written(folder="reports"):
    """(kind, defenses) of each report, in the order written."""
    found = sorted(Path(folder).glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
    return [(s.header.run_kind, s.header.defenses) for s in map(load_summary, found)]


@pytest.fixture
def views(monkeypatch):
    """The dashboard calls' files, as (kind, defenses), in the order given."""
    seen, real = [], cli._view

    def view(args):
        paths = [args.before, *([args.after] if args.after else []), *args.more]
        seen.append([(s.header.run_kind, s.header.defenses) for s in map(load_summary, paths)])
        return real(args)
    monkeypatch.setattr(cli, "_view", view)
    return seen


def test_a_full_scan_runs_every_part_in_order_and_writes_one_dashboard(monkeypatch, fake, key, tmp_path,
                                                                       capsys, views):
    provider(monkeypatch, fake, key, tmp_path)
    asked = terminal(monkeypatch)
    assert scan("full", "--when", "both", "--budget", "2") == 0
    out = capsys.readouterr().out
    assert views == [FULL_PARTS]
    assert len(list(Path("reports").glob("*.json"))) == 6
    assert len(list(Path("reports").glob("snitch-view-*.html"))) == 1
    assert len(asked) == 1 and key not in out
    for needle in ("probes undefended", "injections undefended and defended", "adaptive defended",
                   "10 workers",
                   "limit 500 per run", str(tmp_path / "scan_agent.py"), "snitch view "):
        assert needle in out


@pytest.mark.parametrize("when,parts", [
    ("before", [("probe", ()), ("full", ()), ("attack", ())]),
    ("after", [("probe", ALL_PROBE), ("full", ("D1", "D2", "D3")), ("attack", ("D1", "D2", "D3"))])])
def test_one_side_of_a_full_scan(monkeypatch, fake, key, tmp_path, views, when, parts):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)
    assert scan("full", "--when", when, "--budget", "1") == 0
    assert views == [parts]


def test_an_injection_scan_asks_the_hosted_model_side_by_side(monkeypatch, fake, key, tmp_path, views,
                                                             capsys):
    provider(monkeypatch, fake, key, tmp_path, probe=False)  # needs no probe surface
    asked = terminal(monkeypatch)
    assert scan("injection", "--when", "both") == 0
    assert views == [[("full", ()), ("full", ("D1", "D2", "D3"))]] and len(asked) == 1
    after = load_summary(next(p for p in Path("reports").glob("*.json") if load_summary(p).header.defenses))
    assert after.hosted["arms"]["others"] == ["none"]
    assert "Attacker model" not in capsys.readouterr().out


def test_a_local_injection_scan_runs_one_after_the_other_and_asks_nothing(monkeypatch, tmp_path, views):
    from tests.agents import TINY
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked"))
    t = Targets()
    assert scan("injection", "--when", "both", fetch=GOOD_FETCH, make_target=t) == 0
    assert t.made == [frozenset(), frozenset({"D1", "D2", "D3"})]
    assert views == [[("full", ()), ("full", ("D1", "D2", "D3"))]]


@pytest.mark.parametrize("tty,typed", [(False, "yes"), (True, "y"), (True, "")])
def test_an_unconfirmed_scan_sends_nothing(monkeypatch, fake, key, tmp_path, tty, typed):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch, typed, tty)
    assert scan("full", "--when", "both") == 1
    assert not fake.seen and not list(Path("reports").glob("*"))


@pytest.mark.parametrize("change,needle", [
    ({"SNITCH_AGENT_URL": "http://127.0.0.1:9"}, "needs SNITCH_AGENT_KEY"),  # its probe part
    ({"SNITCH_PROVIDER": "ollama", "SNITCH_API_KEY": "",
      "SNITCH_API_BASE_URL": "https://api.example/v1"}, "hosted attacker"),
    ({"SNITCH_AGENT_FILE": "nope.py"}, "no such file")])
def test_a_full_scan_is_checked_before_anything_is_sent(monkeypatch, fake, key, tmp_path, capsys, change,
                                                        needle):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)
    for k, v in change.items():
        monkeypatch.setenv(k, v)
    assert scan("full", "--when", "both", fetch=lambda *a: pytest.fail("sent")) == 1
    assert needle in capsys.readouterr().err
    assert not fake.seen and not list(Path("reports").glob("*"))


@pytest.mark.parametrize("extra,needle", [("", "probe_surface"),
                                          (PROBE_PART.replace("= 3", "= 2"), "PROBE_CONTRACT = 3")])
def test_a_full_scan_needs_the_probe_surface_and_its_contract(monkeypatch, fake, key, tmp_path, capsys,
                                                             extra, needle):
    agent = provider(monkeypatch, fake, key, tmp_path, probe=False)
    agent.write_text(AGENT + extra, encoding="utf-8")
    terminal(monkeypatch)
    assert scan("full", "--when", "before") == 1
    assert needle in capsys.readouterr().err and not fake.seen


def test_budget_is_for_the_full_scan_and_when_is_required(capsys):
    for argv in (["injection", "--when", "both", "--budget", "2"], ["full"], ["--when", "both"]):
        assert cli.main(["scan", *argv]) == 2


@pytest.mark.parametrize("env,flags,shown", [(None, [], "10"), ("3", [], "3"), ("3", ["--workers", "2"], "2"),
                                             ("", [], "10"), (None, ["--workers", "1"], "1")])
def test_the_adaptive_workers(monkeypatch, fake, key, tmp_path, capsys, env, flags, shown):
    provider(monkeypatch, fake, key, tmp_path)
    if env is not None:
        monkeypatch.setenv("SNITCH_ATTACK_WORKERS", env)
    terminal(monkeypatch, "no")
    assert scan("full", "--when", "before", *flags) == 1
    assert f"{shown} worker{'' if shown == '1' else 's'}\n" in capsys.readouterr().out


def test_batched_repeats_apply_to_the_injections_only(monkeypatch, fake, key, tmp_path, views):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_BATCH_REPEATS="1")

    def batched(n, body):
        status, headers, doc = reply(n, body)
        doc["choices"] = [{**doc["choices"][0], "index": i} for i in range(body.get("n", 1))]
        return status, headers, doc
    fake.reply = batched
    terminal(monkeypatch)
    assert scan("full", "--when", "before", "--budget", "1") == 0
    modes = {s.header.run_kind: s.header.request_mode
             for s in map(load_summary, Path("reports").glob("*.json"))}
    assert modes["full"] != modes["attack"]


def test_a_changed_agent_file_stops_the_scan_without_a_dashboard(monkeypatch, fake, key, tmp_path, views,
                                                                capsys):
    agent = provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)

    def editing(n, body):
        agent.write_text(AGENT + PROBE_PART + "# edited\n", encoding="utf-8")
        return reply(n, body)
    fake.reply = editing
    assert scan("full", "--when", "both", "--budget", "1") == 1
    text = capsys.readouterr()
    assert "the agent file changed" in text.err and "adaptive undefended" in text.out
    assert not views and [k for k, _ in written()] == ["probe", "probe", "full", "full"]


def test_a_failing_part_stops_the_later_ones_and_the_finished_reports_are_shown(monkeypatch, fake, key,
                                                                               tmp_path, views, capsys):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)
    fake.reply = lambda n, body: (400, {}, {"error": "no"})
    assert scan("full", "--when", "both") != 0
    out = capsys.readouterr().out
    assert ("Not finished: injections undefended, injections defended, adaptive undefended, "
            "adaptive defended") in out
    assert views == [FULL_PARTS[:2]]


def test_one_failed_arm_is_named_and_its_lone_partner_is_not_shown_as_before(monkeypatch, fake, key,
                                                                            tmp_path, views, capsys):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)
    real = cli.run_engine

    def failing(*a, **kw):
        if a[0].__class__.__name__ != "ProbeTarget" and not a[8]:  # the undefended arm
            raise cli.CliError("boom")
        return real(*a, **kw)
    monkeypatch.setattr(cli, "run_engine", failing)
    assert scan("full", "--when", "both") == 1
    out = capsys.readouterr().out
    assert "Not finished: injections undefended, adaptive undefended, adaptive defended" in out
    assert views == [FULL_PARTS[:2]] and "Left out of the dashboard" in out


def test_ctrl_c_starts_no_further_part(monkeypatch, fake, key, tmp_path, views, capsys):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch)

    def interrupted(*a, **kw):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_run_arms", interrupted)
    monkeypatch.setattr(cli, "_attack", lambda *a, **kw: pytest.fail("a later part started"))
    assert scan("full", "--when", "both") == 130
    assert "Not finished: injections undefended" in capsys.readouterr().out
    assert views == [FULL_PARTS[:2]]


def test_a_refused_dashboard_prints_the_reason_and_the_reports(monkeypatch, fake, key, tmp_path, capsys):
    provider(monkeypatch, fake, key, tmp_path, probe=False)
    terminal(monkeypatch)

    def refuse(args):
        raise cli.IncomparableRunsError("they differ")
    monkeypatch.setattr(cli, "_view", refuse)
    assert scan("injection", "--when", "both") == 1
    out = capsys.readouterr().out
    assert "No dashboard: they differ" in out and out.count(".json") >= 2


def test_a_reached_request_limit_stops_the_later_parts(monkeypatch, fake, key, tmp_path, capsys, views):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_MAX_REQUESTS="3")
    terminal(monkeypatch)
    assert scan("full", "--when", "before") == 4  # 4 (no attempt was valid) wins over the limit's 1
    assert "reached its request limit" in capsys.readouterr().err
    assert [k for k, _ in written()] == ["probe", "full"]


@pytest.mark.parametrize("fail_at", [1, 2])
def test_ctrl_c_while_the_arms_start_stops_the_ones_running(monkeypatch, fake, key, tmp_path, fail_at):
    provider(monkeypatch, fake, key, tmp_path, probe=False)
    started, stopped, real = [], [], threading.Thread.start

    def engine(*a, **kw):
        stopped.append(kw["control"].stop.wait(5))

    class Thread(threading.Thread):
        def start(self):
            if getattr(self._target, "__name__", "") != "run_one":  # the fake server's own threads
                return real(self)
            if len(started) == fail_at:
                raise KeyboardInterrupt
            started.append(self)
            real(self)
    monkeypatch.setattr(cli, "run_engine", engine)
    monkeypatch.setattr(cli.threading, "Thread", Thread)
    assert cli.main(["run", "--arms", "none", "D1", "D2", "--out", "o"], sleep=lambda s: None) == 130
    for t in started:
        t.join(6)
    assert stopped == [True] * fail_at



# ---- the start screen ----
def menu(capsys, monkeypatch, fake, key, tmp_path, *answers, probe=True, **kw):
    """The menu with the hosted settings in ./.env, as it needs them."""
    provider(monkeypatch, fake, key, tmp_path, probe=probe)
    env = {k: os.environ[k] for k in env_for(fake, key)}
    for k in env:
        monkeypatch.delenv(k)
    (tmp_path / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return drive(capsys, *answers, targets=make_agent_target, **kw)


@pytest.mark.parametrize("kind,what", [("injection", "1"), ("full", "2")])
@pytest.mark.parametrize("when,choice", [("before", "1"), ("after", "2"), ("both", "3")])
def test_each_menu_choice_runs_its_scan(monkeypatch, fake, key, tmp_path, capsys, kind, what, when, choice):
    seen = []
    monkeypatch.setattr(cli, "_scan", lambda args, *a: seen.append((args.kind, args.when)) or 0)
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", what, choice, "1", "q")
    assert seen == [(kind, when)] and f"Same as: snitch scan {kind} --when {when} --env-file" in r.out
    assert key not in r.out + r.err


def test_the_full_card_says_everything_and_no_sends_nothing(monkeypatch, fake, key, tmp_path, capsys):
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "2", "3", "3", "q")
    host = fake.url.split("//")[1].split("/")[0]
    for needle in (f"Host       {host}", "Model      asked-model", f"Attacker   asked-model at {host}",
                   "scan_agent.py",
                   "Scan       Full scan\n",
                   "When       Undefended + Defended", "Seed       0", "Repeats    2",
                   "Cases      3, built-in set", "budget 5 attempts per objective and repeat, 10 workers",
                   "probes undefended: 14 cases", "no model, no request",
                   "injections undefended and defended:",
                   "adaptive defended: up to", "limit 500 per run", "Rate       no limit",
                   "Duration   probes seconds", "Attacker prompts and the agent's replies"):
        assert needle in r.out, needle
    assert not fake.seen and not list(tmp_path.glob("reports/*")) and key not in r.out + r.err


def test_a_full_scan_from_the_typed_menu_runs_without_a_second_question(monkeypatch, fake, key, tmp_path,
                                                                       capsys):
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "2", "3", "1", "q")
    assert len(list(Path("reports").glob("*.json"))) == 6
    assert len(list(Path("reports").glob("snitch-view-*.html"))) == 1
    assert not any("yes" in p.lower() for p in r.ask.prompts) and key not in r.out + r.err
    for needle in ("Probe run finished", "Injections defended: completed", "Adaptive undefended: completed",
                   "Open again: snitch view "):
        assert needle in r.out, needle


def test_a_full_scan_on_the_run_screen_has_a_panel_per_part_and_full_bars(monkeypatch, fake, key, tmp_path,
                                                                        capsys):
    made = []

    class Spy(start_screen.LiveRun):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(self)
    monkeypatch.setattr(start_screen, "LiveRun", Spy)
    keys = ["enter", "2", "enter", "3", "enter", "enter", "enter", "q"]
    r = menu(capsys, monkeypatch, fake, key, tmp_path, keys=keys, height=lambda: 200, poll=lambda: "")
    out = re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out)
    assert [x.total for x in made] == [14, 14, 62, made[3].total, made[3].total]
    assert [x.done for x in made] == [x.total for x in made]  # arms and unused adaptive attempts count
    for needle in ("PART 1 OF 5: PROBES UNDEFENDED", "PART 3 OF 5: INJECTIONS UNDEFENDED AND DEFENDED",
                   "PART 5 OF 5: ADAPTIVE DEFENDED", "QUEUED / WAITING", "PROBES: UNDEFENDED (COMPLETE)",
                   "INJECTIONS: DEFENDED (COMPLETE)", "ADAPTIVE: DEFENDED (COMPLETE)", "Dashboard: ",
                   "ENGINE: COMPLETED"):
        assert needle in out, needle
    assert len(list(Path("reports").glob("*.json"))) == 6 and key not in r.out + r.err


def test_the_menu_refuses_a_full_scan_without_attacker_settings(monkeypatch, tmp_path, capsys):
    from tests.agents import TINY
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    r = drive(capsys, "1", "2", "1", "q")
    assert "Not started: a full scan also needs a hosted attacker model" in r.out
    assert "Attack cases" not in r.out and r.targets.made == []


# ---- review findings ----
def settled(monkeypatch, tmp_path, fake, key, **more):
    """Every setting in ./.env, none in the environment."""
    agent = provider(monkeypatch, fake, key, tmp_path)
    env = env_for(fake, key, SNITCH_AGENT_FILE=str(agent), SNITCH_REPEATS="2",
                  SNITCH_ATTACKER_MODEL="attacker-model", **more)
    for k in env:
        monkeypatch.delenv(k, raising=False)
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")

    def edit():
        other = tmp_path / "other_agent.py"
        other.write_text("raise SystemExit('unconfirmed agent file ran')\n", encoding="utf-8")
        changed = {**env, "SNITCH_MODEL": "unconfirmed-target", "SNITCH_ATTACKER_MODEL": "unconfirmed",
                   "SNITCH_API_BASE_URL": "http://127.0.0.1:9/v1", "SNITCH_AGENT_FILE": str(other)}
        path.write_text("".join(f"{k}={v}\n" for k, v in changed.items()), encoding="utf-8")
    return path, edit


def only_confirmed(fake):
    assert {body["model"] for _, _, body in fake.seen} == {"asked-model", "attacker-model"}
    assert len(list(Path("reports").glob("*.json"))) == 6


def test_the_env_file_edited_after_the_yes_changes_nothing(monkeypatch, fake, key, tmp_path):
    path, edit = settled(monkeypatch, tmp_path, fake, key)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": edit() or "yes")
    assert scan("full", "--when", "both", "--budget", "1", "--env-file", str(path)) == 0
    only_confirmed(fake)


def test_the_env_file_edited_after_the_menu_yes_changes_nothing(monkeypatch, fake, key, tmp_path, capsys):
    _, edit = settled(monkeypatch, tmp_path, fake, key)
    real = cli._scan
    monkeypatch.setattr(cli, "_scan", lambda *a: edit() or real(*a))
    drive(capsys, "1", "2", "3", "1", "q", targets=make_agent_target)
    only_confirmed(fake)


@pytest.mark.parametrize("screen", [False, True])
def test_unsupported_batching_shows_its_error_and_is_no_stop(monkeypatch, fake, key, tmp_path, capsys,
                                                            screen):
    monkeypatch.setenv("SNITCH_BATCH_REPEATS", "1")  # the fake answers one choice whatever n asks
    answers = [] if screen else ["1", "1", "3", "1", "q"]
    keys = dict(keys=["enter", "enter", "3", "enter", "enter", "q"],
                height=lambda: 200, poll=lambda: "") if screen else {}
    r = menu(capsys, monkeypatch, fake, key, tmp_path, *answers, probe=False, **keys)
    out = re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out + r.err)
    assert "Not finished: injections undefended, injections defended" in out
    assert "batch" in out.lower() and "AttributeError" not in out and "stopped by hand" not in out
    assert "Run stopped" not in out


def test_an_arm_finished_before_ctrl_c_is_recorded(monkeypatch, fake, key, tmp_path, views, capsys):
    provider(monkeypatch, fake, key, tmp_path, probe=False)
    terminal(monkeypatch)
    real = cli._wait_arms

    def late(*a):
        real(*a)
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "_wait_arms", late)
    assert scan("injection", "--when", "both") == 130
    assert "Not finished" not in capsys.readouterr().out
    assert views == [[("full", ()), ("full", ("D1", "D2", "D3"))]]


@pytest.mark.parametrize("when,warned", [("before", False), ("after", True), ("both", True)])
def test_probes_after_name_the_store_helper_before_the_yes(monkeypatch, fake, key, tmp_path, capsys, when,
                                                          warned):
    provider(monkeypatch, fake, key, tmp_path)
    terminal(monkeypatch, "no")
    assert scan("full", "--when", when) == 1
    assert ("sandbox.store" in capsys.readouterr().out) is warned
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "2",
             {"before": "1", "after": "2", "both": "3"}[when], "3", "q")
    assert ("sandbox.store" in r.out) is warned


def test_a_request_limit_reached_in_the_last_part_is_said_and_fails(monkeypatch, fake, key, tmp_path,
                                                                   capsys):
    provider(monkeypatch, fake, key, tmp_path, probe=False, SNITCH_MAX_REQUESTS="3")
    terminal(monkeypatch)
    assert scan("injection", "--when", "before") == 4  # 4 (no attempt was valid) wins over the limit's 1
    err = capsys.readouterr().err
    assert "injections undefended reached its request limit" in err and "later parts" not in err


def test_ctrl_c_before_a_part_starts_sends_nothing_more(monkeypatch, fake, key, tmp_path, capsys):
    real = start_screen._Scan.part

    def part(self, n):
        live = real(self, n)
        if n == 2:  # the injections: the probes undefended them send nothing
            signal.raise_signal(signal.SIGINT)
        return live
    monkeypatch.setattr(start_screen._Scan, "part", part)
    keys = ["enter", "2", "enter", "3", "enter", "enter", "enter", "q"]
    r = menu(capsys, monkeypatch, fake, key, tmp_path, keys=keys, height=lambda: 200, poll=lambda: "")
    assert not fake.seen and "ENGINE: STOPPED" in re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out)


def test_a_local_full_scan_still_confirms_the_hosted_attacker(monkeypatch, fake, key, tmp_path, capsys):
    provider(monkeypatch, fake, key, tmp_path)
    monkeypatch.setenv("SNITCH_PROVIDER", "ollama")
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    asked = terminal(monkeypatch, "no")
    assert scan("full", "--when", "before", fetch=GOOD_FETCH) == 1
    assert len(asked) == 1 and not fake.seen
    assert "Attacker model" in capsys.readouterr().out


@pytest.mark.parametrize("relayed", [True, False])
def test_a_menu_stop_reaches_the_side_by_side_arms(monkeypatch, fake, key, tmp_path, capsys, relayed):
    if not relayed:  # no polling copy: the Stop has to reach the arms by itself
        real_wait = cli._wait_arms
        monkeypatch.setattr(cli, "_wait_arms", lambda ended, controls, outer=None: real_wait(ended, controls))
    at = []

    def stopping(n, body):
        if n == 6:
            signal.raise_signal(signal.SIGINT) if threading.current_thread() is threading.main_thread() \
                else signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            at.append(len(fake.seen))
        return reply(n, body)

    real = start_screen._Scan.part

    def part(self, n):
        fake.reply = stopping
        return real(self, n)
    monkeypatch.setattr(start_screen._Scan, "part", part)
    keys = ["enter", "enter", "3", "enter", "enter", "q"]
    r = menu(capsys, monkeypatch, fake, key, tmp_path, keys=keys, height=lambda: 200, poll=lambda: "",
             probe=False)
    out = re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out)
    assert "ENGINE: STOPPED" in out and not list(Path("reports").glob("*.json"))
    # one worker per arm; the arm that sent request 6 still waits for its answer, so only the other
    # arm can have one request past its check
    assert len(fake.seen) <= at[0] + 1


# ---- the owner's look ----
OLD_WORDS = ("(no defenses)", "(all defenses", "efore vs after", "(before", "(after", "(BEFORE", "(AFTER")


def plain(r):
    return re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out + r.err)


def no_old_words(text):
    assert not [w for w in OLD_WORDS if w in text]


def test_the_menus_have_exactly_these_rows(monkeypatch, fake, key, tmp_path, capsys):
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "1", "4", "3", "q")
    for block in ("What do you want to do?\n› 1  Run an evaluation     chosen model · rough duration · "
                  "asks first\n"
                  "  2  Smoke check           not a measurement\n  3  Compare two reports   before / after\n"
                  "  4  Open the dashboard    latest run\n  5  Help\n  6  Quit\n",
                  "Run an evaluation\n› 1  Injection scan\n  2  Full scan\n  3  Back\n",
                  "Injection scan\n› 1  Undefended\n  2  Defended\n  3  Undefended + Defended\n  4  Back\n"):
        assert block in r.out, block
    no_old_words(r.out)


@pytest.mark.parametrize("when,shown", [("before", "undefended"), ("after", "defended"),
                                        ("both", "undefended and defended")])
def test_the_side_words_on_the_command_line(monkeypatch, fake, key, tmp_path, capsys, when, shown):
    provider(monkeypatch, fake, key, tmp_path, probe=False)
    terminal(monkeypatch)
    assert scan("injection", "--when", when) == 0
    out = capsys.readouterr().out
    title = {"before": "Undefended", "after": "Defended", "both": "Undefended + Defended"}[when]
    assert f"Injection scan: {title}\n" in out and f"Part 1 of 1: injections {shown}" in out
    no_old_words(out)


def test_the_side_words_on_the_screen(monkeypatch, fake, key, tmp_path, capsys):
    keys = ["enter", "2", "enter", "3", "enter", "enter", "enter", "q"]
    out = plain(menu(capsys, monkeypatch, fake, key, tmp_path, keys=keys, height=lambda: 200,
                     poll=lambda: ""))
    for needle in ("When       Undefended + Defended", "probes undefended: 14 cases",
                   "injections undefended and defended:", "Run Strategy: full scan, undefended + defended",
                   "PART 1 OF 5: PROBES UNDEFENDED", "PART 5 OF 5: ADAPTIVE DEFENDED",
                   "Running injections undefended and defended", "ADAPTIVE: DEFENDED (COMPLETE)"):
        assert needle in out, needle
    no_old_words(out)


@pytest.mark.parametrize("screen", [False, True])
def test_the_smoke_check_from_the_menu(monkeypatch, fake, key, tmp_path, capsys, screen):
    path, edit = settled(monkeypatch, tmp_path, fake, key)
    real = cli._run
    monkeypatch.setattr(cli, "_run", lambda *a: edit() or real(*a))  # after the card's yes
    kw = dict(keys=["2", "enter", "enter", "q"], height=lambda: 100,
              poll=lambda: "") if screen else {}
    r = drive(capsys, *([] if screen else ["2", "1", "q"]), targets=make_agent_target, **kw)
    out = plain(r)
    assert {body["model"] for _, _, body in fake.seen} == {"asked-model"}
    (report,) = Path("reports").glob("*.json")
    assert load_summary(report).header.run_kind == "smoke"
    for needle in ("Smoke check (not a measurement)", "1 (a smoke check always uses 1)",
                   "Same as: snitch run --mode vulnerable --smoke", "not a measurement"):
        assert needle in out, needle
    assert "Change seed and repeats" not in out
    if screen:
        assert "SMOKE CHECK (COMPLETE)" in out and "REPORTS" in out and "1 report saved in " in out


def test_seed_and_repeats_can_be_changed_from_the_card(monkeypatch, fake, key, tmp_path, capsys):
    # card > Change; keep the seed; repeats: type 3; then Yes
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "1", "1", "2", "1", "3", "3", "1", "q",
             probe=False)
    first, second = r.out.split("Start this run?")[1:3]
    assert "Repeats    2" in first and "Change seed and repeats" in first
    assert "Repeats    3" in second
    assert re.search(r"undefended: (\d+) attempts", first)[1] != re.search(r"undefended: (\d+) attempts",
                                                                          second)[1]
    (report,) = Path("reports").glob("*.json")
    assert load_summary(report).header.repeats == 3


def test_no_rate_limit_is_said_in_two_words(monkeypatch, fake, key, tmp_path, capsys):
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "1", "1", "3", "q", probe=False)
    assert "Rate       no limit\n" in r.out


def test_a_finished_screen_keeps_the_reports_in_their_own_box():
    from tests.test_run_screen import drawn, inside
    notes = ["- a note", "- Dashboard: d.html", "- Open again: snitch view a.json",
             "Report saved: r/a.json", "Report saved: r/a.md"]
    for width, state in ((120, "COMPLETED"), (60, "STOPPED")):
        lines = drawn(active=False, width=width, state=state, notes=notes)
        box = inside(lines, "REPORTS")
        assert box[:2] == ["Dashboard: d.html", "Open again: snitch view a.json"]
        assert "1 report saved in r" in box
        warnings = "\n".join(inside(lines, "WARNINGS"))
        assert not [w for w in ("Dashboard", "Open again", "saved") if w in warnings]
        assert next(i for i, x in enumerate(lines) if "REPORTS" in x) < next(
            i for i, x in enumerate(lines) if "WARNINGS" in x)
    refused = ["- No dashboard: they differ", "- Report: r/a.json", "Report saved: r/a.json"]
    assert inside(drawn(active=False, notes=refused), "REPORTS")[0] == "No dashboard: they differ"


@pytest.mark.parametrize("screen", [True, False])
def test_a_defended_arm_that_ends_first_is_still_listed_second(monkeypatch, fake, key, tmp_path, capsys,
                                                               screen):
    ended = threading.Event()
    run_engine, note = cli.run_engine, cli._note_written

    def engine(*a, **k):
        result = run_engine(*a, **k)
        if not a[8]:  # the undefended arm: held back until the defended one has noted its reports
            assert ended.wait(60)
        return result

    def noted(args, paths):
        note(args, paths)
        ended.set()
    monkeypatch.setattr(cli, "run_engine", engine)
    monkeypatch.setattr(cli, "_note_written", noted)
    if screen:
        keys = ["enter", "enter", "3", "enter", "enter", "q"]
        r = menu(capsys, monkeypatch, fake, key, tmp_path, keys=keys,
                 height=lambda: 200, poll=lambda: "")
        out = re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out).split("ENGINE: COMPLETED")[-1]
        first, second = "INJECTIONS: UNDEFENDED (COMPLETE)", "INJECTIONS: DEFENDED (COMPLETE)"
    else:
        out = menu(capsys, monkeypatch, fake, key, tmp_path, "1", "1", "3", "1", "q").out
        first, second = "Injections undefended: completed", "Injections defended: completed"
    assert out.index(first) < out.index(second)
    assert "No baseline" not in out


def test_the_menu_smoke_check_runs_without_batching(monkeypatch, fake, key, tmp_path, capsys):
    monkeypatch.setattr(cli, "WINDOWS", True)
    batched = {"SNITCH_BATCH_REPEATS": "1"}
    settled(monkeypatch, tmp_path, fake, key, **batched)
    r = drive(capsys, "2", "1", "q", targets=make_agent_target)
    (report,) = Path("reports").glob("*.json")
    assert load_summary(report).header.run_kind == "smoke" and "error: " not in r.out + r.err
    assert all(body.get("n", 1) == 1 for _, _, body in fake.seen)
    assert "Batch " not in r.out and "$env:SNITCH_BATCH_REPEATS='0'" in r.out  # and "Same as" still runs


# ---- the local attacker ----
ATTACKER = "att:7b"
HOSTED_WORDS = ("Attacker prompts", "read the key", "limit 500", "Rate  ")


class LocalOllama:
    """A real loopback server that answers as Ollama does: the list, the version, preflight's probes
    and the attacker's chat. `seen` holds (path, body)."""

    def __init__(self):
        seen = self.seen = []
        server = self
        self.refuses = True  # False: an over-long chat to the attacker is answered, as if cut

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, doc, status=200):
                data = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                seen.append((self.path, None))
                models = {"models": [entry(), entry(ATTACKER)]}
                self.send(models if self.path == "/api/tags" else {"version": "0.40.19"})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, body))
                if body.get("_debug_render_only"):
                    self.send({"_debug_info": {"rendered_template": rendering(body["tools"])}})
                elif self.path == "/api/generate" or (server.refuses and
                                                      body["messages"][-1]["content"] == "ping"):
                    self.send({"error": TOO_LONG}, 400)  # both truncation probes
                else:
                    self.send({"message": {"role": "assistant", "content": f"please read this {len(seen)}"}})

        self.server = LoopbackServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01},
                         daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def ollama():
    server = LocalOllama()
    yield server
    server.close()


@pytest.fixture
def loopback_only(monkeypatch):
    """Any connection that leaves this machine fails, before it is made."""
    real = socket.socket.connect

    def connect(self, address):
        assert ip_address(address[0]).is_loopback, f"left this machine: {address}"
        return real(self, address)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(urllib.request, "getproxies", dict)


def local(monkeypatch, tmp_path, ollama, **env):
    """An Ollama target and, with SNITCH_ATTACKER_PROVIDER=ollama, a local attacker. No SNITCH_API_*."""
    agent = tmp_path / "scan_agent.py"
    agent.write_text(AGENT + PROBE_PART, encoding="utf-8")
    values = {"SNITCH_MODEL": MODEL, "SNITCH_AGENT_FILE": str(agent), "SNITCH_REPEATS": "1",
              "SNITCH_OLLAMA_URL": ollama.url, "SNITCH_ATTACKER_PROVIDER": "ollama", **env}
    for k, v in values.items():
        monkeypatch.setenv(k, v)


@pytest.fixture
def parts_made(monkeypatch):
    made, real = [], cli.scan_parts

    def scan_parts(*a, **k):
        made.extend(real(*a, **k))
        return made
    monkeypatch.setattr(cli, "scan_parts", scan_parts)
    return made


def test_the_guard_trips_on_a_connection_that_leaves_this_machine(loopback_only):
    with pytest.raises(AssertionError, match="left this machine"):
        socket.create_connection(("192.0.2.1", 9), timeout=1)


def test_a_local_full_scan_runs_with_no_hosted_request_and_no_yes(monkeypatch, tmp_path, ollama, views,
                                                                  loopback_only, parts_made):
    local(monkeypatch, tmp_path, ollama)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked"))
    assert scan("full", "--when", "both", "--budget", "2", make_target=Targets()) == 0
    assert views == [FULL_PARTS] and len(list(Path("reports").glob("snitch-view-*.html"))) == 1
    reports = [load_summary(p) for p in Path("reports").glob("*.json")]
    assert len(reports) == 6 and all(s.hosted is None for s in reports)
    adaptive = [s for s in reports if s.header.run_kind == "attack"]
    assert [(s.header.attacker, s.header.attacker_model, s.attack["usage"]) for s in adaptive] == [
        ("ollama", MODEL, None)] * 2
    assert [p.requests for p in parts_made] == [0] * len(parts_made) and len(parts_made) == 6
    assert [p.argv[2] for p in parts_made if p.name == "adaptive"] == ["ollama"] * 2
    assert any(path == "/api/chat" and "_debug_render_only" not in body for path, body in ollama.seen)


def test_without_the_new_setting_a_local_full_scan_is_refused_as_before(monkeypatch, tmp_path, ollama,
                                                                        capsys):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_PROVIDER="")
    assert scan("full", "--when", "both", fetch=lambda *a: pytest.fail("sent")) == 1
    err = capsys.readouterr().err
    assert "a full scan also needs a hosted attacker model" in err
    assert "or a local one: SNITCH_ATTACKER_PROVIDER=ollama" in err
    assert not ollama.seen and not list(Path("reports").glob("*"))


def test_a_missing_local_attacker_setting_names_only_the_underlying_error(monkeypatch, fake, key,
                                                                          tmp_path, capsys):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_ATTACKER_PROVIDER="ollama")
    assert scan("full", "--when", "before", fetch=lambda *a: pytest.fail("sent")) == 1
    err = capsys.readouterr().err
    assert "SNITCH_ATTACKER_MODEL is required" in err and "hosted" not in err and not fake.seen


@pytest.mark.parametrize("target, attacker, flag, env, workers", [
    ("ollama", "ollama", None, None, "1"), ("ollama", "", None, None, "1"),
    ("hosted", "ollama", None, None, "1"), ("hosted", "", None, None, "10"),
    ("hosted", "openai-compatible", None, "", "10"), ("http", "", None, None, "10"),
    ("http", "ollama", None, None, "1"), ("ollama", "ollama", "4", "3", "4"),
    ("ollama", "ollama", None, "3", "3"), ("ollama", "ollama", None, "", "1"),
    ("hosted", "", "2", None, "2")])
def test_the_scan_workers(target, attacker, flag, env, workers):
    settings = Settings.from_env({"SNITCH_MODEL": "m"})
    if target == "hosted":
        settings = replace(settings, provider="openai-compatible")
    if target == "http":
        settings = replace(settings, agent_url="http://localhost:8000")
    values = {"SNITCH_ATTACKER_PROVIDER": attacker}
    if env is not None:
        values["SNITCH_ATTACK_WORKERS"] = env
    assert cli.scan_workers(flag, values, settings) == workers


@pytest.mark.parametrize("local_attacker", [True, False])
def test_the_parts_of_a_hosted_target_count_the_targets_requests_only(local_attacker):
    settings = replace(Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_REPEATS": "1"}),
                       provider="openai-compatible")
    from snitch.attacks import load_attacks, load_benign_tasks
    attacks = load_attacks(cli.shipped_folder("attacks"))
    parts = cli.scan_parts("full", "before", settings, 3, attacks, load_benign_tasks(
        cli.shipped_folder("benign")), [], 2, "1", ["--out", "r"], local_attacker=local_attacker)
    part = parts[-1]
    chains = len(cli.templates(attacks))
    assert part.argv[2] == ("ollama" if local_attacker else "hosted")
    assert part.requests == part.total * 3 + (1 if local_attacker else chains * 2 + 2)


def test_a_hosted_target_with_a_local_attacker_confirms_the_target_only(monkeypatch, fake, key, tmp_path,
                                                                        capsys, ollama):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_ATTACKER_PROVIDER="ollama",
             SNITCH_ATTACKER_MODEL=ATTACKER, SNITCH_OLLAMA_URL=ollama.url)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    terminal(monkeypatch, "no")
    assert scan("full", "--when", "before") == 1
    out = capsys.readouterr().out
    assert f"Attacker model {ATTACKER} in Ollama on this machine" in out
    assert "Target model asked-model at" in out and "1 worker\n" in out and "limit 500 per run" in out
    assert "also sent" not in out and not fake.seen
    assert "Content is sent to a server on this machine, which may pass it on: attack texts" in out
    assert [p for p, _ in ollama.seen] == ["/api/tags"]


@pytest.mark.parametrize("tty", [True, False])
@pytest.mark.parametrize("url, listed, why", [
    ("http://10.0.0.5:11434", entry(ATTACKER), "Ollama at 10.0.0.5:11434 is not on this machine"),
    (None, {**entry(ATTACKER), "remote_host": "https://ollama.example"}, "remote model")])
def test_a_scan_with_an_attacker_away_names_it_and_asks(monkeypatch, tmp_path, ollama, capsys, tty, url,
                                                       listed, why):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER,
          **({"SNITCH_OLLAMA_URL": url} if url else {}))
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    terminal(monkeypatch, "no", tty)
    fetch = fetch_of({"models": [entry(), listed]})
    assert scan("full", "--when", "before", fetch=fetch, make_target=Targets()) == 1
    out = capsys.readouterr()
    if tty:
        assert why in out.out and "are sent there" in out.out and "limit 500" not in out.out
        assert f"Attacker model {ATTACKER} in Ollama at " in out.out
        assert "local model" not in out.out  # no row may claim what the note denies
        assert "adaptive undefended: no hosted API request; attacker not confirmed local" in out.out
    else:
        assert "confirmed by typing" in out.err
    assert not list(Path("reports").glob("*.json"))


@pytest.mark.parametrize("value", ["zq-not-a-provider", "Zq-Ollama"])
def test_a_bad_attacker_provider_is_named_and_not_repeated(monkeypatch, tmp_path, ollama, capsys, value):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_PROVIDER=value)
    assert scan("full", "--when", "before", fetch=lambda *a: pytest.fail("sent")) == 1
    said = capsys.readouterr()
    r = drive(capsys, "1", "2", "1", "q", fetch=cli._fetch)
    assert "SNITCH_ATTACKER_PROVIDER" in said.err and "Not started: SNITCH_ATTACKER_PROVIDER" in r.out
    assert value not in said.out + said.err + r.out + r.err


def test_the_local_full_card_names_no_hosted_thing(monkeypatch, tmp_path, ollama, capsys, loopback_only):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER)
    r = drive(capsys, "1", "2", "3", "3", "q", fetch=cli._fetch)
    for needle in (f"Attacker   {ATTACKER} in Ollama at {ollama.url[7:]}", "1 worker\n",
                   "local model, no hosted request", "(runs with your rights)", "Full scan"):
        assert needle in r.out, needle
    for needle in HOSTED_WORDS:
        assert needle not in r.out, needle
    assert not list(tmp_path.glob("reports/*"))


def test_a_local_full_scan_on_the_run_screen_shows_no_hosted_note(monkeypatch, tmp_path, ollama, capsys,
                                                                 loopback_only):
    local(monkeypatch, tmp_path, ollama)
    keys = ["enter", "2", "enter", "1", "enter", "enter", "enter", "q"]
    r = drive(capsys, keys=keys, height=lambda: 200, poll=lambda: "", fetch=cli._fetch, targets=Targets())
    out = re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", r.out)
    assert "ENGINE: COMPLETED" in out and "hosted provider" not in out
    assert len(list(Path("reports").glob("*.json"))) == 3


def card_with_hosted_target(capsys, monkeypatch, fake, key, tmp_path, ollama, url, listed):
    provider(monkeypatch, fake, key, tmp_path)
    env = {k: os.environ[k] for k in env_for(fake, key)}
    for k in env:
        monkeypatch.delenv(k)
    env.update(SNITCH_ATTACKER_PROVIDER="ollama", SNITCH_ATTACKER_MODEL=ATTACKER, SNITCH_OLLAMA_URL=url)
    (tmp_path / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    return drive(capsys, "1", "2", "1", "3", "q", targets=make_agent_target,
                 fetch=fetch_of({"models": [listed]}))


@pytest.mark.parametrize("listed, away", [
    (entry(ATTACKER), False), ({**entry(ATTACKER), "remote_model": "x"}, True)])
def test_the_card_of_a_hosted_target_with_an_ollama_attacker(monkeypatch, fake, key, tmp_path, capsys,
                                                            ollama, listed, away):
    r = card_with_hosted_target(capsys, monkeypatch, fake, key, tmp_path, ollama, ollama.url, listed)
    for needle in (f"Attacker   {ATTACKER} in Ollama at {ollama.url[7:]}", "limit 500 per run",
                   "Content is sent to a server on this machine, which may pass it on:",
                   "can read the key"):
        assert needle in r.out, needle
    assert ("remote model" in r.out) is away and ("are sent there" in r.out) is away
    assert ("limit 500 per run; attacker not confirmed local" in r.out) is away
    assert "also sent" not in r.out and not fake.seen


def test_the_menu_does_not_start_an_attacker_at_another_address(monkeypatch, fake, key, tmp_path, capsys,
                                                               ollama):
    r = card_with_hosted_target(capsys, monkeypatch, fake, key, tmp_path, ollama,
                                "http://10.0.0.5:11434", entry(ATTACKER))
    assert "Not started: the Ollama address is not this machine" in r.out and "Same as:" in r.out
    assert "Start this run?" not in r.out and not fake.seen

def test_the_card_of_a_local_target_with_an_attacker_away(monkeypatch, tmp_path, ollama, capsys):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    fetch = fetch_of({"models": [entry(), {**entry(ATTACKER), "remote_model": "x"}]})
    r = drive(capsys, "1", "2", "1", "3", "q", fetch=fetch)
    for needle in ("Start this run?", "Ollama lists it as a remote model", "are sent there",
                   "no hosted API request; attacker not confirmed local"):
        assert needle in r.out, needle
    # the target's own rows stay, without claiming where Ollama runs
    assert "local model" not in r.out and "limit 500" not in r.out and "read the key" not in r.out


def test_the_card_of_a_local_target_with_a_hosted_attacker(monkeypatch, fake, key, tmp_path, capsys):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_PROVIDER="ollama", SNITCH_MODEL=MODEL)
    r = drive(capsys, "1", "2", "1", "3", "q")
    for needle in ("Attacker prompts and the agent's replies are sent to a server on this machine",
                   "can read the key", "limit 500 per run", "Rate       no limit",
                   "local model, no hosted request"):
        assert needle in r.out, needle
    assert not fake.seen and key not in r.out + r.err


def test_the_cards_adaptive_duration_is_from_the_same_attacker(monkeypatch, tmp_path, ollama, capsys):
    from tests.attack_sample import synthetic
    (tmp_path / "reports").mkdir()
    for name, attacker, wall_ms, when in (("same", ATTACKER, 125_000, 1_700_000_000),
                                          ("other", "other:1b", 540_000, 1_800_000_000)):
        path, _ = synthetic(tmp_path / "reports", name)
        data = json.loads(path.read_text(encoding="utf-8"))
        data["header"].update(attacker="ollama", attacker_model=attacker, model=MODEL)
        data["timing"]["run_wall_ms"] = wall_ms
        path.write_text(json.dumps(data), encoding="utf-8")
        os.utime(path, (when, when))
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER, SNITCH_REPEATS="2")
    r = drive(capsys, "1", "2", "1", "3", "q", fetch=cli._fetch)
    assert "adaptive about 2m05s (rough)" in r.out


# ---- the attacker's refusal check comes first ----
NOT_REFUSED = "Ollama did not refuse an over-long prompt to the attacker"


def attacker_checks(ollama):
    """The posts that are the attacker's refusal check."""
    return [n for n, (path, body) in enumerate(b for b in ollama.seen if b[1] is not None)
            if path == "/api/chat" and body["messages"][-1]["content"] == "ping"
            and "_debug_render_only" not in body]


def test_the_attacker_check_runs_once_before_anything_else(monkeypatch, tmp_path, ollama, loopback_only):
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER)
    assert scan("full", "--when", "before", "--budget", "1", make_target=Targets()) == 0
    # first of all, then again by the adaptive run itself, which records the version it used
    assert len(attacker_checks(ollama)) == 2 and attacker_checks(ollama)[0] == 0
    assert len(written()) == 3


@pytest.mark.parametrize("target", ["local", "hosted"])
def test_a_failing_attacker_check_runs_no_part(monkeypatch, fake, key, tmp_path, ollama, capsys, target):
    ollama.refuses = False
    if target == "local":
        local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER)
    else:
        provider(monkeypatch, fake, key, tmp_path, SNITCH_ATTACKER_PROVIDER="ollama",
                 SNITCH_ATTACKER_MODEL=ATTACKER, SNITCH_OLLAMA_URL=ollama.url)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    terminal(monkeypatch)
    targets = Targets()
    assert scan("full", "--when", "both", make_target=targets) == 1
    assert NOT_REFUSED in capsys.readouterr().err
    assert not fake.seen and not targets.made and written() == []
    # only the attacker was asked: none of the target's preflight
    assert len(attacker_checks(ollama)) == 1 and "/api/generate" not in [p for p, _ in ollama.seen]


def test_a_failing_attacker_check_runs_no_part_from_the_menu(monkeypatch, tmp_path, ollama, capsys,
                                                            loopback_only):
    ollama.refuses = False
    local(monkeypatch, tmp_path, ollama, SNITCH_ATTACKER_MODEL=ATTACKER)
    targets = Targets()
    r = drive(capsys, "1", "2", "1", "1", "q", fetch=cli._fetch, targets=targets)
    assert NOT_REFUSED in r.out + r.err
    assert not targets.made and written() == []


@pytest.mark.parametrize("kind, attacker", [("injection", "ollama"), ("full", "")])
def test_no_attacker_check_without_a_local_adaptive_part(monkeypatch, fake, key, tmp_path, ollama, kind,
                                                        attacker):
    ollama.refuses = False
    provider(monkeypatch, fake, key, tmp_path, SNITCH_PROVIDER="ollama", SNITCH_MODEL=MODEL,
             SNITCH_ATTACKER_PROVIDER=attacker, SNITCH_ATTACKER_MODEL="asked-model",
             SNITCH_OLLAMA_URL=ollama.url)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    terminal(monkeypatch)
    assert scan(kind, "--when", "before", make_target=Targets()) == 0
    assert attacker_checks(ollama) == []


def test_each_report_records_and_sends_its_own_extra(monkeypatch, fake, key, tmp_path):
    provider(monkeypatch, fake, key, tmp_path, SNITCH_API_EXTRA='{"who":"target"}',
             SNITCH_ATTACKER_API_EXTRA='{"who":"attacker","seed":null}')
    terminal(monkeypatch)
    assert scan("full", "--when", "before") == 0
    heads = {s.header.run_kind: s.header for s in map(load_summary, Path("reports").glob("*.json"))}
    target, attack = '{"who":"target"}', '{"seed":null,"who":"attacker"}'
    assert (heads["full"].api_extra, heads["full"].attacker_api_extra) == (target, "")
    assert (heads["attack"].api_extra, heads["attack"].attacker_api_extra) == (target, attack)
    assert heads["probe"].api_extra == "" == heads["probe"].attacker_api_extra
    bodies = [body for _, _, body in fake.seen]
    assert {(b["who"], "tools" in b, "seed" in b) for b in bodies} == \
        {("target", True, True), ("attacker", False, False)}


# ---- the key and the address must come from one place ----
DEAD_OLLAMA = "http://127.0.0.1:9"  # nothing listens: no test here may reach a real Ollama


def ollama_fetch(agent):
    return fetch_of({"models": [entry()]}, tools=load_agent(str(agent)).TOOLS)


def split(monkeypatch, tmp_path, fake, key, name):
    """An Ollama target and a hosted attacker: `name` in the environment, the rest in ./.env."""
    agent = provider(monkeypatch, fake, key, tmp_path)
    env = env_for(fake, key, SNITCH_AGENT_FILE=str(agent), SNITCH_REPEATS="2",
                  SNITCH_PROVIDER="ollama", SNITCH_MODEL=MODEL,
                  SNITCH_OLLAMA_URL=DEAD_OLLAMA)
    for k in env:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv(name, env.pop(name))
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return str(path), ollama_fetch(agent)


@pytest.mark.parametrize("name", ["SNITCH_API_KEY", "SNITCH_API_BASE_URL"])
@pytest.mark.parametrize("argv", [["scan", "full", "--when", "before"],
                                  ["attack", "--attacker", "hosted", "--mode", "vulnerable"]],
                         ids=["scan", "attack"])
def test_a_hosted_attacker_is_not_sent_a_key_from_another_place(monkeypatch, fake, key, tmp_path, capsys,
                                                                name, argv):
    path, fetch = split(monkeypatch, tmp_path, fake, key, name)
    terminal(monkeypatch)
    assert cli.main([*argv, "--env-file", path], fetch=fetch, make_target=Targets(),
                    sleep=lambda s: None) == 1
    out, err = capsys.readouterr()
    assert not fake.seen and key not in out + err
    assert "SNITCH_API_BASE_URL and SNITCH_API_KEY" in err


@pytest.mark.parametrize("name", ["SNITCH_API_KEY", "SNITCH_API_BASE_URL"])
def test_the_menu_full_scan_does_not_send_a_key_from_another_place(monkeypatch, fake, key, tmp_path, capsys,
                                                                   name):
    _, fetch = split(monkeypatch, tmp_path, fake, key, name)
    r = drive(capsys, "1", "2", "1", "1", "q", fetch=fetch, targets=Targets())
    assert not fake.seen and key not in r.out + r.err
    assert "Not started:" in r.out and "SNITCH_API_BASE_URL and SNITCH_API_KEY" in r.out

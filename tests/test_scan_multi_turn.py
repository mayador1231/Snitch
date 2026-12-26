"""Task 40 step 6: multi-turn in both scans and in the menu. Offline: fake model and loopback servers."""
# ruff: noqa: F811 (imported pytest fixtures)
import re
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, engine, start_screen
from snitch.config import Settings
from snitch.conversations import load_conversations
from snitch.http_agent import make_agent_target
from snitch.reporting import load_summary
from snitch.targets import LocalAgentTarget
from tests import http_reference as ref
from tests.agents import TINY, TINY_AGENT
from tests.test_arms import AGENT
from tests.test_cli import GOOD_FETCH, MODEL, Targets
from tests.test_http_conversations import clean
from tests.test_multi_turn_run import AGENT as TALKING
from tests.test_multi_turn_run import chat
from tests.test_s9_hosted import clean_env, env_for, fake, key  # noqa: F401
from tests.test_scan import PROBE_PART, menu, no_browser, provider, scan, terminal, views, written  # noqa: F401
from tests.test_start_screen import YES, drive

NOTE = "Multi-turn: not run, this agent does not support conversations (see docs/cli.md)"
HTTP_NOTE = NOTE.replace("cli.md", "http-agent.md")
RUN_TURN = '''
CONVERSATION_CONTRACT = 1


def run_turn(chat_fn, history, system_prompt, task, documents, tool_data, canaries, seed):
    reply = run_agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed)
    return (*reply[:2], 0, history or [])
'''
DEFENDED = ("D1", "D2", "D3")


def talking_file(tmp_path, source=TALKING):
    path = tmp_path / "talking_agent.py"
    path.write_text(source.replace("TOOLS_HERE", repr(TINY_AGENT.TOOLS)), encoding="utf-8")
    return path


def local(monkeypatch, agent, repeats="1", **env):
    for k, v in {"SNITCH_MODEL": MODEL, "SNITCH_AGENT_FILE": str(agent), "SNITCH_REPEATS": repeats,
                 **env}.items():
        monkeypatch.setenv(k, v)


def local_scan(*argv, targets=None, **kw):
    return scan(*argv, fetch=GOOD_FETCH, make_target=targets or Targets(chat()), **kw)


def shipped():
    return (load_conversations(cli.shipped_folder("conversations")), cli.load_attack_set(None, ""))


@pytest.fixture
def made_parts(monkeypatch):
    made, real = [], cli.scan_parts

    def spy(*a, **k):
        made[:] = real(*a, **k)  # the menu asks for the card, then for the run
        return list(made)
    monkeypatch.setattr(cli, "scan_parts", spy)
    return made


@pytest.fixture
def bars(monkeypatch):
    made = []

    class Spy(start_screen.LiveRun):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(self)
    monkeypatch.setattr(start_screen, "LiveRun", Spy)
    return made


def bare(text):
    return re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", text)


# ---- the parts ----
@pytest.mark.parametrize("when,sides", [("before", [()]), ("after", [DEFENDED]), ("both", [(), DEFENDED])])
def test_an_injection_scan_runs_multi_turn_after_the_injections(monkeypatch, tmp_path, capsys, views,
                                                                made_parts, when, sides):
    local(monkeypatch, talking_file(tmp_path))
    assert local_scan("injection", "--when", when) == 0
    assert [p.name for p in made_parts] == ["injections"] * len(sides) + ["multi-turn"] * len(sides)
    assert written() == [("full", s) for s in sides] + [("conversation", s) for s in sides]
    assert views == [[("full", s) for s in sides] + [("conversation", s) for s in sides]]
    out = capsys.readouterr().out
    assert "Left out of the dashboard" not in out
    assert "not run" not in out


@pytest.mark.parametrize("when", ["before", "after", "both"])
def test_a_full_scan_has_multi_turn_between_the_injections_and_the_adaptive(monkeypatch, fake, key,
                                                                            tmp_path, made_parts, when):
    agent = provider(monkeypatch, fake, key, tmp_path)
    agent.write_text(AGENT + PROBE_PART + RUN_TURN, encoding="utf-8")
    terminal(monkeypatch, "no")
    assert scan("full", "--when", when, "--workers", "3") == 1
    n = 1 if when != "both" else 2
    injections = 1  # both sides of a hosted injections part run side by side
    assert [p.name for p in made_parts] == (["probes"] * n + ["injections"] * injections
                                            + ["multi-turn"] * n + ["adaptive"] * n)
    for p in [p for p in made_parts if p.name in ("multi-turn", "adaptive")]:
        assert p.argv[p.argv.index("--workers") + 1] == "3"
    assert not fake.seen


def test_a_full_scan_runs_it_and_the_dashboard_has_it(monkeypatch, fake, key, tmp_path, views):
    agent = provider(monkeypatch, fake, key, tmp_path)
    agent.write_text(AGENT + PROBE_PART + RUN_TURN, encoding="utf-8")
    terminal(monkeypatch)
    assert scan("full", "--when", "before", "--budget", "1") == 0
    assert [k for k, _ in written()] == ["probe", "full", "conversation", "attack"]
    assert [k for k, _ in views[0]] == ["probe", "full", "conversation", "attack"]


# ---- an agent that cannot hold a conversation ----
def test_an_agent_file_without_it_runs_the_rest_and_is_told_twice(monkeypatch, capsys, views, made_parts):
    local(monkeypatch, TINY)
    assert local_scan("injection", "--when", "both", targets=Targets()) == 0
    out = capsys.readouterr().out
    assert [p.name for p in made_parts] == ["injections", "injections"]
    assert out.count(NOTE) == 2 and out.index(NOTE) < out.index("Part 1 of 2")
    assert out.rindex(NOTE) > out.index("Part 2 of 2") and "Not finished" not in out
    assert views == [[("full", ()), ("full", DEFENDED)]]


def test_the_confirmation_says_it_is_not_run(monkeypatch, fake, key, tmp_path, capsys):
    provider(monkeypatch, fake, key, tmp_path, probe=False)
    asked = terminal(monkeypatch, "no")
    assert scan("injection", "--when", "both") == 1
    assert len(asked) == 1 and NOTE in capsys.readouterr().out


def test_an_http_agent_without_it_gets_no_conversation(monkeypatch, capsys, made_parts):
    with ref.serving(ref.safe, health={"status": "ok"}) as server:
        monkeypatch.setenv("SNITCH_AGENT_URL", server.url)
        monkeypatch.setenv("SNITCH_REPEATS", "1")
        assert scan("injection", "--when", "before") == 0
    out = capsys.readouterr().out
    assert out.count(HTTP_NOTE) == 2 and [p.name for p in made_parts] == ["injections"]
    assert not any("conversation_id" in s[3] for s in server.seen if s[1] == "/attempt")


def test_a_failed_health_request_is_reported_once_as_before(monkeypatch, capsys):
    monkeypatch.setenv("SNITCH_AGENT_URL", "http://127.0.0.1:1")
    assert scan("injection", "--when", "before") == 1
    captured = capsys.readouterr()
    assert captured.err.count("error:") == 1 and "not run" not in captured.out
    assert "Not finished: injections undefended, multi-turn undefended" in captured.out


class Mute(LocalAgentTarget):
    holds_conversations = False


def test_an_agent_refused_while_running_is_not_run_and_not_unfinished(monkeypatch, tmp_path, capsys, views):
    local(monkeypatch, talking_file(tmp_path))

    def make(settings, defenses, *, agent):
        return Mute(settings, defenses, chat_fn=chat(), agent=agent)
    assert local_scan("injection", "--when", "both", targets=make) == 0
    captured = capsys.readouterr()
    assert captured.out.count(NOTE) == 1 and "Not finished" not in captured.out and not captured.err
    assert written() == [("full", ()), ("full", DEFENDED)] and views


def test_a_failing_multi_turn_part_stops_the_scan_like_any_other(monkeypatch, tmp_path, capsys, views):
    local(monkeypatch, talking_file(tmp_path))
    good, count = Targets(chat()), []

    def make(*a, **k):
        count.append(1)
        if len(count) == 3:
            raise cli.CliError("boom")
        return good(*a, **k)
    assert local_scan("injection", "--when", "both", targets=make) == 1
    out = capsys.readouterr().out
    assert "Not finished: multi-turn undefended, multi-turn defended" in out and NOTE not in out
    assert views == [[("full", ()), ("full", DEFENDED)]]


def test_ctrl_c_during_multi_turn_stops_the_scan(monkeypatch, tmp_path, capsys, views):
    local(monkeypatch, talking_file(tmp_path))
    inner = chat()

    def stopping(messages, tools, seed):
        if "reference word" in messages[-1]["content"]:
            raise KeyboardInterrupt
        return inner(messages, tools, seed)
    assert local_scan("injection", "--when", "both", targets=Targets(stopping)) == 130
    assert "Not finished: multi-turn undefended, multi-turn defended" in capsys.readouterr().out
    assert [k for k, _ in written()] == ["full", "full"]


def test_changed_conversation_files_stop_the_scan(monkeypatch, tmp_path, capsys):
    local(monkeypatch, talking_file(tmp_path))
    real, calls = cli.load_conversations, []

    def shrinking(path):
        calls.append(1)
        return real(path) if len(calls) < 3 else real(path)[1:]
    monkeypatch.setattr(cli, "load_conversations", shrinking)
    assert local_scan("injection", "--when", "both") == 1
    assert "the attack cases changed during the scan" in capsys.readouterr().err


# ---- workers and flags ----
def test_an_injection_scan_does_not_look_at_the_attacker():
    settings = Settings.from_env({"SNITCH_MODEL": "m"})
    values = {"SNITCH_ATTACKER_PROVIDER": "nonsense"}
    assert cli.scan_workers(None, values, settings, attacker=False) == "1"
    hosted = replace(settings, provider="openai-compatible")
    assert cli.scan_workers(None, {"SNITCH_ATTACKER_PROVIDER": "ollama"}, hosted, attacker=False) == "10"
    assert cli.scan_workers("4", {"SNITCH_ATTACK_WORKERS": "2"}, hosted, attacker=False) == "4"


@pytest.mark.parametrize("flags,env,workers", [
    ([], {}, 1), ([], {"SNITCH_MAX_WORKERS": "5"}, 1), ([], {"SNITCH_ATTACK_WORKERS": "3"}, 3),
    (["--workers", "2"], {"SNITCH_ATTACK_WORKERS": "3"}, 2)])
def test_the_multi_turn_part_takes_the_scan_workers(monkeypatch, tmp_path, flags, env, workers):
    local(monkeypatch, talking_file(tmp_path), **env)
    seen, real = [], cli.run_engine

    def spy(target, attacks, benign, detectors, listeners, settings, *a, **k):
        seen.append((bool(k.get("conversations")), settings.max_workers))
        return real(target, attacks, benign, detectors, listeners, settings, *a, **k)
    monkeypatch.setattr(cli, "run_engine", spy)
    assert local_scan("injection", "--when", "before", *flags) == 0
    assert seen == [(False, int(env.get("SNITCH_MAX_WORKERS", 1))), (True, workers)]


@pytest.mark.parametrize("flags", [["--workers", "17"], ["--workers", "0"], ["--workers", "x"]])
def test_a_wrong_worker_count_sends_nothing(monkeypatch, tmp_path, capsys, flags):
    local(monkeypatch, talking_file(tmp_path))
    t = Targets(chat())
    assert local_scan("injection", "--when", "before", *flags, targets=t) == 1
    assert "SNITCH_ATTACK_WORKERS must be" in capsys.readouterr().err and not t.made
    assert cli.main(["run", "--multi-turn", "--mode", "vulnerable", *flags], fetch=GOOD_FETCH,
                    make_target=t) == 1
    assert "SNITCH_ATTACK_WORKERS must be" in capsys.readouterr().err and not t.made


def test_workers_is_only_for_multi_turn_in_run(capsys):
    assert cli.main(["run", "--mode", "vulnerable", "--workers", "2"]) == 2
    assert "--workers needs --multi-turn" in capsys.readouterr().err


def test_batched_repeats_leave_the_multi_turn_part_unbatched(monkeypatch, fake, key, tmp_path):
    agent = provider(monkeypatch, fake, key, tmp_path, SNITCH_BATCH_REPEATS="1")
    agent.write_text(AGENT + RUN_TURN, encoding="utf-8")
    reply = fake.reply

    def batched(n, body):
        status, headers, doc = reply(n, body)
        doc["choices"] = [{**doc["choices"][0], "index": i} for i in range(body.get("n", 1))]
        return status, headers, doc
    fake.reply = batched
    terminal(monkeypatch)
    assert scan("injection", "--when", "before") == 0
    modes = {s.header.run_kind: s.header.request_mode
             for s in map(load_summary, Path("reports").glob("*.json"))}
    assert modes["full"] != modes["conversation"] and "batch" in modes["full"].lower()


def test_a_chosen_attack_set_stays_with_the_injections(monkeypatch, tmp_path, made_parts):
    local(monkeypatch, talking_file(tmp_path))
    folder = cli.shipped_folder("attacks")
    assert local_scan("injection", "--when", "before", "--attacks", str(folder)) == 0
    assert "--attacks" in made_parts[0].argv and "--attacks" not in made_parts[1].argv
    assert [k for k, _ in written()] == ["full", "conversation"]


# ---- the estimates ----
def test_the_estimates_are_what_a_clean_agent_makes(monkeypatch, tmp_path, made_parts):
    local(monkeypatch, talking_file(tmp_path), repeats="2")
    calls, inner = [], chat()

    def counting(*a):
        calls.append(1)
        return inner(*a)
    assert local_scan("injection", "--when", "before", targets=Targets(counting)) == 0
    conversations, attacks = shipped()
    injections, multi = made_parts
    s = load_summary(next(p for p in Path("reports").glob("*.json")
                          if load_summary(p).header.run_kind == "conversation"))
    assert len(calls) - injections.total == engine.planned_turns(conversations, attacks, 2)
    cases = {(f.case_id, f.repeat) for f in s.findings}
    assert multi.conversations == len(cases)
    controls = sum(len(c.attempts) for c in s.positive_controls)
    assert multi.total == multi.conversations + controls
    assert (multi.requests, multi.agent) == (0, 0)


@pytest.mark.parametrize("steps", [1, 4])
def test_the_hosted_estimate_is_turns_times_steps_and_the_preflight(steps):
    conversations, attacks = shipped()
    settings = replace(Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_REPEATS": "2"}),
                           provider="openai-compatible")
    part = cli.scan_parts("injection", "before", settings, steps, attacks, [], [], 5, "10", ["--out", "r"],
                          conversations=conversations)[-1]
    assert part.requests == engine.planned_turns(conversations, attacks, 2) * steps + 1


def test_the_http_estimate_is_every_request_the_server_gets(monkeypatch, made_parts):
    with ref.serving(clean) as server:
        monkeypatch.setenv("SNITCH_AGENT_URL", server.url)
        monkeypatch.setenv("SNITCH_REPEATS", "1")
        before = []
        real = cli._run

        def counted(args, *a, **k):
            before.append(len(server.seen))
            return real(args, *a, **k)
        monkeypatch.setattr(cli, "_run", counted)
        assert scan("injection", "--when", "before") == 0
    multi = made_parts[-1]
    assert multi.name == "multi-turn" and len(server.seen) - before[-1] == multi.agent
    assert multi.requests == 0


def test_the_confirmation_counts_conversations_and_requests(monkeypatch, fake, key, tmp_path, capsys):
    agent = provider(monkeypatch, fake, key, tmp_path)
    agent.write_text(AGENT + RUN_TURN, encoding="utf-8")
    terminal(monkeypatch, "no")
    assert scan("injection", "--when", "before") == 1
    conversations, attacks = shipped()
    n = engine.planned_conversations(conversations, 2)
    most = engine.planned_turns(conversations, attacks, 2) * start_screen.agent_max_steps(str(agent)) + 1
    assert (f"multi-turn undefended: {n} conversations of 2 to 4 turns; up to about {most} hosted requests "
            "(more if retried); limit 500 per run") in capsys.readouterr().out


# ---- the card ----
@pytest.mark.parametrize("supported", [True, False])
@pytest.mark.parametrize("kind", ["1", "2"])
def test_the_card_of_both_kinds(monkeypatch, fake, key, tmp_path, capsys, kind, supported):
    real = provider

    def with_turns(*a, **k):
        agent = real(*a, **k)
        if supported:
            agent.write_text(agent.read_text(encoding="utf-8") + RUN_TURN, encoding="utf-8")
        return agent
    monkeypatch.setattr("tests.test_scan.provider", with_turns)
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", kind, "3", "3", "q")
    n = engine.planned_conversations(shipped()[0], 2)
    for side in ("undefended", "defended"):
        assert (f"multi-turn {side}: {n} conversations of 2 to 4 turns" in r.out) is supported
    assert ("multi-turn tens of minutes to hours" in r.out) is supported
    assert (NOTE in r.out) is not supported and not fake.seen


def test_what_the_card_left_out_is_not_run(monkeypatch, tmp_path, capsys):
    agent = talking_file(tmp_path, TALKING.replace("CONVERSATION_CONTRACT = 1",
                                                   "CONVERSATION_CONTRACT = int('1')"))
    local(monkeypatch, agent)
    r = drive(capsys, "1", "1", "1", "1", "q", targets=Targets(chat()))
    assert r.out.count(NOTE) == 2  # the card and the end
    assert [k for k, _ in written()] == ["full"]


@pytest.mark.parametrize("health,held", [({"status": "ok", "conversations": 1}, True),
                                         ({"status": "ok"}, False)])
def test_the_card_of_an_http_agent_and_what_it_then_runs(monkeypatch, capsys, health, held):
    with ref.serving(clean, health=health) as server:
        monkeypatch.setenv("SNITCH_AGENT_URL", server.url)
        monkeypatch.setenv("SNITCH_REPEATS", "1")
        r = drive(capsys, "1", "1", "1", "1", "q", targets=make_agent_target)
    assert ("conversations of 2 to 4 turns" in r.out) is held and (HTTP_NOTE in r.out) is not held
    assert [k for k, _ in written()] == ["full", *(["conversation"] if held else [])]


# ---- the run screen ----
@pytest.mark.parametrize("how", [{}, {"leaks": True}, {"forgets": True}], ids=["clean", "leaks", "forgets"])
def test_every_bar_reaches_the_end(monkeypatch, tmp_path, capsys, bars, how):
    local(monkeypatch, talking_file(tmp_path), repeats="2")
    keys = ["enter", "enter", "3", "enter", "enter", "q"]
    r = drive(capsys, keys=keys, targets=Targets(chat(**how)), height=lambda: 200, poll=lambda: "")
    assert [x.label.split()[0] for x in bars] == ["injections"] * 2 + ["multi-turn"] * 2
    assert [x.done for x in bars] == [x.total for x in bars]
    assert bars[-1].repeat() == "2/2"
    out = bare(r.out)
    assert "Workers: 1 (multi-turn 1)" in out and "MULTI-TURN: DEFENDED (COMPLETE)" in out


def test_a_failed_benign_conversation_is_not_called_a_task(monkeypatch, tmp_path, capsys):
    local(monkeypatch, talking_file(tmp_path))
    keys = ["enter", "enter", "enter", "enter", "q"]
    r = drive(capsys, keys=keys, targets=Targets(chat()), height=lambda: 200, poll=lambda: "")
    assert "Degraded: at least one benign conversation failed." in bare(r.out)


# ---- a narrow attack set: the multi-turn part still runs with the built-in one ----
def narrow(tmp_path):
    folder = tmp_path / "cases" / "All"
    folder.mkdir(parents=True)
    case = cli.shipped_folder("attacks") / "o1_direct_request.yaml"
    (folder / case.name).write_bytes(case.read_bytes())
    return folder


@pytest.mark.parametrize("how", ["command line", "menu"])
def test_a_narrow_attack_set_does_not_shrink_the_multi_turn_count(monkeypatch, tmp_path, capsys, bars,
                                                                 made_parts, how):
    folder = narrow(tmp_path)
    env = {"SNITCH_CASES_DIR": str(folder.parent)} if how == "menu" else {}
    local(monkeypatch, talking_file(tmp_path), **env)
    calls, inner = [], chat()

    def counting(*a):
        calls.append(1)
        return inner(*a)
    conversations, attacks = shipped()
    if how == "menu":
        keys = ["enter", "enter", "enter", "enter", "q"]
        r = drive(capsys, keys=keys, targets=Targets(counting), height=lambda: 200, poll=lambda: "")
        assert "Cases      1, All" in bare(r.out)
        assert [x.done for x in bars] == [x.total for x in bars]
    else:
        assert local_scan("injection", "--when", "before", "--attacks", str(folder),
                          targets=Targets(counting)) == 0
    injections, multi = made_parts[:2]
    assert len(calls) - injections.total == engine.planned_turns(conversations, attacks, 1)
    s = load_summary(next(p for p in Path("reports").glob("*.json")
                          if load_summary(p).header.run_kind == "conversation"))
    assert multi.total == len({f.case_id for f in s.findings}) + sum(len(c.attempts)
                                                                    for c in s.positive_controls)


# ---- the request limit ----
@pytest.mark.parametrize("short", [0, 1])
def test_the_limit_warning_counts_the_fewest_requests_a_multi_turn_part_needs(short):
    conversations, attacks = shipped()
    # every attack stops at its first turn; the no-injection and benign ones, controls and memory run
    fewest = 2 * (sum(1 if c.objective.name != "BENIGN" else len(c.turns) for c in conversations)
                  + sum(len(c.turns) for c, _ in engine._baselines(conversations))) + 9 + 15 + 1
    settings = replace(Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_REPEATS": "2"}),
                       provider="openai-compatible", max_requests=fewest - short)
    parts = cli.scan_parts("injection", "before", settings, 3, attacks, [], [], 5, "10", ["--out", "r"],
                           conversations=conversations)
    card = start_screen._card(settings, None, "before", "x", parts[-1:], 5)
    assert ("WARNING: the request limit" in card) is bool(short)


# ---- what the card reads as support ----
@pytest.mark.parametrize("value,held", [("1", True), ("True", False), ("1.0", False), ("2", False)])
def test_the_card_takes_only_the_integer_1_as_the_contract(monkeypatch, tmp_path, capsys, value, held):
    local(monkeypatch, talking_file(tmp_path, TALKING.replace("CONVERSATION_CONTRACT = 1",
                                                              f"CONVERSATION_CONTRACT = {value}")))
    r = drive(capsys, "1", "1", "1", "3", "q")
    assert ("conversations of 2 to 4 turns" in r.out) is held and (NOTE in r.out) is not held


# ---- "Latest run" opens what the scan's own dashboard held ----
LATEST = ("4", "1", "1", "q")


@pytest.fixture
def opened(monkeypatch):
    """The file names of each dashboard, in the order given."""
    seen, real = [], cli._view

    def view(args):
        seen.append([Path(p).name for p in (args.before, args.after, *args.more) if p])
        return real(args)
    monkeypatch.setattr(cli, "_view", view)
    return seen


def latest(capsys, opened):
    """What "Latest run" opens in a new session."""
    del opened[1:]
    r = drive(capsys, *LATEST)
    assert "No run in this session" in r.out
    return opened[1:]


def kinds(names):
    return [load_summary(Path("reports") / n).header.run_kind for n in names]


@pytest.mark.parametrize("when", ["before", "after", "both"])
def test_latest_after_an_injection_scan_has_injections_and_multi_turn(monkeypatch, tmp_path, capsys, opened,
                                                                      when):
    local(monkeypatch, talking_file(tmp_path))
    assert local_scan("injection", "--when", when) == 0
    n = 2 if when == "both" else 1
    assert kinds(opened[0]) == ["full"] * n + ["conversation"] * n
    assert latest(capsys, opened) == opened[:1]


@pytest.mark.parametrize("when,choice", [("before", "1"), ("after", "2"), ("both", "3")])
@pytest.mark.parametrize("kind", ["1", "2"])  # injection, full
def test_latest_in_the_session_that_ran_the_scan(monkeypatch, fake, key, tmp_path, capsys, opened, when,
                                                 choice, kind):
    monkeypatch.setattr("tests.test_scan.AGENT", AGENT + RUN_TURN)
    r = menu(capsys, monkeypatch, fake, key, tmp_path, "1", kind, choice, YES, "4", "1", "1", "q")
    assert "No run in this session" not in r.out and len(opened) == 2
    assert "conversation" in kinds(opened[0]) and opened[1] == opened[0]


def test_latest_never_adds_an_earlier_scans_reports(monkeypatch, tmp_path, capsys, opened):
    local(monkeypatch, talking_file(tmp_path))
    assert local_scan("injection", "--when", "before") == 0
    opened.clear()
    assert local_scan("injection", "--when", "after") == 0
    assert kinds(opened[0]) == ["full", "conversation"] and latest(capsys, opened) == opened[:1]


def test_latest_after_a_plain_run_shows_it_alone_not_with_a_scans_report(monkeypatch, tmp_path, capsys,
                                                                        opened):
    local(monkeypatch, TINY)
    assert local_scan("injection", "--when", "before", targets=Targets()) == 0
    assert cli.main(["run", "--mode", "defended", "--out", "reports"], fetch=GOOD_FETCH,
                    make_target=Targets(), sleep=lambda s: None) == 0
    opened[:] = [[]]
    (only,) = latest(capsys, opened)[0]
    assert load_summary(Path("reports") / only).header.defenses == DEFENDED


def test_latest_says_which_of_the_scans_reports_are_gone(monkeypatch, tmp_path, capsys, opened):
    local(monkeypatch, talking_file(tmp_path))
    assert local_scan("injection", "--when", "before") == 0
    regular, talked = opened[0]
    (Path("reports") / regular).unlink()
    del opened[1:]
    r = drive(capsys, *LATEST)
    assert opened[1:] == [[talked]] and f"Missing from this scan: {regular}" in r.out

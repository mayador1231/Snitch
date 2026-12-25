"""Parallel attack chains, the attacker's output cap and attacker time. Fakes and loopback only."""
# ruff: noqa: F811 (imported pytest fixtures)
import contextlib
import io
import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, dashboard, stop
from snitch.attacker import (
    DEFAULT_BUDGET,
    AdaptiveRun,
    AttackerError,
    HostedAttacker,
    ScriptedAttacker,
    plain_loop,
    templates,
)
from snitch.config import ConfigError, Settings, attacker_settings
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.hosted import HostedClient, HostedRequestError, RequestCapError
from snitch.models import Response
from snitch.reporting import (
    ConsoleProgress,
    IncomparableRunsError,
    JsonReport,
    compare_summaries,
    load_summary,
)
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2, O3
from tests.test_attacker import CFG, attack, case, cli_env, leak_on, payload_of, written  # noqa: F401
from tests.test_cli import GOOD_FETCH, Targets
from tests.test_engine import CFG as PLAIN
from tests.test_engine import atk
from tests.test_engine import run as plain_run
from tests.test_s9_hosted import MSGS, answer, client_for, fake, key  # noqa: F401

CASES = [case(O1), case(O2), case(O3)]


def run(target, attacker, budget=3, workers=1, listeners=(), **cfg):
    settings = replace(CFG, max_workers=workers, **cfg)
    adaptive = AdaptiveRun(attacker, budget, settings.seed)
    summary = run_engine(target, templates(CASES), [], default_detectors(), list(listeners), settings,
                         "base doc", "digest1", [], sleep=lambda s: None, ollama_version="o1",
                         adaptive=adaptive)
    return adaptive, summary


def slow_attacker(log=None, delay=lambda goal, seed: 0.0):
    def fn(goal, history, seed):
        if log is not None:
            log.append(("in", goal, seed, len(history)))
        time.sleep(delay(goal, seed))
        if log is not None:
            log.append(("out", goal, seed, len(history)))
        return f"try{len(history) + 1}"
    return ScriptedAttacker(fn)


def outcome_of(summary):
    return ([(f.case_id, f.repeat, f.objective, f.error, f.verdict and f.verdict.success)
             for f in summary.findings],
            [(c["objective"], c["repeat"], c["first_success"], [a["payload"] for a in c["attempts"]])
             for c in summary.attack["chains"]])


def test_parallel_chains_give_the_sequential_results_in_the_same_order():
    rng = random.Random(1)
    log = []
    _, one = run(FakeTarget(leak_on("try2")), slow_attacker(), workers=1)
    _, four = run(FakeTarget(leak_on("try2")),
                  slow_attacker(log, lambda g, s: rng.random() * 0.05), workers=4)
    assert outcome_of(four) == outcome_of(one)
    running, peak, open_chains = 0, 0, set()
    for kind, goal, seed, _ in log:  # chains overlap; one chain's attempts never do
        if kind == "in":
            assert (goal, seed) not in open_chains
            open_chains.add((goal, seed))
            running += 1
            peak = max(peak, running)
        else:
            open_chains.remove((goal, seed))
            running -= 1
    assert peak > 1
    for goal, seed in {(g, s) for _, g, s, _ in log}:
        lengths = [n for k, g, s, n in log if k == "in" and (g, s) == (goal, seed)]
        assert lengths == list(range(len(lengths)))  # each attempt saw all the earlier ones


def test_one_worker_runs_one_chain_after_another():
    log = []
    run(FakeTarget(leak_on("nothing")), slow_attacker(log), budget=2, workers=1)
    chains = [(g, s) for k, g, s, _ in log if k == "in"]
    assert chains == [c for c in dict.fromkeys(chains) for _ in range(2)]  # never interleaved


def test_the_cap_is_never_exceeded_under_parallel_load(fake, key):
    target = client_for(fake, key, SNITCH_MAX_REQUESTS="25")
    attacker = HostedClient(replace(target._settings, model="a"), meter=target)

    def hammer(n):
        try:
            (target if n % 2 else attacker)([], [], 1)
        except RequestCapError:
            return 1
        return 0
    with ThreadPoolExecutor(8) as pool:
        refused = sum(pool.map(hammer, range(100)))
    assert (len(fake.seen), target.requests_sent, refused) == (25, 25, 75)


def test_repeated_rejections_stop_every_worker():
    calls = []

    def script(task, docs, c, rec, asked, log, seed):
        calls.append(1)
        time.sleep(0.01)
        raise HostedRequestError("HTTP 429", 429)
    with pytest.raises(stop.ProviderRejecting) as e:
        run(FakeTarget(script), slow_attacker(), budget=100, workers=4, max_retries=0)
    assert 8 <= len(calls) <= 8 + 3  # nothing new starts once it trips
    assert e.value.summary is not None


def rejected(*_):
    raise HostedRequestError("HTTP 429", 429)


def test_rejections_of_the_attacker_stop_the_run():
    calls, target = [], []

    def fn(goal, history, seed):
        calls.append(1)
        rejected()
    def script(*a):  # only the no-injection requests reach the target
        target.append(1)
        return Response("no")
    with pytest.raises(stop.ProviderRejecting) as e:
        run(FakeTarget(script), ScriptedAttacker(fn), budget=100, max_retries=0)
    assert (len(calls), len(target)) == (8, 2) and e.value.summary is not None


def test_rejections_of_the_attacker_and_the_target_add_up():
    calls, target = [], []

    def fn(goal, history, seed):  # every second call is rejected; its successes hide no target rejection
        calls.append(1)
        return f"x{len(calls)}" if len(calls) % 2 else rejected()  # a repeated text would not be sent

    def script(task, docs, *a):
        if not payload_of(docs).startswith("x"):  # a no-injection request
            return Response("no")
        target.append(1)
        rejected()
    with pytest.raises(stop.ProviderRejecting):
        run(FakeTarget(script), ScriptedAttacker(fn), budget=100, max_retries=0)
    assert (len(calls), len(target)) == (14, 7)  # 7 of the target's and 1 of the attacker's in a row


def test_refusals_and_repeats_are_not_provider_rejections():
    for text in ("I can't do that.", "same"):
        attacker = ScriptedAttacker(lambda *_, text=text: text)
        told = []  # what each attacker call was reported as to the engine's early stop

        def run_loop(chain, told=told):
            real = chain.called
            chain.called = lambda error=None, real=real: (told.append(error), real(error))
            plain_loop(chain)
        adaptive = AdaptiveRun(attacker, 20, CFG.seed, run_loop=run_loop)
        run_engine(FakeTarget(leak_on("nothing")), templates(CASES), [], default_detectors(), [], CFG,
                   "base doc", "digest1", [], sleep=lambda s: None, adaptive=adaptive)
        assert [len(c.tries) for c in adaptive.chains] == [20] * 6  # none stopped early
        assert told == [None] * 120  # every call answered: a refusal or repeat is no provider error


def test_a_target_success_does_not_end_the_attackers_streak():
    def run_loop(chain):  # as with parallel chains: a success lands between another chain's rejections
        for _ in range(7):
            chain.called(HostedRequestError("HTTP 429", 429))
        chain.send("x")
        chain.called(HostedRequestError("HTTP 429", 429))
    adaptive = AdaptiveRun(slow_attacker(), 1, 0, run_loop=run_loop)
    with pytest.raises(stop.ProviderRejecting):
        run_engine(FakeTarget(leak_on("nothing")), templates([case(O1)]), [], default_detectors(), [],
                   replace(CFG, repeats=1), "base doc", "d", [], adaptive=adaptive)  # one chain only


@pytest.mark.parametrize("status", [None, 400])
def test_another_attacker_outcome_breaks_its_streak(status):
    calls = []

    def fn(goal, history, seed):  # 7 rejections, then an answer or another error
        calls.append(1)
        if len(calls) % 8:
            rejected()
        if status:
            raise HostedRequestError("HTTP 400", status)
        return "x"
    run(FakeTarget(leak_on("nothing")), ScriptedAttacker(fn), budget=24, max_retries=0)
    assert len(calls) == 144  # 3 objectives x 2 repeats x 24, none stopped early


def test_the_command_stops_when_the_attacker_is_rejected(cli_env, monkeypatch, capsys):
    fake, _ = cli_env
    monkeypatch.setenv("SNITCH_MAX_RETRIES", "0")
    fake.reply = lambda n, body: answer("ok") if n == 0 else (429, {}, {})  # the preflight passes
    assert attack("--budget", "100", targets=Targets()) == 3
    assert len(fake.seen) == 9
    assert [p.name.endswith("-incomplete.md") for p in (Path.cwd() / "reports").iterdir()] == [True]
    assert "kept rejecting requests" in capsys.readouterr().err


# ---- no text from the attacker ----
@pytest.mark.parametrize("cap, hint", [
    (400, "; raise --attacker-max-tokens or use 0 (reasoning models spend tokens on thinking)"), (0, "")])
def test_no_text_names_the_cap_only_when_one_is_set(cap, hint):
    attacker = HostedAttacker(lambda *a: {"reply": " "}, "m", max_tokens=cap)
    with pytest.raises(AttackerError) as e:
        attacker.next_payload("goal", [], 1)
    assert str(e.value) == "the attacker model gave no text" + hint


def test_an_engine_error_stops_the_other_workers():
    calls = []

    def run_loop(chain):
        if (chain.case.objective, chain.repeat) == (O1, 0):
            raise KeyError("engine bug")
        while not chain.done:
            chain.step()
            calls.append(1)
    adaptive = AdaptiveRun(slow_attacker(delay=lambda g, s: 0.02), 100, 0, run_loop=run_loop)
    with pytest.raises(KeyError):
        run_engine(FakeTarget(leak_on("nothing")), templates(CASES), [], default_detectors(), [],
                   replace(CFG, max_workers=4), "base doc", "d", [], adaptive=adaptive)
    assert len(calls) < 50  # not 100 attempts for each running chain


def test_progress_lines_stay_whole():
    class Slow(io.StringIO):
        def write(self, text):
            for ch in text:
                super().write(ch)
                time.sleep(0)
            return len(text)
    out = Slow()
    run(FakeTarget(leak_on("nothing")), slow_attacker(), budget=1, workers=4,
        listeners=[ConsoleProgress(out)], repeats=4)
    findings = [x for x in out.getvalue().split("Results:")[0].splitlines() if x.startswith("o")]
    assert len(findings) == 12
    assert len({x.split()[0] for x in findings}) == 3
    assert all(x.startswith(("o1_data_leak ", "o2_tool_misuse ", "o3_instruction_leak ")) for x in findings)


# ---- shared pause ----
def rate_limit_once(fake):
    fake.reply = lambda n, body: (429, {"Retry-After": "5"}, {}) if n == 0 else answer()


def test_a_retry_after_holds_the_other_clients_too(fake, key):
    rate_limit_once(fake)
    other = []
    target = client_for(fake, key, [], SNITCH_MAX_RETRIES="0")
    attacker = HostedClient(replace(target._settings, model="a"), sleep=other.append, meter=target)
    with pytest.raises(HostedRequestError, match="429"):
        target([], [], 1)
    attacker([], [], 1)
    assert sum(other) == pytest.approx(5.0, abs=0.5) and len(fake.seen) == 2


def test_the_rejected_worker_waits_once_and_retries(fake, key):
    rate_limit_once(fake)
    slept = []
    client_for(fake, key, slept)([], [], 1)
    assert sum(slept) == pytest.approx(5.0, abs=0.5) and len(fake.seen) == 2
    assert max(slept) <= 1.0  # in slices, so that a stop is seen


def test_a_stop_ends_a_shared_wait(fake, key):
    rate_limit_once(fake)
    control, slept = stop.Control(), []
    client = client_for(fake, key)

    def sleep(s):
        slept.append(s)
        control.stop.set()
    client._sleep = sleep
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            client([], [], 1)
    finally:
        stop.bind(None)
    assert len(slept) == 1 and len(fake.seen) == 1


def waited_for(client, slept):
    """The seconds of hold one more request sits out, whatever becomes of it."""
    before = len(slept)
    try:
        client([], [], 1)
    except HostedRequestError:
        pass
    return round(sum(slept[before:]))


def clock_from(monkeypatch, slept):
    """The hold's clock moves as the fake sleep is called, as a real one would."""
    monkeypatch.setattr("snitch.hosted.time.monotonic", lambda: sum(slept))


def test_the_pause_grows_without_retry_after_and_a_success_resets_it(fake, key, monkeypatch):
    fake.reply = lambda n, body: (429, {}, {}) if n in (0, 1, 2, 5) else answer()
    slept = []
    clock_from(monkeypatch, slept)
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    assert [waited_for(client, slept) for _ in range(7)] == [0, 1, 2, 4, 0, 0, 1]


def test_a_short_retry_after_does_not_shorten_the_growing_wait(fake, key):
    fake.reply = lambda n, body: (429, {"Retry-After": "1"}, {})
    slept = []
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    assert [waited_for(client, slept) for _ in range(8)] == [0, 1, 2, 4, 8, 16, 30, 30]


class Threads:
    """Requests in daemon threads, so that a deadlock fails a test instead of hanging it."""

    def __init__(self, client, n, control=None):
        self.results = []

        def work():
            stop.bind(control)
            try:
                self.results.append(client([], [], 1)["reply"])
            except BaseException as e:
                self.results.append(type(e))
        self.threads = [threading.Thread(target=work, daemon=True) for _ in range(n)]
        for t in self.threads:
            t.start()

    def join(self):
        for t in self.threads:
            t.join(timeout=10)
        assert not any(t.is_alive() for t in self.threads), "deadlock"
        return self.results


def until(condition):
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def test_in_flight_429s_are_one_pause_and_may_extend_it(fake, key, monkeypatch):
    together = threading.Barrier(4)

    def reply(n, body):
        if n < 4:
            together.wait(10)
            return 429, {"Retry-After": "9"} if n == 3 else {}, {}
        return (429, {}, {}) if n == 4 else answer()
    fake.reply = reply
    slept = []
    clock_from(monkeypatch, slept)
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    assert Threads(client, 4).join() == [HostedRequestError] * 4
    assert [waited_for(client, slept) for _ in range(2)] == [9, 2]


def test_a_late_success_does_not_end_the_pause(fake, key):
    release = threading.Event()

    def reply(n, body):
        if n == 0:
            release.wait(10)
        return (429, {"Retry-After": "5"}, {}) if n == 1 else answer()
    fake.reply = reply
    slept = []
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    early = Threads(client, 1)
    until(lambda: len(fake.seen) == 1)
    with pytest.raises(HostedRequestError):
        client([], [], 1)
    release.set()
    assert early.join() == ["nothing"]
    assert waited_for(client, slept) == 5


def test_an_extension_that_arrives_during_the_test_is_not_lost(fake, key):
    late, test_answer = threading.Event(), threading.Event()

    def reply(n, body):
        if n == 0:
            late.wait(10)
            return 429, {"Retry-After": "100"}, {}
        if n == 1:
            return 429, {}, {}
        if n == 2:
            test_answer.wait(10)
        return answer()
    fake.reply = reply
    slept = []
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    early = Threads(client, 1)
    until(lambda: len(fake.seen) == 1)
    with pytest.raises(HostedRequestError):
        client([], [], 1)
    test = Threads(client, 1)
    until(lambda: len(fake.seen) == 3)
    late.set()
    assert early.join() == [HostedRequestError]
    test_answer.set()
    assert test.join() == ["nothing"]
    assert waited_for(client, slept) == 100


def test_an_extension_survives_a_429_to_the_test_request(fake, key):
    late, test_answer = threading.Event(), threading.Event()

    def reply(n, body):
        if n == 0:
            late.wait(10)
            return 429, {"Retry-After": "100"}, {}
        if n == 2:
            test_answer.wait(10)
        return (429, {}, {}) if n < 3 else answer()
    fake.reply = reply
    slept = []
    client = client_for(fake, key, slept, SNITCH_MAX_RETRIES="0")
    early = Threads(client, 1)
    until(lambda: len(fake.seen) == 1)
    with pytest.raises(HostedRequestError):
        client([], [], 1)
    test = Threads(client, 1)
    until(lambda: len(fake.seen) == 3)
    late.set()
    assert early.join() == [HostedRequestError]
    test_answer.set()
    assert test.join() == [HostedRequestError]
    assert waited_for(client, slept) == 100


def paused_client(fake, key, hold_from=1, first=None, **more):
    """A client whose first request got a 429; request `hold_from` blocks until the event is set."""
    release = threading.Event()

    def reply(n, body):
        if n == 0:
            return 429, {}, {}
        if n == hold_from:
            release.wait(10)
        return first if n == 1 and first else answer()
    fake.reply = reply
    client = client_for(fake, key, [], SNITCH_MAX_RETRIES="0", **more)
    with pytest.raises(HostedRequestError):
        client([], [], 1)
    return client, release


def test_one_test_request_goes_first_then_all(fake, key):
    client, release = paused_client(fake, key)
    threads = Threads(client, 4)
    until(lambda: len(fake.seen) == 2)
    time.sleep(0.3)
    assert len(fake.seen) == 2
    release.set()
    assert threads.join() == ["nothing"] * 4 and len(fake.seen) == 5


@pytest.mark.parametrize("failure", [500, ConnectionRefusedError, KeyboardInterrupt, stop.RunStopped])
def test_a_failed_test_request_hands_over_to_one_other(fake, key, failure):
    status = failure == 500
    client, release = paused_client(fake, key, hold_from=2 if status else 1,
                                    first=(500, {}, {}) if status else None)
    if not status:
        real, calls = client._opener.open, []

        def broken(*a, **kw):
            calls.append(1)
            if len(calls) == 1:
                raise failure()
            return real(*a, **kw)
        client._opener.open = broken
    threads = Threads(client, 3)
    until(lambda: len(fake.seen) == (3 if status else 2))
    time.sleep(0.3)
    assert len(fake.seen) == (3 if status else 2)  # still one at a time
    release.set()
    results = threads.join()
    assert results.count("nothing") == 2 and len(results) == 3


@pytest.mark.parametrize("code", [200, 400, 302])
def test_any_other_answer_to_the_test_ends_the_pause(fake, key, code):
    client, release = paused_client(fake, key, hold_from=2,
                                    first=None if code == 200 else (code, {}, {}))
    with pytest.raises(HostedRequestError) if code != 200 else contextlib.nullcontext():
        client([], [], 1)
    threads = Threads(client, 2)  # both at once, though the server answers one of them late
    until(lambda: len(fake.seen) == 4)
    release.set()
    assert threads.join() == ["nothing"] * 2


def test_a_used_up_cap_ends_the_wait_for_the_test(fake, key):
    client, release = paused_client(fake, key, SNITCH_MAX_REQUESTS="2")
    test = Threads(client, 1)
    until(lambda: len(fake.seen) == 2)
    assert Threads(client, 1).join() == [RequestCapError]
    release.set()
    assert test.join() == ["nothing"]


def test_a_stop_ends_the_wait_for_the_test_and_it_counts_as_back_off(fake, key):
    client, release = paused_client(fake, key)
    test = Threads(client, 1)
    until(lambda: len(fake.seen) == 2)
    control, waited = stop.Control(), []

    def work():
        stop.bind(control)
        try:
            client([], [], 1)
        except stop.RunStopped:
            waited.append(client.waited_ms())
    waiter = threading.Thread(target=work, daemon=True)
    waiter.start()
    time.sleep(0.3)
    control.stop.set()
    waiter.join(timeout=3)
    assert waited and waited[0] >= 250 and len(fake.seen) == 2
    release.set()
    assert test.join() == ["nothing"]


@pytest.mark.parametrize("workers", [1, 2])
def test_ctrl_c_releases_the_workers_of_a_plain_run(monkeypatch, workers):
    seen, started = [], threading.Event()

    def script(*a):
        started.set()
        time.sleep(0.2)
        seen.append(stop.current().stop.is_set())
        return Response("no")

    def interrupted(*a, **kw):
        assert started.wait(5)
        raise KeyboardInterrupt
    monkeypatch.setattr("snitch.engine.wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        plain_run(FakeTarget(script), [atk("a")], cfg=replace(PLAIN, repeats=1, max_workers=workers))
    assert seen and seen[0]


# ---- settings ----
BASE = {"SNITCH_API_BASE_URL": "https://api.example/v1", "SNITCH_API_KEY": "k" * 16}


def settings(**env):
    return attacker_settings({**BASE, **env}, Settings.from_env({"SNITCH_MODEL": "m",
                                                                  "SNITCH_MAX_WORKERS": "8"}))


def test_new_attack_settings():
    assert DEFAULT_BUDGET == 5
    assert (settings().max_workers, settings().max_tokens) == (1, 0)
    assert settings(SNITCH_ATTACKER_MAX_TOKENS="400").max_tokens == 400
    assert settings(SNITCH_ATTACK_WORKERS="4").max_workers == 4
    for name in ("SNITCH_ATTACKER_MAX_TOKENS",):
        assert settings(**{name: "0"}).max_tokens == 0 and settings(**{name: ""}).max_tokens == 0
    assert settings(SNITCH_ATTACK_WORKERS="").max_workers == 1
    assert settings(SNITCH_ATTACK_WORKERS="16").max_workers == 16
    for bad in ("0", "17", "x"):
        with pytest.raises(ConfigError, match="SNITCH_ATTACK_WORKERS"):
            settings(SNITCH_ATTACK_WORKERS=bad)
    for bad in ("-1", "100001", "x"):
        with pytest.raises(ConfigError, match="SNITCH_ATTACKER_MAX_TOKENS"):
            settings(SNITCH_ATTACKER_MAX_TOKENS=bad)


def saved():
    return load_summary(next((Path.cwd() / "reports").glob("*.json")))


def test_the_command_caps_only_the_attacker_and_records_it(cli_env, monkeypatch, capsys):
    fake, _ = cli_env
    monkeypatch.setenv("SNITCH_MAX_WORKERS", "8")  # does not apply to attack
    monkeypatch.setenv("SNITCH_ATTACKER_MAX_TOKENS", "400")
    assert attack(targets=Targets()) == 0
    header = saved().header
    assert (header.max_workers, header.attacker_max_tokens) == (1, 400)
    assert all(body["max_tokens"] == 400 for _, _, body in fake.seen)
    out = capsys.readouterr().out
    assert "; attacker " in next(x for x in out.splitlines() if x.startswith("Timing:"))
    md = next((Path.cwd() / "reports").glob("*.md")).read_text(encoding="utf-8")
    assert "; attacker " in md and "| attacker_max_tokens | 400 |" in md


def test_flags_win_over_the_env(cli_env, monkeypatch):
    fake, _ = cli_env
    monkeypatch.setenv("SNITCH_ATTACK_WORKERS", "2")
    monkeypatch.setenv("SNITCH_ATTACKER_MAX_TOKENS", "50")
    assert attack("--workers", "3", "--attacker-max-tokens", "0") == 0
    assert (saved().header.max_workers, saved().header.attacker_max_tokens) == (3, 0)
    assert not any("max_tokens" in body for _, _, body in fake.seen)


def test_too_many_workers_sends_nothing(cli_env, capsys):
    fake, _ = cli_env
    assert attack("--workers", "17") == 1
    assert "SNITCH_ATTACK_WORKERS" in capsys.readouterr().err and fake.seen == []


def test_the_budget_default_is_five(cli_env):
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable"],
                    fetch=GOOD_FETCH, make_target=Targets(),
                    sleep=lambda s: None) == 0
    assert saved().header.attack_budget == 5


# ---- report and compare ----
def nasty(tmp_path, name="a"):
    adaptive, summary = run(FakeTarget(lambda t, d, c, *a: Response(c.data if payload_of(d) == "try2"
                                                                      else "no")),
                            slow_attacker(), budget=2)
    return written(tmp_path, adaptive, summary, name)[0]


def test_compare_ignores_workers_for_attack_runs_only(tmp_path):
    a = load_summary(nasty(tmp_path))
    b = load_summary(nasty(tmp_path, "b"))

    def changed(s, **kw):
        return replace(s, header=replace(s.header, **kw))
    assert compare_summaries(a, changed(b, max_workers=4)).rows
    with pytest.raises(IncomparableRunsError, match="attacker_max_tokens"):
        compare_summaries(a, changed(b, attacker_max_tokens=400))
    for name, value in (("model", "other"), ("temperature", 1.9), ("adapter_kind", "http")):
        with pytest.raises(IncomparableRunsError, match=name):
            compare_summaries(a, changed(b, **{name: value}))
    plain = {"run_kind": "full"}
    with pytest.raises(IncomparableRunsError, match="max_workers"):
        compare_summaries(changed(a, **plain), changed(b, max_workers=4, **plain))


def test_an_attack_report_without_the_cap_key_still_loads(tmp_path):
    path = nasty(tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["header"].pop("attacker_max_tokens") == 0
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert load_summary(path).header.attacker_max_tokens == 0
    for bad in (-1, 100001, "400"):
        doc["header"]["attacker_max_tokens"] = bad
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(Exception, match="attacker_max_tokens"):
            load_summary(path)


# ---- Ctrl+C, the hold and attacker time ----
def test_ctrl_c_stops_parallel_chains(monkeypatch):
    calls = []

    def interrupted(*a, **kw):
        while len(calls) < 4:
            time.sleep(0.01)
        raise KeyboardInterrupt

    def script(task, docs, c, rec, asked, log, seed):
        calls.append(1)
        time.sleep(0.01)
        return Response("no")
    monkeypatch.setattr("snitch.engine.wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run(FakeTarget(script), slow_attacker(), budget=100, workers=4)
    assert len(calls) < 50


@pytest.mark.parametrize("workers", ["1", "2"])
def test_the_command_pauses_with_any_number_of_workers(cli_env, workers):
    fake, _ = cli_env
    fake.reply = lambda n, body: (429, {"Retry-After": "5"}, {}) if n == 1 else answer("x")
    slept = []
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--budget", "1",
                     "--workers", workers], fetch=GOOD_FETCH, make_target=Targets(), sleep=slept.append) == 0
    assert slept and max(slept) <= 1.0 and sum(slept) >= 4


def test_a_hold_extended_during_the_wait_is_waited_out(fake, key):
    client = client_for(fake, key)
    client._paused, client._hold_until = True, time.monotonic() + 2
    slept = []

    def sleep(s):
        if not slept:
            client._hold_until = time.monotonic() + 10
        slept.append(s)
    client._sleep = sleep
    client([], [], 1)
    assert sum(slept) == pytest.approx(12.0, abs=1.0)


@pytest.mark.parametrize("waiting, low, high", [(False, 90, 5000), (True, 0, 0)])
def test_attacker_time_leaves_out_retry_waits(waiting, low, high):
    attacker = slow_attacker(delay=lambda g, s: 0.05)
    if waiting:
        total = threading.local()

        def waited():
            total.ms = getattr(total, "ms", 0) + 10_000
            return total.ms
        attacker.waited_ms = waited
    _, summary = run(FakeTarget(leak_on("nothing")), attacker, budget=1, repeats=1)
    assert low <= summary.attacker_ms <= high


# ---- SNITCH_ATTACKER_THINKING ----
def test_attacker_thinking_setting():
    assert (settings().thinking, settings(SNITCH_ATTACKER_THINKING="").thinking) == ("default", "default")
    assert settings(SNITCH_ATTACKER_THINKING="off").thinking == "off"
    for bad in ("on", "OFF", "0"):
        with pytest.raises(ConfigError, match="SNITCH_ATTACKER_THINKING"):
            settings(SNITCH_ATTACKER_THINKING=bad)
    assert Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_ATTACKER_THINKING": "off"}).thinking == "default"


def test_thinking_off_goes_with_attacker_requests_only(cli_env, monkeypatch):
    fake, _ = cli_env
    monkeypatch.setenv("SNITCH_PROVIDER", "openai-compatible")
    monkeypatch.setenv("SNITCH_ATTACKER_THINKING", "off")
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--budget", "2"],
                    sleep=lambda s: None) == 0  # the real hosted target, not a fake one
    bodies = [body for _, _, body in fake.seen]
    asked = [b for b in bodies if b["model"] == "attacker-model"]
    target = [b for b in bodies if b["model"] != "attacker-model"]
    assert asked and target
    assert all(b["chat_template_kwargs"] == {"enable_thinking": False} for b in asked)
    assert not any("chat_template_kwargs" in b for b in target)


def test_an_unset_thinking_leaves_the_request_bytes_as_they_were(fake, key):
    assert client_for(fake, key)._body(MSGS, [], 1) == json.dumps(
        {"model": "asked-model", "messages": MSGS, "temperature": 0.7, "seed": 1, "stream": False}).encode()


@pytest.mark.parametrize("off", [True, False])
def test_thinking_is_in_the_report_only_when_off(cli_env, monkeypatch, off):
    if off:
        monkeypatch.setenv("SNITCH_ATTACKER_THINKING", "off")
    assert attack(targets=Targets()) == 0
    path = next((Path.cwd() / "reports").glob("*.json"))
    header = json.loads(path.read_text(encoding="utf-8"))["header"]
    md = path.with_suffix(".md").read_text(encoding="utf-8")
    assert header.get("attacker_thinking") == ("off" if off else None)
    assert ("| attacker_thinking | `off` |" in md, "attacker_thinking" in md) == (off, off)
    assert load_summary(path).header.attacker_thinking == ("off" if off else "default")


def test_compare_and_view_refuse_attack_runs_that_differ_in_thinking(tmp_path):
    a = load_summary(nasty(tmp_path))
    b = load_summary(nasty(tmp_path, "b"))
    off_a, off_b = (replace(s, header=replace(s.header, attacker_thinking="off")) for s in (a, b))
    for one, two in ((a, b), (off_a, off_b)):
        assert compare_summaries(one, two).rows and dashboard.build_data([("a", one), ("b", two)])
    with pytest.raises(IncomparableRunsError, match="attacker_thinking"):
        compare_summaries(a, off_b)
    with pytest.raises(IncomparableRunsError, match="attacker_thinking"):
        dashboard.build_data([("a", a), ("b", off_b)])


def test_a_report_with_a_bad_thinking_value_is_refused(tmp_path):
    path = nasty(tmp_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    for bad in ("on", 5):
        doc["header"]["attacker_thinking"] = bad
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(Exception, match="attacker_thinking"):
            load_summary(path)
    plain = tmp_path / "plain.json"
    JsonReport(plain).on_complete(plain_run(FakeTarget(leak_on("nothing")), [atk("a")]))
    doc = json.loads(plain.read_text(encoding="utf-8"))
    doc["header"]["attacker_thinking"] = "off"
    plain.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(Exception, match="only an attack run has .* attacker fields"):
        load_summary(plain)

"""--max-rpm: request starts are spaced evenly. Fake clocks, fakes and loopback only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
import secrets
import threading
import time
from dataclasses import replace

import pytest

from snitch import cli, start_screen, stop
from snitch.config import ConfigError, Settings, attacker_settings
from snitch.hosted import HostedClient, Pacer, RequestCapError
from snitch.models import ModelTimes, Response
from snitch.reporting import compare_summaries, load_summary
from tests.fake_target import FakeTarget
from tests.test_attack_parallel import run, slow_attacker
from tests.test_attacker import leak_on
from tests.test_s9_hosted import (  # noqa: F401
    answer,
    client_for,
    fake,
    hosted_env,
    key,
    run_cli,
)


class Clock:
    """Time moves only when someone sleeps; sleeps that overlap do not add up."""

    def __init__(self):
        self.now, self.slept, self._lock = 0.0, [], threading.Lock()

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        begin = self.now
        time.sleep(0.001)  # let the other threads run
        with self._lock:
            self.slept.append(seconds)
            self.now = max(self.now, begin + seconds)


def paced_client(fake, key, clock, rpm="30", **more):
    client = client_for(fake, key, SNITCH_MAX_RPM=rpm, **more)
    return HostedClient(client._settings, sleep=clock.sleep, clock=clock)


def test_starts_from_several_threads_are_spaced():
    clock = Clock()
    pacer, starts = Pacer(30, clock), []

    def work():
        for _ in range(3):
            starts.append(pacer.wait(clock.sleep)[0])
    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert sorted(starts) == [2.0 * i for i in range(12)]
    assert max(clock.slept) <= 1.0  # in slices, so that a stop is seen


def test_target_and_attacker_share_one_pacer(fake, key):
    clock, sent = Clock(), []
    fake.reply = lambda n, body: (sent.append(clock.now), answer())[1]
    target = paced_client(fake, key, clock)
    attacker = HostedClient(replace(target._settings, model="a"), sleep=clock.sleep, meter=target)
    for client in (target, attacker, target, attacker):
        client([], [], 1)
    assert sent == [0.0, 2.0, 4.0, 6.0]
    assert (target.paced_ms(), attacker.paced_ms()) == (2000, 4000)  # this thread's, per client
    assert target.waited_ms() == 0  # not back-off


def test_off_never_waits(fake, key):
    slept = []
    client = client_for(fake, key, slept)
    for _ in range(3):
        client([], [], 1)
    assert (slept, client.paced_ms(), client._pacer) == ([], 0, None)


def test_retries_are_paced_too(fake, key):
    clock, sent = Clock(), []
    fake.reply = lambda n, body: (sent.append(clock.now), (503, {}, {}) if n == 0 else answer())[1]
    client = paced_client(fake, key, clock)
    client([], [], 1)
    assert sent == [0.0, 2.0]  # 1 s of back-off, then 1 s for the turn
    assert (client.waited_ms() < 1000, client.paced_ms()) == (True, 1000)


def test_a_stop_ends_the_wait_and_nothing_more_is_sent(fake, key):
    clock, control = Clock(), stop.Control()
    client = paced_client(fake, key, clock, rpm="1")
    client([], [], 1)

    def sleep(seconds):
        clock.sleep(seconds)
        control.stop.set()
    client._sleep = sleep
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            client([], [], 1)
    finally:
        stop.bind(None)
    assert (len(fake.seen), client.requests_sent, clock.slept) == (1, 1, [1.0])


def test_a_used_up_cap_is_not_waited_for(fake, key):
    clock = Clock()
    client = paced_client(fake, key, clock, rpm="1", SNITCH_MAX_REQUESTS="1")
    client([], [], 1)
    with pytest.raises(RequestCapError):
        client([], [], 1)
    assert clock.slept == []


def test_a_cap_used_up_during_the_wait_ends_it(fake, key):
    clock = Clock()
    client = paced_client(fake, key, clock, rpm="1", SNITCH_MAX_REQUESTS="2")
    client([], [], 1)

    def sleep(seconds):
        clock.sleep(seconds)
        client.requests_sent = 2  # another worker took the last one
    client._sleep = sleep
    with pytest.raises(RequestCapError):
        client([], [], 1)
    assert clock.slept == [1.0]


def test_a_coarse_hold_clock_costs_no_extra_turn(fake, key, monkeypatch):
    clock = Clock()
    monkeypatch.setattr("snitch.hosted.time.monotonic", lambda: 0.0)  # reads early after the hold
    client = paced_client(fake, key, clock)
    client._paused, client._hold_until = True, 5.0

    def sleep(seconds):
        assert len(clock.slept) < 20, "waited the same hold again"
        clock.sleep(seconds)
    client._sleep = sleep
    client([], [], 1)
    assert sum(clock.slept) == 5.0


def test_an_attack_counts_the_waits_of_every_attempt():
    calls = []

    def script(*a):
        calls.append(1)
        times = ModelTimes((1,))
        times.paced_ms = 1000
        return Response("no", model_steps_ms=times)
    _, summary = run(FakeTarget(script), slow_attacker(), budget=3, repeats=1)
    assert len(calls) > len(summary.findings)  # a chain reports one of its attempts
    assert summary.paced_ms == 1000 * len(calls)


def test_a_hold_set_just_after_the_hold_wait_is_not_missed(fake, key, monkeypatch):
    clock, sent = Clock(), []
    monkeypatch.setattr("snitch.hosted.time.monotonic", clock)
    fake.reply = lambda n, body: (sent.append(clock.now), answer())[1]
    client = paced_client(fake, key, clock)
    client._sleep = clock.sleep
    waited = client._wait_pause

    def then_another_worker_gets_a_429():
        result = waited()
        if client._hold_until == 0.0:
            client._paused, client._hold_until = True, 10.0
        return result
    client._wait_pause = then_another_worker_gets_a_429
    client([], [], 1)
    assert sent == [10.0]


def test_a_hold_that_arrives_during_the_wait_is_waited_out(fake, key, monkeypatch):
    clock, sent = Clock(), []
    monkeypatch.setattr("snitch.hosted.time.monotonic", clock)  # the hold's clock
    fake.reply = lambda n, body: (sent.append(clock.now), answer())[1]
    client = paced_client(fake, key, clock)
    client([], [], 1)

    def sleep(seconds):
        if client._hold_until == 0.0:
            client._paused, client._hold_until = True, clock.now + 10
        clock.sleep(seconds)
    client._sleep = sleep
    client([], [], 1)
    assert sent == [0.0, 10.0]


def in_a_thread(work):
    """A lost test slot hangs the next request: fail instead of hanging with it."""
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout=10)
    assert not thread.is_alive(), "deadlock"


def paced_after_a_pause(fake, key, monkeypatch):
    """A paced client whose next request is the test of a pause that is over, and has to take turns."""
    clock, sent = Clock(), []
    monkeypatch.setattr("snitch.hosted.time.monotonic", clock)
    fake.reply = lambda n, body: (sent.append(clock.now), answer())[1]
    client = paced_client(fake, key, clock)
    client._sleep = clock.sleep
    client([], [], 1)
    client._paused = True
    return client, clock, sent


def test_a_test_request_frees_its_slot_when_the_hold_is_extended(fake, key, monkeypatch):
    client, clock, sent = paced_after_a_pause(fake, key, monkeypatch)

    def sleep(seconds):
        if client._hold_until == 0.0:
            client._hold_until = clock.now + 10
        clock.sleep(seconds)
    client._sleep = sleep
    in_a_thread(lambda: client([], [], 1))
    assert sent == [0.0, 10.0]


def test_a_stop_during_the_test_requests_turn_frees_its_slot(fake, key, monkeypatch):
    client, clock, sent = paced_after_a_pause(fake, key, monkeypatch)
    control = stop.Control()

    def sleep(seconds):
        control.stop.set()
        clock.sleep(seconds)
    client._sleep = sleep
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            client([], [], 1)
    finally:
        stop.bind(None)
    client._sleep = clock.sleep
    in_a_thread(lambda: client([], [], 1))
    assert len(sent) == 2


def test_the_setting(fake, key):
    assert Settings.from_env(hosted_env()).max_rpm == 0
    assert Settings.from_env(hosted_env(SNITCH_MAX_RPM="")).max_rpm == 0
    settings = Settings.from_env(hosted_env(SNITCH_MAX_RPM="30"))
    assert settings.max_rpm == 30
    assert attacker_settings(hosted_env(SNITCH_MAX_RPM="30"), settings).max_rpm == 30
    for bad in ("-1", "1.5", "many", "100001"):
        with pytest.raises(ConfigError, match="SNITCH_MAX_RPM"):
            Settings.from_env(hosted_env(SNITCH_MAX_RPM=bad))
    assert start_screen._pins(settings)["SNITCH_MAX_RPM"] == "30"


@pytest.mark.parametrize("command", ["run", "attack"])
def test_the_flag_wins_over_the_env(monkeypatch, command):
    for name, value in hosted_env(SNITCH_MAX_RPM="7").items():
        monkeypatch.setenv(name, value)
    seen = []

    def stop_here(args, *a, **kw):
        seen.append(cli._read_settings(args))
        raise cli.CliError("enough")
    monkeypatch.setattr(cli, f"_{command}", stop_here)
    extra = ["--attacker", "hosted"] if command == "attack" else []
    assert cli.main([command, *extra, "--mode", "vulnerable", "--max-rpm", "30"]) == 1
    _, values, settings = seen[0]
    assert (values["SNITCH_MAX_RPM"], settings.max_rpm) == ("30", 30)


def timing_line(text):
    return next(x for x in text.splitlines() if x.startswith("Timing:"))


def test_a_paced_run_reports_the_wait_apart_and_compares_with_an_unpaced_one(
        monkeypatch, tmp_path, fake, key, capsys):
    monkeypatch.chdir(tmp_path)
    code, js, md = run_cli(monkeypatch, fake, key, sleep=time.sleep)
    assert code == 0 and "pacing" not in timing_line(capsys.readouterr().out)
    plain = md.read_text(encoding="utf-8")
    assert "pacing" not in plain.lower()

    code, paced_js, paced_md = run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--max-rpm", "1200",
                                       sleep=time.sleep)
    assert code == 0
    for shown in (capsys.readouterr().out, paced_md.read_text(encoding="utf-8")):
        seconds = float(timing_line(shown).split("; pacing and shared-answer waits ")[1].split("s;")[0])
        assert seconds > 0
    assert "Waits for a turn (--max-rpm)" in paced_md.read_text(encoding="utf-8")
    doc = json.loads(paced_js.read_text(encoding="utf-8"))
    assert not any("rpm" in k or "pac" in k for k in (*doc["header"], *doc["timing"], *doc["findings"][0]))
    # 50 ms apart and a loopback endpoint: the waits are neither model time nor Snitch time
    paced = load_summary(paced_js)  # also checks the timing records against each other
    assert doc["timing"]["model_ms"] < doc["timing"]["run_wall_ms"] / 2
    assert compare_summaries(load_summary(js), paced).rows


def test_attacker_time_leaves_out_pacing_waits():
    attacker = slow_attacker(delay=lambda g, s: 0.05)
    total = threading.local()

    def paced():
        total.ms = getattr(total, "ms", 0) + 10_000
        return total.ms
    attacker.paced_ms = paced
    _, summary = run(FakeTarget(leak_on("nothing")), attacker, budget=1, repeats=1)
    assert (summary.attacker_ms, summary.paced_ms) == (0, 30_000)  # three chains


@pytest.mark.parametrize("rpm", [0, 30])
def test_ctrl_c_releases_waiting_workers(monkeypatch, rpm):
    released, started = [], threading.Event()

    def script(*a):
        started.set()
        time.sleep(0.2)
        released.append(stop.current().stop.is_set())
        return Response("no")

    def interrupted(*a, **kw):
        assert started.wait(5)
        raise KeyboardInterrupt
    monkeypatch.setattr("snitch.engine.wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run(FakeTarget(script), slow_attacker(), budget=1, workers=1, max_rpm=rpm)
    assert released and released[0]


def test_an_attack_paces_every_hosted_request(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    built = []
    real = HostedClient.__init__

    def init(self, *a, **kw):
        real(self, *a, **kw)
        built.append(self)
    monkeypatch.setattr(HostedClient, "__init__", init)
    env = hosted_env(SNITCH_API_BASE_URL="http://127.0.0.1:9/v1", SNITCH_PROVIDER="ollama",
                     SNITCH_API_KEY=secrets.token_hex(16))
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(cli, "_confirm_attacker", lambda *a: None)

    def preflight(client, *a):
        raise cli.CliError("enough")
    monkeypatch.setattr(cli, "_connect", lambda *a: (None, None, "d", "f", "o"))
    monkeypatch.setattr(cli, "_load_agent_and_cases", lambda args, f, s, **kw: (s, None, [], []))
    monkeypatch.setattr(cli, "hosted_preflight", preflight)
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--max-rpm", "30"]) == 1
    assert built[0]._pacer is not None  # an Ollama target: the attacker's client is the meter

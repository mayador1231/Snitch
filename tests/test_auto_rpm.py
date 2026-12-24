"""--auto-rpm: the request rate adjusts itself to 429s. Off by default. Fake clocks and loopback only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
from dataclasses import replace

import pytest

from snitch import cli
from snitch.config import MAX_RPM, ConfigError, Settings, attacker_settings
from snitch.hosted import HostedClient, HostedRequestError, Pacer
from snitch.reporting import ReportFormatError, _attack_console, _attack_markdown, load_summary
from tests.rep_helpers import four_forms
from tests.test_attacker import attack, cli_env  # noqa: F401
from tests.test_pacing import Clock, paced_client
from tests.test_s9_hosted import answer, client_for, fake, hosted_env, key, run_cli  # noqa: F401


def clean_minutes(pacer, n=1):
    for _ in range(n):
        for _ in range(pacer.rpm):
            pacer.answered()


def test_it_climbs_one_tenth_per_clean_minute_and_at_least_one():
    pacer = Pacer(30, ceiling=1000)
    for _ in range(29):
        pacer.answered()
    assert pacer.rpm == 30  # not a full minute's worth yet
    pacer.answered()
    assert pacer.rpm == 33
    small = Pacer(5, ceiling=1000)
    clean_minutes(small)
    assert small.rpm == 6


def test_it_never_climbs_above_the_ceiling():
    pacer = Pacer(30, ceiling=34)
    clean_minutes(pacer, 20)
    assert pacer.rpm == 34


def test_a_pause_lowers_it_to_seven_tenths_and_at_least_one():
    pacer = Pacer(100, ceiling=1000)
    pacer.slowed()
    assert pacer.rpm == 70
    for _ in range(20):
        pacer.slowed()
    assert pacer.rpm == 1
    clean_minutes(pacer)
    assert pacer.rpm == 1  # nine tenths of the rate that failed is below one: it holds
    clean_minutes(pacer, 9)
    assert pacer.rpm == 2


def test_the_failed_rate_holds_it_at_nine_tenths_for_ten_clean_minutes():
    pacer = Pacer(100, ceiling=1000)
    pacer.slowed()
    seen = []
    for _ in range(11):
        clean_minutes(pacer)
        seen.append(pacer.rpm)
    assert seen == [77, 84, 90, 90, 90, 90, 90, 90, 90, 99, 108]


def test_a_pause_restarts_the_minute():
    pacer = Pacer(30, ceiling=1000)
    for _ in range(29):
        pacer.answered()
    pacer.slowed()  # 21
    for _ in range(20):
        pacer.answered()
    assert pacer.rpm == 21


def test_without_a_ceiling_the_gap_is_constant():
    clock = Clock()
    pacer, starts = Pacer(30, clock), []
    for _ in range(4):
        starts.append(pacer.wait(clock.sleep)[0])
        clean_minutes(pacer, 2)
        pacer.slowed()
    assert (pacer.rpm, starts) == (30, [0.0, 2.0, 4.0, 6.0])


def test_the_gap_follows_the_rate():
    clock = Clock()
    pacer = Pacer(30, clock, ceiling=1000)
    pacer.wait(clock.sleep)
    pacer.slowed()  # 21, from the next start on
    starts = [pacer.wait(clock.sleep)[0] for _ in range(2)]
    assert starts == [2.0, 2.0 + 60 / 21]


@pytest.mark.parametrize("more, start, ceiling", [
    ({}, None, None), ({"SNITCH_MAX_RPM": "7"}, 7, None),
    ({"SNITCH_AUTO_RPM": "1"}, 30, MAX_RPM), ({"SNITCH_AUTO_RPM": "1", "SNITCH_MAX_RPM": "7"}, 7, MAX_RPM)])
def test_where_the_rate_starts_and_ends(fake, key, more, start, ceiling):
    client = client_for(fake, key, **more)
    pacer = client._pacer
    assert (pacer and pacer.rpm, pacer and pacer.ceiling) == (start, ceiling)
    assert client.usage().get("auto_rpm") == (start if ceiling else None)


def test_answers_count_and_in_flight_429s_lower_it_once(fake, key):
    client = paced_client(fake, key, Clock(), rpm="10", SNITCH_AUTO_RPM="1")
    for _ in range(10):
        client([], [], 1)
    assert client.usage()["auto_rpm"] == 11
    number = client._pause_no
    for _ in range(3):  # sent before the pause began: one pause
        client._rate_limited(number, None)
    assert client._pacer.rpm == 7
    client._rate_limited(client._pause_no, None)  # the test request's 429: a new pause
    assert client._pacer.rpm == 4


def test_a_429_lowers_the_rate_and_a_5xx_counts_nothing(fake, key):
    replies = [(429, {}, {}), (503, {}, {})]
    fake.reply = lambda n, body: replies[n] if n < len(replies) else answer()
    client = paced_client(fake, key, Clock(), rpm="10", SNITCH_AUTO_RPM="1", SNITCH_MAX_RETRIES="5")
    client([], [], 1)
    assert (client._pacer.rpm, client._pacer._answers) == (7, 1)


@pytest.mark.parametrize("auto, rate", [("1", 33), ("0", 30)])
def test_a_given_rate_is_only_where_the_automatic_one_starts(fake, key, auto, rate):
    client = paced_client(fake, key, Clock(), rpm="30", SNITCH_AUTO_RPM=auto)
    for _ in range(30):
        client([], [], 1)
    assert client._pacer.rpm == rate


@pytest.mark.parametrize("argv, said", [
    (["--auto-rpm", "--max-rpm", "6000"], 1), (["--max-rpm", "6000"], 0), (["--auto-rpm"], 0)])
def test_both_given_is_said_once_at_the_start(monkeypatch, tmp_path, fake, key, capsys, argv, said):
    monkeypatch.chdir(tmp_path)
    # a fake clock: --auto-rpm alone starts at 30 a minute, which would really be waited out
    clock, real = Clock(), HostedClient.__init__
    monkeypatch.setattr(HostedClient, "__init__", lambda self, *a, **k: real(self, *a, clock=clock, **k))
    assert run_cli(monkeypatch, fake, key, "--mode", "vulnerable", *argv, sleep=clock.sleep)[0] == 0
    out = capsys.readouterr().out
    assert out.count("6000 per minute is only the starting rate") == said
    assert out.count("the starting rate, not a limit") == said  # no such line with any other number
    assert clock.slept  # the pacer ran, on the fake clock


def test_off_keeps_the_rate_after_a_429(fake, key):
    fake.reply = lambda n, body: (429, {}, {}) if n == 0 else answer()
    client = paced_client(fake, key, Clock(), rpm="10", SNITCH_AUTO_RPM="0")
    client([], [], 1)
    assert client._pacer.rpm == 10 and "auto_rpm" not in client.usage()


def test_clients_in_one_line_and_on_one_meter_share_one_rate(fake, key):
    first = client_for(fake, key, [], SNITCH_AUTO_RPM="1")
    arm = HostedClient(first._settings, line=first)
    attacker = HostedClient(first._settings, meter=first)
    arm._rate_limited(0, None)
    assert [c.usage()["auto_rpm"] for c in (first, arm, attacker)] == [21, 21, 21]
    assert (arm._pacer, attacker._pacer) == (None, None)


def test_the_setting():
    assert Settings.from_env(hosted_env()).auto_rpm is False
    for value, on in (("", False), ("0", False), ("1", True)):
        settings = Settings.from_env(hosted_env(SNITCH_AUTO_RPM=value))
        assert settings.auto_rpm is on
        assert attacker_settings(hosted_env(SNITCH_AUTO_RPM=value), settings).auto_rpm is on
    for bad in ("2", "yes", "true", " 1"):
        with pytest.raises(ConfigError, match="SNITCH_AUTO_RPM"):
            Settings.from_env(hosted_env(SNITCH_AUTO_RPM=bad))
    assert Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_AUTO_RPM": "yes"}).auto_rpm is False  # Ollama


@pytest.mark.parametrize("command", ["run", "attack"])
def test_the_flag_wins_over_the_env(monkeypatch, command):
    for name, value in hosted_env(SNITCH_AUTO_RPM="0").items():
        monkeypatch.setenv(name, value)
    seen = []

    def stop_here(args, *a, **kw):
        seen.append(cli._read_settings(args)[2])
        raise cli.CliError("enough")
    monkeypatch.setattr(cli, f"_{command}", stop_here)
    extra = ["--attacker", "hosted"] if command == "attack" else []
    for flag in ([], ["--auto-rpm"]):
        assert cli.main([command, *extra, "--mode", "vulnerable", *flag]) == 1
    assert [s.auto_rpm for s in seen] == [False, True]


def test_a_run_says_the_rate_was_automatic(monkeypatch, tmp_path, fake, key, capsys):
    monkeypatch.chdir(tmp_path)
    code, js, md = run_cli(monkeypatch, fake, key)
    assert code == 0 and "automatic" not in capsys.readouterr().out + md.read_text(encoding="utf-8")
    assert "auto_rpm" not in json.loads(js.read_text(encoding="utf-8"))["hosted"]

    code, auto_js, auto_md = run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--auto-rpm",
                                     "--max-rpm", "6000")
    assert code == 0
    for shown in (capsys.readouterr().out, auto_md.read_text(encoding="utf-8")):
        assert "; automatic request rate, final 6000 per minute" in shown
    doc = json.loads(auto_js.read_text(encoding="utf-8"))
    assert doc["hosted"]["auto_rpm"] == 6000 and "auto_rpm" not in doc["header"]
    assert load_summary(auto_js).header == load_summary(js).header  # timing only: comparable
    for version, value in ((19, 0), (19, "30"), (19, True), (19, MAX_RPM + 1), (18, 30)):
        four_forms(doc)
        doc["format_version"], doc["hosted"]["auto_rpm"] = version, value
        auto_js.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ReportFormatError, match="hosted section"):
            load_summary(auto_js)


def test_an_attack_with_a_local_target_states_the_attackers_rate(cli_env, capsys):
    assert attack("--auto-rpm", "--max-rpm", "6000") == 0
    said = "6000 per minute is only the starting rate"
    line = "Attacker requests: automatic request rate, final 6000 per minute"
    js = next(cli.Path("reports").glob("*.json"))
    out = capsys.readouterr().out
    assert out.count(said) == 1 and line in out and line in js.with_suffix(".md").read_text(encoding="utf-8")
    assert load_summary(js).attack["usage"]["auto_rpm"] == 6000
    doc = json.loads(js.read_text(encoding="utf-8"))
    doc["attack"]["usage"]["auto_rpm"] = 0
    js.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError, match="attack"):
        load_summary(js)


def test_clean_minutes_start_again_after_a_429():
    pacer = Pacer(100, ceiling=1000)
    pacer.slowed()
    clean_minutes(pacer, 9)
    pacer.slowed()  # 90 failed
    clean_minutes(pacer, 5)
    assert pacer.rpm == 81  # the nine earlier minutes do not lift the new limit


def test_a_stale_answer_during_a_pause_does_not_raise_the_rate(fake, key):
    client = paced_client(fake, key, Clock(), rpm="10", SNITCH_AUTO_RPM="1")
    number = client._pause_no
    client._rate_limited(number, None)
    for _ in range(20):  # sent before the pause, answered during it
        client._answered(number)
    assert (client._pacer.rpm, client._pacer._answers) == (7, 0)


def test_another_4xx_is_a_real_answer(fake, key):
    fake.reply = lambda n, body: (400, {}, {})
    client = paced_client(fake, key, Clock(), rpm="10", SNITCH_AUTO_RPM="1")
    with pytest.raises(HostedRequestError):
        client([], [], 1)
    assert client._pacer._answers == 1


def test_with_a_hosted_target_the_rate_is_not_said_twice(cli_env):
    assert attack("--auto-rpm", "--max-rpm", "6000") == 0
    s = load_summary(next(cli.Path("reports").glob("*.json")))
    hosted = replace(s, hosted=s.attack["usage"])
    for lines in (_attack_console, _attack_markdown):
        assert "Attacker requests:" in "\n".join(lines(s))
        assert "Attacker requests:" not in "\n".join(lines(hosted))

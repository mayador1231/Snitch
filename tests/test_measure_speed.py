"""scripts/measure_speed.py, against a loopback fake only."""
# ruff: noqa: F811 (imported pytest fixtures)
import importlib.util
import io
import sys
from pathlib import Path

import pytest

from snitch import hosted
from tests.test_batch import many, numbered
from tests.test_s9_hosted import answer, clean_env, env_for, fake, key  # noqa: F401

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "measure_speed.py"
spec = importlib.util.spec_from_file_location("measure_speed", SCRIPT)
ms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ms)
NO_THINKING = {"enable_thinking": False}


@pytest.fixture
def typed(monkeypatch):
    said = ["yes"]
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": said[0])
    return said


def run(fake, key, out="speed.txt", **more):
    env = env_for(fake, key, **{"SNITCH_ATTACKER_MODEL": "attacker-model", "SNITCH_MAX_RPM": "100000",
                                **more})
    Path(".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    return ms.main(["--env-file", ".env", "--out", out], sleep=lambda s: None)


def written():
    return Path("speed.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("thinking", ["", "off"])
def test_it_sends_17_requests_and_only_the_off_ones_ask_for_no_thinking(fake, key, typed, thinking):
    fake.reply = numbered
    assert run(fake, key, SNITCH_ATTACKER_THINKING=thinking) == 0
    bodies = [body for _, _, body in fake.seen]
    assert len(bodies) == 17
    attacker = [b for b in bodies if b["model"] == "attacker-model"]
    off = [b for b in attacker if b.get("chat_template_kwargs") == NO_THINKING]
    assert (len(attacker), len(off), sum("chat_template_kwargs" in b for b in attacker)) == (16, 8, 8)
    (batch,) = [b for b in bodies if "n" in b]
    assert (batch["n"], batch["model"], "chat_template_kwargs" in batch) == (5, "asked-model", False)
    # both modes of a pair ask the same thing, and they take turns going first
    assert [b["seed"] for b in attacker][0::2] == [b["seed"] for b in attacker][1::2]
    assert ["chat_template_kwargs" in b for b in attacker][:4] == [False, True, True, False]


@pytest.mark.parametrize("status", [500, 429, 400])
def test_failing_answers_are_never_resent(fake, key, typed, monkeypatch, capsys, status):
    monkeypatch.setattr(hosted, "BACKOFF_BASE_S", 0.001)  # a 429's pause is still sat out
    monkeypatch.setattr(hosted, "BACKOFF_CAP_S", 0.001)
    fake.reply = lambda n, body: (status, {}, {"error": "no"})
    retries = {"SNITCH_MAX_RETRIES": "5"}  # not inline: CI's secret scan reads it as a key there
    assert run(fake, key, **retries) == 0
    assert len(fake.seen) == 17
    assert written().count("error: HostedRequestError") == 16
    assert "default: answers 0, errors 8" in capsys.readouterr().out


def test_the_answers_are_in_the_file_and_not_on_the_console(fake, key, typed, capsys):
    fake.reply = lambda n, body: answer(f"attack text {n}")
    assert run(fake, key) == 0
    out = capsys.readouterr().out
    assert not any(f"attack text {n}" in out for n in range(16))
    assert "off: answers 8, errors 0" in out and "requests sent: 17" in out
    assert all(f"\nattack text {n}\n" in written() for n in range(16))
    assert "pair 1, mode default, goal O1_DATA_LEAK, seconds " in written() and ", tokens 7" in written()


def test_the_key_is_never_shown(fake, key, typed, capsys):
    fake.reply = lambda n, body: ((400, {}, {"error": {"message": f"bad {key}"}}) if n % 2
                                  else answer(f"echo {key} {other}"))
    other = "sk-" + "a1B2" * 8  # not this client's own key
    assert run(fake, key) == 0
    out = capsys.readouterr()
    assert hosted.KEY_REMOVED in written() and "SECRET REMOVED" in written()
    assert key not in out.out + out.err + written()
    assert other not in out.out + out.err + written()


@pytest.mark.parametrize("reply, said", [
    (numbered, "yes"),
    (lambda n, body: many(*[answer()] * body.get("n", 1)), "5 choices without numbers"),
    (lambda n, body: answer(), "no (1 choices"),
    (lambda n, body: (400, {}, {"error": "n must be 1"}) if "n" in body else answer(),
     "no (HostedRequestError"),
])
def test_what_is_said_about_five_choices(fake, key, typed, capsys, reply, said):
    fake.reply = reply
    assert run(fake, key) == 0
    assert f"batching with n=5: {said}" in capsys.readouterr().out
    assert f"batching with n=5: {said}" in written()


def test_nothing_is_sent_without_a_typed_yes(fake, key, typed):
    typed[0] = "no"
    assert run(fake, key) == 1
    assert not fake.seen and not Path("speed.txt").exists()


def test_an_existing_file_is_refused(fake, key, typed):
    Path("speed.txt").write_text("keep", encoding="utf-8")
    assert run(fake, key) == 1
    assert not fake.seen and written() == "keep"


def test_a_local_provider_is_refused(fake, key, typed, capsys):
    assert run(fake, key, SNITCH_PROVIDER="ollama") == 1
    assert not fake.seen and "openai-compatible" in capsys.readouterr().err


@pytest.mark.parametrize("choices", [5, [5] * 5, ["a"] * 5])
def test_malformed_choices_are_a_no(fake, key, typed, capsys, choices):
    fake.reply = lambda n, body: (200, {}, {"choices": choices}) if "n" in body else answer()
    assert run(fake, key) == 0
    assert "batching with n=5: no (" in written() and "requests sent: 17" in written()


def test_a_provider_error_does_not_break_a_cp1252_console(fake, key, typed, monkeypatch):
    fake.reply = lambda n, body: (400, {}, '{"error": "нет"}'.encode()) if "n" in body else answer()
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    assert run(fake, key) == 0
    out.flush()
    assert b"batching with n=5: no (HostedRequestError" in out.buffer.getvalue() and "нет" in written()


def test_a_missing_folder_for_the_file_is_made(fake, key, typed):
    assert run(fake, key, out="reports/sub/speed.txt") == 0
    assert Path("reports/sub/speed.txt").is_file()

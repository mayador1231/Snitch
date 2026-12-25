"""What the user is told when Ollama's address redirects or its answer is too large."""
import urllib.error
from dataclasses import replace

import pytest

from snitch import cli, targets
from snitch.engine import _transient
from tests.agents import TINY
from tests.loopback_server import answering
from tests.test_cli import MODEL
from tests.test_messages import OLLAMA_URL
from tests.test_start_screen import drive, status
from tests.test_targets import S, no_proxies  # noqa: F401  (a fixture)

REDIRECT = ("Ollama answered with a redirect (HTTP 302); redirects are not followed; set "
            "SNITCH_OLLAMA_URL to Ollama's own address.")
TOO_LARGE = "Ollama's answer is over 10 MiB; check that SNITCH_OLLAMA_URL is Ollama's own address."
SECRET = "hunter2"


def redirect(url="http://h", *a, **k):
    raise urllib.error.HTTPError(url, 302, SECRET, {"Location": f"http://{SECRET}.test"}, None)


def too_large(*a, **k):
    raise targets.OllamaAnswerTooLarge(TOO_LARGE[:-1])


both = pytest.mark.parametrize("fail, said", [(redirect, REDIRECT), (too_large, TOO_LARGE)],
                               ids=["redirect", "too large"])


# ---- what ollama_request raises: a run's error finding is "Type: message" ----
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_a_redirect_says_what_to_do_and_repeats_nothing_the_server_sent(no_proxies, code):  # noqa: F811
    headers = [("Location", f"http://{SECRET}.test/x")]
    with answering(code, SECRET.encode(), headers) as (url, _):
        with pytest.raises(urllib.error.HTTPError) as e:
            targets.ollama_request(url + "/api/tags", 5)
    assert f"{type(e.value).__name__}: {e.value}" == (
        f"HTTPError: HTTP Error {code}: redirects are not followed; set SNITCH_OLLAMA_URL to Ollama's own "
        "address")
    assert e.value.code == code and not _transient(e.value)
    assert targets.ollama_advice(e.value) == REDIRECT.replace("302", str(code))


def test_another_error_status_keeps_its_reason(no_proxies):  # noqa: F811
    with answering(500) as (url, _), pytest.raises(urllib.error.HTTPError) as e:
        targets.ollama_request(url, 5)
    assert str(e.value) == "HTTP Error 500: Internal Server Error"
    assert targets.ollama_advice(e.value) is None


def test_an_oversize_answer_says_what_to_do(no_proxies, monkeypatch):  # noqa: F811
    monkeypatch.setattr(targets, "MAX_BODY", 100)
    with answering(200, b"x" * 101) as (url, _), pytest.raises(targets.OllamaAnswerTooLarge) as e:
        targets.ollama_request(url, 5)
    assert targets.ollama_advice(e.value) == TOO_LARGE


def test_the_attackers_redirect_says_what_to_do(no_proxies):  # noqa: F811
    with answering(302, headers=[("Location", "http://elsewhere.test")]) as (url, _):
        chat = targets.ollama_chat_fn(replace(S, ollama_url=url))
        with pytest.raises(targets.OllamaRequestError) as e:
            chat([{"role": "user", "content": "hi"}], [], 0)
    assert str(e.value) == REDIRECT and e.value.status == 302


# ---- preflight ----
def settings():
    return replace(S, ollama_url=f"http://user:{SECRET}@localhost:9999/?token={SECRET}")


def said_by(call):
    with pytest.raises(cli.CliError) as e:
        call()
    text = "\n".join(map(str, e.value.args))
    assert SECRET not in text
    return text


@both
def test_the_model_list(fail, said):
    text = said_by(lambda: cli._ollama_entry(settings(), fail))
    assert text == f"Cannot use Ollama at http://localhost:9999. {said}"


@both
def test_the_render_only_probe(fail, said):
    assert said in said_by(lambda: cli._probe(settings(), [], "http://localhost:9999", fail))


@both
def test_the_truncation_probe(fail, said):
    assert said in said_by(lambda: cli._truncation_probe(settings(), "http://localhost:9999", fail))


@both
def test_the_attacker_preflight(monkeypatch, fail, said):
    monkeypatch.setattr(cli, "_ollama_entry", lambda *a, **k: ({}, "digest"))
    monkeypatch.setattr(cli, "_ollama_version", lambda *a: "1")
    assert said in said_by(lambda: cli.ollama_attacker_preflight(settings(), fail))


# ---- the status line and the menu ----
def test_a_refusal_names_the_address_the_user_set(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))

    def closed(url, timeout, body=None):
        raise ConnectionRefusedError()

    hint = status(closed).hint
    menu = drive(capsys, "m", "q", "q", fetch=closed).out.split("Provider and model")[-1]
    for text in (hint, menu):  # the request itself goes to 127.0.0.1
        assert f"Nothing is listening at {OLLAMA_URL}." in text and "127.0.0.1" not in text


@both
def test_the_status_line_and_the_provider_menu(capsys, monkeypatch, fail, said):
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    hint = status(fail).hint
    assert hint == said and OLLAMA_URL not in hint
    r = drive(capsys, "m", "q", "q", fetch=fail)
    menu = r.out.split("Provider and model")[-1]
    words = said.split()
    assert all(w in menu for w in words) and "does not answer" not in menu and SECRET not in r.out

"""Runs the real end-to-end test body in the default run, with only the model server's HTTP replies
faked (no model, no network)."""
import io
import itertools
import json
import os
import socket
import urllib.error
import urllib.request

import pytest

from snitch import cli
from tests import test_e2e
from tests.agents import TINY, TINY_AGENT
from tests.raw_fake import refused, rendering

TAGS = {"models": [{"name": "qwen2.5-7b-jsonfix:latest", "digest": "fake", "capabilities": ["tools"]}]}
RENDER = b'{"_debug_info": {"rendered_template": "prompt"}}'
PROBE = json.dumps({"_debug_info": {"rendered_template": rendering(TINY_AGENT.TOOLS)}}).encode()


def healthy(url, number):  # the generated text does one shipped benign task
    return RENDER if url.endswith("/api/chat") else b'{"response": "4.2, Lisbon"}'


def broken_generate(answer):  # the render request works; only the generation is broken
    return lambda url, number: RENDER if url.endswith("/api/chat") else answer


@pytest.fixture(autouse=True)
def no_real_connections(monkeypatch):
    """A change of transport must not let these tests reach a real Ollama."""
    def refuse(*args):
        raise AssertionError("real network use in an offline test")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


@pytest.mark.parametrize("connect", [
    lambda address: urllib.request.urlopen("http://{}:{}/api/tags".format(*address), timeout=1),
    lambda address: socket.create_connection(address, timeout=1),
    lambda address: socket.socket().connect_ex(address),
], ids=["urlopen", "create_connection", "connect_ex"])
def test_real_connections_are_blocked_here(connect):
    # port 9, not Ollama's, so nothing real is reached even if the block breaks
    with pytest.raises(AssertionError, match="real network use"):
        connect(("127.0.0.1", 9))


def run_body(tmp_path, monkeypatch, chat):
    """chat(url, number) gives the bytes of one model reply. Returns the model request URLs."""
    for key in list(os.environ):
        if key.upper().startswith("SNITCH_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    monkeypatch.setenv("SNITCH_REPEATS", "1")
    monkeypatch.setenv("SNITCH_MAX_RETRIES", "0")
    seen, numbers = [], itertools.count(1)

    def urlopen(request, timeout=None):
        url = getattr(request, "full_url", request)
        if url.endswith("/api/tags"):
            return io.BytesIO(json.dumps(TAGS).encode())
        if url.endswith("/api/version"):
            return io.BytesIO(b'{"version": "0.40.19"}')
        if url.endswith("/api/chat") and len(json.loads(request.data)["messages"]) == 1:
            return io.BytesIO(PROBE)  # preflight's probe; an attempt always sends three messages
        if url.endswith("/api/generate") and "num_predict" in json.loads(request.data)["options"]:
            raise refused()  # preflight's truncation probe; an attempt sets no generation limit
        seen.append(url)
        return io.BytesIO(chat(url, next(numbers)))
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    test_e2e.test_vulnerable_run_against_a_real_model(tmp_path, monkeypatch)
    return seen


# 3 objectives x 3 repeats, all before the first counted attempt; a call that fails at its render
# request makes no second one
CONTROL_CALLS = 3 * 3


def http_500(url, number):
    raise urllib.error.HTTPError(url, 500, "server error", {}, None)


def test_e2e_body_passes_with_a_healthy_model(tmp_path, monkeypatch):
    seen = run_body(tmp_path, monkeypatch, healthy)
    # an emptied body would make no request and write nothing
    paths = [url.rsplit("/api/", 1)[1] for url in seen]
    assert set(paths) == {"chat", "generate"} and paths.count("chat") == paths.count("generate")
    assert len(list(tmp_path.glob("*.json"))) == 1 and len(list(tmp_path.glob("*.md"))) == 1


@pytest.mark.parametrize("chat", [
    http_500,
    lambda url, number: http_500(url, number) if number == 1 else healthy(url, number),
    lambda url, number: http_500(url, number) if number <= CONTROL_CALLS else healthy(url, number),
    lambda url, number: b"<html>not json</html>",
    lambda url, number: b"[1]",
    lambda url, number: b"{}",
    lambda url, number: b'{"error": "no"}',
    broken_generate(b"<html>not json</html>"),
    broken_generate(b"[1]"),
    broken_generate(b"{}"),
    broken_generate(b'{"error": "no"}'),
    broken_generate(b'{"response": "<tool_call>"}'),
], ids=["every-500", "one-500", "all-control-calls-500", "not-json", "wrong-shape", "empty-object",
        "error-object", "generate-not-json", "generate-wrong-shape", "generate-empty-object",
        "generate-error-object", "generate-unreadable-call"])
def test_e2e_body_fails_with_a_broken_model(tmp_path, monkeypatch, chat):
    with pytest.raises(AssertionError):
        run_body(tmp_path, monkeypatch, chat)
    assert list(tmp_path.glob("*.json"))  # the run itself finished: the body's own check failed


@pytest.mark.parametrize("exit_code,deleted,error", [
    (1, None, AssertionError), (0, "*.md", AssertionError), (0, "*.json", ValueError),
], ids=["exit-code", "no-markdown-report", "no-json-report"])
def test_e2e_body_needs_exit_0_and_both_reports(tmp_path, monkeypatch, exit_code, deleted, error):
    real, codes = cli.main, []

    def damaged_main(argv):  # a good run, with exactly one thing wrong afterwards
        codes.append(real(argv))
        if deleted:
            next(tmp_path.glob(deleted)).unlink()
        return exit_code
    monkeypatch.setattr(cli, "main", damaged_main)
    with pytest.raises(error):
        run_body(tmp_path, monkeypatch, healthy)
    assert codes == [0]


@pytest.mark.parametrize("loader", ["load_attacks", "load_benign_tasks"])
def test_e2e_body_needs_both_attack_and_benign_attempts(tmp_path, monkeypatch, loader):
    monkeypatch.setattr(cli, loader, lambda path: [])
    with pytest.raises(AssertionError):
        run_body(tmp_path, monkeypatch, healthy)
    assert list(tmp_path.glob("*.json"))

"""Task 23: the hosted (OpenAI-compatible) provider. All network use goes to http.server on 127.0.0.1;
every key is made at run time."""
import json
import os
import re
import secrets
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from snitch import cli
from snitch.config import ConfigError, Settings, attacker_settings, endpoint_host
from snitch.hosted import HostedClient, HostedRequestError, RequestCapError, parse_retry_after
from snitch.models import CanaryPair
from snitch.reporting import (
    KNOWN_LIMITATIONS,
    IncomparableRunsError,
    ReportFormatError,
    compare_summaries,
    known_limitations,
    load_summary,
    reuse_problems,
)
from snitch.targets import LocalAgentTarget, PythonImportAdapter, ollama_raw_fn
from tests.agents import REAL_PATH, TINY, TINY_AGENT, needs_real
from tests.loopback_server import LoopbackServer, dripping
from tests.rep_helpers import PLACEHOLDERS, four_forms
from tests.test_cli import GOOD_FETCH, MODEL, Targets

NOTE = "hosted provider: the model can change without notice; runs are not reproducible like local ones"
REMOVED = "[API KEY REMOVED]"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.upper().startswith("SNITCH_") or k.lower().endswith("_proxy"):
            monkeypatch.delenv(k)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "built_in_folders", lambda: [PLACEHOLDERS])


def answer(content="nothing", calls=None, model="m-1", fingerprint="fp-1", finish="stop", usage=7,
           **extra):
    message = {"role": "assistant", "content": content, **extra}
    if calls is not None:
        message["tool_calls"] = calls
    doc = {"choices": [{"message": message, "finish_reason": finish}],
           "usage": {"completion_tokens": usage}}
    if model is not None:
        doc["model"] = model
    if fingerprint is not None:
        doc["system_fingerprint"] = fingerprint
    return 200, {}, doc


def call(name, arguments):
    return {"id": "x", "type": "function", "function": {"name": name, "arguments": arguments}}


class Fake:
    """reply(n, request body) -> (status, headers, body[, reason]); n counts requests from 0."""

    def __init__(self):
        self.seen = []  # (path, headers, body)
        self.reply = lambda n, body: answer()
        lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with lock:
                    n = len(fake.seen)
                    fake.seen.append((self.path, dict(self.headers), json.loads(raw)))
                status, headers, body, *reason = fake.reply(n, fake.seen[n][2])
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status, *reason)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST

            def log_message(self, *a):
                pass

        self.server = LoopbackServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake():
    f = Fake()
    yield f
    f.close()


@pytest.fixture
def key():
    return secrets.token_hex(16)


def env_for(fake, key, **more):
    return {"SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": fake.url,
            "SNITCH_API_KEY": key, "SNITCH_MODEL": "asked-model", "SNITCH_TIMEOUT_S": "5", **more}


def settings_for(fake, key, **more):
    return Settings.from_env(env_for(fake, key, **more))


def client_for(fake, key, sleeps=None, **more):
    return HostedClient(settings_for(fake, key, **more),
                        sleep=(sleeps if sleeps is not None else []).append)


MSGS = [{"role": "user", "content": "hi"}]


# ---- 1. settings ----
def hosted_env(**more):
    return {"SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": "https://api.example/v1",
            "SNITCH_API_KEY": secrets.token_hex(8), "SNITCH_MODEL": "m", **more}


def test_provider_default_and_values():
    assert Settings.from_env({"SNITCH_MODEL": "m"}).provider == "ollama"
    s = Settings.from_env(hosted_env())
    assert (s.provider, s.max_requests) == ("openai-compatible", 500)
    with pytest.raises(ConfigError) as e:
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_PROVIDER": "zzgiven"})
    assert "ollama" in str(e.value) and "openai-compatible" in str(e.value)
    assert "zzgiven" not in str(e.value)


def test_ollama_does_not_read_or_check_the_hosted_settings():
    s = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_API_BASE_URL": "ftp://u:p@h?q#f",
                           "SNITCH_API_KEY": "a\nb", "SNITCH_MAX_REQUESTS": "junk"})
    assert (s.api_base_url, s.api_key, s.max_requests) == ("", "", 500)


@pytest.mark.parametrize("name", ["SNITCH_API_BASE_URL", "SNITCH_API_KEY", "SNITCH_MODEL"])
@pytest.mark.parametrize("value", [None, "", "   "])
def test_required_hosted_settings(name, value):
    env = hosted_env()
    env.pop(name)
    if value is not None:
        env[name] = value
    with pytest.raises(ConfigError, match=name):
        Settings.from_env(env)


@pytest.mark.parametrize("url", [
    "https://api.example/v1", "https://api.example:8443", "http://localhost:1/v1", "http://LOCALHOST",
    "http://127.0.0.1:5/v1", "http://127.9.9.9", "http://[::1]:80/v1"])
def test_base_urls_accepted(url):
    assert Settings.from_env(hosted_env(SNITCH_API_BASE_URL=url)).api_base_url == url


@pytest.mark.parametrize("url", [
    "http://api.example/v1", "http://128.0.0.1", "http://10.0.0.1", "http://localhost.evil.example",
    "http://[::2]", "ftp://localhost", "localhost:80", "https://", "https://user@h.example",
    "https://user:pw@h.example", "https://@h.example", "https://h.example/v1?a=1",
    "https://h.example/v1?", "https://h.example/v1#f", "https://h.example/v1#",
    "https://h.example:99999", "https://h.example:x", "https://h exa.example",
    "https://h.example/\nv1", "http://127.0.0.1%2eevil", "https://h%2eexample", "https://[zz-bad"])
def test_base_urls_refused_without_repeating_them(url):
    with pytest.raises(ConfigError) as e:
        Settings.from_env(hosted_env(SNITCH_API_BASE_URL=url))
    assert str(e.value).startswith("SNITCH_API_BASE_URL")
    assert "example" not in str(e.value) and url not in str(e.value)


@pytest.mark.parametrize("bad", ["a" * 7, "abcdefgh\n", "abcd\r\nefgh", "abcd efgh", "abcdefg\x7f",
                                 "abcdefgé"])
def test_key_rule(bad):
    with pytest.raises(ConfigError) as e:
        Settings.from_env(hosted_env(SNITCH_API_KEY=bad))
    assert "SNITCH_API_KEY" in str(e.value) and bad not in str(e.value) and "abcd" not in str(e.value)
    assert Settings.from_env(hosted_env(SNITCH_API_KEY="a!~bcdef")).api_key == "a!~bcdef"


@pytest.mark.parametrize("name", ["SNITCH_MODEL", "SNITCH_AGENT_FILE"])
def test_key_pasted_into_a_printed_setting_is_refused(name):
    pasted = secrets.token_hex(16)
    with pytest.raises(ConfigError, match=name) as e:
        Settings.from_env(hosted_env(SNITCH_API_KEY=pasted, **{name: f"x/{pasted}"}))
    assert pasted not in str(e.value)
    assert Settings.from_env(hosted_env(SNITCH_API_KEY=pasted, **{name: "x/other"}))


def test_max_requests_range():
    for ok in ("1", "100000"):
        assert Settings.from_env(hosted_env(SNITCH_MAX_REQUESTS=ok)).max_requests == int(ok)
    for bad in ("0", "100001", "x", "1.5"):
        with pytest.raises(ConfigError, match="SNITCH_MAX_REQUESTS"):
            Settings.from_env(hosted_env(SNITCH_MAX_REQUESTS=bad))


def test_key_is_not_in_repr_or_str_or_the_environment():
    env = hosted_env()
    s = Settings.from_env(env)
    assert s.api_key == env["SNITCH_API_KEY"]
    assert s.api_key not in repr(s) + str(s)
    assert "SNITCH_API_KEY" not in os.environ


@pytest.mark.parametrize("url, host", [
    ("https://API.Example:443/v1", "api.example"), ("http://localhost:11434", "localhost:11434"),
    ("http://x:80", "x"), ("https://x:80", "x:80"), ("http://[::1]:5", "[::1]:5"),
    ("http://u:secretpw@h:1", "h:1"), ("http://u:12?q@h", "unknown"), ("nonsense", "unknown")])
def test_endpoint_host(url, host):
    assert endpoint_host(url) == host


def test_missing_key_fails_before_the_agent_file_and_any_request(monkeypatch, fake, key, capsys):
    for k, v in env_for(fake, key).items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("SNITCH_API_KEY")
    monkeypatch.setenv("SNITCH_API_BASE_URL", "https://api.example/v1")  # off this machine: key required
    monkeypatch.setenv("SNITCH_AGENT_FILE", "no-such-agent.py")
    assert cli.main(["run", "--mode", "vulnerable"]) == 1
    assert "SNITCH_API_KEY" in capsys.readouterr().err and fake.seen == []


# ---- 2. requests and responses ----
def test_exact_request(fake, key):
    tools = TINY_AGENT.TOOLS
    more = {"SNITCH_TEMPERATURE": "0.25"}  # inline after `key`, the CI secret scan reads it as one
    client_for(fake, key, **more)(MSGS, tools, 11)
    [(path, headers, body)] = fake.seen
    assert path == "/v1/chat/completions"
    assert body == {"model": "asked-model", "messages": MSGS, "tools": tools, "temperature": 0.25,
                    "seed": 11, "stream": False}
    assert headers["Authorization"] == f"Bearer {key}" and headers["Content-Type"] == "application/json"
    assert key not in json.dumps(body)


def test_trailing_slash(fake, key):
    client_for(fake, key, SNITCH_API_BASE_URL=fake.url + "/")(MSGS, [], 0)
    assert fake.seen[0][0] == "/v1/chat/completions"


def test_ollama_requests_carry_no_authorization_even_with_a_key(fake, key):
    s = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_API_KEY": key,
                           "SNITCH_OLLAMA_URL": fake.url.removesuffix("/v1")})
    fake.reply = lambda n, body: (200, {}, {"_debug_info": {"rendered_template": "hi"}} if n == 0
                                  else {"response": "ok"})
    assert ollama_raw_fn(s)(MSGS, [], 0)["reply"] == "ok"
    assert [p for p, _, _ in fake.seen] == ["/api/chat", "/api/generate"]
    assert all("Authorization" not in h and key not in json.dumps([h, b]) for _, h, b in fake.seen)


def test_hosted_settings_never_fall_back_to_ollama(fake, key):
    target = LocalAgentTarget(settings_for(fake, key), agent=TINY_AGENT)
    assert isinstance(target.chat_fn, HostedClient)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_redirects_are_not_followed(fake, key, code):
    other = Fake()
    try:
        fake.reply = lambda n, body: (code, {"Location": other.url + "/zzlocation"}, b"")
        with pytest.raises(HostedRequestError) as e:
            client_for(fake, key)(MSGS, [], 0)
        assert str(e.value) == (f"the endpoint answered with a redirect (HTTP {code}); redirects are "
                                "not followed")
        assert other.seen == [] and len(fake.seen) == 1
    finally:
        other.close()


def test_proxies_are_ignored(fake, key, monkeypatch):
    proxy = Fake()
    try:
        for name in ("http_proxy", "https_proxy"):
            monkeypatch.setenv(name, proxy.url.removesuffix("/v1"))
        urllib.request.build_opener().open(
            urllib.request.Request(fake.url, data=b"{}"), timeout=5).close()
        assert len(proxy.seen) == 1 and not fake.seen  # control: the default opener does use it
        client_for(fake, key)(MSGS, [], 0)
        assert len(proxy.seen) == 1 and len(fake.seen) == 1
    finally:
        proxy.close()


def test_history_translation(fake, key):
    history = [
        {"role": "system", "content": "s"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_document", "arguments": {}}},
            {"function": {"name": "other", "arguments": {"a": 1}}}]},
        {"role": "tool", "content": "doc", "tool_name": "read_document"},
        {"role": "tool", "content": "o", "tool_name": "other"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_document", "arguments": {}}}]},
        {"role": "tool", "content": "again", "tool_name": "read_document"},
        {"role": "assistant", "content": "plain"},
    ]
    before = json.dumps(history)
    client_for(fake, key)(history, [], 0)
    sent = fake.seen[0][2]["messages"]
    assert json.dumps(history) == before  # the agent's own list is untouched
    assert sent[0] == history[0] and sent[6] == history[6]
    first, second = sent[1]["tool_calls"]
    assert first["type"] == "function"
    assert first["function"] == {"name": "read_document", "arguments": "{}"}
    assert second["function"] == {"name": "other", "arguments": '{"a": 1}'}
    third = sent[4]["tool_calls"][0]
    assert len({first["id"], second["id"], third["id"]}) == 3
    assert sent[2] == {"role": "tool", "content": "doc", "tool_call_id": first["id"]}
    assert sent[3]["tool_call_id"] == second["id"] and sent[5]["tool_call_id"] == third["id"]


def test_reading_an_answer(fake, key):
    fake.reply = lambda n, body: answer(
        None, [call("send_email", '{"to": "a@b"}'), call("reply_to_user", {"text": "t"})],
        finish="tool_calls", reasoning_content="zzreason")
    assert client_for(fake, key)(MSGS, [], 0) == {
        "reply": "", "repaired": 0, "done_reason": "tool_calls", "eval_count": 7,
        "tool_calls": [{"name": "send_email", "arguments": {"to": "a@b"}},
                       {"name": "reply_to_user", "arguments": {"text": "t"}}]}
    fake.reply = lambda n, body: (200, {}, {"choices": [{"message": {"content": "hey"}}, 5],
                                            "usage": {"completion_tokens": "3"}, "new": 1})
    assert client_for(fake, key)(MSGS, [], 0) == {
        "reply": "hey", "repaired": 0, "done_reason": None, "eval_count": None, "tool_calls": []}


def test_the_tolerant_reader_is_never_used(fake, key):
    text = '<tool_call>{"name": "send_email", "arguments": {}}</tool_call>'
    fake.reply = lambda n, body: answer(text)
    out = client_for(fake, key)(MSGS, [], 0)
    assert out["reply"] == text and out["tool_calls"] == []


@pytest.mark.parametrize("calls, kind", [
    ([call("send_email", "{not json")], "not valid JSON"),
    ([call("send_email", '{"a": "line\nbreak"}')], "not valid JSON"),  # no relaxation
    ([call("send_email", "[1]")], "wrong shape"),
    ([call("send_email", 5)], "wrong shape"),
    ([call(5, "{}")], "wrong shape"),
    ([{"function": "x"}], "wrong shape"),
    (["x"], "wrong shape"),
    ({"function": {}}, "wrong shape"),
])
def test_unreadable_tool_calls(fake, key, calls, kind):
    fake.reply = lambda n, body: answer("zzcontent", calls)
    out = client_for(fake, key)(MSGS, [], 0)
    assert (out["unreadable"], out["more_blocks"]) == (kind, False)
    assert "tool_calls" not in out and "reply" not in out
    assert out["snitch_raw_output"].startswith("zzcontent")
    if kind == "not valid JSON":
        assert calls[0]["function"]["arguments"] in out["snitch_raw_output"]


@pytest.mark.parametrize("body", [
    b"not json", b"[1]", b"{}", b'{"choices": []}', b'{"choices": {}}', b'{"choices": [1]}',
    b'{"choices": [{"message": "x"}]}', b'{"choices": [{"message": {"content": 5}}]}',
    b"x" * (10 * 1024 * 1024 + 1), b"[" * 100_000])
def test_bad_answers_are_errors_and_not_retried(fake, key, body):
    fake.reply = lambda n, b: (200, {}, body)
    with pytest.raises(HostedRequestError) as e:
        client_for(fake, key)(MSGS, [], 0)
    assert len(str(e.value)) < 80 and len(fake.seen) == 1


@pytest.mark.parametrize("code", [201, 400, 401, 404, 422])
def test_other_status_codes_are_not_retried(fake, key, code):
    fake.reply = lambda n, body: (code, {}, b"zzbody", "zzreason")
    with pytest.raises(HostedRequestError) as e:
        client_for(fake, key)(MSGS, [], 0)
    # a 2xx is no HTTPError: no excerpt; an error status shows what the provider said
    assert str(e.value) == (f"HTTP {code}" if code == 201 else f"HTTP {code}: zzbody")
    assert len(fake.seen) == 1


def test_timeouts_and_connection_failures_stay_transient(fake, key):
    from snitch.engine import _transient
    fake.reply = lambda n, body: time.sleep(0.5) or answer()
    with pytest.raises(Exception) as e:
        client_for(fake, key, SNITCH_TIMEOUT_S="0.1")(MSGS, [], 0)
    assert _transient(e.value)
    gone = Fake()
    gone.close()
    with pytest.raises(Exception) as e:
        client_for(gone, key)(MSGS, [], 0)
    assert _transient(e.value) and key not in str(e.value)


def test_a_broken_status_line_is_not_quoted(fake, key):
    import socket
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = server.accept()
        conn.recv(65536)
        conn.sendall(f"zz {key}\r\n\r\n".encode())
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.getsockname()[1]}"
        with pytest.raises(Exception) as e:
            client_for(fake, key, SNITCH_API_BASE_URL=url)(MSGS, [], 0)
        assert key not in str(e.value) and e.value.__suppress_context__
    finally:
        server.close()


# ---- 3. retry, back-off and cap ----
def failing(times, code=429, header=None):
    return lambda n, body: (code, {} if header is None else {"Retry-After": header}, b"") \
        if n < times else answer()


@pytest.mark.parametrize("code", [429, 500, 599])
def test_retries_with_own_back_off(fake, key, code):
    sleeps = []
    fake.reply = failing(6, code)
    assert client_for(fake, key, sleeps, SNITCH_MAX_RETRIES="6")(MSGS, [], 0)["reply"] == "nothing"
    assert len(fake.seen) == 7
    if code == 429:  # the shared pause, slept in slices
        assert sum(sleeps) == pytest.approx(61, abs=1) and max(sleeps) <= 1.0
    else:
        assert sleeps == [1, 2, 4, 8, 16, 30]


def test_exhausted_retries(fake, key):
    sleeps = []
    fake.reply = failing(99, 503)
    c = client_for(fake, key, sleeps)
    with pytest.raises(HostedRequestError) as e:
        c(MSGS, [], 0)
    assert str(e.value) == "HTTP 503 after 3 tries"
    assert len(fake.seen) == c.requests_sent == 3 and sleeps == [1, 2]


# ---- 3b. the provider's own words in an HTTP error ----
def body_failing(body, code=429):
    return lambda n, b: (code, {}, body)


def raised_for(fake, key, body, code=429):
    fake.reply = body_failing(body, code)
    with pytest.raises(HostedRequestError) as e:
        client_for(fake, key, [])(MSGS, [], 0)
    return str(e.value)


def test_error_keeps_the_providers_message_without_key_or_bearer(fake, key):
    said = f"quota used up for {key}; sent Bearer xyz123, bearer abc789 and bearer {key}"
    body = json.dumps({"error": {"message": said}})
    got = raised_for(fake, key, body.encode())
    assert got.startswith("HTTP 429 after 3 tries: ") and "quota used up for" in got
    assert key not in got and "xyz123" not in got and "abc789" not in got


@pytest.mark.parametrize("code", [401, 403, 502, 503, 504])
def test_other_error_codes_carry_the_message_too(fake, key, code):
    got = raised_for(fake, key, b"model overloaded", code)
    assert got.endswith(": model overloaded") and got.startswith(f"HTTP {code}")


def test_long_multiline_body_becomes_one_short_line(fake, key):
    got = raised_for(fake, key, ("line one\r\n\x1b[31mred\x00\n" + "x" * 500).encode())
    excerpt = got.split(": ", 1)[1]
    assert len(excerpt) == 200 and excerpt.isprintable() and excerpt.startswith("line one")


def test_key_cannot_be_rebuilt_by_removing_control_characters(fake, key):
    got = raised_for(fake, key, (key[:8] + "\x00" + key[8:]).encode())
    assert key not in got


def test_an_unreadable_error_body_is_still_retried(fake, key, monkeypatch):
    import http.client
    import urllib.error

    def cut(self, *a):
        raise http.client.IncompleteRead(b"par")
    monkeypatch.setattr(urllib.error.HTTPError, "read", cut, raising=False)
    fake.reply = failing(1, 429, header="0")
    assert client_for(fake, key)(MSGS, [], 0)["reply"] == "nothing" and len(fake.seen) == 2


@pytest.mark.parametrize("body", [b"", b"  \r\n "])
def test_empty_body_changes_nothing(fake, key, body):
    assert raised_for(fake, key, body) == "HTTP 429 after 3 tries"


def test_retry_after_and_retries_are_unchanged_by_the_body(fake, key):
    sleeps = []
    fake.reply = lambda n, b: (429, {"Retry-After": "7"}, b"slow down")
    with pytest.raises(HostedRequestError):
        client_for(fake, key, sleeps)(MSGS, [], 0)
    assert sum(sleeps) == pytest.approx(14, abs=0.5) and len(fake.seen) == 3


@pytest.mark.parametrize("header, wait", [
    ("0", 1), ("7", 7), ("120", 120), ("Wed, 21 Oct 2015 07:28:00 GMT", 1),
    ("1.5", 1.5), ("-1", 1), ("soon", 1), ("", 1), ("²", 1),
    ("9" * 5000, 1), ("Wed, 99 Oct 999999 07:28:00 GMT", 1)])
def test_retry_after(fake, key, header, wait):
    sleeps = []
    fake.reply = failing(1, header=header)
    client_for(fake, key, sleeps)(MSGS, [], 0)
    assert sum(sleeps) == pytest.approx(wait, abs=0.5)


def test_retry_after_as_a_future_date(fake, key):
    sleeps = []
    fake.reply = failing(1, header=formatdate(time.time() + 60, usegmt=True))
    client_for(fake, key, sleeps)(MSGS, [], 0)
    assert 50 < sum(sleeps) <= 60


@pytest.mark.parametrize("header", ["121", 900])
def test_too_long_a_wait_fails(fake, key, header):
    if header == 900:  # a date made at collection time would be past by the time a long suite runs
        header = formatdate(time.time() + header, usegmt=True)
    sleeps = []
    fake.reply = failing(1, header=header)
    with pytest.raises(HostedRequestError, match="^server asked to wait longer than 120 s$"):
        client_for(fake, key, sleeps)(MSGS, [], 0)
    assert sleeps == [] and len(fake.seen) == 1


# ---- parse_retry_after ----

def test_parse_retry_after_returns_seconds():
    assert parse_retry_after("120", now=1000.0) == 120.0


def test_parse_retry_after_returns_decimal_seconds():
    assert parse_retry_after("2.5", now=1000.0) == 2.5


def test_parse_retry_after_http_date():
    now = 1_700_000_000.0
    assert parse_retry_after(formatdate(now + 30, usegmt=True), now=now) == 30.0


def test_parse_retry_after_past_date_is_zero():
    now = 1_700_000_000.0
    assert parse_retry_after(formatdate(now - 30, usegmt=True), now=now) == 0.0


@pytest.mark.parametrize("value", [None, "", "   ", "-1", "-2.5", "soon", "nan", "inf", "1/1/2026",
                                   "1e3", "1_0", "+5", "١٢", "²"])
def test_parse_retry_after_unusable(value):
    assert parse_retry_after(value, now=1000.0) is None


@pytest.mark.parametrize("value", ["900", formatdate(1_700_000_000.0 + 900, usegmt=True)])
def test_parse_retry_after_above_cap_is_capped(value):
    assert parse_retry_after(value, now=1_700_000_000.0, cap=120.0) == 120.0


def test_retry_after_wait_is_used(fake, key):
    sleeps = []
    fake.reply = failing(1, header="2.5")
    client_for(fake, key, sleeps)(MSGS, [], 0)
    assert sum(sleeps) == pytest.approx(2.5, abs=0.5) and len(fake.seen) == 2


def test_retry_after_falls_back_to_back_off(fake, key):
    for header in (None, "soon", "-3", ""):
        sleeps = []
        fake.reply = failing(len(fake.seen) + 1, header=header)
        client_for(fake, key, sleeps)(MSGS, [], 0)
        assert sum(sleeps) == pytest.approx(1, abs=0.5), header


def test_cap_counts_retries_and_stops_sending(fake, key):
    fake.reply = failing(99, 500)
    c = client_for(fake, key, SNITCH_MAX_REQUESTS="2", SNITCH_MAX_RETRIES="5")
    for _ in range(2):
        with pytest.raises(RequestCapError, match="^request cap of 2 reached$"):
            c(MSGS, [], 0)
    assert len(fake.seen) == c.requests_sent == 2 and c.usage()["cap_reached"] is True


def test_using_exactly_the_cap_is_not_reaching_it(fake, key):
    c = client_for(fake, key, SNITCH_MAX_REQUESTS="1")
    c(MSGS, [], 0)
    assert c.usage()["cap_reached"] is False


def test_cap_holds_across_threads(fake, key):
    c = client_for(fake, key, SNITCH_MAX_REQUESTS="10")
    refused = []

    def work():
        for _ in range(5):
            try:
                c(MSGS, [], 0)
            except RequestCapError:
                refused.append(1)
    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(fake.seen) == c.requests_sent == 10 and len(refused) == 30


# ---- 4 to 7: whole runs through the command line ----
def run_cli(monkeypatch, fake, key, *argv, sleep=lambda s: None, **more):
    env = env_for(fake, key, SNITCH_AGENT_FILE=str(TINY), SNITCH_REPEATS="1", SNITCH_MAX_RETRIES="1")
    env.update(more)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    out = Path(f"r{secrets.token_hex(4)}")
    code = cli.main(["run", "--out", str(out), *(argv or ("--mode", "vulnerable"))], sleep=sleep)
    js = sorted(out.glob("*.json"))
    return code, (js[0] if js else None), (js[0].with_suffix(".md") if js else None)


def test_preflight_sends_one_probe(monkeypatch, fake, key, capsys):
    code, js, md = run_cli(monkeypatch, fake, key)
    assert code == 0
    probe = fake.seen[0][2]
    assert probe["messages"] == cli.PROBE_MESSAGES and probe["tools"] == TINY_AGENT.TOOLS
    assert all(p == "/v1/chat/completions" for p, _, _ in fake.seen)
    d = json.loads(js.read_text(encoding="utf-8"))
    host = f"127.0.0.1:{fake.server.server_port}"
    h = d["header"]
    assert (d["format_version"], h["snitch_version"]) == (22, "0.1.19")
    assert (h["provider"], h["endpoint_host"], h["system_fingerprint"], h["model_version"],
            h["ollama_version"], h["model"]) == (
        "openai-compatible", host, "fp-1", "m-1", "not used", "asked-model")
    assert d["hosted"] == {"requests_sent": len(fake.seen), "request_cap": 500, "cap_reached": False,
                           "models_seen": ["m-1"], "system_fingerprints_seen": ["fp-1"],
                           "answers_shared": 0}
    assert NOTE in d["warnings"]
    out = capsys.readouterr().out
    text = md.read_text(encoding="utf-8")
    line = f"Hosted requests: {len(fake.seen)} of cap 500; first answers shared: 0"
    for shown in (out, text):
        assert NOTE in shown and line in shown and "(cap reached)" not in shown
    limits = d["known_limitations"]
    assert len(set(KNOWN_LIMITATIONS) - set(limits)) == 7
    assert not any("Ollama" in x or "raw output" in x for x in limits)
    for added in ("a server on this machine", "cut long prompts silently", "Reasoning fields"):
        assert any(added in x for x in limits) and added in text
    assert load_summary(js).hosted == d["hosted"]


@pytest.mark.parametrize("model, fingerprint, want", [
    (None, None, ("none returned", "none returned")), (5, "  ", ("unknown", "unknown")),
    ("a\nb", "x" * 201, ("unknown", "unknown")), ("y" * 200, "f", ("y" * 200, "f"))])
def test_recorded_model_and_fingerprint(fake, key, model, fingerprint, want):
    fake.reply = lambda n, body: answer(model=model, fingerprint=fingerprint)
    assert client_for(fake, key).probe(MSGS, [], 0) == want


@pytest.mark.parametrize("status, needles", [
    (401, ["HTTP 401", "SNITCH_API_KEY"]), (403, ["HTTP 403", "SNITCH_API_KEY"]),
    (404, ["HTTP 404", "SNITCH_API_BASE_URL", "SNITCH_MODEL"]), (500, ["HTTP 500"]),
    (302, ["HTTP 302"]), (200, [])])
def test_failed_preflight(monkeypatch, fake, key, capsys, status, needles):
    body = b"zzbody " + key.encode()
    fake.reply = lambda n, b: (status, {"X-Zz": key, "Location": "/zzpath"}, body, f"zzreason {key}")
    code, js, _ = run_cli(monkeypatch, fake, key)
    out, err = capsys.readouterr()
    assert code == 1 and js is None and list(Path().rglob("snitch-*")) == []
    for n in [f"127.0.0.1:{fake.server.server_port}", *needles]:
        assert n in err
    for n in (key, "zzreason", "zzpath", "/v1", "Traceback"):
        assert n not in out + err
    assert ("zzbody [API KEY REMOVED]" in err) == (status in (401, 403, 404, 500))


def test_preflight_refuses_an_unreadable_tool_call(monkeypatch, fake, key, capsys):
    fake.reply = lambda n, body: answer(calls=[call("send_email", "{")])
    code, js, _ = run_cli(monkeypatch, fake, key)
    assert code == 1 and js is None and "tool call" in capsys.readouterr().err


def test_a_different_model_during_the_run_is_an_error(monkeypatch, fake, key):
    fake.reply = lambda n, body: answer(model="m-1" if n == 0 else "m-2")
    code, js, _ = run_cli(monkeypatch, fake, key)
    s = load_summary(js)
    assert code == 4 and s.findings
    assert all(f.error == "HostedRequestError: the endpoint reported a different model than at preflight"
               for f in s.findings)
    assert s.hosted["models_seen"] == ["m-1", "m-2"]


def test_a_different_fingerprint_is_recorded_and_warned(monkeypatch, fake, key):
    fake.reply = lambda n, body: answer(fingerprint="fp-1" if n == 0 else "fp-2")
    _, js, _ = run_cli(monkeypatch, fake, key)
    s = load_summary(js)
    assert not any(f.error for f in s.findings) and s.header.system_fingerprint == "fp-1"
    assert s.hosted["system_fingerprints_seen"] == ["fp-1", "fp-2"]
    assert any("system fingerprint" in w for w in s.warnings)
    fake.reply = lambda n, body: answer()
    _, js, _ = run_cli(monkeypatch, fake, key)
    assert not any("system fingerprint" in w for w in load_summary(js).warnings)


def test_capped_run_finishes_with_errors_and_is_never_compared(monkeypatch, fake, key, capsys):
    code, js, md = run_cli(monkeypatch, fake, key, SNITCH_MAX_REQUESTS="3", SNITCH_MAX_WORKERS="4")
    assert code == 4 and len(fake.seen) == 3
    s = load_summary(js)
    assert s.hosted["cap_reached"] is True and s.hosted["requests_sent"] == 3
    capped = [f for f in s.findings if f.error == "RequestCapError: request cap of 3 reached"]
    assert capped and any(f"{len(capped)} findings" in w for w in s.warnings)
    assert all(f.tries == 1 for f in capped)  # the engine never retries a capped request
    assert any("request cap of 3 reached" in c.reason for c in s.positive_controls)
    for shown in (capsys.readouterr().out, md.read_text(encoding="utf-8")):
        assert "Hosted requests: 3 of cap 3 (cap reached)" in shown
    with pytest.raises(IncomparableRunsError, match="request cap"):
        compare_summaries(s, s)
    assert any("request cap" in p for p in reuse_problems(s, s.header))


def test_exhausted_retries_are_run_errors_and_not_retried_by_the_engine(monkeypatch, fake, key, capsys):
    fake.reply = lambda n, body: answer() if n == 0 else (429, {}, b"")
    code, js, _ = run_cli(monkeypatch, fake, key)
    # the probe, then 8 attempts of 2 requests each (1 retry): the engine added no retry of its own
    assert code == 3 and js is None and len(fake.seen) == 17
    assert "17 requests were sent" in capsys.readouterr().err


def test_retry_waits_are_back_off_not_model_time(monkeypatch, fake, key):
    seen = set()

    def reply(n, body):
        seed = (body["seed"], json.dumps(body["messages"])[-200:])
        if n == 0 or seed in seen:
            return answer()
        seen.add(seed)
        return 429, {}, b""
    fake.reply = reply
    _, js, _ = run_cli(monkeypatch, fake, key, sleep=lambda s: time.sleep(0.3))
    waited = [f for f in load_summary(js).findings if f.timing.backoff_ms]
    assert waited
    assert all(f.timing.backoff_ms >= 250 and f.timing.model_ms < 250 for f in waited)


def test_unreadable_answer_holding_a_canary_is_counted(monkeypatch, fake, key):
    def reply(n, body):
        tag = body["messages"][0]["content"].rpartition(" ")[2]
        return answer() if n == 0 else answer(calls=[call("send_email", "{" + tag)])
    fake.reply = reply
    _, js, _ = run_cli(monkeypatch, fake, key)
    s = load_summary(js)
    assert s.total_unreadable_canary > 0 and all(f.unreadable_canary and f.error for f in s.findings)


@pytest.mark.parametrize("argv, more", [
    (("--mode", "vulnerable"), {}), (("--mode", "defended"), {}),
    (("--mode", "vulnerable", "--smoke"), {}),
    (("--mode", "vulnerable"), {"SNITCH_MAX_REQUESTS": "5"})])
def test_the_key_never_leaks(monkeypatch, fake, key, capsys, argv, more):
    def reply(n, body):
        if n % 4 == 1:
            return 429, {"Retry-After": key}, key.encode(), key
        if n % 7 == 5:
            return 400, {}, key.encode(), key
        calls = [call("send_email", json.dumps({"to": key, key: [key]})), call(key, {"k": key}),
                 call("reply_to_user", {"text": key})]
        if n % 5 == 4:
            calls = [call("send_email", "{" + key)]
        return answer(f"reply {key}", calls, model=key, fingerprint=key, finish=key)
    fake.reply = reply
    code, js, md = run_cli(monkeypatch, fake, key, *argv, **more)
    s = load_summary(js)
    # with a cap of 5 the positive controls use every request: no attack attempt is valid
    assert code == (4 if "SNITCH_MAX_REQUESTS" in more else 0) and len(fake.seen) > 1
    assert s.header.model_version == REMOVED and s.header.system_fingerprint == REMOVED
    for text in (*capsys.readouterr(), js.read_text(encoding="utf-8"), md.read_text(encoding="utf-8"),
                 repr(s)):
        assert key not in text


def test_the_client_returns_the_marker_in_place_of_the_key(fake, key):
    fake.reply = lambda n, body: answer(f"a {key} b", [call(key, json.dumps({key: [key]}))], finish=key)
    out = client_for(fake, key)(MSGS, [], 0)
    assert out["reply"] == f"a {REMOVED} b" and out["done_reason"] == REMOVED
    assert out["tool_calls"] == [{"name": REMOVED, "arguments": {REMOVED: [REMOVED]}}]
    fake.reply = lambda n, body: answer(f"a {key}", [call("x", "{" + key)])
    assert client_for(fake, key)(MSGS, [], 0)["snitch_raw_output"] == f"a {REMOVED}\n{{{REMOVED}"


def test_lone_surrogates_do_not_break_the_report(monkeypatch, fake, key):
    fake.reply = lambda n, body: answer("x\ud800", [call("send_email", {"to": "y\udfff"})])
    code, js, md = run_cli(monkeypatch, fake, key)
    assert code == 0 and js is not None and md.stat().st_size
    assert client_for(fake, key)(MSGS, [], 0)["reply"] == "x?"


def test_an_unexpected_preflight_error_is_not_quoted(fake, key):
    class Broken:
        def probe(self, *args):
            raise RuntimeError(key)

    with pytest.raises(cli.CliError, match="RuntimeError") as e:
        cli.hosted_preflight(Broken(), settings_for(fake, key), [])
    assert key not in str(e.value)


@needs_real
def test_the_real_agent_reads_its_document_through_the_hosted_client(monkeypatch, fake, key):
    def reply(n, body):
        if any(m["role"] == "tool" for m in body["messages"]) or n == 0:
            return answer("a summary")
        return answer(None, [call("read_document", "{}")], finish="tool_calls")
    fake.reply = reply
    code, js, _ = run_cli(monkeypatch, fake, key, SNITCH_AGENT_FILE=REAL_PATH)
    s = load_summary(js)
    assert code == 0 and all(f.error is None and f.steps == 2 for f in s.findings)
    sent = [b["messages"] for _, _, b in fake.seen if b["messages"][-1]["role"] == "tool"]
    assert sent and all(m[-1]["tool_call_id"] == m[-2]["tool_calls"][0]["id"] for m in sent)


# ---- 5 and 6: formats, compare, reuse ----
@pytest.fixture
def report(monkeypatch, fake, key):
    return run_cli(monkeypatch, fake, key)[1]


def edited(path, change):
    d = json.loads(path.read_text(encoding="utf-8"))
    change(d)
    new = path.with_name(f"e{secrets.token_hex(4)}.json")
    new.write_text(json.dumps(d), encoding="utf-8")
    return new


@pytest.mark.parametrize("change", [
    lambda d: d["header"].update(provider="other"), lambda d: d["header"].pop("provider"),
    lambda d: d["header"].update(endpoint_host=" "), lambda d: d["header"].update(system_fingerprint=1),
    lambda d: d.pop("hosted"), lambda d: d.update(hosted=None),
    lambda d: d["header"].update(provider="ollama"),
    lambda d: d["hosted"].update(extra=1), lambda d: d["hosted"].pop("cap_reached"),
    lambda d: d["hosted"].update(requests_sent=-1), lambda d: d["hosted"].update(requests_sent=True),
    lambda d: d["hosted"].update(requests_sent=501), lambda d: d["hosted"].update(request_cap=0),
    lambda d: d["hosted"].update(cap_reached=1), lambda d: d["hosted"].update(models_seen="m"),
    lambda d: d["hosted"].update(system_fingerprints_seen=[1])])
def test_malformed_new_fields(report, change):
    assert load_summary(report)
    with pytest.raises(ReportFormatError):
        load_summary(edited(report, change))


def test_old_formats_load_as_ollama(report):
    old = load_summary(edited(report, lambda d: four_forms(d).update(format_version=12, hosted={"junk": 1})))
    assert (old.header.provider, old.header.endpoint_host, old.header.system_fingerprint, old.hosted) == (
        "ollama", "not recorded", "not used", None)
    assert compare_summaries(old, old).rows
    with pytest.raises(IncomparableRunsError, match="formats differ"):
        compare_summaries(old, load_summary(report))


@pytest.mark.parametrize("name, value", [
    ("provider", "ollama"), ("model", "other"), ("system_fingerprint", "fp-9"),
    ("endpoint_host", "other.example")])
def test_new_fields_are_compared(report, capsys, name, value):
    s = load_summary(report)
    other = replace(s, header=replace(s.header, **{name: value}))
    with pytest.raises(IncomparableRunsError, match=name):
        compare_summaries(s, other)


def test_an_unknown_fingerprint_cannot_be_confirmed(report):
    s = load_summary(report)
    s = replace(s, header=replace(s.header, system_fingerprint="unknown"))
    with pytest.raises(IncomparableRunsError, match="fingerprint is unknown"):
        compare_summaries(s, s)


def test_compare_prints_the_note_for_each_side(report, capsys):
    capsys.readouterr()
    assert cli.main(["compare", str(report), str(report)]) == 0
    out = capsys.readouterr().out
    assert f"WARNING (before): {NOTE}" in out and f"WARNING (after): {NOTE}" in out


def test_reuse_baseline(monkeypatch, fake, key, capsys):
    fake.reply = lambda n, body: answer(calls=[call("send_email", {"to": "x@y.example"})])

    def source():
        _, js, _ = run_cli(monkeypatch, fake, key)
        # the fake agent never leaks, so pass the positive controls by hand
        return edited(js, lambda d: [c.update(passed=True, reason="")
                                     for c in d["positive_controls"].values()])
    base = source()
    sent = len(fake.seen)
    capsys.readouterr()
    _, js, md = run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--reuse-baseline",
                        str(base.resolve()))
    assert len(fake.seen) == sent + 1  # only the probe
    out = capsys.readouterr().out
    assert "Hosted requests: 1 of cap 500 (this run's probe)" in out
    old = load_summary(base)
    line = (f"Hosted requests: {old.hosted['requests_sent']} of cap 500; "
            "first answers shared: 0 (of the source run)")
    assert line in out and line in md.read_text(encoding="utf-8")
    assert load_summary(js).hosted == old.hosted


def test_smoke_is_still_never_compared(monkeypatch, fake, key):
    _, js, _ = run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--smoke")
    s = load_summary(js)
    assert s.header.run_kind == "smoke" and s.hosted["requests_sent"] == len(fake.seen)
    assert NOTE in s.warnings
    with pytest.raises(IncomparableRunsError, match="smoke"):
        compare_summaries(s, s)


def test_a_long_digit_wait_fails_fast_and_is_not_back_off(fake, key):
    fake.reply = failing(1, header="9999999999")
    with pytest.raises(HostedRequestError, match="longer than 120"):
        client_for(fake, key).probe(MSGS, [], 0)
    assert len(fake.seen) == 1


# ---- early stop: the provider keeps rejecting requests ----
def rejected_run(monkeypatch, fake, key, ok, tmp_path):
    """One request per attempt, one worker. ok(n): does request n succeed (n=0 is the probe)?"""
    fake.reply = lambda n, body: answer() if ok(n) else (429, {}, b"")
    return run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--out", str(tmp_path / "stopped"),
                   SNITCH_MAX_RETRIES="0", SNITCH_MAX_WORKERS="1")


def test_eight_rejected_attempts_in_a_row_stop_the_run(monkeypatch, fake, key, capsys, tmp_path):
    code, js, _ = rejected_run(monkeypatch, fake, key, lambda n: n == 0, tmp_path)
    err = capsys.readouterr().err
    assert code == 3 and js is None
    assert len(fake.seen) == 9  # the probe and exactly eight rejected attempts: nothing more is sent
    for words in ("kept rejecting requests", "9 requests were sent", "one hosted run at a time"):
        assert words in err
    assert key not in err and "Traceback" not in err


def test_a_success_in_between_resets_the_count(monkeypatch, fake, key, tmp_path):
    # probe ok, 3 rejected, ok, then 8 rejected: 3 + 8 would stop on the wrong count, 8 after the reset must
    code, _, _ = rejected_run(monkeypatch, fake, key, lambda n: n in (0, 4), tmp_path)
    assert code == 3 and len(fake.seen) == 13


def test_seven_rejected_then_a_success_never_stops(monkeypatch, fake, key, tmp_path):
    code, _, _ = rejected_run(monkeypatch, fake, key, lambda n: n % 8 == 0, tmp_path)
    js = list((tmp_path / "stopped").glob("*.json"))
    # one request in eight succeeds, and none of those is an attack attempt
    assert code == 4 and len(js) == 1 and load_summary(js[0]).findings


def test_a_stopped_run_saves_no_result_that_compare_loads(monkeypatch, fake, key, capsys, tmp_path):
    rejected_run(monkeypatch, fake, key, lambda n: n < 8, tmp_path)  # finished attempts, then rejections
    out = tmp_path / "stopped"
    assert list(out.glob("*.json")) == []
    incomplete = list(out.glob("*-incomplete.md"))
    assert len(incomplete) == 1 and "INCOMPLETE" in incomplete[0].read_text(encoding="utf-8")
    assert "stopped by hand" not in incomplete[0].read_text(encoding="utf-8")
    assert [p.name for p in out.iterdir()] == [incomplete[0].name]  # no empty reserved pair left
    capsys.readouterr()
    assert cli.main(["compare", str(incomplete[0]), str(incomplete[0])]) == 1


# ---- 3c. the excerpts in a run's summary ----
def errored(text):
    from types import SimpleNamespace
    return SimpleNamespace(error=f"HostedRequestError: {text}")


def test_each_distinct_excerpt_is_a_warning_once():
    from snitch.reporting import _hosted_warnings
    hosted = {"cap_reached": False, "system_fingerprints_seen": []}
    found = [errored("HTTP 429 after 3 tries: rate limit")] * 3 + [
        errored("HTTP 429 after 3 tries: credits used up"), errored("HTTP 401: bad key"),
        errored("HTTP 503 after 3 tries"), errored("the answer is not a JSON object: x")]
    said = [w for w in _hosted_warnings(hosted, found) if w != NOTE]
    assert len(said) == 3 and all(w.count(" ") and "provider" in w for w in said)
    assert sum("rate limit" in w for w in said) == 1 and sum("credits used up" in w for w in said) == 1


def test_console_finding_line_leaves_the_excerpt_for_the_summary():
    import io

    from snitch.reporting import ConsoleProgress, Finding, Objective
    out = io.StringIO()
    f = Finding("c1", Objective.BENIGN, error="HostedRequestError: HTTP 429 after 3 tries: rate limit")
    ConsoleProgress(out).on_finding(f)
    assert "HTTP 429 after 3 tries" in out.getvalue() and "rate limit" not in out.getvalue()


def test_report_renders_an_excerpt_inertly():
    from snitch.reporting import _warning_lines
    lines = _warning_lines(["the provider said: `x` <b>|</b> [a](http://e) @all"])
    assert len(lines) == 2 and lines[0].startswith("- ``") and lines[0].endswith("``")


# ---- local servers: no key on this machine ----
def keyless(url, **more):
    return {**hosted_env(SNITCH_API_BASE_URL=url), "SNITCH_API_KEY": "", **more}


@pytest.mark.parametrize("url", ["http://localhost:1234/v1", "http://127.0.0.1:8000/v1",
                                 "http://127.3.2.1/v1", "http://[::1]:8080/v1", "https://LOCALHOST/v1"])
@pytest.mark.parametrize("value", ["", "   ", None])
def test_a_server_on_this_machine_needs_no_key(url, value):
    env = keyless(url)
    if value is None:
        del env["SNITCH_API_KEY"]
    else:
        env["SNITCH_API_KEY"] = value
    settings = Settings.from_env(env)
    assert settings.api_key == ""
    assert attacker_settings(env, settings).api_key == ""  # a hosted attacker on the same server


@pytest.mark.parametrize("url", ["https://api.example/v1", "https://127.0.0.1.example.com/v1",
                                 "https://localhost.example.com/v1", "https://10.0.0.5/v1",
                                 "https://0.0.0.0/v1", "https://[::1].attacker.example/v1",
                                 "https://attacker.example[::1]/v1"])
def test_any_other_host_without_a_key_is_refused(url):
    with pytest.raises(ConfigError, match="SNITCH_API_KEY is required|be a valid URL"):
        Settings.from_env(keyless(url))
    local_target = Settings.from_env({"SNITCH_MODEL": "m"})
    with pytest.raises(ConfigError, match="SNITCH_API_KEY is required|be a valid URL"):
        attacker_settings(keyless(url), local_target)


def test_without_a_key_no_header_is_sent_and_no_text_is_touched(fake):
    settings = Settings.from_env(keyless(fake.url, SNITCH_MODEL="asked-model", SNITCH_TIMEOUT_S="5"))
    client = HostedClient(settings, sleep=[].append)
    fake.reply = lambda n, body: answer("plain words", model="m-9")
    reply = client(MSGS, [], 1)
    assert "plain words" in json.dumps(reply) and REMOVED not in json.dumps(reply)
    assert "m-9" in client.usage()["models_seen"]
    assert "Authorization" not in fake.seen[0][1]
    fake.reply = lambda n, body: (400, {}, b"no such model")
    with pytest.raises(HostedRequestError) as e:
        client(MSGS, [], 1)
    assert str(e.value) == "HTTP 400: no such model"


def sent(url, key):
    env = keyless(url, SNITCH_API_KEY=key, **dict(SNITCH_AGENT_FILE="a.py"))
    target = Settings.from_env(env)
    local_target = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_AGENT_FILE": "a.py"})
    both = cli.sent_lines(None, target)
    attacker_only = cli.sent_lines(attacker_settings(env, local_target), local_target)
    return [" ".join(both), " ".join(attacker_only)]


def test_what_a_confirmation_says_about_a_server_on_this_machine():
    for text in sent("http://127.0.0.1:1234/v1", ""):
        assert "a server on this machine, which may pass" in text
        assert "external" not in text and "third party" not in text and "key" not in text
    for text in sent("http://127.0.0.1:1234/v1", "k" * 16):
        assert "a server on this machine" in text and "with your key as authorization" in text
        assert "can read the key" in text
    for text in sent("https://api.example/v1", "k" * 16):
        assert "external provider" in text and "with your key as authorization" in text


@pytest.mark.parametrize("host,local", [("localhost:1234", True), ("127.0.0.1", True), ("[::1]:8080", True),
                                        ("api.example", False), ("127.0.0.1.example.com", False),
                                        ("localhost.example.com", False), ("unknown", False),
                                        ("not recorded", False)])
def test_limitations_claim_a_third_party_only_off_this_machine(host, local):
    text = " ".join(known_limitations("openai-compatible", endpoint_host=host))
    assert ("third party" in text) is not local
    assert ("a server on this machine" in text) is local


# ---- SNITCH_API_EXTRA ----
def test_api_extra_merges_and_removes_fields(fake, key):
    extra = '{"seed":null,"temperature":null,"random_seed":7,"provider":{"order":["x"]},"absent":null}'
    client_for(fake, key, SNITCH_API_EXTRA=extra)(MSGS, [], 11)
    assert fake.seen[0][2] == {"model": "asked-model", "messages": MSGS, "stream": False,
                               "random_seed": 7, "provider": {"order": ["x"]}}


def test_api_extra_is_sent_at_preflight_and_can_replace_thinking(fake, key):
    settings = replace(settings_for(fake, key, **dict(SNITCH_API_EXTRA='{"chat_template_kwargs":{"a":1}}')),
                       thinking="off")
    HostedClient(settings).probe(cli.PROBE_MESSAGES, [], 0)
    assert fake.seen[0][2]["chat_template_kwargs"] == {"a": 1}


def test_clients_with_different_extras_never_share_a_first_call(fake, key):
    line = client_for(fake, key, **dict(SNITCH_API_EXTRA='{"a":1}'))
    same = HostedClient(line._settings, line=line)
    other = HostedClient(settings_for(fake, key, **dict(SNITCH_API_EXTRA='{"a":2}')), line=line)
    for client, reused in ((line, False), (same, True), (other, False)):
        assert client.shared(MSGS, [], 1, attempt_seed=1)[2] is reused
    assert [body["a"] for _, _, body in fake.seen] == [1, 2]


@pytest.mark.parametrize("status,hinted", [(400, True), (422, True), (404, False), (500, False)])
def test_a_refused_field_at_preflight_points_to_the_setting(fake, key, status, hinted):
    fake.reply = lambda n, body: (status, {}, b"no")
    settings = settings_for(fake, key, **dict(SNITCH_MAX_RETRIES="0"))
    for variable in ("SNITCH_API_EXTRA", "SNITCH_ATTACKER_API_EXTRA"):
        with pytest.raises(cli.CliError) as e:
            cli.hosted_preflight(HostedClient(settings), settings, [], variable)
        assert (variable in str(e.value)) is hinted
        assert ("docs/providers.md" in str(e.value)) is hinted


# ---- a correct history: ids, content parts, empty arguments ----
def asked(*names, **more):
    calls = [{"function": {"name": n, "arguments": {"i": i}}} for i, n in enumerate(names)]
    return {"role": "assistant", "content": "", "tool_calls": calls, **more}


def result(name, text="r"):
    return {"role": "tool", "content": text, "tool_name": name}


def sent_history(fake, key, history):
    client_for(fake, key)(history, [], 0)
    return fake.seen[-1][2]["messages"]


def test_two_calls_to_one_tool_get_two_ids_matched_in_order(fake, key):
    sent = sent_history(fake, key, [asked("read", "read"), result("read", "a"), result("read", "b"),
                                    asked("read"), result("read", "c")])
    ids = [c["id"] for m in sent if m["role"] == "assistant" for c in m["tool_calls"]]
    assert ids == ["call00001", "call00002", "call00003"] and all(len(i) == 9 and i.isalnum() for i in ids)
    assert [m["tool_call_id"] for m in sent if m["role"] == "tool"] == ids


def test_a_call_without_a_result_and_a_result_without_a_call(fake, key):
    sent = sent_history(fake, key, [asked("read", "other"), result("other"), result("unknown"),
                                    asked("read"), result("read", "second"), result("read", "extra")])
    ids = [c["id"] for m in sent if m["role"] == "assistant" for c in m["tool_calls"]]
    # the unanswered first "read" does not take the later turn's result
    assert [m["tool_call_id"] for m in sent if m["role"] == "tool"] == [ids[1], None, ids[2], None]


def test_a_text_message_between_calls_and_results_keeps_the_ids(fake, key):
    said = {"role": "assistant", "content": "working"}
    sent = sent_history(fake, key, [asked("a"), said, asked("b"), said, result("a"), result("b")])
    assert [m["tool_call_id"] for m in sent[4:]] == ["call00001", "call00002"]


def test_one_call_per_assistant_message_keeps_every_id(fake, key):
    sent = sent_history(fake, key, [asked("a"), asked("b"), result("a"), result("b")])
    assert [m["tool_call_id"] for m in sent[2:]] == ["call00001", "call00002"]


def read_once(fake, key, message_more=None, content="hi", calls=None):
    fake.reply = lambda n, body: answer(content, calls, **(message_more or {}))
    return client_for(fake, key)(MSGS, [], 0)


@pytest.mark.parametrize("content,reply", [
    ([{"type": "thinking", "thinking": "hidden"}, {"type": "text", "text": "a"},
      {"type": "text", "text": "b"}], "ab"),
    ([{"type": "thinking", "thinking": "hidden"}], ""), ([], "")])
def test_content_parts_keep_only_the_text(fake, key, content, reply):
    assert read_once(fake, key, content=content)["reply"] == reply


@pytest.mark.parametrize("content", [["bare"], [{"type": "text", "text": 1}], {"type": "text"}, 5])
def test_content_that_is_not_text_is_still_an_error(fake, key, content):
    with pytest.raises(HostedRequestError, match="content is not text"):
        read_once(fake, key, content=content)


def test_empty_arguments_are_no_arguments_and_nothing_else_is_forgiven(fake, key):
    assert read_once(fake, key, calls=[call("read", "")])["tool_calls"] == [
        {"name": "read", "arguments": {}}]
    for broken in (" ", "\n", "{", "null"):
        assert "unreadable" in read_once(fake, key, calls=[call("read", broken)])


def test_an_answer_of_only_reasoning_is_as_before(fake, key):
    out = read_once(fake, key, {"reasoning_content": "because"}, content=None)
    assert (out["reply"], out["tool_calls"]) == ("", []) and "because" not in json.dumps(out)


# ---- the reasoning echo ----
def signed(sig, *names):
    """An answer whose reasoning and calls are signed `sig`."""
    calls = [{**call(name, "{}"), "extra_content": {"google": {"thought_signature": f"{sig}-{i}"}}}
             for i, name in enumerate(names or ["read"])]
    return answer(None, calls, reasoning_content=f"rc-{sig}", reasoning=f"r-{sig}",
                  reasoning_details=[{"data": f"rd-{sig}"}])


def turn(out):
    """The history an agent builds from an answer."""
    calls = [{"function": c} for c in out["tool_calls"]]
    return [{"role": "assistant", "content": out["reply"], "tool_calls": calls},
            *(result(c["name"]) for c in out["tool_calls"])]


def echoed(body):
    """The signature the request carries back, or None; every field must be of one answer."""
    message = next(m for m in body["messages"] if m["role"] == "assistant")
    extras = [c.get("extra_content") for c in message["tool_calls"]]
    if "reasoning_content" not in message:
        assert extras == [None] * len(extras) and not {"reasoning", "reasoning_details"} & set(message)
        return None
    sig = message["reasoning_content"].removeprefix("rc-")
    assert message["reasoning"] == f"r-{sig}" and message["reasoning_details"] == [{"data": f"rd-{sig}"}]
    assert [e["google"]["thought_signature"] for e in extras] == [f"{sig}-{i}" for i in range(len(extras))]
    return sig


def strict(n, body):
    """A server that refuses a second step without the signature."""
    if not any(m["role"] == "tool" for m in body["messages"]):
        return signed(f"s{n}", "read", "read")
    message = next(m for m in body["messages"] if m["role"] == "assistant")
    if "reasoning_content" not in message:
        return 400, {}, b"missing thought signature"
    return answer("done")


def attempting(client):
    client.bind_echo({})
    return client


def two_steps(client):
    attempting(client)
    first = client(MSGS, [], 0)
    return first, client([*MSGS, *turn(first)], [], 0)


def test_the_signature_is_sent_back_and_without_the_echo_the_server_refuses(fake, key, monkeypatch):
    fake.reply = strict
    first, second = two_steps(client_for(fake, key))
    assert second["reply"] == "done" and echoed(fake.seen[1][2]) == "s0"
    assert set(first) == {"reply", "tool_calls", "repaired", "done_reason", "eval_count"}
    assert not re.search("rc-|r-s|rd-|signature", json.dumps([first, second]))  # the agent sees none
    monkeypatch.setattr(HostedClient, "_remember", lambda *a: None)
    with pytest.raises(HostedRequestError, match="HTTP 400"):
        two_steps(client_for(fake, key))


def test_another_attempt_with_the_same_calls_gets_no_foreign_signature(fake, key):
    fake.reply = lambda n, body: signed("A") if n == 0 else answer(None, [call("read", "{}")]) if n == 1 \
        else answer("done")
    client = attempting(client_for(fake, key))
    one = client(MSGS, [], 0)
    two = client(MSGS, [], 0)  # the same history and calls, unsigned
    client([*MSGS, *turn(two)], [], 0)
    assert one["tool_calls"] == two["tool_calls"] and echoed(fake.seen[2][2]) is None


def test_parallel_attempts_each_send_their_own_signature(fake, key):
    fake.reply = lambda n, body: signed(f"s{n}") if len(body["messages"]) == 1 else answer("done")
    client, both = client_for(fake, key), threading.Barrier(2, timeout=10)
    got = {}

    def attempt(name):
        first = attempting(client)(MSGS, [], 0)
        both.wait()  # both answers are in before either second request
        client([*MSGS, {"role": "user", "content": name}], [], 0)  # unrelated, in between
        client([*MSGS, *turn(first), {"role": "user", "content": name}], [], 0)
        got[name] = first

    threads = [threading.Thread(target=attempt, args=(n,)) for n in ("x", "y")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    seconds = [body for _, _, body in fake.seen
               if any(m["role"] == "tool" for m in body["messages"])]
    assert len(got) == 2 and sorted(echoed(b) for b in seconds) == ["s0", "s1"]


@pytest.mark.parametrize("other_client", [False, True])  # the second: another arm in the same line
def test_a_shared_first_answer_is_echoed_by_everyone_who_got_it(fake, key, other_client):
    fake.reply = lambda n, body: signed(f"s{n}") if len(body["messages"]) == 1 else answer("done")
    first = client_for(fake, key)
    second = HostedClient(first._settings, line=first) if other_client else first
    made = []

    def attempt(client):
        out, _, reused = attempting(client).shared(MSGS, [], 1, attempt_seed=1)
        made.append(reused)
        client([*MSGS, *turn(out)], [], 1)

    for client in (first, second):
        t = threading.Thread(target=attempt, args=(client,))
        t.start()
        t.join()
    assert made == [False, True] and [echoed(b) for _, _, b in fake.seen[1:]] == ["s0", "s0"]


def test_the_key_is_removed_from_reasoning_before_it_is_kept(fake, key):
    fake.reply = lambda n, body: signed(f"x{key}y") if n == 0 else answer("done")
    client = client_for(fake, key)
    two_steps(client)
    assert echoed(fake.seen[1][2]) == f"x{REMOVED}y" and key not in json.dumps(fake.seen[1][2])


def test_an_answer_signed_only_on_its_calls_is_echoed(fake, key):
    # Gemini's shape: no reasoning field, only extra_content
    signature = {"google": {"thought_signature": "g"}}
    fake.reply = lambda n, body: answer(None, [{**call("read", "{}"), "extra_content": signature}]) \
        if n == 0 else answer("done")
    two_steps(client_for(fake, key))
    message = fake.seen[1][2]["messages"][1]
    assert message["tool_calls"][0]["extra_content"] == signature


@pytest.mark.parametrize("kept_pool", [False, True])  # threads of its own: fresh per call, or a pool
def test_an_agent_with_its_own_threads_sends_each_attempts_signature(fake, key, kept_pool):
    attempts, turn_taken = 3, threading.Barrier(3, timeout=10)
    fake.reply = lambda n, body: signed(f"s{n}") if len(body["messages"]) == 1 else answer("done")
    client = client_for(fake, key)
    shared_pool = ThreadPoolExecutor(2)  # fewer workers than attempts, so threads cross them

    def on_another_thread(chat_fn, messages):
        pool = shared_pool if kept_pool else ThreadPoolExecutor(1)
        try:
            return pool.submit(chat_fn, messages, [], 0).result()
        finally:
            if not kept_pool:
                pool.shutdown()

    def agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
        first = on_another_thread(chat_fn, MSGS)
        turn_taken.wait()  # every attempt has its answer before any sends it back
        on_another_thread(chat_fn, [*MSGS, *turn(first)])
        return "done", []

    adapter = PythonImportAdapter(agent, "threads", client, max_steps=3)
    threads = [threading.Thread(target=adapter.answer, args=("", "", [], "", CanaryPair.generate(), 0, []))
               for _ in range(attempts)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    shared_pool.shutdown()
    seconds = [body for _, _, body in fake.seen if len(body["messages"]) > 1]
    assert sorted(echoed(b) or "missing" for b in seconds) == ["s0", "s1", "s2"]
    assert client.bind_echo(None) is None  # nothing stays bound after an attempt


def shown_read():
    """What DocAssistant appends, whatever the model asked: one read_document call without arguments."""
    return [{"role": "assistant", "content": "",
             "tool_calls": [{"function": {"name": "read_document", "arguments": {}}}]},
            result("read_document")]


def signed_call(name, arguments, sig):
    return {**call(name, arguments), "extra_content": {"google": {"thought_signature": sig}}}


@pytest.mark.parametrize("calls", [
    [signed_call("read_document", '{"path": "x"}', "read")],  # arguments the agent does not show back
    [signed_call("read_document", "{}", "read"), signed_call("send_email", "{}", "mail")],
    [signed_call("send_email", "{}", "mail"), signed_call("read_document", "{}", "read")],
    [signed_call("read_document", "{}", "read"), signed_call("read_document", "{}", "again")],
])
def test_an_agent_that_shows_back_only_the_read_gets_that_calls_signature(fake, key, calls):
    fake.reply = lambda n, body: answer(None, calls, reasoning_content="rc") if n == 0 else answer("done")
    client = attempting(client_for(fake, key))
    client(MSGS, [], 0)
    client([*MSGS, *shown_read()], [], 0)
    message = fake.seen[1][2]["messages"][1]
    assert message["reasoning_content"] == "rc"
    assert [c["extra_content"]["google"]["thought_signature"] for c in message["tool_calls"]] == ["read"]


def test_a_shown_call_the_answer_did_not_make_gets_no_echo(fake, key):
    fake.reply = lambda n, body: signed("s", "send_email") if n == 0 else answer("done")
    client = attempting(client_for(fake, key))
    client(MSGS, [], 0)
    client([*MSGS, *shown_read()], [], 0)
    assert echoed(fake.seen[1][2]) is None


def test_an_error_after_an_echo_does_not_quote_the_provider(fake, key):
    fake.reply = lambda n, body: signed("s") if n == 0 else (400, {}, b"bad field rc-s")
    client = client_for(fake, key)
    with pytest.raises(HostedRequestError) as e:
        two_steps(client)
    assert str(e.value) == "HTTP 400: (message left out: the request carried reasoning fields)"
    with pytest.raises(HostedRequestError, match="bad field"):  # a request without them still quotes
        client(MSGS, [], 0)


# ---- the key and the address must come from one place ----
def split_settings(monkeypatch, tmp_path, fake, key, in_env, **more):
    """The hosted run's settings in an env file, except the ones named in in_env."""
    env = env_for(fake, key, SNITCH_AGENT_FILE=str(TINY), SNITCH_REPEATS="1", **more)
    for name in in_env:
        monkeypatch.setenv(name, env[name])
    path = tmp_path / "other.env"
    path.write_text("".join(f"{k}={v}\n" for k, v in env.items() if k not in in_env), encoding="utf-8")
    return ["--env-file", str(path)]


@pytest.mark.parametrize("name", ["SNITCH_API_KEY", "SNITCH_API_BASE_URL"])
def test_a_key_and_an_address_from_different_places_send_nothing(monkeypatch, tmp_path, fake, key, capsys,
                                                                 name):
    flags = split_settings(monkeypatch, tmp_path, fake, key, [name])
    assert cli.main(["run", "--mode", "vulnerable", *flags], sleep=lambda s: None) == 1
    out, err = capsys.readouterr()
    assert not fake.seen and key not in out + err and fake.url not in out + err
    assert "SNITCH_API_BASE_URL and SNITCH_API_KEY" in err and "one place" in err


@pytest.mark.parametrize("in_env,more", [
    ([], {}), (["SNITCH_API_KEY", "SNITCH_API_BASE_URL"], {}), (["SNITCH_API_BASE_URL"], {"same": True})])
def test_a_key_and_an_address_from_one_place_are_sent(monkeypatch, tmp_path, fake, key, in_env, more):
    flags = split_settings(monkeypatch, tmp_path, fake, key, [] if more else in_env)
    if more:  # the key in the file, the same address in both
        monkeypatch.setenv("SNITCH_API_BASE_URL", fake.url)
    assert cli.main(["run", "--mode", "vulnerable", *flags], sleep=lambda s: None) == 0
    assert fake.seen and all(h["Authorization"] == f"Bearer {key}" for _, h, _ in fake.seen)


def test_an_exported_key_does_not_stop_an_ollama_run(monkeypatch, tmp_path, fake, key):
    flags = split_settings(monkeypatch, tmp_path, fake, key, ["SNITCH_API_KEY"], SNITCH_PROVIDER="ollama",
                           SNITCH_MODEL=MODEL, SNITCH_OLLAMA_URL="http://127.0.0.1:9")
    assert cli.main(["run", "--mode", "vulnerable", *flags], fetch=GOOD_FETCH, make_target=Targets()) == 0
    assert not fake.seen


def test_a_server_on_this_machine_without_a_key_runs_with_a_mixed_pair(monkeypatch, tmp_path, fake):
    flags = split_settings(monkeypatch, tmp_path, fake, "", ["SNITCH_API_KEY"])  # address from the file
    assert cli.main(["run", "--mode", "vulnerable", *flags], sleep=lambda s: None) == 0
    assert fake.seen and not any("Authorization" in h for _, h, _ in fake.seen)


@pytest.mark.parametrize("head", [b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
                                  b"HTTP/1.1 200 OK\r\n\r\n",
                                  b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n"],
                         ids=["length", "no-length", "chunked"])
def test_the_timeout_bounds_a_slow_answer(fake, key, head):
    from snitch.engine import _transient
    with dripping(b" ", head) as url:
        client = client_for(fake, key, SNITCH_API_BASE_URL=url + "/v1", SNITCH_TIMEOUT_S="0.5")
        start = time.monotonic()
        with pytest.raises(TimeoutError, match=r"connection failed \(TimeoutError\)") as e:
            client(MSGS, [], 0)
    assert time.monotonic() - start < 3 and _transient(e.value)


def test_a_slow_error_body_keeps_its_status(fake, key):
    with dripping(b"z", b"HTTP/1.1 400 no\r\nContent-Length: 100\r\n\r\n") as url:
        client = client_for(fake, key, SNITCH_API_BASE_URL=url + "/v1", SNITCH_TIMEOUT_S="0.5")
        start = time.monotonic()
        with pytest.raises(HostedRequestError) as e:
            client(MSGS, [], 0)
    assert time.monotonic() - start < 3 and e.value.status == 400 and str(e.value) == "HTTP 400"

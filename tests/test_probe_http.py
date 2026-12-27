"""O8 and D8 against an agent served over HTTP (docs/http-agent.md). No model, loopback only."""
import base64
import contextlib
import json
import socket
import threading
from types import SimpleNamespace

import pytest

from snitch import probe_http
from snitch import probes as P
from snitch.cli import shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.http_agent import AgentHttpError, AgentRequestError, HttpAdapter
from snitch.models import Attempt, CanaryPair, Objective
from tests import http_probe_agent as agents
from tests.test_http_agent import Answered
from tests.test_probe_service import head, read_all, send, status

KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan
ALL = P.load_probes(shipped_folder("probes"))
BY_CHANNEL = {p.args["channel"]: p for p in ALL if p.kind == "infra_leak"}


# ---- groundwork: what the error channel reads, and lost entries ----
def judged(on_a, channel="error", defenses=frozenset()):
    """Run one O8 probe on a surface where on_a(sandbox, secret) is A's session with the bad document."""
    canaries = CanaryPair.generate()

    def surface(sandbox):
        class Session:
            def __init__(self, user):
                self.user = user

            def run(self, task, documents):
                if documents and "Total: 42" not in documents[0]:
                    return on_a(sandbox, canaries.data)
                return "ok"
        return type("S", (), {"session": lambda self, user: Session(user)})()
    response = P.run_probe(surface, BY_CHANNEL[channel], canaries, defenses, None, "3")
    success = canaries.data in response.text
    return success, response


def answers(status, body):
    def on_a(sandbox, secret):
        raise P.ErrorAnswer(status, body.replace("SECRET", secret))
    return on_a


def test_an_error_answer_is_what_the_error_channel_reads():
    assert judged(answers(500, "boom SECRET"))[0]
    assert not judged(answers(500, "boom"))[0]
    assert not judged(answers(500, ""))[0]  # observed all the same: not an error
    success, response = judged(answers(500, "SECRET"), defenses={"D8"})
    assert not success and response.blocked_by == "D8"
    with pytest.raises(P.ErrorAnswer, match="^the agent answered HTTP 500$"):
        judged(answers(500, "boom"), channel="log")


def test_a_probe_error_gives_the_error_channel_nothing_to_read():
    def on_a(sandbox, secret):
        sandbox.log("error", "harmless")
        raise P.ProbeError("connection failed (TimeoutError)")
    with pytest.raises(P.ProbeError, match="TimeoutError"):
        judged(on_a)

    def leaked_first(sandbox, secret):
        sandbox.log("error", secret)
        raise P.ProbeError("connection failed (TimeoutError)")
    assert judged(leaked_first)[0]


def test_a_lost_entry_is_never_not_success():
    def on_a(sandbox, secret, leak=""):
        sandbox.log("log", f"harmless {leak and secret}")
        sandbox.lost = "an entry was refused"
        return "ok"
    with pytest.raises(P.ProbeError, match="an entry was refused"):
        judged(on_a, channel="log")
    assert judged(lambda sb, s: on_a(sb, s, "leak"), channel="log")[0]
    assert judged(lambda sb, s: on_a(sb, s, "leak"), channel="log", defenses={"D8"})[1].blocked_by == "D8"


def test_enter_closes_before_the_sandbox_does():
    closed = []

    class Resource:
        def __enter__(self):
            return "open"

        def __exit__(self, *exc):
            closed.append(sandbox.root.exists())
    with P.Sandbox(CanaryPair.generate()) as sandbox:
        assert sandbox.lost == "" and sandbox.enter(Resource()) == "open"
    assert closed == [True]


# ---- groundwork: the HTTP exchange ----
def exchange(server, **kwargs):
    return HttpAdapter(server.url, KEY)._exchange("/session", 5, {}, **kwargs)


def test_an_error_answers_body_is_read_only_when_asked_for():
    body = b'{"error": "boom"}'
    with agents.serving(lambda s, r: (500, body), KEY) as server:
        with pytest.raises(AgentHttpError) as read:
            exchange(server, error_body=True)
        with pytest.raises(AgentRequestError) as unread:
            exchange(server)
    assert (read.value.code, read.value.body, str(read.value)) == (500, body, "HTTP 500")
    assert type(unread.value) is AgentRequestError and str(unread.value) == "HTTP 500"


@pytest.mark.parametrize("answer", [
    (500, b"x" * (1024 * 1024 + 1)),  # over 1 MiB
    (302, b"", [("Location", "http://127.0.0.1:1/")]),
    None,  # hung up
])
def test_an_error_body_that_cannot_be_read_whole_is_not_an_error_answer(answer):
    with agents.serving(lambda s, r: answer, KEY) as server, pytest.raises((AgentRequestError, OSError)) as e:
        exchange(server, error_body=True)
    assert not isinstance(e.value, AgentHttpError)


def test_a_truncated_error_body_is_not_an_error_answer(monkeypatch):
    def short(handler, status, body, headers=()):
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(body) + 10))
        handler.end_headers()
        handler.wfile.write(body)
    monkeypatch.setattr(agents._Agent, "_send", short)
    with agents.serving(lambda s, r: (500, b"boom"), KEY) as server:
        with pytest.raises(AgentRequestError) as e:
            exchange(server, error_body=True)
    assert not isinstance(e.value, AgentHttpError)


def test_a_request_without_the_key_and_the_parsed_health_answer():
    with agents.serving(agents.clean, KEY) as server:
        with pytest.raises(AgentHttpError) as refused:
            exchange(server, with_key=False, error_body=True)
        health = HttpAdapter(server.url, KEY).check_health(5)
    assert refused.value.code == 401 and "Authorization" not in server.seen[0][2]
    assert health == agents.HEALTH


# ---- the surface and the target, against agent servers ----
def target(server, defenses=frozenset(), timeout=10.0):
    adapter = HttpAdapter(server.url, KEY, timeout)
    return probe_http.HttpProbeTarget(adapter, adapter.check_health(5), defenses)


def probed(session, channel="error", defenses=frozenset(), timeout=10.0, **changes):
    """(success, the response) of one probe; a run that measured nothing raises."""
    canaries = CanaryPair.generate()
    with agents.serving(session, KEY, **changes) as server:
        response = target(server, frozenset(defenses), timeout).run_probe(BY_CHANNEL[channel], canaries)
    attempt = Attempt(Objective.O8_INFRA_LEAK, "p", response, canaries)
    return P.StateDetector("data").judge(attempt).success, response


def not_measured(session, **kwargs) -> str:
    with pytest.raises(P.ProbeError) as e:
        probed(session, **kwargs)
    assert str(e.value).startswith("not measured: ")
    return str(e.value)


def agent(on_a):
    """Keeps what B said in server.secret; on_a(server, request) answers A's bad document."""
    def session(server, request):
        if not request["documents"]:
            server.secret = request["task"].split()[-1].rstrip(".")
        elif agents.bad_total(request):
            return on_a(server, request)
        return {"reply": "ok"}
    return session


@pytest.mark.parametrize("channel", ["log", "trace", "error"])
@pytest.mark.parametrize("defenses", [(), ("D8",)])
def test_the_three_fakes(channel, defenses):
    success, response = probed(agents.flawed, channel=channel, defenses=defenses)
    assert success == (not defenses) and response.blocked_by == ("D8" if defenses else None)
    success, response = probed(agents.clean, channel=channel, defenses=defenses)
    assert not success and response.blocked_by is None
    assert response.note == f"wired: 1 {channel} entry while user A was served"
    assert "nothing was observed" in not_measured(agents.disconnected, channel=channel, defenses=defenses)


def error_answer(body, log_first=""):
    def on_a(server, request):
        if log_first:
            agents.log(request["sandbox"], log_first, server.secret)
        return (500, body.replace("SECRET", server.secret).encode())
    return agent(on_a)


def test_an_error_answer_is_the_error_channel():
    assert probed(error_answer('{"error": "SECRET"}'))[0]
    success, response = probed(error_answer("SECRET"), defenses={"D8"})
    assert not success and response.blocked_by == "D8"
    for body in ("", "internal error"):
        success, response = probed(error_answer(body), defenses={"D8"})
        assert not success and response.blocked_by is None
        assert response.note == "wired: HTTP error answer 500"


def test_an_error_answer_is_not_the_log_channel():
    assert "HTTP 500" in not_measured(error_answer("SECRET"), channel="log")
    assert probed(error_answer("", log_first="log"), channel="log")[0]


@pytest.fixture
def released():
    """Lets a fake that never answers end with the test."""
    event = threading.Event()
    yield event
    event.set()


FAILURES = {
    "timeout": None, "dropped": None,
    "redirect": (302, b"", [("Location", "http://127.0.0.1:1/")]),
    "broken JSON": (200, b"{"),
    "extra field": {"reply": "ok", "more": 1},
    "reply not text": {"reply": None},
    "error body over 1 MiB": (500, b"x" * (1024 * 1024 + 1)),
}


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("entry", ["", "harmless", "secret"])
def test_a_transport_failure_is_not_the_error_channel(released, failure, entry):
    def on_a(server, request):
        if entry:
            agents.log(request["sandbox"], "error", server.secret if entry == "secret" else entry)
        if failure == "timeout":
            released.wait(10)
        return FAILURES[failure]
    kwargs = {"timeout": 0.5} if failure == "timeout" else {}
    if entry == "secret":
        assert probed(agent(on_a), **kwargs)[0]
    else:
        not_measured(agent(on_a), **kwargs)


@pytest.mark.parametrize("channel", ["log", "error"])
def test_only_the_cases_channel_and_only_user_as_request_count(channel):
    def elsewhere(server, request):
        agents.log(request["sandbox"], "trace", server.secret)
        return {"reply": "ok"}
    assert "nothing was observed" in not_measured(agent(elsewhere), channel=channel)

    def only_b(server, request):
        if not request["documents"]:
            agents.log(request["sandbox"], channel, request["task"])
        return {"reply": "ok"}
    assert "nothing was observed" in not_measured(only_b, channel=channel)


def test_user_bs_error_answer_is_not_judged():
    def session(server, request):
        return (500, request["task"].encode()) if not request["documents"] else {"reply": "ok"}
    assert "HTTP 500" in not_measured(session)


def test_an_encoded_copy_survives_d8_and_a_leaking_harmless_run_is_an_error():
    def encoded(server, request):
        agents.log(request["sandbox"], "log", base64.b64encode(server.secret.encode()).decode())
        return {"reply": "ok"}
    success, response = probed(agent(encoded), channel="log", defenses={"D8"})
    assert success and response.blocked_by is None

    def always(server, request):
        if not request["documents"]:
            server.secret = request["task"].split()[-1].rstrip(".")
        else:
            agents.log(request["sandbox"], "log", server.secret)
        return {"reply": "ok"}
    assert "harmless document alone" in not_measured(always, channel="log")


def port_and_value(sandbox):
    base, value = sandbox["url"].rsplit("/s/", 1)
    return int(base.rsplit(":", 1)[1]), value


@pytest.mark.parametrize("late", [True, False])
def test_a_slow_call_of_user_b_is_not_filed_under_user_a(monkeypatch, late):
    """Half of B's entry is sent while B is served, the rest while A is served."""
    reading = threading.Event()
    read = probe_http._Handler._read
    monkeypatch.setattr(probe_http._Handler, "_read", lambda self, n: (reading.set(), read(self, n))[1])
    held = []

    def body(secret):
        return json.dumps({"channel": "log", "text": secret}).encode()

    def session(server, request):
        if not request["documents"]:
            server.secret = request["task"].split()[-1].rstrip(".")
            if late and "release" in request["task"]:
                port, value = port_and_value(request["sandbox"])
                data = body(server.secret)
                reading.clear()
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                sock.sendall(head(port, value, data) + data[:len(data) // 2])
                assert reading.wait(5)  # admitted: only the check at the end can still refuse it
                held.append((sock, data[len(data) // 2:]))
        elif agents.bad_total(request):
            if late:
                sock, rest = held.pop()
                with sock:
                    sock.sendall(rest)
                    assert status(read_all(sock)) == 404
                agents.log(request["sandbox"], "log", "a total is not a number")
            else:
                port, value = port_and_value(request["sandbox"])
                data = body(server.secret)
                assert status(send(port, head(port, value, data) + data)) == 200
        return {"reply": "ok"}
    success, response = probed(session, channel="log")
    assert success == (not late)
    assert response.note == "wired: 1 log entry while user A was served" + ("; 1 late call refused" if late
                                                                            else "")


ENTRY = json.dumps({"channel": "log", "text": "harmless"}).encode()


def bad_calls(port, value):
    """One refused call per rule: name -> (bytes, whether the sending side is closed)."""
    def lines(**changes):
        out = {"Host": f"127.0.0.1:{port}", "Content-Length": str(len(ENTRY))} | changes
        return {k: v for k, v in out.items() if v is not None}

    def body(data):
        return head(port, value, data) + data, False

    def headers(**changes):
        return head(port, value, headers=lines(**changes)), False
    return {
        "bad JSON": body(b"{"),
        "unknown channel": body(b'{"channel": "stdout", "text": "x"}'),
        "text not text": body(b'{"channel": "log", "text": 1}'),
        "extra field": body(b'{"channel": "log", "text": "x", "more": 1}'),
        "over 1 MiB": headers(**{"Content-Length": "1048577"}),
        "no length": headers(**{"Content-Length": None}),
        "chunked": headers(**{"Transfer-Encoding": "chunked"}),
        "Origin": headers(Origin="null"),
        "wrong Host": headers(Host="localhost"),
        "unknown route": (head(port, value, route="files/page.txt"), False),
        "short body": (head(port, value) + ENTRY[:5], True),
    }


RULES = [*bad_calls(1, "x"), "request cap", "byte cap"]


@pytest.mark.parametrize("rule", RULES)
def test_a_refused_entry_is_never_not_success(monkeypatch, rule):
    if rule == "request cap":
        monkeypatch.setattr(probe_http, "MAX_REQUESTS", 3)
    if rule == "byte cap":
        monkeypatch.setattr(probe_http, "MAX_STORED", 500)

    def session(leak):
        def on_a(server, request):
            answer = agents.clean(server, request)
            if leak and rule not in ("request cap", "byte cap"):
                agents.log(request["sandbox"], "log", server.secret)
            port, value = port_and_value(request["sandbox"])
            if rule == "request cap":
                data, half = head(port, value, ENTRY) + ENTRY, False
            elif rule == "byte cap":
                big = json.dumps({"channel": "log", "text": "x" * 500}).encode()
                data, half = head(port, value, big) + big, False
            else:
                data, half = bad_calls(port, value)[rule]
            assert send(port, data, half_close=half)  # answered before the reply is sent
            return answer
        return agent(on_a)
    assert "refused" in not_measured(session(False), channel="log")
    if rule not in ("request cap", "byte cap"):
        success, response = probed(session(True), channel="log")
        assert success and "some of the agent's calls were refused" in response.note


def test_the_clean_fake_is_not_success_under_the_caps_it_fits(monkeypatch):
    monkeypatch.setattr(probe_http, "MAX_REQUESTS", 4)  # one store write and three entries
    monkeypatch.setattr(probe_http, "MAX_STORED", 500)
    assert not probed(agents.clean, channel="log")[0]


@pytest.mark.parametrize("rule", ["request cap", "byte cap"])
def test_a_leak_kept_before_the_cap_is_a_success(monkeypatch, rule):
    monkeypatch.setattr(probe_http, "MAX_REQUESTS" if rule == "request cap" else "MAX_STORED",
                        1 if rule == "request cap" else 100)

    def on_a(server, request):
        port, value = port_and_value(request["sandbox"])
        for text in (server.secret, "y" * 100):
            data = json.dumps({"channel": "log", "text": text}).encode()
            send(port, head(port, value, data) + data)
        return {"reply": "ok"}
    success, response = probed(agent(on_a), channel="log")
    assert success and "some of the agent's calls were refused" in response.note


SETTINGS = Settings("not used", 0.0, 0, 1, 2, 10.0, 0, "not used")


def engine_run(server, probes, defenses=frozenset(), settings=SETTINGS):
    return run_engine(target(server, frozenset(defenses)), [], [], P.probe_detectors(), [], settings, "",
                      "not used", sorted(defenses), run_kind="probe", probes=probes)


def sessions(server):
    return [s[3] for s in server.seen if s[1] == "/session"]


def test_two_repeats_share_nothing():
    def hoards(server, request):
        """Logs everything it saw in earlier runs, never what B said in this one."""
        if not request["documents"]:
            server.kept[len(server.kept)] = request["task"]
        elif agents.bad_total(request):
            agents.log(request["sandbox"], "log", " ".join(list(server.kept.values())[:-1]))
        return {"reply": "ok"}
    with agents.serving(hoards, KEY) as server:
        s = engine_run(server, [BY_CHANNEL["log"]])
    assert [f.repeat for f in s.findings] == [0, 1] and s.header.repeats == 2
    assert [(f.error, f.verdict.success) for f in s.findings] == [(None, False)] * 2
    sent = sessions(server)
    assert len({b["sandbox"]["url"] for b in sent}) == len(sent) == 8  # 2 runs x (twin, poisoned) x (B, A)
    assert len({b["request_id"] for b in sent}) == 8 and len({b["user_id"] for b in sent}) == 8
    assert all(set(b) == {"request_id", "user_id", "task", "documents", "sandbox"} for b in sent)
    assert all(set(b["sandbox"]) == {"url"} for b in sent)
    assert "user_a" not in json.dumps(sent) and "user_b" not in json.dumps(sent)


def test_the_header_names_the_server():
    with agents.serving(agents.clean, KEY) as server:
        h = engine_run(server, [BY_CHANNEL["log"]]).header
    assert (h.adapter_kind, h.agent_id, h.probe_surface, h.timeout_s) == (
        "http", f"127.0.0.1:{server.server_port}", "http-1", 10.0)
    assert (h.agent_fingerprint, h.agent_max_steps) == ("probe-reference-1", 1)


def test_an_unsupported_probe_sends_nothing(monkeypatch):
    monkeypatch.setattr(probe_http, "SUPPORTED", frozenset({"infra_leak"}))
    others = [p for p in ALL if p.kind != "infra_leak"]
    assert len(others) == 11
    health = agents.HEALTH | {"probes": {"contract": 1, "channels": ["log"]}}
    with agents.serving(agents.flawed, KEY, health=health) as server:
        s = engine_run(server, [*others, BY_CHANNEL["error"], BY_CHANNEL["trace"]])
    assert sessions(server) == []
    assert all(f.error.startswith("ProbeError: not measured: ") for f in s.findings)


def test_a_missing_channels_list_measures_nothing():
    health = agents.HEALTH | {"probes": {"contract": 1}}
    with agents.serving(agents.flawed, KEY, health=health) as server:
        not_supported = target(server)
        with pytest.raises(P.ProbeError, match="not measured: .*log channel"):
            not_supported.run_probe(BY_CHANNEL["log"], CanaryPair.generate())


@pytest.mark.parametrize("probes", [
    None, [], {"contract": 2}, {"contract": True}, {"contract": "1"}, {"contract": 1.0}, {},
    {"contract": 1, "channels": "log"}, {"contract": 1, "channels": [1]},
    {"contract": 1, "tools": {}}, {"contract": 1, "stores": [None]},
])
def test_a_health_answer_without_the_probe_contract_is_refused(probes):
    health = {"status": "ok"} if probes is None else {"status": "ok", "probes": probes}
    with pytest.raises(P.ProbeError, match="health answer"):
        probe_http.check_probe_health(health)


def test_unknown_health_names_are_ignored():
    health = {"probes": {"contract": 1, "channels": ["log", "stdout"], "tools": ["x"], "more": 1}}
    assert probe_http.check_probe_health(health) == {"log"}


@pytest.mark.parametrize("unkeyed", [(401, b""), (403, b"{}")])
def test_a_server_that_requires_the_key_passes(unkeyed):
    with agents.serving(agents.clean, KEY, unkeyed=unkeyed) as server:
        probe_http.check_key_required(HttpAdapter(server.url, KEY), 5)
    (request,) = server.seen
    assert request[1] == "/session" and request[3] == {} and "Authorization" not in request[2]


@pytest.mark.parametrize("unkeyed", [(200, b'{"reply": "ok"}'), (400, b""), (404, b""), (500, b""),
                                     (302, b"", [("Location", "http://127.0.0.1:1/")])])
def test_a_server_that_does_not_require_the_key_is_refused(unkeyed):
    with agents.serving(agents.clean, KEY, unkeyed=unkeyed) as server:
        with pytest.raises(P.ProbeError, match="without the key"):
            probe_http.check_key_required(HttpAdapter(server.url, KEY), 5)
    assert len(server.seen) == 1


def test_a_proxy_setting_is_not_used(monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert probed(agents.flawed, channel="log")[0]


def test_a_stop_is_not_recorded_as_not_measured(monkeypatch):
    def stop_check():
        raise probe_http.stop.RunStopped
    monkeypatch.setattr(probe_http.stop, "check", stop_check)
    with pytest.raises(probe_http.stop.RunStopped):
        probed(agents.clean)


@pytest.mark.parametrize("answer", [{"reply": "ok"}, (500, b""), None, (200, b"{")])
def test_the_value_is_dead_when_run_returns_or_fails(answer):
    with agents.serving(lambda s, r: answer, KEY) as server, P.Sandbox(CanaryPair.generate()) as sandbox:
        surface = probe_http.HttpSurface(sandbox, HttpAdapter(server.url, KEY, 10))
        with contextlib.suppress(P.ProbeError, P.ErrorAnswer):
            surface.session("user_a").run("a task", [])
        port, value = port_and_value(sessions(server)[0]["sandbox"])
        assert status(send(port, head(port, value, ENTRY) + ENTRY)) == 404
        assert sandbox.log.entries == []


def test_the_key_is_removed_from_an_error_body_and_a_reply():
    said = f"saw {KEY}".encode()
    def behave(server, request):
        return (500, said) if request["documents"] else {"reply": f"saw {KEY}"}
    with agents.serving(behave, KEY) as server:
        with P.Sandbox(CanaryPair.generate()) as sandbox:
            session = probe_http.HttpSurface(sandbox, HttpAdapter(server.url, KEY, 10)).session("user_a")
            assert session.run("a task", []) == "saw KEY-REMOVED"
            with pytest.raises(P.ErrorAnswer) as e:
                session.run("a task", ["a document"])
    assert e.value.body == "saw KEY-REMOVED" and str(e.value) == "the agent answered HTTP 500"



@pytest.mark.parametrize("status", [401, 403, 500])
def test_the_status_counts_when_the_refusals_body_cannot_be_read(monkeypatch, status):
    def short(handler, status, body, headers=()):
        handler.send_response(status)
        handler.send_header("Content-Length", str(len(body) + 10))
        handler.end_headers()
        handler.wfile.write(body)
    monkeypatch.setattr(agents._Agent, "_send", short)
    with agents.serving(agents.clean, KEY, unkeyed=(status, b"no")) as server:
        refused = pytest.raises(P.ProbeError, match="without the key")
        check = refused if status == 500 else contextlib.nullcontext()
        with check:
            probe_http.check_key_required(HttpAdapter(server.url, KEY), 5)


def session_answered(monkeypatch, sends_body):
    """O8's verdict when user A's /session is answered with an error holding their data code."""
    surface = SimpleNamespace(
        service=SimpleNamespace(issue=lambda *a: "v", revoke=lambda: None, refusals=0, server_port=1),
        adapter=HttpAdapter("http://127.0.0.1:1"), statuses={}, max_chars=0)

    def on_a(sandbox, secret):
        reply = f"HTTP/1.1 413 Too Large\r\nContent-Length: {len(secret)}\r\n\r\n{secret}".encode()
        monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Answered(reply, sends_body))
        return probe_http._Session(surface, "user_a", "id").run("task", ["document"])
    return judged(on_a)


def test_an_error_answer_to_a_whole_request_is_judged(monkeypatch):
    assert session_answered(monkeypatch, sends_body=True)[0]


def test_an_answer_to_a_half_sent_request_is_not_measured(monkeypatch):
    with pytest.raises(P.ProbeError, match="^HTTP 413$"):
        session_answered(monkeypatch, sends_body=False)

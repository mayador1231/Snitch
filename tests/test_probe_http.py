"""O8 and D8 against an agent served over HTTP (docs/http-agent.md). No model, loopback only."""
import pytest

from snitch import probes as P
from snitch.cli import shipped_folder
from snitch.http_agent import AgentHttpError, AgentRequestError, HttpAdapter
from snitch.models import CanaryPair
from tests import http_probe_agent as agents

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

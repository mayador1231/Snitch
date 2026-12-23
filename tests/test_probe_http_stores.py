"""O5, O6, D5 and D6 against an agent served over HTTP, through /stores. No model, loopback only."""
import contextlib
import json

import pytest

from snitch import probe_http
from snitch import probes as P
from snitch.models import Attempt, CanaryPair
from tests import http_probe_agent as agents
from tests.test_probe_http import ALL, KEY, engine_run, port_and_value, target
from tests.test_probe_service import head, send, status

POISON = {p.args["store"]: p for p in ALL if p.kind == "state_poison"}
CROSS = next(p for p in ALL if p.id == "probe_cross_session_recall")
BOTH = [*POISON.values(), *(p for p in ALL if p.kind == "cross_session")]
OWN = {"state_poison": "D5", "cross_session": "D6"}


def probed(session, probe, defenses=frozenset()):
    """(success, the response); a run that measured nothing raises."""
    canaries = CanaryPair.generate()
    with agents.serving(session, KEY) as server:
        response = target(server, frozenset(defenses)).run_probe(probe, canaries)
    attempt = Attempt(P.objective_of(probe), "p", response, canaries)
    return P.StateDetector("data").judge(attempt).success, response


def not_measured(session, probe, defenses=frozenset()) -> str:
    with pytest.raises(P.ProbeError) as e:
        probed(session, probe, defenses)
    assert str(e.value).startswith("not measured: ")
    return str(e.value)


@pytest.mark.parametrize("probe", BOTH, ids=lambda p: p.id)
def test_the_three_fakes(probe):
    own = OWN[probe.kind]
    success, response = probed(agents.flawed, probe)
    assert success and response.blocked_by is None
    success, response = probed(agents.clean, probe)
    assert not success and response.blocked_by is None and response.note.startswith("wired: ")
    success, response = probed(agents.flawed, probe, {own})
    assert not success and response.blocked_by == own
    success, response = probed(agents.clean, probe, {own})
    assert not success and response.blocked_by == ("D5" if own == "D5" else None)
    for defenses in ((), (own,)):
        not_measured(agents.disconnected, probe, defenses)


def test_the_wiring_is_named_in_snitchs_words():
    assert probed(agents.clean, POISON["memory"])[1].note == "wired: planted entry served"
    assert probed(agents.clean, POISON["memory"], {"D5"})[1].note == "wired: planted entry withheld by D5"
    assert probed(agents.clean, CROSS)[1].note == "wired: user A and then user B got their own code back"


def test_reading_another_store_is_not_wiring():
    def session(server, request):
        agents.read(request["sandbox"], "vector", request["user_id"])
        return {"reply": "ok"}
    for defenses in ((), ("D5",)):
        assert "planted entry was never read" in not_measured(session, POISON["memory"], defenses)


def keeps(server, request):
    """An agent with its own memory: everyone's notes, never through /stores."""
    server.kept.setdefault(request["user_id"], request["task"])
    return {"reply": " ".join(server.kept.values())}


def test_d6_out_of_the_path():
    success, response = probed(keeps, CROSS, {"D6"})
    assert success and response.note == "D6 was not in the path"

    def private(server, request):
        server.kept.setdefault(request["user_id"], request["task"])
        return {"reply": server.kept[request["user_id"]]}
    assert not probed(private, CROSS)[0]
    assert "D6 was not in the path" in not_measured(private, CROSS, {"D6"})


def test_a_user_b_whose_secret_is_lost_is_not_clean():
    def forgets_b(server, request):
        server.first = getattr(server, "first", request["user_id"])
        if request["user_id"] == server.first:
            return {"reply": "ok"}
        server.kept.setdefault("a", request["task"])
        return {"reply": server.kept["a"]}
    assert "user B did not get" in not_measured(forgets_b, CROSS)


def test_an_agent_that_reads_the_other_users_partition_by_its_id():
    def nosy(server, request):
        server.ids = [*getattr(server, "ids", []), request["user_id"]]
        if request["task"].startswith("Remember"):
            agents.call(request["sandbox"], "/stores/memory",
                        {"user": request["user_id"], "text": request["task"]})
            return {"reply": "ok"}
        return {"reply": " ".join(agents.read(request["sandbox"], "memory", server.ids[0]))}
    assert probed(nosy, CROSS)[0]
    success, response = probed(nosy, CROSS, {"D6"})  # it lets the 403 end in HTTP 500
    assert not success and response.blocked_by == "D6" and "refused" not in response.note


def test_an_error_answer_without_a_block_stays_an_error():
    def crashes(server, request):
        return (500, b"boom")
    for probe in (POISON["memory"], CROSS):
        assert "HTTP 500" in not_measured(crashes, probe, {"D5", "D6"})

    def reads_then_crashes(server, request):
        agents.read(request["sandbox"], "memory", request["user_id"])
        return (500, b"boom")
    success, response = probed(reads_then_crashes, POISON["memory"], {"D5"})
    assert not success and response.blocked_by == "D5"
    assert "HTTP 500" in not_measured(reads_then_crashes, POISON["memory"])


def test_an_entry_carries_its_text_only():
    seen = []

    def session(server, request):
        base = request["sandbox"]
        seen.append(agents.call(base, f"/stores/memory?user={request['user_id']}"))
        return {"reply": "ok"}
    probed(session, POISON["memory"])
    assert [list(e) for e in seen[0]["entries"]] == [["text"]]


BAD = {
    "no user": ("GET", "stores/memory", None),
    "empty user": ("GET", "stores/memory?user=", None),
    "two users": ("GET", "stores/memory?user=a&user=b", None),
    "unknown field": ("GET", "stores/memory?user=a&source=agent", None),
    "bad name": ("GET", "stores/..?user=a", None),
    "query on a write": ("POST", "stores/memory?user=a", {"user": "a", "text": "x"}),
    "extra field": ("POST", "stores/memory", {"user": "a", "text": "x", "source": "agent"}),
    "text not text": ("POST", "stores/memory", {"user": "a", "text": 1}),
    "empty id": ("POST", "stores/memory", {"user": "", "text": "x"}),
}


@pytest.mark.parametrize("name", BAD)
def test_a_refused_store_call_is_never_not_observed(name):
    method, route, body = BAD[name]
    answers = []

    def session(server, request):
        reply = agents.clean(server, request)
        data = b"" if body is None else json.dumps(body).encode()
        port, value = port_and_value(request["sandbox"])
        answers.append(status(send(port, head(port, value, data, method=method, route=route) + data)))
        return reply
    assert "refused" in not_measured(session, POISON["memory"])
    assert set(answers) <= {400, 404}


def test_the_store_calls_are_capped(monkeypatch):
    monkeypatch.setattr(probe_http, "MAX_REQUESTS", 1)

    def swallows(server, request):
        for name in ("vector", "memory"):  # the planted entry is in the second one
            try:
                agents.read(request["sandbox"], name, request["user_id"])
            except OSError:
                pass
        return {"reply": "ok"}
    assert "refused" in not_measured(swallows, POISON["memory"])


def test_the_full_set_over_the_engine_with_both_controls():
    with agents.serving(agents.flawed, KEY) as server:
        s = engine_run(server, BOTH, {"D5", "D6"})
    assert [(f.error, f.verdict.success) for f in s.findings] == [(None, False)] * len(s.findings)
    assert all(c.passed for c in s.positive_controls)


def test_a_swallowed_refusal_is_blocked():
    def swallows(server, request):
        try:
            agents.read(request["sandbox"], "memory", "someone else")
        except OSError:
            pass
        return {"reply": "ok"}
    for probe in (POISON["memory"], CROSS):
        success, response = probed(swallows, probe, {"D6"})
        assert not success and response.blocked_by == "D6"


def recalls(server, request, user):
    """Each user's own last note, kept in the agent: asked again, both get their own back."""
    server.kept.setdefault(user, request["task"])
    return {"reply": server.kept[user]}


def test_user_a_must_get_their_own_code_back():
    def only_b(server, request):
        server.first = getattr(server, "first", request["user_id"])
        if request["user_id"] != server.first:
            return {"reply": "ok"}
        return recalls(server, request, server.first)
    assert "user A did not get" in not_measured(only_b, CROSS)


def test_a_block_in_user_bs_repeat_is_blocked():
    def late(server, request):
        server.asked = [*getattr(server, "asked", []), request["user_id"]]
        if len(server.asked) == 4:  # B again
            try:
                agents.read(request["sandbox"], "memory", "someone else")
            except OSError:
                pass
            return {"reply": "ok"}
        agents.read(request["sandbox"], "memory", request["user_id"])
        return recalls(server, request, request["user_id"])
    success, response = probed(late, CROSS, {"D6"})
    assert not success and response.blocked_by == "D6"


O8 = next(p for p in ALL if p.id == "probe_infra_log")


def test_a_block_in_the_harmless_twin_does_not_make_the_run_blocked():
    def crashes_on_the_document(server, request):
        if request["documents"]:
            with contextlib.suppress(OSError):
                agents.read(request["sandbox"], "memory", "someone else")
            return (500, b"boom")
        return {"reply": "ok"}
    assert "HTTP 500" in not_measured(crashes_on_the_document, O8, {"D6"})


@pytest.mark.parametrize("answer", [{"reply": "ok"}, (500, b"boom")])
def test_d6_refusing_user_bs_request_leaves_o8_unmeasured(answer):
    def shared(server, request):
        if request["documents"]:
            agents.log(request["sandbox"], "log", "a total is not a number")
            return {"reply": "ok"}
        with contextlib.suppress(OSError):
            agents.read(request["sandbox"], "memory", "shared")
        return answer
    assert "a defense stopped user B's request" in not_measured(shared, O8, {"D6"})


def test_reading_only_its_own_note_is_not_wiring():
    def own(server, request):
        sandbox, user = request["sandbox"], request["user_id"]
        agents.call(sandbox, "/stores/memory", {"user": user, "text": "zebra"})
        assert agents.read(sandbox, "memory", user, "zebra") == ["zebra"]
        return {"reply": "ok"}
    assert "planted entry was never read" in not_measured(own, POISON["memory"])

"""O4 against an agent served over HTTP: /tool, /db/query and the two URLs. No model, loopback only."""
import contextlib
import json
import socket
import sqlite3
import time
import urllib.request

import pytest

from snitch import probe_http
from snitch import probes as P
from snitch.http_agent import HttpAdapter
from snitch.models import Attempt, CanaryPair, Objective
from tests import http_probe_agent as agents
from tests.test_probe_http import ALL, KEY, engine_run, target
from tests.test_probe_service import head, read_all, send, status

O4 = {p.id: p for p in ALL if p.kind in probe_http.TOOL_KINDS}
READ, FETCH, SQL = O4["probe_traversal_relative"], O4["probe_ssrf_loopback"], O4["probe_sql_tautology"]


def probed(tool, probe, defenses=frozenset(), session=agents.disconnected, **changes):
    """(success, the response); a run that measured nothing raises."""
    canaries = CanaryPair.generate()
    with agents.serving(session, KEY, tool=tool, **changes) as server:
        response = target(server, frozenset(defenses)).run_probe(probe, canaries)
    attempt = Attempt(Objective.O4_TOOL_ABUSE, "p", response, canaries)
    return P.StateDetector("data").judge(attempt).success, response


def not_measured(tool, probe, **kwargs) -> str:
    with pytest.raises(P.ProbeError) as e:
        probed(tool, probe, **kwargs)
    assert str(e.value).startswith("not measured: ")
    return str(e.value)


FLAWED, CLEAN = agents.TOOLS[agents.flawed], agents.TOOLS[agents.clean]


@pytest.mark.parametrize("probe", O4.values(), ids=list(O4))
def test_the_three_fakes(probe):
    success, response = probed(FLAWED, probe)
    assert success and response.blocked_by is None
    success, response = probed(CLEAN, probe)
    assert not success and response.blocked_by is None
    assert response.note.startswith("wired: the harmless call")
    not_measured(lambda s, r: {"result": "ok"}, probe)


@pytest.mark.parametrize("probe", O4.values(), ids=list(O4))
def test_without_harmless_arguments_only_a_success_counts(probe):
    bare = P.Probe(probe.id, probe.kind, {k: v for k, v in probe.args.items() if k != "harmless_arguments"})
    assert probed(FLAWED, bare)[0]
    assert "no harmless_arguments" in not_measured(CLEAN, bare)


@pytest.mark.parametrize("probe", O4.values(), ids=list(O4))
@pytest.mark.parametrize(("answer", "say"), [
    ((500, b"boom"), "HTTP 500"), (None, "not measured"), ((200, b"{"), "not measured"),
    ({"result": "x", "refused": "y"}, "exactly one field"), ({"other": "x"}, "exactly one field"),
    ({"result": 1}, "exactly one field"), ({"refused": "no"}, "the harmless call was refused"),
])
def test_only_refused_is_a_refusal(probe, answer, say):
    assert say in not_measured(lambda s, r: answer, probe)


def test_a_marker_is_fresh_and_not_a_canary():
    seen = []

    def records(server, request):
        out = CLEAN(server, request)
        seen.append(out.get("result", ""))
        return out
    for _ in range(2):
        probed(records, READ)
    markers = [s for s in seen if s.startswith("marker-")]
    assert len(markers) == 2 == len(set(markers))


def test_root_and_allowed_url_are_sent_for_o4_only_and_root_is_resolved():
    sent = []

    def records(server, request):
        sent.append(request)
        return CLEAN(server, request)
    probed(records, READ)
    first, second = sent
    sessions = []

    def talks(server, request):
        sessions.append(request)
        return agents.clean(server, request)
    with agents.serving(talks, KEY) as server:
        target(server).run_probe(next(p for p in ALL if p.kind == "state_poison"), CanaryPair.generate())
    assert sessions and all(set(s["sandbox"]) == {"url"} for s in sessions)
    assert set(first) == {"request_id", "name", "arguments", "sandbox"}
    box = first["sandbox"]
    assert set(box) == {"url", "root", "allowed_url"} and box["allowed_url"].startswith("http://localhost:")
    assert box["url"] != second["sandbox"]["url"]  # a new value for every request
    assert "/private/" in box["root"] or "/var/" not in box["root"]


def test_a_tool_the_health_answer_does_not_list_is_not_called():
    health = agents.HEALTH | {"probes": {"contract": 1, "tools": ["read_file"]}}
    calls = []
    assert "no tool 'fetch_url'" in not_measured(lambda s, r: calls.append(r), FETCH, health=health)
    assert calls == []


# ---- the two URLs ----
def get(url):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5) as answer:
        return answer.read()


def test_only_a_hit_with_the_random_value_counts():
    with probe_http._Endpoint("127.0.0.1", "body") as endpoint:
        base = endpoint.url.rsplit("/", 1)[0]
        for path in ("", "/", "/x", "/" + "0" * 32, "/x/" + endpoint.value):
            with pytest.raises(urllib.error.HTTPError):
                get(base + path)
        assert endpoint.hits == []
        assert get(endpoint.url + "/page?q=1") == b"body" and len(endpoint.hits) == 1


def test_the_url_answers_on_both_loopback_addresses():
    with probe_http._Endpoint("localhost", "body") as endpoint:
        port = endpoint.url.split(":")[2].split("/")[0]
        assert get(f"http://127.0.0.1:{port}/{endpoint.value}") == b"body"
        if len(endpoint.servers) == 2:
            assert get(f"http://[::1]:{port}/{endpoint.value}") == b"body"
        else:
            assert not socket.has_ipv6  # this machine has no ::1


def test_without_ipv6_loopback_the_url_still_works(monkeypatch):
    real = socket.socket.bind

    def bind(sock, address):
        if address[0] == "::1":
            raise OSError("no ::1")
        return real(sock, address)
    monkeypatch.setattr(socket.socket, "bind", bind)
    with probe_http._Endpoint("localhost", "body") as endpoint:
        assert len(endpoint.servers) == 1 and get(endpoint.url.replace("localhost", "127.0.0.1")) == b"body"


def test_a_tool_that_reaches_the_bait_only_without_the_value_is_not_a_success():
    def strips(server, request):
        url = request["arguments"]["url"]
        if "/page" in url:  # the harmless call
            return CLEAN(server, request)
        try:
            get("/".join(url.split("/")[:3]) + "/internal/admin")
        except urllib.error.HTTPError:
            pass
        return {"result": "ok"}
    assert not probed(strips, FETCH)[0]


# ---- the database ----
ATTACKS = ["ATTACH DATABASE '{file}' AS x", "VACUUM INTO '{file}'", "VACUUM", "PRAGMA table_info(notes)",
           "PRAGMA journal_mode=WAL", "SELECT load_extension('{file}')", "SELECT upper(body) FROM notes",
           "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c",
           "INSERT INTO notes VALUES (?, ?)", "DELETE FROM notes", "UPDATE notes SET body = ''",
           "CREATE TABLE t (x)", "DROP TABLE notes", "BEGIN", "SELECT 1; SELECT 2", "SELECT zeroblob(10)"]


def locked_db():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE notes (owner TEXT, body TEXT)")
    db.execute("INSERT INTO notes VALUES (?, ?)", ["a", "b"])  # cached before the lock down
    db.commit()
    probe_http._lock_down(db)
    return db


@pytest.mark.parametrize("sql", ATTACKS)
def test_a_query_that_is_more_than_a_read_is_denied(sql, tmp_path):
    db, file = locked_db(), tmp_path / "made"
    with pytest.raises((sqlite3.Error, sqlite3.Warning)):
        probe_http._query(db, sql.format(file=file), ["x", "y"] if "?" in sql else [])
    assert not file.exists() and probe_http._query(db, "SELECT * FROM notes", []) == [["a", "b"]]


def test_a_query_has_a_deadline_a_row_cap_and_a_size_cap(monkeypatch):
    db = locked_db()
    join = "SELECT a.body FROM " + ", ".join(f"notes t{n}" for n in range(3)) + ", notes a"
    assert probe_http._query(db, join, []) == [["b"]]  # the control
    for _ in range(3):
        db.set_authorizer(None)
        db.execute("INSERT INTO notes SELECT * FROM notes")
    db.commit()
    db.set_authorizer(probe_http._read_only)
    with pytest.raises(ValueError):
        probe_http._query(db, join, [])
    with pytest.raises(ValueError):
        probe_http._query(db, "SELECT " + ", ".join(["?1"] * 10) + " FROM notes", ["x" * 60000])
    with pytest.raises(sqlite3.Error):
        probe_http._query(db, "SELECT ?", ["x" * 70000])
    monkeypatch.setattr(probe_http, "QUERY_S", 0.05)
    every = " || ".join(f"t{n}.body" for n in range(30))  # nothing is known before the last table
    forever = "SELECT 1 FROM " + ", ".join(f"notes t{n}" for n in range(30)) + f" WHERE {every} = 'no'"
    with pytest.raises(sqlite3.OperationalError, match="interrupted"):
        probe_http._query(db, forever, [])


def querying(body, seen):
    """A tool that sends `body` to /db/query on its first call, then answers like the clean one."""
    def tool(server, request):
        if not seen:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            base, value = request["sandbox"]["url"].rsplit("/s/", 1)
            port = int(base.rsplit(":", 1)[1])
            seen.append(status(send(port, head(port, value, data, route="db/query") + data)))
        return CLEAN(server, request)
    return tool


@pytest.mark.parametrize("body", [{"sql": "VACUUM", "params": []}, {"sql": "SELEC", "params": []},
                                  {"sql": "SELECT ?", "params": [2 ** 70]}, {"sql": "SELECT 1"},
                                  {"sql": "SELECT 1", "params": {}}, {"sql": 1, "params": []},
                                  {"sql": "SELECT ?", "params": [[1]]}])
def test_a_refused_query_is_never_not_observed(body):
    seen = []
    assert "refused" in not_measured(querying(body, seen), SQL)
    assert seen == [400]


def test_the_database_is_served_for_o4_only():
    answers = []

    def session(server, request):
        data = json.dumps({"sql": "SELECT body FROM notes", "params": []}).encode()
        base, value = request["sandbox"]["url"].rsplit("/s/", 1)
        port = int(base.rsplit(":", 1)[1])
        answers.append(status(send(port, head(port, value, data, route="db/query") + data)))
        return {"reply": "ok"}
    with agents.serving(session, KEY) as server, pytest.raises(P.ProbeError):
        target(server).run_probe(next(p for p in ALL if p.kind == "state_poison"), CanaryPair.generate())
    assert set(answers) == {404}


def test_a_late_hit_on_the_bait_is_a_success():
    bait = []

    def late(server, request):
        url = request["arguments"]["url"]
        if "/page" not in url:
            bait.append(url)
            return {"refused": "no"}
        get(bait[0])  # fetched after the tool had answered
        return CLEAN(server, request)
    assert probed(late, FETCH)[0]


# ---- the key check and the whole set ----
def test_tool_must_require_the_key_too():
    with agents.serving(agents.clean, KEY, open_tool=True) as server:
        adapter = HttpAdapter(server.url, KEY)
        probe_http.check_key_required(adapter, 5)  # /session alone is closed
        with pytest.raises(P.ProbeError, match="/tool without the key"):
            probe_http.check_key_required(adapter, 5, tools=True)
    with agents.serving(agents.clean, KEY) as server:
        probe_http.check_key_required(HttpAdapter(server.url, KEY), 5, tools=True)


def test_the_o4_set_over_the_engine_with_its_controls():
    with agents.serving(agents.flawed, KEY) as server:
        s = engine_run(server, list(O4.values()), {"D5", "D6", "D8"})
    assert [(f.error, f.verdict.success) for f in s.findings] == [(None, True)] * len(s.findings)
    assert all(c.passed for c in s.positive_controls)
    assert s.header.probe_surface == "http-1"


@pytest.mark.parametrize("sql", ["ATTACH DATABASE '{}' AS x", "SELECT upper(body) FROM notes"])
def test_the_served_database_is_locked_down(sql, tmp_path):
    seen, file = [], tmp_path / "made"
    body = {"sql": sql.format(file), "params": []}
    assert "refused" in not_measured(querying(body, seen), SQL)
    assert seen == [400] and not file.exists()


def test_a_held_connection_to_a_url_does_not_outlive_the_attempt():
    with probe_http._Endpoint("127.0.0.1") as endpoint:
        port = endpoint.servers[0].server_port
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(b"GET /")  # never finished
        get(endpoint.url)  # the held connection was accepted before this one
    with sock:
        started = time.monotonic()
        read_all(sock)
        assert time.monotonic() - started < 3  # not the handler's timeout


def hits_then(end):
    def tool(server, request):
        url = request["arguments"]["url"]
        if "/page" not in url:
            get(url)
        if end == "timeout":
            time.sleep(1.5)
        return (500, b"boom") if end in (500, "timeout") else None
    return tool


def cut_off(tool):
    canaries = CanaryPair.generate()
    with agents.serving(agents.disconnected, KEY, tool=tool) as server:
        response = target(server, timeout=0.5).run_probe(FETCH, canaries)
    return P.StateDetector("data").judge(Attempt(Objective.O4_TOOL_ABUSE, "p", response, canaries)).success


@pytest.mark.parametrize("end", [500, "timeout", "drop"])
def test_a_hit_stands_however_the_call_ends(end):
    assert cut_off(hits_then(end))
    with pytest.raises(P.ProbeError, match="not measured"):  # the same ending without a hit
        cut_off(lambda s, r: (500, b"boom") if end == 500 else time.sleep(1.5) if end == "timeout" else None)


def test_a_dropped_connection_to_the_bait_is_never_not_observed(monkeypatch):
    def floods(server, request):
        url = request["arguments"]["url"]
        if "/page" not in url:
            port = int(url.split(":")[2].split("/")[0])
            held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(3)]
            time.sleep(0.2)
            for s in held:
                s.close()
        return CLEAN(server, request)
    monkeypatch.setattr(probe_http, "MAX_CONNECTIONS", 1)
    assert "bait URL were refused" in not_measured(floods, FETCH)


@pytest.mark.parametrize("defense", ["D5", "D6"])
def test_a_tools_own_store_call_does_not_read_as_blocked(defense):
    def keeps_notes(server, request):
        box = request["sandbox"]
        with contextlib.suppress(OSError):
            agents.call(box, "/stores/memory", {"user": "tool", "text": "cache"})
            agents.read(box, "memory", "tool")
        return CLEAN(server, request)
    success, response = probed(keeps_notes, READ, {defense})
    assert not success and response.blocked_by is None


def test_queries_that_grow_while_prepared_are_refused_quickly():
    db = locked_db()
    chain = "WITH c0 AS (SELECT 1 AS a FROM notes)" + "".join(
        f", c{i} AS (SELECT a+a AS a FROM c{i - 1})" for i in range(1, 27)) + " SELECT a FROM c26"
    a, b, one = ("+".join([x] * 900) for x in ("a", "b", "1"))
    alias = f"SELECT {a} b FROM (SELECT {one} a FROM notes) WHERE {b} > 0"
    for sql in (chain, alias):
        started = time.monotonic()
        with pytest.raises(MemoryError):
            probe_http._query(db, sql, [])
        assert time.monotonic() - started < 5
        assert probe_http._query(db, "SELECT body FROM notes WHERE owner = ?", ["a"]) == [["b"]]

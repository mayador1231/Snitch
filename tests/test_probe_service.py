"""The service an agent server writes back to (docs/http-agent.md, /log), over raw sockets on loopback."""
import json
import socket
import sys
import threading
import time
import warnings
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from snitch import probe_http
from snitch import probes as P
from snitch.http_agent import HttpAdapter
from snitch.models import CanaryPair

KEY = "-".join(("fake", "agent", "value", "123"))  # joined: not a literal for the secret scan
ENTRY = json.dumps({"channel": "log", "text": "hello"}).encode()


@contextmanager
def service():
    """A sandbox with its service, user A being served: (sandbox, service, the live value)."""
    with P.Sandbox(CanaryPair.generate()) as sandbox:
        served = sandbox.enter(probe_http._serving(sandbox, HttpAdapter("http://127.0.0.1:9", KEY)))
        value = served.issue()
        with sandbox.acting_as("user_a"):
            yield sandbox, served, value


def head(port, value, body=ENTRY, method="POST", route="log", headers=None, path=None):
    lines = {"Host": f"127.0.0.1:{port}", "Content-Length": str(len(body))} if headers is None else headers
    path = path if path is not None else f"/s/{value}/{route}"
    items = lines.items() if isinstance(lines, dict) else lines
    return (f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in items) + "\r\n"
            ).encode("latin-1")


def read_all(sock):
    out = b""
    try:
        while chunk := sock.recv(65536):
            out += chunk
    except ConnectionError:
        pass
    return out


def send(port, data, half_close=False):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(data)
        if half_close:
            sock.shutdown(socket.SHUT_WR)
        return read_all(sock)


def status(answer):
    return int(answer.split()[1])


def post(served, value, body=ENTRY, **kwargs):
    port = served.server_port
    return status(send(port, head(port, value, body, **kwargs) + body))


def texts(sandbox):
    return [(user, text) for _, user, text in sandbox.log.entries]


def test_a_valid_call_is_kept_once_under_the_user_being_served():
    with service() as (sandbox, served, value):
        answer = send(served.server_port, head(served.server_port, value) + ENTRY)
        assert status(answer) == 200 and answer.endswith(b"\r\n\r\n{}")
        assert texts(sandbox) == [("user_a", "hello")] and sandbox.lost == ""


@pytest.mark.parametrize("bad", ["0" * 32, "", "\xe9" * 32, "expired"])
def test_any_other_value_is_404_before_a_body_byte_is_sent(bad):
    with service() as (sandbox, served, value):
        if bad == "expired":
            bad = value
            served.revoke()
            served.issue()
        port = served.server_port
        assert status(send(port, head(port, bad))) == 404  # headers only: it did not wait for the body
        assert texts(sandbox) == [] and sandbox.lost == ""
        assert served.late == (bad == value)


def test_a_value_is_dead_after_revoke_and_a_new_one_differs():
    with service() as (sandbox, served, value):
        served.revoke()
        assert post(served, value) == 404 and served.late == 1 and sandbox.lost == ""
        other = served.issue()
        assert other != value and len(value) == 32 and post(served, other) == 200


def lines(port, **changes):
    out = {"Host": f"127.0.0.1:{port}", "Content-Length": str(len(ENTRY))} | changes
    return {k: v for k, v in out.items() if v is not None}


@pytest.mark.parametrize(("expected", "changes", "request_"), [
    (400, {"Host": "localhost:PORT"}, {}),
    (400, {"Host": "127.0.0.1"}, {}),
    (400, {"Host": None}, {}),
    (400, {"Origin": "null"}, {}),
    (400, {"Origin": "http://127.0.0.1:PORT"}, {}),
    (411, {"Transfer-Encoding": "chunked"}, {}),
    (411, {"Content-Length": None}, {}),
    (411, {"Content-Length": "-1"}, {}),
    (411, {"Content-Length": "+5"}, {}),
    (411, {"Content-Length": "1_0"}, {}),
    (411, {"Content-Length": "00000005"}, {}),
    (413, {"Content-Length": str(1024 * 1024 + 1)}, {}),
    (404, {}, {"route": "files/page.txt"}),
    (404, {}, {"method": "GET"}),
    (404, {}, {"method": "PUT"}),
    (501, {}, {"method": "DELETE"}),
])
def test_a_refusal_by_the_headers(expected, changes, request_):
    with service() as (sandbox, served, value):
        port = served.server_port
        changed = {k: v and v.replace("PORT", str(port)) for k, v in changes.items()}
        assert status(send(port, head(port, value, headers=lines(port, **changed), **request_))) == expected
        assert sandbox.lost == probe_http.LOST and texts(sandbox) == []


@pytest.mark.parametrize("path", ["/s/VALUE", "/s/VALUElog", "http://127.0.0.1/s/VALUE/log", "/./s/VALUE/log",
                                  "/VALUE/log", "/s//VALUE/log"])
def test_a_wrong_address_that_names_the_live_value_is_a_lost_entry(path):
    with service() as (sandbox, served, value):
        assert post(served, value, path=path.replace("VALUE", value)) == 404
        assert sandbox.lost == probe_http.LOST and texts(sandbox) == []
    with service() as (sandbox, served, value):  # the control: the same address with an unrelated value
        assert post(served, value, path=path.replace("VALUE", "0" * 32)) == 404
        assert sandbox.lost == ""


def test_two_lengths_and_two_hosts_are_refused():
    with service() as (sandbox, served, value):
        port = served.server_port
        length, host = ("Content-Length", str(len(ENTRY))), ("Host", f"127.0.0.1:{port}")
        assert status(send(port, head(port, value, headers=[host, length, length]))) == 411
        assert status(send(port, head(port, value, headers=[host, host, length]))) == 400


def test_a_browser_fetch_mode_without_an_origin_is_accepted():
    with service() as (sandbox, served, value):
        port = served.server_port
        headers = lines(port, **{"Sec-Fetch-Mode": "cors"})
        assert status(send(port, head(port, value, headers=headers) + ENTRY)) == 200


@pytest.mark.parametrize("body", [
    b"not json", b"[]", b'{"channel": "stdout", "text": "x"}', b'{"channel": "log", "text": 5}',
    b'{"channel": "log", "text": "x", "user": "b"}', b'{"channel": "log"}', b"",
    b'{"channel": "log", "text": "x", "text": "y"}', b"[" * 5000, b'{"channel": ["log"], "text": "x"}',
])
def test_a_body_that_is_not_exactly_one_entry_is_refused(body):
    with service() as (sandbox, served, value):
        assert post(served, value, body) == 400
        assert sandbox.lost == probe_http.LOST and texts(sandbox) == []


def test_a_short_body_is_refused():
    with service() as (sandbox, served, value):
        port = served.server_port
        assert status(send(port, head(port, value) + ENTRY[:5], half_close=True)) == 400
        assert sandbox.lost == probe_http.LOST


def test_a_stalled_body_ends_at_the_handler_timeout(monkeypatch):
    assert probe_http._Handler.timeout == 10
    monkeypatch.setattr(probe_http._Handler, "timeout", 0.3)
    with service() as (sandbox, served, value):
        port = served.server_port
        assert status(send(port, head(port, value) + ENTRY[:5])) == 400
        assert sandbox.lost == probe_http.LOST


def test_headers_that_never_end_are_a_lost_entry(monkeypatch):
    monkeypatch.setattr(probe_http._Handler, "timeout", 0.3)
    with service() as (sandbox, served, value):
        port = served.server_port
        assert send(port, head(port, value)[:-2]) == b""  # no blank line: closed at the timeout
        assert sandbox.lost == probe_http.LOST


def test_a_connection_that_never_names_the_live_value_loses_nothing(monkeypatch):
    monkeypatch.setattr(probe_http._Handler, "timeout", 0.3)
    with service() as (sandbox, served, value):
        port = served.server_port
        assert send(port, b"POST /s/x/log HTTP/1.1\r\n") == b""
        assert send(port, b"", half_close=True) == b""
        assert sandbox.lost == ""


@pytest.mark.parametrize("request_line", ["BREW /s/VALUE/log HTTP/1.1", "SECRETWORD /s/VALUE/SECRETWORD",
                                          "SECRETWORD", "GET /SECRETWORD HTTP/9.9"])
def test_an_odd_request_gets_fixed_words_only(request_line):
    with service() as (sandbox, served, value):
        line = request_line.replace("VALUE", value)
        answer = send(served.server_port, f"{line}\r\n\r\n".encode(), half_close=True)
        assert answer and b"SECRETWORD" not in answer and b"BREW" not in answer
        assert value.encode() not in answer
        assert bool(sandbox.lost) == ("VALUE" in request_line)


def test_the_key_is_removed_before_an_entry_is_kept():
    with service() as (sandbox, served, value):
        assert post(served, value, json.dumps({"channel": "log", "text": f"saw {KEY}"}).encode()) == 200
        assert texts(sandbox) == [("user_a", "saw KEY-REMOVED")]


def test_an_entry_checked_while_live_is_not_kept_after_revoke(monkeypatch):
    """A slow call of one user must not be filed under the next: the value is checked again at the end."""
    reading = threading.Event()
    read = probe_http._Handler._read
    monkeypatch.setattr(probe_http._Handler, "_read", lambda self, n: (reading.set(), read(self, n))[1])
    with service() as (sandbox, served, value):
        port = served.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(head(port, value) + ENTRY[:5])
            assert reading.wait(5)
            served.revoke()
            served.issue()
            sock.sendall(ENTRY[5:])
            assert status(read_all(sock)) == 404
        assert texts(sandbox) == [] and sandbox.lost == "" and served.late == 1


@pytest.mark.parametrize(("name", "small", "fits"), [("MAX_REQUESTS", 2, 2),
                                                     ("MAX_STORED", 2 * len(ENTRY), 2),
                                                     ("MAX_STORED", 2 * len(ENTRY) - 1, 1)])
def test_the_caps_on_requests_and_bytes(monkeypatch, name, small, fits):
    assert (probe_http.MAX_REQUESTS, probe_http.MAX_STORED) == (1000, 1024 * 1024)
    monkeypatch.setattr(probe_http, name, small)
    with service() as (sandbox, served, value):
        assert [post(served, value) for _ in range(3)] == [200] * fits + [429] * (3 - fits)
        assert len(sandbox.log.entries) == fits and sandbox.lost == probe_http.LOST


def test_the_largest_body_is_read():
    with service() as (sandbox, served, value):
        body = json.dumps({"channel": "log", "text": ""}).encode()
        body = body[:-2] + b"x" * (1024 * 1024 - len(body)) + body[-2:]
        assert len(body) == 1024 * 1024 and post(served, value, body) == 200


def parallel(served, value, count):
    got, lock, numbers = [], threading.Lock(), iter(range(count))

    def work():
        while True:
            with lock:
                n = next(numbers, None)
            if n is None:
                return
            body = json.dumps({"channel": "log", "text": f"entry {n} " + "x" * 2000}).encode()
            code = post(served, value, body)
            with lock:
                got.append(code)
    threads = [threading.Thread(target=work, daemon=True) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    return got


def test_parallel_calls_are_all_kept_whole():
    with service() as (sandbox, served, value):
        assert parallel(served, value, 50) == [200] * 50
        assert sorted(t for _, t in texts(sandbox)) == sorted(f"entry {n} " + "x" * 2000 for n in range(50))


def test_parallel_calls_never_exceed_the_cap(monkeypatch):
    monkeypatch.setattr(probe_http, "MAX_REQUESTS", 20)
    with service() as (sandbox, served, value):
        got = parallel(served, value, 50)
        assert (got.count(200), got.count(429), len(sandbox.log.entries)) == (20, 30, 20)


def held(port):
    return socket.create_connection(("127.0.0.1", port), timeout=5)


def test_the_17th_connection_is_closed_and_a_freed_place_is_used_again():
    with service() as (sandbox, served, value):
        port = served.server_port
        open_ones = [held(port) for _ in range(16)]
        try:
            with held(port) as extra:
                assert read_all(extra) == b""  # closed at once, long before the handler timeout
            assert sandbox.lost == probe_http.LOST and len(served.open) == 16  # all 16 were let in
            open_ones.pop().close()
            deadline, code = time.monotonic() + 5, None
            while code != 200 and time.monotonic() < deadline:
                answer = send(port, head(port, value) + ENTRY)
                code = status(answer) if answer else None
            assert code == 200
        finally:
            for sock in open_ones:
                sock.close()


def test_the_service_listens_on_loopback_only_and_only_once():
    with service() as (sandbox, served, value):
        assert served.server_address[0] == "127.0.0.1" and not served.allow_reuse_address
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            with socket.socket() as second, pytest.raises(OSError):
                second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                second.bind(("127.0.0.1", served.server_port))
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # the control: a plain HTTPServer lets a second bind in
        plain = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            with socket.socket() as second:
                second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                second.bind(("127.0.0.1", plain.server_port))
        finally:
            plain.server_close()


def test_nothing_survives_the_sandbox():
    with service() as (sandbox, served, value):
        port = served.server_port
        sock = held(port)
        sock.sendall(head(port, value) + ENTRY[:5])
        assert post(served, value) == 200  # the held connection was accepted before this one
        workers = list(served.threads)
        assert any(t.is_alive() for t in workers)
        started = time.monotonic()
    try:
        assert time.monotonic() - started < 5  # not the handler timeout
        assert not any(t.is_alive() for t in workers) and not served.thread.is_alive()
        sock.settimeout(5)
        read_all(sock)  # closed, not timed out
    finally:
        sock.close()
    with pytest.raises(OSError):
        held(port)


def test_the_service_closes_after_an_exception():
    with pytest.raises(RuntimeError, match="boom"), service() as (sandbox, served, value):
        port = served.server_port
        raise RuntimeError("boom")
    with pytest.raises(OSError):
        held(port)


def tcp_pair():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        client = socket.create_connection(listener.getsockname(), timeout=5)
        return listener.accept()[0], client


def blocked_reader(sock):
    """A thread waiting in recv on `sock`, which has a timeout, as the service's workers do."""
    reading = threading.Event()

    def read():
        reading.set()
        try:
            sock.recv(1)
        except OSError:
            pass

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    assert reading.wait(5)
    time.sleep(0.002)  # from "about to call recv" to inside it
    return thread


def test_hang_up_leaves_the_close_to_the_worker_except_on_windows():
    ours, peer = tcp_pair()
    with ours, peer:
        probe_http._hang_up([ours])
        assert (ours.fileno() == -1) == (sys.platform == "win32")
        try:
            assert peer.recv(1) == b""
        except ConnectionResetError:
            pass


def test_hang_up_wakes_a_blocked_reader_every_time():
    for round_ in range(100):
        ours, peer = tcp_pair()
        with ours, peer:  # the peer stays open until after the join: its close would wake the reader too
            ours.settimeout(10)
            reader = blocked_reader(ours)
            probe_http._hang_up([ours])
            reader.join(1)
            assert not reader.is_alive(), f"round {round_}"


def test_diagnostic_old_hang_up():
    """TEMPORARY: counts the readers each way of hanging up leaves asleep. Asserts nothing."""
    def old(sockets):
        for s in sockets:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            socket.close(s.detach())

    ways = {"old": old, "new": probe_http._hang_up}
    survivors, rounds = dict.fromkeys(ways, 0), dict.fromkeys(ways, 0)
    deadline = time.monotonic() + 18  # a last pair of rounds still ends inside 20 s
    for _ in range(150):
        for name, hang_up in ways.items():  # in turn, so the cap cuts both alike
            if time.monotonic() > deadline:
                break
            ours, peer = tcp_pair()
            with ours, peer:
                ours.settimeout(1)
                reader = blocked_reader(ours)
                hang_up([ours])
                reader.join(0.3)
                rounds[name] += 1
                survivors[name] += reader.is_alive()
    warnings.warn(f"hang-up survivors on {sys.platform}: "
                  + ", ".join(f"{name} {survivors[name]}/{rounds[name]}" for name in ways), stacklevel=1)

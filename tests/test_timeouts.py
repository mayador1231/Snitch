"""The total time limit of one request: hosted._Deadline, _total_deadline, _Watched and their three
users. Local servers only; no test depends on a tight timing."""
import contextlib
import http.client
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

import pytest

from snitch import hosted, http_agent, targets
from snitch.config import Settings, cause_of
from snitch.hosted import HostedClient, HostedRequestError, _Deadline, _total_deadline, _Watched
from snitch.http_agent import AgentRequestError, HttpAdapter
from tests.loopback_server import LoopbackServer, answering, dripping

MSGS = [{"role": "user", "content": "hi"}]


@pytest.fixture(autouse=True)
def no_proxies(monkeypatch):
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)


@contextlib.contextmanager
def socket_pair():
    a, b = socket.socketpair()
    with a, b:
        b.settimeout(5)
        yield a, b


def assert_shut(sock, peer):
    assert peer.recv(1) == b""  # nothing more will be sent
    sock.settimeout(5)
    with contextlib.suppress(OSError):  # Windows raises, others return the end of the stream
        peer.sendall(b"x")
        assert sock.recv(1) == b""  # and nothing more is read


# ---- the deadline itself ----
def test_expiring_shuts_every_connection_it_was_given_both_ways():
    deadline = _Deadline()
    with socket_pair() as (a, peer_a), socket_pair() as (b, peer_b):
        closed = socket.socket()
        closed.close()
        for s in (closed, a, b):  # a socket that cannot be shut must not stop the others
            deadline.opened(s)
        a.sendall(b"1")
        assert peer_a.recv(1) == b"1" and not deadline.expired.is_set()  # the control
        deadline.expire()
        assert deadline.expired.is_set()
        assert_shut(a, peer_a)
        assert_shut(b, peer_b)


def test_expiring_leaves_the_connections_of_another_request_alone():
    mine, other = _Deadline(), _Deadline()
    with socket_pair() as (a, peer_a), socket_pair() as (b, peer_b):
        mine.opened(a)
        other.opened(b)
        mine.expire()
        assert_shut(a, peer_a)
        b.sendall(b"1")
        assert peer_b.recv(1) == b"1"


def test_a_connection_made_after_the_deadline_is_shut_at_once():
    deadline = _Deadline()
    deadline.expire()
    with socket_pair() as (a, peer):
        deadline.opened(a)
        assert_shut(a, peer)


def timer_of(deadline):
    found = [t for t in threading.enumerate()
             if isinstance(t, threading.Timer) and t.function == deadline.expire]
    assert len(found) == 1
    return found[0]


def test_the_deadline_runs_on_a_daemon_timer_of_the_given_length():
    with _total_deadline(60) as deadline:
        timer = timer_of(deadline)
        assert timer.daemon and timer.interval == 60
    with _total_deadline(0.05) as deadline:
        assert deadline.expired.wait(5)


@pytest.mark.parametrize("failure", [None, KeyError])
def test_leaving_the_block_cancels_the_timer(failure):
    with contextlib.suppress(KeyError), _total_deadline(60) as deadline:
        timer = timer_of(deadline)
        if failure:
            raise failure
    timer.join(5)
    assert not timer.is_alive() and not deadline.expired.is_set()


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_the_watched_handler_hands_over_the_connected_socket(monkeypatch, scheme):
    # no certificate to test with: the TLS connection is made as a plain one
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", http.client.HTTPConnection.connect)
    seen = []
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _Watched(seen.append))
    with answering(200, b"ok") as (url, _):
        with opener.open(url.replace("http", scheme, 1), timeout=5) as response:
            assert response.read() == b"ok"
    assert len(seen) == 1 and isinstance(seen[0], socket.socket)


# ---- its three users ----
def hosted_client(url, timeout):
    return HostedClient(Settings.from_env({
        "SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": url + "/v1", "SNITCH_MODEL": "m",
        "SNITCH_TIMEOUT_S": str(timeout)}), sleep=lambda s: None)


def send_hosted(url, timeout):
    return hosted_client(url, timeout)(MSGS, [], 0)


def send_ollama(url, timeout):
    return targets.ollama_request(url + "/api/tags", timeout)


def send_agent(url, timeout):
    return HttpAdapter(url)._exchange("/health", timeout)


def send_agent_keeping_errors(url, timeout):
    return HttpAdapter(url)._exchange("/health", timeout, error_body=True)


USERS = [(hosted, send_hosted), (targets, send_ollama), (http_agent, send_agent)]
users = pytest.mark.parametrize("module, send", USERS, ids=["hosted", "ollama", "agent"])


@users
def test_each_request_gets_the_deadline_of_its_own_timeout(monkeypatch, module, send):
    given = []

    def spy(timeout):
        given.append(timeout)
        return _total_deadline(timeout)
    monkeypatch.setattr(module, "_total_deadline", spy)
    with answering(404) as (url, _), contextlib.suppress(HostedRequestError, AgentRequestError,
                                                         urllib.error.HTTPError):
        send(url, 37.0)
    assert given == [37.0]


def already_expired(monkeypatch, module):
    """The deadline passed, but the shutdown has not reached the read: what a request then meets
    depends on the platform, so the server plays each case itself."""
    @contextlib.contextmanager
    def expired(timeout):
        deadline = _Deadline()
        deadline.expired.set()
        deadline.opened = lambda sock: None
        yield deadline
    monkeypatch.setattr(module, "_total_deadline", expired)


@contextlib.contextmanager
def replying(raw):
    """Reads the whole request (closing with some unread resets the connection on Windows), writes
    `raw` as it is and closes."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.wfile.write(raw)
            self.close_connection = True

        do_POST = do_GET

    server = LoopbackServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


# what reaches the client before the connection ends
ENDINGS = {"complete": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
           "no answer": b"",
           "not HTTP": b"HTTP/1.1 \r\n"}


@users
@pytest.mark.parametrize("ending", ENDINGS)
def test_whatever_ends_a_late_request_it_is_a_timeout(monkeypatch, module, send, ending):
    already_expired(monkeypatch, module)
    with replying(ENDINGS[ending]) as url, pytest.raises(TimeoutError) as e:
        send(url, 5)
    assert cause_of(e.value) is TimeoutError  # what preflight reads


def error_of(send, url, timeout):
    try:
        send(url, timeout)
    except HostedRequestError as e:
        return str(e)
    except urllib.error.HTTPError as e:
        return e.read()
    except (AgentRequestError, TimeoutError) as e:
        return type(e).__name__ + str(getattr(e, "body", ""))
    raise AssertionError("no error")


@pytest.mark.parametrize("module, send, on_time, late", [
    (hosted, send_hosted, "HTTP 400: part", "HTTP 400"),
    (targets, send_ollama, b"part", b""),
    (http_agent, send_agent_keeping_errors, "AgentHttpErrorb'part'", "TimeoutError"),
], ids=["hosted", "ollama", "agent"])
def test_a_late_error_body_is_not_used(monkeypatch, module, send, on_time, late):
    with answering(400, b"part") as (url, _):
        assert error_of(send, url, 5) == on_time  # the control
        already_expired(monkeypatch, module)
        assert error_of(send, url, 5) == late


@users
def test_a_server_that_never_answers_times_out(module, send):
    with dripping(b"") as url:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            send(url, 0.5)
    assert time.monotonic() - start < 4


@users
def test_a_line_that_never_ends_times_out(module, send):
    with dripping(b" ", b"HTTP/1.1 ") as url:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            send(url, 0.5)
    assert time.monotonic() - start < 4


@contextlib.contextmanager
def dripping_to_the_slow_one():
    """Answers 400 at once, except to a body holding "slow": that answer never ends."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            slow = b"slow" in self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200 if slow else 400)
            self.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(200 if slow else 0):  # 20 s
                    time.sleep(0.1)
                    self.wfile.write(b" ")

        def log_message(self, *a):
            pass

    server = LoopbackServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def test_threads_sharing_a_hosted_client_keep_their_own_deadline(monkeypatch):
    """The slow request connects only after another one has come and gone on the same client."""
    waiting, go = threading.Event(), threading.Event()
    connect = http.client.HTTPConnection.connect

    def held(connection):
        if threading.current_thread().name == "slow":
            waiting.set()
            assert go.wait(15)
        connect(connection)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", held)
    ended = []
    with dripping_to_the_slow_one() as url:
        client = hosted_client(url, 5)  # generous: the quick request has the same limit

        def slow():
            try:
                client([{"role": "user", "content": "slow"}], [], 0)
            except Exception as e:
                ended.append((type(e), time.monotonic()))
        start = time.monotonic()
        thread = threading.Thread(target=slow, name="slow", daemon=True)
        thread.start()
        assert waiting.wait(5)
        with pytest.raises(HostedRequestError, match="HTTP 400"):
            client(MSGS, [], 0)
        go.set()
        thread.join(30)
    # cut at its own 5 s limit, well before the server stops by itself at 20 s
    assert ended and ended[0][0] is TimeoutError and ended[0][1] - start < 15

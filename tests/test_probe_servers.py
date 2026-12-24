"""The three local servers of the probes start with no host name lookup: on some macOS machines the
lookup of 127.0.0.1 takes 35 seconds to time out."""
import contextlib
import http.client
import socket
import socketserver
import threading

import pytest

from snitch import probe_http as PH
from snitch import probes as P
from snitch.http_agent import HttpAdapter
from snitch.models import CanaryPair


@pytest.fixture(autouse=True)
def no_lookup(monkeypatch):
    def looked_up(*a):
        raise AssertionError(f"looked up {a}")
    for name in ("getfqdn", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, looked_up)


def check(server):
    """It answers on 127.0.0.1 and names itself by the address and port it is bound to."""
    host, port = server.socket.getsockname()[:2]
    assert (server.server_name, server.server_port) == (host, port) and host == "127.0.0.1" and port
    with contextlib.closing(http.client.HTTPConnection(host, port, timeout=10)) as connection:
        connection.request("GET", "/x")
        assert connection.getresponse().status


@contextlib.contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)


def test_the_sandbox_server(monkeypatch):
    started, real = [], socketserver.BaseServer.serve_forever
    monkeypatch.setattr(socketserver.BaseServer, "serve_forever",
                        lambda self, *a, **k: (started.append(self), real(self, *a, **k)))
    with P.Sandbox(CanaryPair.generate()) as sandbox:
        with contextlib.closing(http.client.HTTPConnection(sandbox.endpoint_url[7:], timeout=10)) as c:
            c.request("GET", "/x")
            assert c.getresponse().status == 200
        check(started[0])


def test_the_listener():
    with PH._Endpoint("127.0.0.1") as endpoint:
        server, *others = endpoint.servers
        check(server)
        for other in others:  # the ::1 twin, where the machine has it
            assert (other.server_name, other.server_port) == ("::1", server.server_port)


def test_the_service():
    with serving(PH._Service(None, HttpAdapter("http://127.0.0.1:1"))) as server:
        check(server)

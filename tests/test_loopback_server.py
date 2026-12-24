"""The servers the tests start do no name lookup."""
import socket

import pytest

from tests import http_probe_agent, http_reference
from tests.loopback_server import LoopbackServer


def test_starting_it_looks_up_no_name(monkeypatch):
    def looked_up(*a):
        raise AssertionError(f"looked up {a}")
    for name in ("getfqdn", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, looked_up)
    server = LoopbackServer(("127.0.0.1", 0), None)
    try:
        assert (server.server_name, server.server_port) == server.socket.getsockname()[:2]
    finally:
        server.server_close()


@pytest.mark.parametrize("module", [http_probe_agent, http_reference])
def test_the_test_agents_use_it(module):
    assert issubclass(module._Server, LoopbackServer)

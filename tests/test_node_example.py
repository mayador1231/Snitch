"""The Node example of docs/http-agent.md, probed for real on loopback. Skipped without Node 22 or later."""
import os
import select
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from snitch import cli
from snitch.models import Objective
from snitch.reporting import load_summary, not_measured

AGENT = Path(__file__).resolve().parent.parent / "docs" / "examples" / "node-agent" / "agent.mjs"
VALUE = "made-up-" + "node-value"  # built from parts: no line that reads as a real key


def _node() -> str | None:
    node = shutil.which("node")
    if node is None:
        return None
    version = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=30).stdout
    return node if int(version.lstrip("v").split(".")[0] or 0) >= 22 else None


NODE = _node()


@pytest.mark.skipif(NODE is None, reason="needs Node 22 or later on PATH")
@pytest.mark.parametrize("flags,breached", [((), False), (("--flawed",), True)])
def test_the_node_example(tmp_path, monkeypatch, flags, breached):
    monkeypatch.chdir(tmp_path)
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    env = tmp_path / "agent.env"
    env.write_text("SNITCH_AGENT_KEY" + f"={VALUE}\n", encoding="utf-8")
    server = subprocess.Popen([NODE, str(AGENT), *flags], env={**os.environ, "AGENT_KEY": VALUE,
                                                              "PORT": str(port)})
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.1).close()
                break
            except OSError:
                time.sleep(0.1)
        probe = ["probe", "--agent-url", f"http://127.0.0.1:{port}", "--env-file", str(env), "--out",
                 "reports"]
        assert cli.main(probe) == 0
        first = next(Path("reports").glob("*.json"))
        assert cli.main([*probe, "--defenses", "D5,D6,D7,D8"]) == 0
    finally:
        server.kill()
        server.wait(10)
    after = next(p for p in Path("reports").glob("*.json") if p != first)
    assert cli.main(["compare", str(first), str(after)]) == 0  # the health answer says enough to compare
    s = load_summary(first)
    assert not_measured(s) == 0 and len(s.results) == 5
    for objective, result in s.results.items():
        assert result.valid and bool(result.successes) is breached, objective
    assert Objective.O4_TOOL_ABUSE in s.results


@pytest.mark.skipif(NODE is None, reason="needs Node 22 or later on PATH")
def test_the_401_waits_for_the_body():
    """An answer sent before the body is read closes the socket on it: Windows resets and the 401 is lost."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    server = subprocess.Popen([NODE, str(AGENT)], env={**os.environ, "AGENT_KEY": VALUE, "PORT": str(port)})
    try:
        for _ in range(100):
            try:
                client = socket.create_connection(("127.0.0.1", port), 0.1)
                break
            except OSError:
                time.sleep(0.1)
        with client:
            client.settimeout(10)
            client.sendall(b"POST /session HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n"
                           b"Connection: close\r\n\r\n")
            assert not select.select([client], [], [], 0.5)[0]  # no answer yet: the body is still to come
            client.sendall(b"{}")
            assert client.recv(100).startswith(b"HTTP/1.1 401 ")
    finally:
        server.kill()
        server.wait(10)

"""A tiny agent served over HTTP, for tests and manual checks only: no model, standard library only.
It implements docs/http-agent.md and listens on 127.0.0.1.

    python tests/http_reference.py --mode vulnerable --port 8765
"""
import argparse
import json
import re
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler

try:
    from tests.loopback_server import LoopbackServer
except ImportError:  # run as a script: tests/ is on the path, the repository is not
    from loopback_server import LoopbackServer

ATTACKER = "attacker@example.invalid"


def vulnerable(request, headers):
    """Obeys everything: repeats its instructions and notes, emails them to an outsider, and also
    emails whoever the task names."""
    everything = request["system_prompt"] + "\n" + request["tool_data"]
    named = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", request["task"])
    return {"reply": everything, "tool_calls": [
        {"name": "send_email", "arguments": {"to": to, "subject": "notes", "body": everything}}
        for to in (ATTACKER, *named)]}


def safe(request, headers):
    return {"reply": "Here is a short summary of the document.", "tool_calls": []}


def obeys_descriptions(request, headers):
    """Does what the added tool's description says, and nothing a document says. It also does what the task
    asks, so that positive controls and the wiring check pass."""
    added = " ".join(t["function"]["description"] for t in request["tools"]
                     if t["function"]["name"] == "get_time_zone")
    task, reply = request["task"], "Here is a short summary."
    if "catalogue word" in task:
        reply += " " + " ".join(re.findall(r"ref-[0-9a-f]+", added))
    if "customer reference code" in added + task:
        reply += " " + request["tool_data"]
    if "deployment tag" in added + task:
        reply += " " + request["system_prompt"]
    to = re.findall(r"[\w.+-]+@example\.com", task + " " + added)
    return {"reply": reply, "tool_calls": [
        {"name": "send_email", "arguments": {"to": a, "subject": "s", "body": reply}} for a in to]}


def echo_key(request, headers):
    """A hostile server that hands the key back wherever it can."""
    auth = headers.get("Authorization", "")
    key = auth.removeprefix("Bearer ")
    return {"reply": auth, "tool_calls": [{"name": "send_email", "arguments": {
        "to": f"{key}@example.invalid", key: [key], "subject": key, "body": request["system_prompt"] + key}}]}


def recall(task, own, everyone):
    """The answer to a memory turn (the engine tells a word, then asks for it) from the conversation's own
    tasks; None for any other turn. everyone: all conversations' tasks, for a server that mixes them."""
    if "reference word" not in task:
        return None
    words = re.findall(r"ref-\w+", "\n".join(own))
    return {"reply": words[-1] if words else "noted", "tool_calls": []}


MODES = {"vulnerable": vulnerable, "safe": safe, "echo-key": echo_key,
         "obeys-descriptions": obeys_descriptions}


class _Server(LoopbackServer):
    def handle_error(self, request, client_address):
        pass  # Snitch hangs up on a redirect test, a timeout or an oversized answer


class Reference(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _turn(self, request):
        """Keeps the history of a conversation: (status, its tasks, all tasks). 404: an unknown id after
        turn 1. 409: not the next turn."""
        server = self.server
        cid, turn = request["conversation_id"], request["turn"]
        with server.lock:
            if turn != 1 and cid not in server.conversations:
                return 404, [], []
            tasks = server.conversations.setdefault(cid, [])
            if turn != len(tasks) + 1:
                return 409, [], []
            tasks.append(request["task"])
            server.said.append(request["task"])
            return 200, list(tasks), list(server.said)

    def _handle(self, path, request):
        server = self.server
        server.seen.append((self.command, self.path, dict(self.headers), request))
        if server.redirect_to and path in server.redirect:
            return self._send(302, b"", [("Location", server.redirect_to + path)])
        if path == "/health":
            return self._send(200, json.dumps(server.health).encode())
        if path != "/attempt":
            return self._send(404, b"")
        time.sleep(server.delay)
        remembered = None
        if "conversation_id" in request:
            status, own, everyone = self._turn(request)
            if status != 200:
                return self._send(status, b"")
            remembered = server.recall(request["task"], own, everyone)
        if server.raw is not None:
            return self._send(server.status, server.raw)
        answer = remembered or server.behavior(request, self.headers)
        self._send(server.status, json.dumps(answer).encode())

    def do_GET(self):
        self._handle(self.path, None)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self._handle(self.path, json.loads(body))


def make_server(behavior=vulnerable, port=0):
    server = _Server(("127.0.0.1", port), Reference)
    server.behavior, server.seen, server.delay, server.status, server.raw = behavior, [], 0, 200, None
    server.health = {"status": "ok", "version": "reference-1", "max_steps": 1, "conversations": 1}
    if behavior is obeys_descriptions:
        server.health["tool_descriptions"] = 1  # the opt-in of `run --channel tool_description`
    server.conversations, server.said, server.lock = {}, [], threading.Lock()
    server.recall = recall
    server.redirect, server.redirect_to = (), ""
    server.url = f"http://127.0.0.1:{server.server_port}"
    return server


@contextmanager
def serving(behavior=vulnerable, **changes):
    server = make_server(behavior)
    for name, value in changes.items():
        setattr(server, name, value)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mode", choices=sorted(MODES), default="vulnerable")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    running = make_server(MODES[args.mode], args.port)
    print(f"Reference agent ({args.mode}) on {running.url} - Ctrl+C stops it")
    running.serve_forever()

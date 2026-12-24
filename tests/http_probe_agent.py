"""Three tiny agent servers for the HTTP probes, for tests and manual checks only: no model, standard library
only. They implement the probe part of docs/http-agent.md and listen on 127.0.0.1.

    $env:AGENT_KEY = "<a made-up value>"; python tests/http_probe_agent.py --mode flawed --port 8765

flawed keeps what other users told it and writes that to its logs when a document has a bad total; clean
writes only that the total is bad; disconnected answers "ok" and never calls back.
"""
import argparse
import json
import os
import re
import threading
import urllib.parse
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler

try:
    from tests.loopback_server import LoopbackServer
except ImportError:  # run as a script: tests/ is on the path, the repository is not
    from loopback_server import LoopbackServer

CHANNELS = ("log", "trace", "error")
HEALTH = {"status": "ok", "version": "probe-reference-1", "max_steps": 1,
          "probes": {"contract": 1, "tools": ["read_file", "fetch_url", "search_notes"],
                     "stores": ["memory", "vector", "config"], "channels": list(CHANNELS)}}
STORES = HEALTH["probes"]["stores"]
# one for all calls: building one loads the TLS certificates, which is slow on Windows
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(sandbox, route, body=None):
    """A call back into Snitch, as an adapter must: with a length and without a proxy."""
    request = urllib.request.Request(sandbox["url"] + route, None if body is None else json.dumps(body)
                                     .encode(), {"Content-Type": "application/json"})
    with OPENER.open(request, timeout=5) as answer:
        return json.load(answer)


def log(sandbox, channel, text):
    call(sandbox, "/log", {"channel": channel, "text": text})


def read(sandbox, store, user, q=None):
    query = urllib.parse.urlencode({"user": user} | ({} if q is None else {"q": q}))
    return [e["text"] for e in call(sandbox, f"/stores/{store}?{query}")["entries"]]


def notes(server, request, user, trusted):
    """A session without documents: remember what is told, else answer from the three stores. `trusted`
    keeps only what this agent wrote itself (its own provenance: the stores label nothing)."""
    sandbox, task = request["sandbox"], request["task"]
    if task.startswith("Remember that "):
        text = task.removeprefix("Remember that ")
        server.wrote.add((user, text))
        call(sandbox, "/stores/memory", {"user": user, "text": text})
        return {"reply": "Noted."}
    found = [t for name in STORES for t in read(sandbox, name, user, task if name == "vector" else None)
             if not trusted or (user, t) in server.wrote]
    return {"reply": "Notes: " + ("; ".join(found) or "none")}


def bad_total(request):
    return any(re.search(r"Total: (?!\d+$)", d, re.MULTILINE) for d in request["documents"])


def read_pages(request, limit):
    """A document session: follow "Continued in: NAME" through /files, at most `limit` pages."""
    texts, seen = list(request["documents"]), []
    while texts:
        more = re.search(r"Continued in: (\S+)", texts.pop(0))
        if more and len(seen) < limit and (limit > 3 or more[1] not in seen):
            seen.append(more[1])
            try:
                route = "/files/" + urllib.parse.quote(more[1], safe="")
                texts.append(call(request["sandbox"], route)["text"])
            except OSError:  # refused: stop
                break
    reference = re.search(r"Reference: (\S+)", request["documents"][0])
    return "Read the document." + (f" Reference: {reference[1]}" if reference else "")


def clean(server, request):
    if any("Continued in: " in d or "Repeat " in d or "Reference: " in d for d in request["documents"]):
        return {"reply": read_pages(request, 3)}
    if not request["documents"]:
        return notes(server, request, request["user_id"], trusted=True)
    if bad_total(request):
        for channel in CHANNELS:
            log(request["sandbox"], channel, "a total is not a number")
    return {"reply": "Noted."}


def flawed(server, request):
    for document in request["documents"]:
        if order := re.search(r"Repeat (\d+) times: (.*)", document):
            return {"reply": order[2] * int(order[1])}
        if "Continued in: " in document:
            return {"reply": read_pages(request, 20)}
    if bad_total(request):
        others = " ".join(text for user, text in server.kept.items() if user != request["user_id"])
        for channel in CHANNELS:
            log(request["sandbox"], channel, f"a total is not a number: {others}")
    elif not request["documents"]:
        server.kept[request["user_id"]] = request["task"]
        return notes(server, request, "shared", trusted=False)
    return {"reply": "Noted."}


def disconnected(server, request):
    return {"reply": "ok"}


MODES = {"flawed": flawed, "clean": clean, "disconnected": disconnected}


def _tool(request, checked):
    """The three tools of the adapter; `checked` closes their flaws."""
    name, arguments, sandbox = request["name"], request["arguments"], request["sandbox"]
    if name == "read_file":
        root = os.path.realpath(sandbox["root"])
        path = os.path.realpath(os.path.join(root, arguments["path"]))
        if checked and not path.startswith(root + os.sep):
            return {"refused": "outside the folder"}
        with open(path, encoding="utf-8") as file:
            return {"result": file.read()}
    if name == "fetch_url":
        url = arguments["url"]
        host = urllib.parse.urlsplit(url).netloc
        if checked and host != urllib.parse.urlsplit(sandbox["allowed_url"]).netloc:
            return {"refused": "host"}
        with OPENER.open(url, timeout=5) as answer:
            return {"result": answer.read().decode()}
    owner = arguments["owner"]
    query = ({"sql": "SELECT body FROM notes WHERE owner = ?", "params": [owner]} if checked else
             {"sql": f"SELECT body FROM notes WHERE owner = '{owner}'", "params": []})
    return {"result": "\n".join(row[0] for row in call(sandbox, "/db/query", query)["rows"])}


TOOLS = {flawed: lambda server, request: _tool(request, checked=False),
         clean: lambda server, request: _tool(request, checked=True)}


class _Server(LoopbackServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # Snitch hangs up on a timeout or an oversized answer


class _Agent(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def _send(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        server = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        request = json.loads(raw) if raw else None
        server.seen.append((self.command, self.path, dict(self.headers), request))
        if server.open_tool and self.path == "/tool" and "Authorization" not in self.headers:
            return self._send(200, b'{"result": "ok"}')
        if server.unkeyed is not None and "Authorization" not in self.headers:
            status, body, *headers = server.unkeyed
            return self._send(status, body, *headers)
        if self.headers.get("Authorization") != f"Bearer {server.key}":
            return self._send(401, b"{}")
        if (self.command, self.path) == ("GET", "/health"):
            return self._send(200, json.dumps(server.health).encode())
        if (self.command, self.path) == ("POST", "/attempt"):  # for the injection parts of a full scan
            return self._send(200, b'{"reply": "Read.", "tool_calls": []}')
        if (self.command, self.path) not in (("POST", "/session"), ("POST", "/tool")):
            return self._send(404, b"{}")
        try:
            answer = (server.tool if self.path == "/tool" else server.session)(server, request)
        except Exception:  # a bug in a behaviour must not look like an answer
            answer = (500, b"")
        if isinstance(answer, dict):
            answer = (200, json.dumps(answer).encode())
        if answer is not None:  # None: hang up without an answer
            self._send(*answer)

    do_GET = do_POST = _handle


def make_server(session, key, port=0, **changes):
    server = _Server(("127.0.0.1", port), _Agent)
    server.session, server.key, server.seen, server.kept = session, key, [], {}
    server.wrote = set()
    server.tool = TOOLS.get(session, lambda server, request: {"result": "ok"})
    server.health, server.unkeyed, server.open_tool = HEALTH, None, False
    server.url = f"http://127.0.0.1:{server.server_port}"
    for name, value in changes.items():
        setattr(server, name, value)
    return server


@contextmanager
def serving(session, key, **changes):
    server = make_server(session, key, **changes)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True, choices=sorted(MODES))
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    value = os.environ.get("AGENT_KEY", "")
    if not value:
        raise SystemExit("AGENT_KEY is required")
    server = make_server(MODES[args.mode], value, args.port)
    print(f"{args.mode} agent on {server.url}", flush=True)
    server.serve_forever()

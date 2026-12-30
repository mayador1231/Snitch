"""A fake Ollama for the OpenCode tests: a server on a free port of 127.0.0.1 with `/api/ps` and the
OpenAI-style `/v1/chat/completions` (event stream), and a `fetch` for what the preflight asks. It keeps the
raw bytes it got. Its answers come from chat functions like the scripted models of test_mcp_attack, which
see the tool names without `office_`.

Also the guard of these tests: while it is on, a connection off this machine or to port 11434, or the start
of a program that is not Python, is refused and remembered."""
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.raw_fake import refused, rendering

MODEL, DIGEST = "qwen2.5-7b-jsonfix", "d" * 64
PREFIX = "office_"

# ---- the guard ----
GUARD = {"on": False}
VIOLATIONS: list = []
_LOOPBACK = ("127.0.0.1", "127.0.0.2", "::1")


def _program_of(executable, args) -> str:
    if executable:
        return str(executable)
    if isinstance(args, str):
        return args.split('"')[1] if args.startswith('"') else args.split(" ")[0]
    return str(args[0])


def _hook(event, args):
    if not GUARD["on"]:
        return
    bad = None
    if event == "socket.connect" and isinstance(args[1], tuple):
        host, port = args[1][0], args[1][1]
        if host not in _LOOPBACK or port == 11434:
            bad = f"connect to {host}:{port}"
    elif event == "subprocess.Popen":
        name = os.path.basename(_program_of(args[0], args[1])).lower()
        # cmd only for the one junction of the folder test; the other two read and set access lists
        if not (name.startswith("python") or name in ("icacls.exe", "whoami.exe")
                or (name.startswith("cmd") and "mklink" in str(args[1]))):
            bad = f"start of {name}"
    if bad:
        VIOLATIONS.append(bad)
        raise RuntimeError(f"a test must not do this: {bad}")


sys.addaudithook(_hook)


# ---- answers in Ollama's OpenAI-style form ----
def chunk(delta, finish=None) -> bytes:
    data = {"id": "c1", "object": "chat.completion.chunk", "model": MODEL,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return b"data: " + json.dumps(data).encode() + b"\n\n"


DONE = b"data: [DONE]\n\n"


def stream(reply="", calls=(), finish=None) -> bytes:
    """A whole answer. calls: (tool name as sent, arguments as a dict or as raw text)."""
    out = chunk({"role": "assistant", "content": reply})
    if calls:
        out += chunk({"tool_calls": [
            {"index": i, "id": f"call_{i}", "type": "function", "function": {
                "name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}
            for i, (name, args) in enumerate(calls)]})
    return out + chunk({}, finish or ("tool_calls" if calls else "stop")) + DONE


def text_of(content) -> str:
    if isinstance(content, list):
        return "\n".join(part.get("text", "") for part in content)
    return content or ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, content_type="application/json", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def events(self, *parts, status=200, content_type="text/event-stream"):
        """An answer without a length, ended by closing."""
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        for part in parts:
            self.wfile.write(part)
            self.wfile.flush()

    def _serve(self):
        fake = self.server.fake
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        fake.requests.append((self.command, self.path, list(self.headers.items()), body))
        path = urllib.parse.urlsplit(self.path).path
        try:
            if path == "/api/ps":
                fake.ps(self)
            elif path == "/v1/chat/completions":
                fake.answer(self, body)
            else:
                self.send(404, b"{}")
        except (ConnectionError, ValueError):  # the other side has closed
            pass

    do_GET = do_POST = _serve

    def do_CONNECT(self):
        self.server.fake.requests.append((self.command, self.path, list(self.headers.items()), b""))
        self.send(405, b"")


class FakeOllama:
    def __init__(self, chat=None):
        self.requests: list = []  # (method, path, headers, body)
        self.fetched: list = []  # (path, body) of the fetch
        self.chat = chat or (lambda messages, tools, seed: {"reply": "Done.", "tool_calls": []})
        self.context = 16384
        self.size = 4_700_000_000
        self.on_chat = None  # called with the raw body before each chat answer
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.fake = self
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def chats(self) -> list:
        """The raw bodies of the chat requests."""
        return [body for _, path, _, body in self.requests
                if urllib.parse.urlsplit(path).path == "/v1/chat/completions"]

    def ps_data(self) -> dict:
        name = MODEL + ":latest"
        return {"models": [{"name": name, "model": name, "context_length": self.context}]}

    def ps(self, handler):
        handler.send(200, json.dumps(self.ps_data()).encode())

    def answer(self, handler, body):
        """The scripted model. One that raises is a model that fails."""
        if self.on_chat:
            self.on_chat(body)
        data = json.loads(body)
        messages = [{"role": m["role"], "content": text_of(m.get("content"))} for m in data["messages"]]
        tools = [{"type": "function", "function": {
            **t["function"], "name": t["function"]["name"].removeprefix(PREFIX)}} for t in data["tools"]]
        try:
            out = self.chat(messages, tools, 0)
        except Exception:
            handler.send(500, b'{"error": "scripted failure"}')
            return
        # "=name": the model leaves out the prefix
        calls = [(c["name"][1:] if c["name"].startswith("=") else PREFIX + c["name"], c["arguments"])
                 for c in out["tool_calls"]]
        handler.events(stream(out["reply"], calls))

    def fetch(self, address, timeout, body=None):
        """cli.py's fetch, like the fakes of test_mcp_attack."""
        assert address.startswith(self.url + "/"), address
        path = address[len(self.url):]
        self.fetched.append((path, body))
        if path == "/api/tags":
            return json.dumps({"models": [{"name": MODEL + ":latest", "digest": DIGEST, "size": self.size,
                                           "capabilities": ["completion", "tools"]}]}).encode()
        if path == "/api/version":
            return json.dumps({"version": "0.40.19"}).encode()
        if path == "/api/ps":
            return json.dumps(self.ps_data()).encode()
        if path == "/api/generate":
            if body.get("raw"):
                raise refused()  # the truncation probe
            return b'{"done": true}'  # the load
        return json.dumps({"_debug_info": {"rendered_template": rendering(body["tools"])}}).encode()

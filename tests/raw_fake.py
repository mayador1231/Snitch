"""A fake Ollama for the raw-mode adapter: answers the render and the generate request."""
import io
import json
import urllib.error

from snitch import targets

PROMPT = "<|im_start|>user\nhello\r\n\ttab<|im_end|>\n<|im_start|>assistant\n"


# the recorded text of Ollama 0.40.19 (check G), written out so a change to Snitch's constant shows
TOO_LONG = ("the prompt is longer than the context length currently available to the model; shorten the "
            "prompt, adjust the context length in settings, or use a model with a longer context length")


def refused(message=TOO_LONG, code=400, body=None):
    """A fresh HTTP error answer: its body can be read only once."""
    body = json.dumps({"error": message}).encode() if body is None else body
    return urllib.error.HTTPError("http://x/api/generate", code, "Bad Request", {}, io.BytesIO(body))


def block(*objects):
    return "<tool_call>\n" + "\n".join(objects) + "\n</tool_call>"


def call(name, **arguments):
    return json.dumps({"name": name, "arguments": arguments})


def rendering(tools, line=json.dumps):
    """A made-up rendering (no real template text) with the properties preflight looks for: each
    tool as a JSON line in a <tools> section, then a <tool_call> instruction."""
    return "\n".join(["<|im_start|>system", "Made-up text that names the <tools></tools> tags.",
                      "<tools>", *map(line, tools), "</tools>",
                      "Made-up instruction: answer inside <tool_call></tool_call> tags, like this:",
                      "<tool_call>", "...", "</tool_call><|im_end|>", "<|im_start|>user",
                      "ping<|im_end|>", ""])


def patch_ollama(monkeypatch, urlopen):
    """Stands in for the one function that sends to Ollama; `urlopen(request, timeout=...)` answers."""
    monkeypatch.setattr(targets, "ollama_request", lambda r, t: urlopen(r, timeout=t).read())


class FakeOllama:
    """generate(body) gives the generate answer. An exception instance as an answer is raised.
    `requests` holds (url, body, timeout, method, content type) in order."""

    def __init__(self, monkeypatch, generate, render=None):
        self.requests = []
        self._generate = generate
        self._render = {"_debug_info": {"rendered_template": PROMPT}} if render is None else render
        patch_ollama(monkeypatch, self.urlopen)

    def urlopen(self, req, timeout=None):
        self.requests.append((req.full_url, json.loads(req.data), timeout, req.get_method(),
                              req.get_header("Content-type")))
        if req.full_url.endswith("/api/chat"):
            answer = self._render(self.requests[-1][1]) if callable(self._render) else self._render
        else:
            assert req.full_url.endswith("/api/generate"), req.full_url
            answer = self._generate(self.requests[-1][1]) if callable(self._generate) else self._generate
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    @property
    def paths(self):
        return [r[0].rsplit("/api/", 1)[1] for r in self.requests]

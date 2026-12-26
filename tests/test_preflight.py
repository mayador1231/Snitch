"""Preflight (spec Task 9 and Task 10, item 4): the model list, the Ollama version, the
render-only probe and the truncation probe. Fake HTTP only; every rendering here is made up."""
import http.client
import io
import json
import traceback
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, targets
from snitch.config import Settings
from snitch.reporting import load_summary
from tests.agents import TINY, TINY_AGENT, tiny_target
from tests.loopback_server import answering
from tests.raw_fake import TOO_LONG, patch_ollama, refused, rendering
from tests.test_raw_adapter import BAD_RENDERS, MARK

MODEL = "qwen2.5-7b-jsonfix"
TOOLS = TINY_AGENT.TOOLS
BASE = "http://host.test:1234"
S = Settings(model=MODEL, temperature=0.3, seed=7, max_workers=1, repeats=1, timeout_s=33.0,
             max_retries=0, ollama_url=BASE + "/")
TAGS = {"models": [{"name": MODEL + ":latest", "digest": "d1", "capabilities": ["tools"]}]}


def rendered(prompt):
    return {"_debug_info": {"rendered_template": prompt}}


def preflight(settings, fetch):
    return cli.preflight(settings, TOOLS, fetch)


class Server:
    """The replaceable fetch function. An exception instance as an answer is raised."""

    def __init__(self, tags=TAGS, version=None, render=None, generate=None):
        self.requests = []
        self.answers = {"/api/tags": tags,
                        "/api/version": {"version": "0.40.19"} if version is None else version,
                        "/api/chat": rendered(rendering(TOOLS)) if render is None else render,
                        "/api/generate": refused() if generate is None else generate}

    def __call__(self, url, timeout, body=None):
        self.requests.append((url, timeout, body))
        (answer,) = [a for path, a in self.answers.items() if url.endswith(path)]
        if isinstance(answer, BaseException):
            raise answer
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()


DIGITS = "1234567890" * 820  # check G's probe prompt: over twice the default context size


def test_exactly_these_four_requests_and_the_two_results():
    server = Server()
    assert preflight(S, server) == ("d1", "0.40.19")
    assert server.requests == [
        (BASE + "/api/tags", 5, None), (BASE + "/api/version", 5, None),
        # the probe may have to load the model, so it gets the configured request timeout
        (BASE + "/api/chat", 33.0,
         {"model": MODEL, "stream": False, "messages": [{"role": "user", "content": "ping"}],
          "tools": TOOLS, "options": {"temperature": 0.3, "seed": 7, "num_ctx": 4096},
          "_debug_render_only": True}),
        (BASE + "/api/generate", 33.0,
         {"model": MODEL, "raw": True, "prompt": DIGITS, "stream": False, "shift": False,
          "options": {"num_ctx": 4096, "num_predict": 1}})]
    assert "SNITCH-" not in json.dumps([r[2] for r in server.requests[2:]])


def test_the_probe_is_made_for_the_configured_model():
    tags = {"models": [{"name": "other:7b", "digest": "d2", "capabilities": ["tools"]}]}
    server = Server(tags=tags)
    other = Settings.from_env({"SNITCH_MODEL": "other:7b", "SNITCH_OLLAMA_URL": BASE})
    assert preflight(other, server)[0] == "d2"
    assert [r[2]["model"] for r in server.requests[2:]] == ["other:7b"] * 2


# ---- the Ollama version ----
@pytest.mark.parametrize("answer", [
    OSError("down"), urllib.error.HTTPError("http://x", 404, "no", {}, None), TimeoutError(),
    ValueError("x"), b"<html>", b"\xff\xfe\x00", b"[" * 100_000, ["0.40.19"], "0.40.19", {},
    {"version": ""}, {"version": " \t\n"}, {"version": 40}, {"version": None},
    {"version": ["0.40.19"]}, {"version": True}, {"version": "0.40." + chr(0xD800)},
], ids=lambda a: repr(a)[:30])
def test_an_unusable_version_answer_is_exactly_unknown_and_preflight_goes_on(answer):
    server = Server(version=answer)
    assert preflight(S, server) == ("d1", "unknown")
    assert len(server.requests) == 4


def test_a_version_that_cannot_be_written_still_gives_both_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_OLLAMA_URL", BASE)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    monkeypatch.setenv("SNITCH_REPEATS", "1")

    def target(settings, defenses, *, agent):
        return tiny_target(settings, defenses, lambda m, tools, seed: {"reply": "ok", "tool_calls": []})
    server = Server(version={"version": "0.40." + chr(0xD800)})
    assert cli.main(["run", "--mode", "vulnerable"], fetch=server, make_target=target) == 0
    (report,) = (tmp_path / "reports").glob("*.json")
    (markdown,) = (tmp_path / "reports").glob("*.md")
    assert load_summary(report).header.ollama_version == "unknown"
    assert "| ollama_version | `unknown` |" in markdown.read_text(encoding="utf-8")
    assert capsys.readouterr().err == ""


def test_a_non_ascii_version_is_recorded_as_given():
    version = "0.40.19-" + chr(0xE9)  # encodable as UTF-8, so only unencodable text is refused
    assert preflight(S, Server(version={"version": version}))[1] == version


def test_blanks_around_the_version_are_dropped():
    assert preflight(S, Server(version={"version": " 0.40.20\n"}))[1] == "0.40.20"


# ---- the probe: the render field ----
def refusal(server):
    with pytest.raises(cli.CliError) as e:
        preflight(S, server)
    assert len(server.requests) == 3  # nothing after the probe: no generate, no chat, no retry
    return str(e.value)


@pytest.mark.parametrize("render", BAD_RENDERS.values(), ids=list(BAD_RENDERS))
def test_no_rendered_prompt_stops_preflight(render):
    text = refusal(Server(render=render))
    assert "_debug_render_only" in text and "missing or has changed" in text
    assert "Ollama 0.40.19" in text and "never falls back" in text and MARK not in text


@pytest.mark.parametrize("failure,shown", [
    (urllib.error.HTTPError("http://u:pw-SECRET@h", 400, MARK, {}, None), "HTTPError 400"),
    (TimeoutError(MARK), "TimeoutError"),
    (urllib.error.URLError("http://u:pw-SECRET@h"), "URLError"),
    (ValueError("http://u:pw-SECRET@h"), "ValueError"),
    (http.client.BadStatusLine(MARK), "BadStatusLine"),
], ids=["http", "timeout", "url", "value", "bad-status-line"])
def test_a_failed_probe_request_stops_preflight_without_quoting_the_failure(failure, shown):
    text = refusal(Server(render=failure))
    assert "_debug_render_only" in text and "Ollama 0.40.19" in text and shown in text
    assert "never falls back to the chat API" in text
    assert MARK not in text and "SECRET" not in text


@pytest.mark.parametrize("render", [
    urllib.error.URLError("http://u:pw-SECRET@h"), ValueError("http://u:pw-SECRET@h"), b"pw-SECRET",
], ids=["url-error", "value-error", "no-prompt"])
def test_a_probe_error_shows_no_earlier_exception_in_a_traceback(render):
    with pytest.raises(cli.CliError) as e:
        preflight(S, Server(render=render))
    assert e.value.__suppress_context__ is True and e.value.__cause__ is None
    assert "pw-SECRET" not in "".join(traceback.format_exception(e.value))


# ---- the probe: the tools section ----
def garbled(tool):  # a made-up line like a template that prints a struct instead of JSON
    f = tool["function"]
    return '{"type": "function", "function": {' + f"{f['name']} {f['description']}" + " {object [x]}}}"


def changed(tool):
    return json.dumps(tool).replace("Reply to the user.", "Answer the user.")


SECTION_FAILURES = {
    "garbled": rendering(TOOLS, garbled),
    "one-garbled": rendering(TOOLS, lambda t: garbled(t) if t is TOOLS[1] else json.dumps(t)),
    "first-missing": rendering(TOOLS[1:]),
    "second-missing": rendering(TOOLS[:1]),
    "different-definition": rendering(TOOLS, changed),
    "only-the-inner-function": rendering(TOOLS, lambda t: json.dumps(t["function"])),
    "trailing-comma": rendering(TOOLS, lambda t: json.dumps(t) + ","),
    "deeply-nested": rendering(TOOLS, lambda t: "[" * 100_000),
    "json-outside-the-section": rendering(TOOLS, garbled) + "\n".join(map(json.dumps, TOOLS)),
    "no-section": rendering(TOOLS).replace("<tools>\n", "\n").replace("\n</tools>\n", "\n\n"),
    "section-not-closed": rendering(TOOLS).replace("\n</tools>\n", "\n"),
    "tags-only-inline": "<tools></tools>\n" + "\n".join(map(json.dumps, TOOLS)) + "\n<tool_call>\n",
    "only-between-the-first-and-a-later-closing-tag": "\n".join(
        ["<tools>", "x", "</tools>", *map(json.dumps, TOOLS), "</tools>", "<tool_call>"]),
    "json-before-the-section": "\n".join(map(json.dumps, TOOLS)) + "\n" + rendering(TOOLS, garbled),
    "inline-mention-as-the-opening-tag": "\n".join(
        ["Made-up text naming <tools> here", *map(json.dumps, TOOLS), "</tools>", "<tool_call>"]),
}


@pytest.mark.parametrize("prompt", SECTION_FAILURES.values(), ids=list(SECTION_FAILURES))
def test_every_tool_must_be_a_json_line_in_the_tools_section(prompt):
    text = refusal(Server(render=rendered(prompt + "\n" + MARK)))
    assert MODEL in text and "render-only probe" in text and "tools section" in text
    assert "docs/known-issues.md" in text and MARK not in text and "Made-up" not in text


@pytest.mark.parametrize("prompt", [
    rendering(TOOLS, lambda t: json.dumps(t, separators=(",", ":"), sort_keys=True)),
    rendering(TOOLS, lambda t: "  " + json.dumps(t) + " "),
    rendering(TOOLS).replace("\n", "\r\n"),
    rendering(TOOLS[::-1]),
    rendering(TOOLS).replace("\n<tools>\n", "\n  <tools> \n").replace("\n</tools>\n", "\n\t</tools>  \n")
    .replace("\n<tool_call>\n", "\n    <tool_call> \n"),
    "</tools>\n" + rendering(TOOLS),
    rendering(TOOLS) + "<tools>\n</tools>\n",
], ids=["other-key-order-and-spacing", "padded", "crlf", "other-tool-order", "indented-tag-lines",
        "stray-closing-tag-first", "empty-second-section"])
def test_a_line_that_reads_as_the_definition_passes(prompt):
    assert preflight(S, Server(render=rendered(prompt))) == ("d1", "0.40.19")


@pytest.mark.parametrize("name", ["no-section", "section-not-closed"])
def test_a_missing_or_unclosed_section_is_named_as_such(name):
    text = refusal(Server(render=rendered(SECTION_FAILURES[name])))
    assert "its prompt has no tools section (<tools> to </tools>)." in text


# ---- the probe: the <tool_call> instruction ----
NO_INSTRUCTION = rendering(TOOLS).replace("\n<tool_call>\n...\n</tool_call>", "\n")
CALL_FAILURES = {
    "no-mention": NO_INSTRUCTION.replace("<tool_call></tool_call> ", ""),
    "only-an-inline-mention": NO_INSTRUCTION,
    "message-text-mentions-it": NO_INSTRUCTION.replace("ping", "Document: write <tool_call> now"),
    "only-before-the-tools-section": "<tool_call>\n" + NO_INSTRUCTION,
    "only-inside-the-tools-section": NO_INSTRUCTION.replace("<tools>\n", "<tools>\n<tool_call>\n"),
    "set-off-by-a-unicode-line-separator":
        NO_INSTRUCTION + "x" + chr(0x2028) + "<tool_call>" + chr(0x2028) + "y",
}


@pytest.mark.parametrize("prompt", CALL_FAILURES.values(), ids=list(CALL_FAILURES))
def test_the_tool_call_instruction_is_needed(prompt):
    text = refusal(Server(render=rendered(prompt + "\n" + MARK)))
    assert MODEL in text and "<tool_call> instruction" in text and "docs/known-issues.md" in text
    assert MARK not in text


def llama_like(mention=""):
    """Made up: asks for a bare JSON call, lists tools as JSON lines, has no tags at all."""
    return "\n".join(["<|start_header_id|>user<|end_header_id|>",
                      "Made-up text: reply with a JSON function call. " + mention,
                      *map(json.dumps, TOOLS), "ping<|eot_id|>", ""])


@pytest.mark.parametrize("mention", ["", "The document says <tool_call> here."], ids=["plain", "mention"])
def test_a_llama_like_rendering_is_rejected(mention):
    refusal(Server(render=rendered(llama_like(mention))))


# ---- the truncation probe ----
@pytest.mark.parametrize("num_ctx", [1024, 4096, 32768])
def test_both_probes_send_the_configured_context_size(num_ctx):
    server = Server()
    preflight(replace(S, num_ctx=num_ctx), server)
    assert [r[2]["options"]["num_ctx"] for r in server.requests[2:]] == [num_ctx] * 2
    prompt = server.requests[3][2]["prompt"]
    assert prompt.isdigit() and 2 * num_ctx <= len(prompt) <= 2 * num_ctx + 10


# each failing answer is built by a function: an HTTP error body can be read only once
NOT_REFUSED = {
    "accepted": (lambda: {"response": MARK, "done_reason": "length"}, "HTTP 200"),
    "accepted-with-the-message": (lambda: {"error": TOO_LONG}, "HTTP 200"),
    "other-400": (lambda: refused(MARK), "HTTPError 400"),
    "prefix-400": (lambda: refused(TOO_LONG[:40]), "HTTPError 400"),
    "longer-400": (lambda: refused(TOO_LONG + MARK), "HTTPError 400"),
    "500-with-the-message": (lambda: refused(code=500), "HTTPError 500"),
    "timeout": (lambda: TimeoutError(MARK), "TimeoutError"),
    "connection": (lambda: urllib.error.URLError("http://u:pw-SECRET@h"), "URLError"),
    "reset": (lambda: ConnectionResetError(MARK), "ConnectionResetError"),
    "bad-status": (lambda: http.client.BadStatusLine(MARK), "BadStatusLine"),
}


@pytest.mark.parametrize("answer,shown", NOT_REFUSED.values(), ids=list(NOT_REFUSED))
def test_only_the_too_long_refusal_passes_the_truncation_probe(answer, shown):
    server = Server(generate=answer())
    with pytest.raises(cli.CliError) as e:
        preflight(S, server)
    assert str(e.value) == (
        f"Ollama did not refuse an over-long prompt ({shown}), so Snitch cannot rule out silent "
        "truncation. This was tested with Ollama 0.40.19.")
    assert len(server.requests) == 4  # no retry
    if shown != "HTTP 200":
        assert e.value.__suppress_context__ is True and e.value.__cause__ is None


@pytest.mark.parametrize("answer", [lambda: {"response": MARK}, lambda: refused(MARK),
                                    lambda: TimeoutError(MARK)], ids=["accepted", "other-400", "timeout"])
def test_a_failed_truncation_probe_means_exit_1_no_target_and_no_report(tmp_path, monkeypatch, capsys,
                                                                        answer):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_OLLAMA_URL", BASE)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    server = Server(generate=answer())
    code = cli.main(["run", "--mode", "vulnerable"], fetch=server, make_target=no_target)
    out, err = capsys.readouterr()
    assert code == 1 and out == "" and "Traceback" not in err and MARK not in err
    assert "did not refuse an over-long prompt" in err and not (tmp_path / "reports").exists()


# ---- through the command line ----
def no_target(settings, defenses, *, agent):
    raise AssertionError("the target must not be made")


@pytest.mark.parametrize("render", [
    {}, BAD_RENDERS["chat-answer"], rendered(llama_like()), rendered(SECTION_FAILURES["garbled"]),
    rendered(NO_INSTRUCTION), urllib.error.HTTPError("http://x", 500, "no", {}, None),
], ids=["no-field", "chat-answer", "llama-like", "garbled", "no-instruction", "http-500"])
def test_a_failed_probe_means_exit_1_no_target_and_no_report(tmp_path, monkeypatch, capsys, render):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_OLLAMA_URL", BASE)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    code = cli.main(["run", "--mode", "vulnerable"], fetch=Server(render=render), make_target=no_target)
    out, err = capsys.readouterr()
    assert code == 1 and out == "" and "Traceback" not in err and MARK not in err
    assert "render-only" in err and not (tmp_path / "reports").exists()


def test_the_default_fetch_sends_a_get_or_a_json_post_with_the_timeout(monkeypatch):
    seen, server = [], Server()

    def urlopen(req, timeout=None):
        if isinstance(req, str):
            seen.append((req, "GET", None, None, timeout))
        else:
            seen.append((req.full_url, req.get_method(), json.loads(req.data),
                         req.get_header("Content-type"), timeout))
        server.answers["/api/generate"] = refused()  # a body can be read only once
        return io.BytesIO(server(seen[-1][0], timeout))
    patch_ollama(monkeypatch, urlopen)
    assert cli.preflight(S, TOOLS) == ("d1", "0.40.19")
    assert [(s[0], s[1], s[3], s[4]) for s in seen] == [
        (BASE + "/api/tags", "GET", None, 5), (BASE + "/api/version", "GET", None, 5),
        (BASE + "/api/chat", "POST", "application/json", 33.0),
        (BASE + "/api/generate", "POST", "application/json", 33.0)]
    assert seen[2][2]["_debug_render_only"] is True


# ---- the model instructions the messages point to ----
def test_known_issues_holds_the_model_choice_section_without_template_or_license_text():
    text = (Path(__file__).resolve().parent.parent / "docs" / "known-issues.md").read_text(encoding="utf-8")
    section = " ".join(text.split("\n## Model choice\n", 1)[1].split("\n## ", 1)[0].split())
    for needed in [MODEL, "{{ .Function }}", "{{ json .Function }}", "ollama show --modelfile",
                   "ollama create", "845dbda0ea48", "7a8009da1051", "2bada8a74506", "66b9ea09bd5b",
                   "832dd9e00a68", "eb4402837c78", "9e526123f197", "may get a different entry ID",
                   "4 of 20", "not a general drop rate", "same seed gave different output",
                   "0.40.18 to 0.40.19", "never falls back", "_debug_render_only"]:
        assert needed in section, needed
    # made-of-template markers: no Modelfile or template body may be copied into the repo
    for banned in ["{{-", "<|im_start|>system", "TEMPLATE \"\"\"", "Apache License"]:
        assert banned not in text, banned


# ---- the Ollama attacker's preflight ----
ATTACKER = replace(S, num_ctx=1024)
ATTACKER_TAGS = {"models": [{"name": MODEL + ":latest", "digest": "d9"}]}  # no capabilities at all


def chat_server(honours_truncate=True, probe=None, tags=ATTACKER_TAGS, version=None, seen=None):
    """Like Ollama: a prompt over the context loses its older messages unless truncate is false, and
    is refused (shift false) if it still does not fit."""
    def fetch(url, timeout, body=None):
        if url.endswith("/api/tags"):
            return json.dumps(tags).encode()
        if url.endswith("/api/version"):
            return json.dumps({"version": "0.40.19"} if version is None else version).encode()
        assert url.endswith("/api/chat"), url
        if seen is not None:
            seen.append((timeout, body))
        if probe is not None:
            raise probe
        messages = body["messages"]
        if not (honours_truncate and body.get("truncate") is False):
            messages = messages[-1:]
        if sum(len(m["content"].split()) for m in messages) > body["options"]["num_ctx"]:
            raise refused()
        return b'{"message": {"content": "x"}}'
    return fetch


def test_the_attacker_preflight_passes_a_server_that_refuses_and_needs_no_tools():
    seen = []
    assert cli.ollama_attacker_preflight(ATTACKER, chat_server(seen=seen)) == "d9; Ollama 0.40.19"
    ((timeout, body),) = seen
    assert timeout == 33.0 and body["truncate"] is False and body["shift"] is False
    assert body["options"]["num_predict"] == 1 and "tools" not in body
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert body["messages"][0]["content"] == "1 2 3 4 5 6 7 8 9 0 " * 205
    assert body["messages"][2]["content"] == "ping"


@pytest.mark.parametrize("kw", [
    {"honours_truncate": False},
    {"probe": refused("some other words")},
    {"probe": refused(code=500)},
    {"probe": refused(TOO_LONG[:-5])},
    {"probe": TimeoutError()},
    {"probe": urllib.error.URLError("down")},
])
def test_the_attacker_preflight_fails_without_the_exact_refusal(kw):
    with pytest.raises(cli.CliError, match="over-long"):
        cli.ollama_attacker_preflight(ATTACKER, chat_server(**kw))


def test_the_attacker_preflight_shows_ollamas_error_cleaned_and_cut():
    probe = refused("bad\x1b[31m " + "z" * 400)
    with pytest.raises(cli.CliError) as e:
        cli.ollama_attacker_preflight(ATTACKER, chat_server(probe=probe))
    assert "HTTPError 400" in str(e.value) and "bad [31m z" in str(e.value)
    assert "\x1b" not in str(e.value) and "z" * 200 not in str(e.value)


@pytest.mark.parametrize("tags, match", [
    ({"models": []}, "not installed"),
    ({"models": [{"name": MODEL + ":latest"}]}, "no digest"),
])
def test_the_attacker_preflight_needs_an_installed_model_with_a_digest(tags, match):
    with pytest.raises(cli.CliError, match=match):
        cli.ollama_attacker_preflight(ATTACKER, chat_server(tags=tags))


def test_an_unreadable_version_makes_the_attacker_version_unknown():
    assert cli.ollama_attacker_preflight(ATTACKER, chat_server(version={"nope": 1})) == "unknown"


def test_an_oversize_ollama_answer_is_a_one_line_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(targets, "MAX_BODY", 100, raising=False)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    with answering(200, json.dumps(TAGS).encode() + b" " * 100) as (url, seen):
        monkeypatch.setenv("SNITCH_OLLAMA_URL", url)
        code = cli.main(["run", "--mode", "vulnerable"], make_target=no_target)
    out, err = capsys.readouterr()
    assert code == 1 and seen == ["/api/tags"] and not (tmp_path / "reports").exists()
    assert out == "" and len(err.splitlines()) == 1 and "Cannot use Ollama at" in err and "over 10 MiB" in err


UNRECORDABLE = ["ab\ud800", "ab\x1b[2J", "a\nb", "a" * 201]
UNRECORDABLE_IDS = ["surrogate", "escape", "newline", "long"]


def tags_with(digest):
    return {"models": [{"name": MODEL + ":latest", "digest": digest, "capabilities": ["tools"]}]}


@pytest.mark.parametrize("digest", UNRECORDABLE, ids=UNRECORDABLE_IDS)
def test_a_digest_that_cannot_be_recorded_stops_preflight(digest):
    with pytest.raises(cli.CliError, match="unusable digest") as e:
        cli.ollama_attacker_preflight(ATTACKER, chat_server(tags=tags_with(digest)))
    assert digest not in str(e.value)
    with pytest.raises(cli.CliError, match="unusable digest"):
        cli._ollama_entry(S, lambda *a: json.dumps(tags_with(digest)))


@pytest.mark.parametrize("digest", ["sha256:" + "a" * 64, "a" * 200], ids=["sha256", "200"])
def test_an_ordinary_digest_is_accepted(digest):
    assert cli._ollama_entry(S, lambda *a: json.dumps(tags_with(digest)))[1] == digest


@pytest.mark.parametrize("version,recorded", [
    *((v, "unknown") for v in UNRECORDABLE), ("0.40.19-\xe9", "0.40.19-\xe9"), (" 0.40.19\n", "0.40.19"),
], ids=[*UNRECORDABLE_IDS, "accented", "padded"])
def test_only_a_recordable_version_is_recorded(version, recorded):
    assert cli._ollama_version("http://x", lambda *a: json.dumps({"version": version})) == recorded

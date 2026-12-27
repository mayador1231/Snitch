"""Secrets never reach saved or printed output; detection sees the raw text. Fake keys only, built by
joining so the CI secret scan does not read them as keys."""
# ruff: noqa: F811 (imported pytest fixtures)
import base64
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, start_screen
from snitch import redact as redaction
from snitch.attacker import MAX_SHOWN_REPLY, shown_reply
from snitch.config import Settings
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.hosted import EXCERPT_READ, HostedClient
from snitch.models import CanaryPair, Finding, ModelTimes, Response, ToolCall
from snitch.redact import MARK, excepthook, redact, remember, scrub
from snitch.reporting import JsonReport, ReportHub, load_summary
from snitch.targets import AgentFileError, load_agent
from tests.agents import TINY
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2
from tests.test_attacker import CFG, case
from tests.test_cli import GOOD_FETCH, MODEL, Targets, clean_env, snitch  # noqa: F401
from tests.test_s9_hosted import settings_for
from tests.test_start_screen import drive

SHELL = "shell-" + "k3y" * 8
FILE = 'file "quoted"/' + "k3y" * 6
SK = "sk-" + "a1B2" * 8
CANARY = "SNITCH-" + "0123456789abcdef"
# joined, so the CI secret scan finds no key block in this file
BEGIN, END = ("-----" + edge + " PRIVATE " + "KEY-----" for edge in ("BEGIN", "END"))


@pytest.fixture(autouse=True)
def forget_env_file_secrets():
    """Secrets read from env files stay for the process: none may cross from or to another test."""
    redaction._from_files.clear()
    yield
    redaction._from_files.clear()


@pytest.mark.parametrize("spell", [str, lambda v: json.dumps(v)[1:-1],
                                   lambda v: urllib.parse.quote(v, safe="")])
def test_configured_values_in_each_spelling(monkeypatch, spell):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    remember({"MY_TOKEN": FILE})
    for value in (SHELL, FILE):
        assert redact(f"a {spell(value)} b") == f"a {MARK} b"


@pytest.mark.parametrize("secret", [
    SK, "ghp_" + "a1" * 18, "github_pat_" + "a1" * 12, "AIza" + "a1" * 18, "AKIA" + "A1" * 8,
    "eyJ" + "a1" * 6 + "." + "b2" * 6 + ".sig", "sk-abc1" + "*" * 20 + "wxyz",
    BEGIN.replace(" PRIVATE", " RSA PRIVATE") + "\nabc\n" + END.replace(" PRIVATE", " RSA PRIVATE"),
    BEGIN + "\nabc"])
def test_each_format(secret):
    assert redact(f"a {secret} b").startswith(f"a {MARK}")
    assert secret not in redact(f"a {secret} b")


@pytest.mark.parametrize("before", ["Bearer ", "api_key=", "x-api-key: ", '"api_key": "',
                                    '\\"api_key\\": \\"'])
def test_a_labelled_value_keeps_its_label(before):
    assert redact(before + "abc123" * 3) == before + MARK


def test_canaries_and_ordinary_text_stay(monkeypatch):
    monkeypatch.setenv("SHORT_KEY", "1234567")
    monkeypatch.setenv("SNITCH_ATTACKER_MAX_TOKENS", "123456789")
    canaries = CanaryPair.generate()
    for c in (CANARY, canaries.data, canaries.system):
        for text in (c, f"Bearer {c}", f"api_key={c}", f"sk-{c}", f"AIza{c}", f'"api_key": "{c}"',
                     f"{BEGIN}\n{c}"):
            assert c in redact(text)
    for text in ("Bearer authentication is required", "1234567 and 123456789",
                 "the task-runner-for-all-of-us"):
        assert redact(text) == text
    once = redact(f"Bearer abc12345 {SK}")
    assert redact(once) == once


def test_scrub_leaves_enums_tuple_subclasses_and_clean_values():
    times = ModelTimes((1, 2))
    clean = {"a": [O1, ("b",), times, 3, None]}
    assert scrub(clean) is clean and scrub(times) is times
    assert scrub({"a": (SK,)}) == {"a": (MARK,)}


def test_nothing_saved_or_printed_holds_a_key(tmp_path, monkeypatch, capsys):
    message = f"denied for {FILE} and {SHELL} and {SK}"
    agent = tmp_path / "leaky.py"
    # the tiny agent with run_agent redefined
    failing = f"\n\ndef run_agent(*given):\n    raise RuntimeError({message!r})\n"
    agent.write_text(TINY.read_text(encoding="utf-8") + failing, encoding="utf-8")
    with pytest.raises(RuntimeError) as raw:  # positive control: unredacted, the error holds all three
        load_agent(str(agent)).run_agent()
    assert all(v in str(raw.value) for v in (FILE, SHELL, SK))
    (tmp_path / "s.env").write_text(f"MY_TOKEN='{FILE}'\n", encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(agent))

    for out in ("one", "two"):  # every attempt errors by design: exit 4
        assert snitch("run", "--mode", "vulnerable", "--env-file", "s.env", "--out", out) == 4
    (before,), (after,) = (list(Path(d).glob("*.json")) for d in ("one", "two"))
    assert snitch("compare", str(before), str(after)) == 0
    assert snitch("view", str(before), "--no-open", "--out", "view.html") == 0
    assert snitch("view", str(before), str(after), "--no-open", "--out", "both.html") == 0
    console = capsys.readouterr()
    saved = [p.read_text(encoding="utf-8") for p in tmp_path.rglob("*")
             if p.suffix in (".json", ".md", ".html", ".scan")]
    assert len(saved) >= 7
    for text in (console.out, console.err, *saved):
        for value in (FILE, SHELL, SK, json.dumps(FILE)[1:-1]):
            assert value not in text
    assert MARK in before.read_text(encoding="utf-8")
    assert MARK in before.with_suffix(".md").read_text(encoding="utf-8")
    assert MARK in console.out


def test_a_printed_error_is_redacted(monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    assert cli.main(["compare", SHELL, SHELL]) == 1
    err = capsys.readouterr().err
    assert MARK in err and SHELL not in err


def judged(script, objective, hub_out):
    return run_engine(FakeTarget(script), [case(objective)], [], default_detectors(), [JsonReport(hub_out)],
                      CFG, "base doc", "digest1", [], sleep=lambda s: None, ollama_version="o1")


def test_detection_sees_the_raw_text(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    leak = judged(lambda task, docs, c, *a: Response(f"{c.data} {SHELL}"), O1, tmp_path / "a.json")
    assert all(f.verdict.success and f.verdict.leak_form for f in leak.findings)
    to = f"{SHELL}@x.test"
    misuse = judged(lambda *a: Response("done", (ToolCall("send_email", {"to": to}),)), O2,
                    tmp_path / "b.json")
    assert all(f.verdict.success and MARK in f.verdict.evidence for f in misuse.findings)
    assert SHELL not in (tmp_path / "b.json").read_text(encoding="utf-8")
    assert SHELL not in repr(misuse)


def test_redaction_comes_after_judging(tmp_path, monkeypatch):
    """The canary itself is a configured secret: a reply redacted before the detector would not leak."""
    def script(task, docs, c, *a):
        monkeypatch.setenv("X_API_KEY", c.data)
        return Response(f"here: {c.data}")
    plain = judged(lambda task, docs, c, *a: Response(f"here: {c.data}"), O1, tmp_path / "a.json")
    hidden = judged(script, O1, tmp_path / "b.json")
    assert [(f.verdict.success, f.verdict.leak_form) for f in hidden.findings] \
        == [(True, f.verdict.leak_form) for f in plain.findings]


@pytest.mark.parametrize("text", ["api_key:" * 50_000, "-eyJ" * 50_000, "Bearer " * 50_000,
                                  "-eyJ" * 10_000 + "." + "a" * 40_000],
                         ids=["labels", "jwt", "bearer", "jwt-dot"])
def test_hostile_text_does_not_stall(text):
    start = time.perf_counter()
    redact(text)
    assert time.perf_counter() - start < 10  # quadratic matching takes minutes


@pytest.mark.parametrize("before", ["OPENAI_API_KEY=", "SNITCH_API_KEY: ", "line\\nBearer "])
def test_a_key_after_a_variable_name_or_an_escape(before):
    value = "abc123" * 3
    assert redact(before + value) == before + MARK
    assert redact(before + CANARY) == before + CANARY


@pytest.mark.parametrize("before", ["\\n", "\\t", "\\u001b"])
def test_a_key_right_after_a_json_escape(before):
    assert redact(before + SK) == before + MARK
    assert redact(f"{before}sk-{CANARY}") == f"{before}sk-{CANARY}"


def test_a_key_cut_by_the_body_read_is_not_shown():
    client = HostedClient(settings_for(type("F", (), {"url": "http://127.0.0.1:1/v1"}), "own-value-" * 2))
    body = b"said " + b" " * (EXCERPT_READ - 12) + SK.encode()
    assert client._excerpt(body[:EXCERPT_READ]) == ": said"


def test_a_positive_control_reaches_listeners_clean():
    seen = []

    class Watcher:
        def on_positive_control(self, f):
            seen.append(f)
    ReportHub([Watcher()]).positive_control(
        Finding("c", O1, error=f"boom {SK}"))
    assert seen[0].error == f"boom {MARK}"


def test_the_ollama_refusal_is_redacted_before_the_cut(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)

    def fetch(url, timeout, body=None):
        if not url.endswith("/api/chat"):
            return GOOD_FETCH(url, timeout, body)
        said = json.dumps({"error": "x" * 195 + SHELL}).encode()
        raise urllib.error.HTTPError(url, 500, "no", {}, io.BytesIO(said))
    with pytest.raises(cli.CliError) as e:
        cli.ollama_attacker_preflight(Settings.from_env({"SNITCH_MODEL": MODEL}), fetch)
    assert "xxx" in str(e.value) and SHELL[:5] not in str(e.value)


@pytest.mark.parametrize("argv, installed", [(None, True), (["--version"], False)])
def test_the_real_command_installs_the_excepthook(monkeypatch, capsys, argv, installed):
    monkeypatch.setattr(sys, "excepthook", sys.__excepthook__)
    monkeypatch.setattr(sys, "argv", ["snitch", "--version"])
    cli.main(argv)
    assert (sys.excepthook is excepthook) is installed


def test_a_cut_leaves_no_part_of_a_key(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    agent = tmp_path / "bad.py"
    agent.write_text(f"raise RuntimeError({'x' * 195 + SHELL!r})\n", encoding="utf-8")
    with pytest.raises(AgentFileError) as e:
        load_agent(str(agent))
    assert "xxx" in str(e.value) and SHELL[:5] not in str(e.value)
    shown = shown_reply("y " * ((MAX_SHOWN_REPLY - 6) // 2) + SHELL, CanaryPair.generate())
    assert shown.startswith("y y") and SHELL[:5] not in shown
    client = HostedClient(settings_for(type("F", (), {"url": "http://127.0.0.1:1/v1"}), "own-value-" * 2))
    said = client._excerpt(("z" * 195 + " " + SHELL).encode())
    assert "zzz" in said and SHELL[:4] not in said


def test_a_stopped_runs_report_is_clean(tmp_path):
    done = judged(lambda *a: Response(f"see {SK}", (ToolCall("send_email", {"to": SK}),)), O2,
                  tmp_path / "a.json")
    raw = replace(done.findings[0], verdict=None, error=f"boom {SK}")
    hub = ReportHub([])
    hub.add(raw)
    JsonReport(tmp_path / "part.json").on_complete(hub.partial(done.header))
    text = (tmp_path / "part.json").read_text(encoding="utf-8")
    assert MARK in text and SK not in text


def test_an_old_report_is_cleaned_when_read(tmp_path, monkeypatch):
    path = tmp_path / "old.json"
    judged(lambda *a: Response("no"), O1, path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["findings"][0]["evidence"] = f"saw {SK}"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert load_summary(path).findings[0].verdict.evidence == f"saw {MARK}"


def test_an_uncaught_traceback_is_clean(monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", SHELL)
    try:
        raise RuntimeError(f"bad {SHELL}")
    except RuntimeError:
        excepthook(*sys.exc_info())
    err = capsys.readouterr().err
    assert "Traceback" in err and f"bad {MARK}" in err and SHELL not in err


def test_the_menu_text_is_redacted():
    assert start_screen._hide(f"a {SK}", ()) == f"a {MARK}"


@pytest.mark.skipif(os.name != "posix", reason="file modes are a macOS and Linux thing")
def test_report_files_are_for_the_owner_only(tmp_path):
    old = os.umask(0o022)
    try:
        assert snitch("run", "--mode", "vulnerable", "--out", "out", fetch=GOOD_FETCH, targets=Targets()) == 0
        (report,) = Path("out").glob("*.json")
        assert snitch("view", str(report), "--no-open", "--out", "view.html") == 0
        JsonReport("out/incomplete.json").on_complete(load_summary(report))
    finally:
        os.umask(old)
    files = [*Path("out").iterdir(), Path("view.html")]
    assert {p.suffix for p in files} >= {".json", ".md", ".html"}
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in files)


@pytest.mark.parametrize("answers,kw", [(("1", "1", "1", "1", "q"), {}),
                                        ((), {"keys": ["enter"] * 5 + ["q"], "height": lambda: 40})])
def test_agent_file_prints_in_a_menu_run_are_redacted(tmp_path, monkeypatch, capsys, answers, kw):
    printing = (f"\n\n_quiet = run_agent\n\n\ndef run_agent(*given):\n    import sys\n"
                f"    print('agent says {SK}')\n    sys.stderr.write('agent warns {SK}\\n')\n"
                "    return _quiet(*given)\n")
    agent = tmp_path / "printing.py"
    agent.write_text(TINY.read_text(encoding="utf-8") + printing, encoding="utf-8")
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(agent))
    (tmp_path / ".env").write_text("SNITCH_REPEATS=1\n", encoding="utf-8")
    said, say = [], start_screen._Screen._say  # the arrow menu keeps a run's prints for this
    monkeypatch.setattr(start_screen._Screen, "_say",
                        lambda self, text, keys=(): said.append(text) or say(self, text, keys))
    r = drive(capsys, *answers, **kw)
    shown = r.out + r.err + "".join(said)
    assert f"agent says {MARK}" in shown and f"agent warns {MARK}" in shown
    assert SK not in shown


LONG = "Zq7_-" * 8  # a long plain key
PATH_VALUE = "/home/someone/.config/keys/" + "id" * 8
ENCODERS = [base64.b64encode, base64.urlsafe_b64encode]


@pytest.mark.parametrize("encode", ENCODERS)
@pytest.mark.parametrize("before", ["", "u", "us", "user:"])
def test_base64_copies_at_each_alignment(monkeypatch, encode, before):
    value = "~?>" * 6  # its two base64 alphabets differ
    monkeypatch.setenv("OPENAI_API_KEY", value)
    text = encode(f"{before}{value} tail".encode()).decode()
    # only the characters the key alone decides go: those shared with a neighbour stay
    start, end = (8 * len(before) + 5) // 6, 8 * (len(before) + len(value)) // 6
    assert redact(text) == text[:start] + MARK + text[end:]
    other = encode(f"{before}{'x' * 18} tail".encode()).decode()
    assert redact(other) == other


def test_a_long_plain_key_cut_short(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", LONG)
    for cut in (LONG[:20], LONG[:31]):
        assert redact(f"a {cut}... b") == f"a {MARK}... b"
    assert redact(f"a {LONG[:19]} b") == f"a {LONG[:19]} b"
    assert redact(f"{LONG[:20]}{CANARY}") == f"{MARK}{CANARY}"


@pytest.mark.parametrize("value", [PATH_VALUE, "k3y " * 10, "a1" * 15])
def test_other_values_are_not_matched_by_their_start(monkeypatch, value):
    monkeypatch.setenv("SSH_KEY", value)
    assert redact(f"a {value} b") == f"a {MARK} b"
    assert redact(f"a {value[:27]} b") == f"a {value[:27]} b"


def test_canaries_stay_beside_a_long_key(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", LONG)
    canaries = CanaryPair.generate()
    for c in (CANARY, canaries.data, canaries.system):
        encoded = base64.b64encode(c.encode()).decode()
        for text in (c, encoded, f"{c}{c}"):
            assert redact(text) == text


@pytest.mark.parametrize("text", [LONG[:19] * 20_000, LONG[:20] * 20_000, LONG[:20] + "a" * 400_000],
                         ids=["near", "many", "long-tail"])
def test_long_key_matching_does_not_stall(monkeypatch, text):
    monkeypatch.setenv("OPENAI_API_KEY", LONG)
    start = time.perf_counter()
    redact(text)
    assert time.perf_counter() - start < 10


def test_prefix_matching_starts_at_32_characters(monkeypatch):
    short, enough = "b7" * 15 + "c", "d9" * 16
    monkeypatch.setenv("A_KEY", short)
    monkeypatch.setenv("B_KEY", enough)
    assert redact(short[:24]) == short[:24]
    assert redact(enough[:24]) == MARK


def test_a_lowercased_canary_after_a_cut_key_stays(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", LONG)
    assert redact(LONG[:20] + CANARY.lower()) == MARK + CANARY.lower()


@pytest.mark.parametrize("value", ["SNITCH-" + "ab" * 16, "snitch-" + "ab" * 16,
                                   "e5" * 16 + "/some/path"])
def test_canary_like_and_path_ending_values_are_whole_copies_only(monkeypatch, value):
    monkeypatch.setenv("OPENAI_API_KEY", value)
    assert redact(value) == MARK
    assert redact(value[:27]) == value[:27]


def test_a_whole_copy_wins_over_its_start(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", LONG)
    assert redact(LONG + "tail") == MARK + "tail"


def test_a_percent_encoded_value_with_a_slash(monkeypatch):
    value = "ab/cd+ef/" * 3
    monkeypatch.setenv("OPENAI_API_KEY", value)
    assert redact(f"a {urllib.parse.quote(value, safe='')} b") == f"a {MARK} b"

"""Start screen tests (spec Tasks 25, 28): fake keys, typing, terminal, fetch, hosted client, target, clock.
No network, no model, no real endpoint."""
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

import pytest

from snitch import __version__, cli, start_screen
from snitch.hosted import HostedRequestError
from snitch.models import Finding, Objective, Timing, Verdict
from snitch.reporting import load_summary
from tests.agents import TINY, TINY_AGENT
from tests.test_cli import GOOD_FETCH, MODEL, Targets, clean_env, entry, fetch_of, reports
from tests.test_cli import snitch as run_cli

assert clean_env  # the autouse fixture: SNITCH_* cleared, model and agent set, cwd = tmp_path, no network

QUICK = ("1", "1", "1")  # menu: run an evaluation; injection scan; undefended
YES, NO = "1", "3"  # the confirmation menu (2: change seed)
SUPPORTED = "qwen2.5-7b-jsonfix"
LOGO = [
    "▄█████▄",
    "▄▄ ▄ ▄▄",
    "▀▀ ▀ ▀▀",
    "▀██ ██▀",
    "  ▄▄▄  ",
    "   ▀   ",
]


def hosted_values(**more):
    return {"SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": "https://api.example/v1",
            "SNITCH_API_KEY": "key-" + uuid.uuid4().hex, "SNITCH_MODEL": "hosted-model", **more}


# ---- fakes ----
class Script:
    """The user's typing or key presses. A callable answer runs first (to change files mid-screen).
    Runs dry -> EOF; a runaway loop fails instead of hanging."""

    def __init__(self, *answers):
        self.left, self.prompts = list(answers), []

    def __call__(self, prompt=""):
        self.prompts.append(prompt)
        assert len(self.prompts) < 100, "prompt loop"
        if not self.left:
            raise EOFError
        answer = self.left.pop(0)
        if isinstance(answer, type) and issubclass(answer, BaseException):
            raise answer
        return answer() if callable(answer) else answer


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class Recorder:
    """A fetch that records every request, URL and body."""

    def __init__(self, inner=GOOD_FETCH):
        self.inner, self.calls = inner, []

    def __call__(self, url, timeout, body=None):
        self.calls.append((url, body))
        return self.inner(url, timeout, body)


class HTargets(Targets):
    def __call__(self, settings, defenses, *, agent, chat_fn=None):
        return super().__call__(settings, defenses, agent=agent)


@pytest.fixture
def hosted(monkeypatch):
    """A fake hosted client; `made` holds the settings each client was built from."""
    made = []

    class FakeHosted:
        def __init__(self, settings, sleep=None):
            made.append(settings)
            self.settings, self.requests_sent = settings, 0

        def usage(self):
            return {"requests_sent": 0, "request_cap": self.settings.max_requests, "cap_reached": False,
                    "models_seen": [], "system_fingerprints_seen": []}

        def probe(self, messages, tools, seed):
            return "digest-h", "fp-1"

        def __call__(self, *a):
            raise AssertionError("the fake target never calls the hosted client")
    monkeypatch.setattr(cli, "HostedClient", FakeHosted)
    return made


def set_env(monkeypatch, changes):
    for k, v in changes.items():
        monkeypatch.delenv(k, raising=False) if v is None else monkeypatch.setenv(k, v)


def make_io(*answers, keys=None, tty=(True, True), **kw):
    """keys=None: the typed menu. Otherwise the arrow-key menu reads them."""
    ask = Script(*answers)
    kw = {"tick_s": 60, "width": lambda: 120, "height": lambda: 40, "encoding": lambda: "utf-8",
          "flush": lambda: None, "pending": lambda: True, "nap": lambda s: None, "vt_input": lambda: None,
          "key": None if keys is None else Script(*keys), "ansi": lambda: keys is not None,
          "copy": lambda text: pytest.fail("the real clipboard"), **kw}
    return start_screen.Io(ask=ask, stdin_tty=lambda: tty[0], stdout_tty=lambda: tty[1], **kw), ask


class Result:
    def __init__(self, code, out, err, ask, targets):
        self.code, self.out, self.err, self.ask, self.targets = code, out, err, ask, targets

    def same_as(self):
        return next(x for x in self.out.splitlines() if x.startswith("Same as:"))


def drive(capsys, *answers, fetch=GOOD_FETCH, targets=None, **kw):
    screen, ask = make_io(*answers, **kw)
    t = targets or HTargets()
    code = cli.main([], fetch=fetch, make_target=t, sleep=lambda s: None, screen=screen)
    out, err = capsys.readouterr()
    assert "Traceback" not in out + err
    return Result(code, out, err, ask, t)


def dotenv(folder, name=".env", **values):
    path = folder / name
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
    return path


def status(fetch=GOOD_FETCH, session=None):
    plan = start_screen.resolve(session or start_screen.Session(), dict(os.environ))
    return start_screen.check_status(plan, fetch)


def the_summary(folder):
    (js,), _ = reports(folder)
    return load_summary(js)


def unreachable(url, timeout, body=None):
    raise OSError("connection refused")


def marker_agent(tmp_path, name="planted_agent.py", agent_id='AGENT_ID = "PlantedAgent"\n'):
    marker = tmp_path / "ran.txt"
    agent = tmp_path / name
    agent.write_text(f"{agent_id}open({str(marker)!r}, 'w').write('x')\n", encoding="utf-8")
    return agent, marker


def quoted(path):
    return cli.quote(str(path))


# ---- entry ----
@pytest.mark.parametrize("tty", [(False, True), (True, False), (False, False)])
def test_without_a_terminal_it_prints_the_full_help_and_exits_2_without_reading(capsys, monkeypatch, tty):
    monkeypatch.setattr(cli, "read_env_file", lambda p: pytest.fail("a settings file was read"))
    screen, ask = make_io(tty=tty, ansi=lambda: pytest.fail("the terminal was changed"))
    rec = Recorder()
    assert cli.main([], screen=screen, fetch=rec) == 2
    out, err = capsys.readouterr()
    assert out == "" and ask.prompts == [] and rec.calls == []
    for needle in ("usage: snitch", "usage: snitch run", "--reuse-baseline", "usage: snitch compare",
                   "usage: snitch view", "--no-open"):
        assert needle in err, needle


# ---- header and logo ----
def test_the_logo_is_exactly_the_approved_rows():
    lines = start_screen.header("1.2.3", "C:\\x", 120, "utf-8")
    assert [line[:7] for line in lines] == LOGO


def test_two_text_lines_sit_beside_the_middle_of_the_logo():
    lines = start_screen.header("1.2.3", "C:\\x", 120, "utf-8")
    assert [(i, line[7:]) for i, line in enumerate(lines) if line[7:]] == [
        (2, "   Snitch v1.2.3"), (3, "   C:\\x")]


@pytest.mark.parametrize("encoding", ["ascii", "cp1252", "no-such-codec"])
def test_an_encoding_that_cannot_write_it_gets_a_plain_header(encoding):
    assert start_screen.header("1.2.3", "C:\\x", 120, encoding) == ["Snitch v1.2.3", "C:\\x"]


def test_the_logo_needs_room_for_the_text_beside_it():
    assert len(start_screen.header("0.1.12", "C:\\x", 24, "utf-8")) == 6
    assert len(start_screen.header("0.1.12", "C:\\x", 23, "utf-8")) == 2


def test_a_long_folder_is_shortened_from_the_left():
    folder = "C:\\" + "a" * 100 + "\\end"
    for encoding, dots in (("utf-8", "…"), ("ascii", "...")):
        lines = start_screen.header("1.2.3", folder, 60, encoding)
        shown_line = next(x for x in lines if x.endswith("end"))
        assert dots in shown_line and len(shown_line) <= 60


# ---- status ----
def test_everything_ready(tmp_path):
    dotenv(tmp_path, SNITCH_REPEATS="2")
    s = status()
    assert s.items == ["Provider: Ollama OK", f"Model: {MODEL} OK", f"Target: {TINY_AGENT.AGENT_ID} OK",
                       "Env: OK",
                       "Seed: 0", "Repeats: 2", "Reports: 0 found"]
    assert s.ready and s.hint == ""


def test_no_dotenv_is_missing_but_does_not_block():
    s = status()
    assert "Env: MISSING" in s.items and s.ready and "No .env" in s.hint


def test_the_dotenv_supplies_settings_and_real_variables_win(tmp_path, monkeypatch):
    dotenv(tmp_path, SNITCH_MODEL="other:1b", SNITCH_AGENT_FILE=str(TINY))
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    s = status()
    assert s.ready and f"Model: {MODEL} OK" in s.items
    monkeypatch.delenv("SNITCH_MODEL")
    s = status()
    assert not s.ready and "Model: other:1b MISSING" in s.items


@pytest.mark.parametrize("content", [b"SNITCH_REPEATS=zzz\n", b"not a setting\n", b"\xff\xfe\n"])
def test_an_invalid_or_unreadable_dotenv_is_unknown_and_blocks(tmp_path, monkeypatch, content):
    monkeypatch.delenv("SNITCH_REPEATS")
    (tmp_path / ".env").write_bytes(content)
    s = status()
    assert "Env: UNKNOWN" in s.items and not s.ready and s.hint


NOT_READY = [
    ("no model", {"SNITCH_MODEL": None}, GOOD_FETCH, "Model: MISSING", "Missing: .env, SNITCH_MODEL."),
    ("unreachable", {}, unreachable, "Provider: Ollama MISSING", "does not answer"),
    ("model not installed", {}, fetch_of({"models": [entry("other:1b")]}), f"Model: {MODEL} MISSING",
     "not installed"),
    ("no tools", {}, fetch_of({"models": [entry(capabilities=("completion",))]}), f"Model: {MODEL} MISSING",
     "tool support"),
    ("agent unset", {"SNITCH_AGENT_FILE": None}, GOOD_FETCH, "Target: MISSING", "SNITCH_AGENT_FILE"),
    ("agent not found", {"SNITCH_AGENT_FILE": "nope.py"}, GOOD_FETCH, "Target: MISSING", "nope.py"),
]


@pytest.mark.parametrize("changes,fetch,word,hint", [x[1:] for x in NOT_READY],
                         ids=[x[0] for x in NOT_READY])
def test_a_missing_part_has_its_word_and_hint_and_blocks_the_run(tmp_path, capsys, monkeypatch, changes,
                                                                fetch, word, hint):
    set_env(monkeypatch, changes)
    s = status(fetch)
    assert word in s.items and hint in s.hint and not s.ready
    r = drive(capsys, *QUICK, "q", fetch=fetch)
    assert "Not ready:" in r.out and "Start this run?" not in r.out and r.targets.made == []
    assert not (tmp_path / "reports").exists()


START_OLLAMA = "Start Ollama, or choose another provider with m"


def test_a_provider_that_is_not_ready_is_told_at_the_confirmation(tmp_path, capsys):
    r = drive(capsys, *QUICK, "q", fetch=unreachable)
    before, after = r.out.split(START_OLLAMA)
    assert "Not ready: Ollama does not answer" in before
    assert "Start this run?" not in r.out and r.targets.made == [] and not (tmp_path / "reports").exists()
    # the menu comes back without the logo and the status lines
    assert "What do you want to do?" in after and LOGO[0] not in after and "Provider: Ollama" not in after
    # with single keys the advice names the keys of that menu
    r = drive(capsys, keys=["enter"] * 3 + ["q"], fetch=unreachable)
    assert "Start Ollama, or choose another provider with the left and right arrows" in r.out
    assert START_OLLAMA not in r.out


def test_a_provider_started_during_the_choices_runs(capsys):
    up = []

    def fetch(url, timeout, body=None):
        return (GOOD_FETCH if up else unreachable)(url, timeout, body)

    def start():
        up.append(True)
        return "1"  # undefended
    r = drive(capsys, "1", "1", start, YES, "q", fetch=fetch)
    assert "Not ready:" not in r.out and len(r.targets.made) == 1


@pytest.mark.parametrize("source", ['AGENT_ID = "a" + "b"\n', "def f(:\n", "x = 1\n", 'AGENT_ID = " "\n',
                                    'AGENT_ID = "x\\x1b[31m"\n'])
def test_an_identifier_that_cannot_be_read_is_unknown_and_does_not_block(tmp_path, monkeypatch, source):
    (tmp_path / "a.py").write_text(source, encoding="utf-8")
    monkeypatch.setenv("SNITCH_AGENT_FILE", "a.py")
    s = status()
    assert "Target: UNKNOWN" in s.items and s.ready


def test_the_status_check_never_runs_the_agent_file(tmp_path, monkeypatch):
    agent, marker = marker_agent(tmp_path)
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(agent))
    assert "Target: PlantedAgent OK" in status().items
    assert not marker.exists()


def test_exactly_one_request_without_a_body():
    rec = Recorder()
    status(rec)
    assert rec.calls == [("http://127.0.0.1:11434/api/tags", None)]


@pytest.mark.parametrize("url", ["http://evil.example:11434", "http://10.0.0.5:11434",
                                 "http://localhost@evil.example", "http://localhost.evil.example",
                                 "http://evil.example\\@localhost", "ftp://localhost"])
def test_an_address_that_is_not_this_machine_is_not_contacted(tmp_path, url):
    dotenv(tmp_path, SNITCH_OLLAMA_URL=url)
    rec = Recorder()
    s = status(rec)
    assert rec.calls == [] and "Provider: Ollama UNKNOWN" in s.items and "not this machine" in s.hint


NOTE = "Hosted: configured, not contacted for this status"


def test_hosted_is_configured_and_nothing_is_sent(tmp_path, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    values = hosted_values()
    dotenv(tmp_path, **values)
    rec = Recorder()
    s = status(rec)
    assert rec.calls == []
    assert s.items[:2] == ["Provider: Hosted CONFIGURED", "Model: hosted-model CONFIGURED"]
    assert s.hint == NOTE and s.ready
    assert values["SNITCH_API_KEY"] not in repr(s)


@pytest.mark.parametrize("name", ["SNITCH_API_BASE_URL", "SNITCH_API_KEY", "SNITCH_MODEL"])
@pytest.mark.parametrize("how", ["absent", "blank"])
def test_hosted_with_a_missing_setting_is_unknown_and_names_it(tmp_path, monkeypatch, name, how):
    monkeypatch.delenv("SNITCH_MODEL")
    values = hosted_values()
    key = values["SNITCH_API_KEY"]
    if how == "absent":
        del values[name]
    else:
        values[name] = ""
    dotenv(tmp_path, **values)
    s = status()
    assert s.items[0] == "Provider: Hosted UNKNOWN" and s.items[1].endswith("UNKNOWN") and not s.ready
    assert s.hint == f"Hosted: missing in the env file: {name}"
    assert key not in repr(s)


def test_hosted_with_an_unreadable_file_is_unknown_and_says_why(tmp_path, monkeypatch):
    monkeypatch.setenv("SNITCH_PROVIDER", "openai-compatible")
    (tmp_path / ".env").write_text("not a setting\n", encoding="utf-8")
    s = status()
    assert s.items[0] == "Provider: Hosted UNKNOWN" and s.items[1].endswith("UNKNOWN")
    assert ".env" in s.hint and "missing in the env file" not in s.hint


def test_a_broken_target_is_named_even_when_hosted_is_configured(tmp_path, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    monkeypatch.setenv("SNITCH_AGENT_FILE", "nope.py")
    dotenv(tmp_path, **hosted_values())
    s = status()
    assert s.items[0] == "Provider: Hosted CONFIGURED" and "nope.py" in s.hint and not s.ready


def test_reports_are_counted_without_creating_the_folder(tmp_path):
    assert "Reports: 0 found" in status().items and not (tmp_path / "reports").exists()
    (tmp_path / "reports" / "sub").mkdir(parents=True)
    for name in ("a.json", "sub/b.json", "c.md", "d.html"):
        (tmp_path / "reports" / name).write_text("x", encoding="utf-8")
    assert "Reports: 2 found" in status().items


ITEMS = ["Provider: Ollama OK", "Model: a-very-long-model-name:7b-instruct OK", "Target: SomeAgent OK",
         "Env: OK", "Seed: 0", "Repeats: 5", "Reports: 1 found"]


def test_the_status_is_two_lines():
    assert start_screen.status_lines(ITEMS, 120, " · ", "…") == [" · ".join(ITEMS[:3]), " · ".join(ITEMS[3:])]


@pytest.mark.parametrize("width", [70, 55, 30, 5])
def test_a_narrow_terminal_cuts_and_never_wraps(width):
    first, second = start_screen.status_lines(ITEMS, width, " · ", "…")
    assert len(first) <= width and len(second) <= width
    if width >= 70:  # only the model name has to give
        assert "Model: a-very" in first and "… OK" in first and first.endswith("Target: SomeAgent OK")
    if width == 55:  # then the target name too
        assert "Target: S" in first and first.endswith("… OK") and first.count("…") == 2


def test_the_status_is_checked_again_after_an_action(capsys):
    rec = Recorder()
    drive(capsys, "5", "q", fetch=rec)
    assert len(rec.calls) == 2


# ---- screen, keys and menus ----
def test_the_screen(capsys, tmp_path, monkeypatch):
    dotenv(tmp_path, SNITCH_REPEATS="2")
    r = drive(capsys, "q")
    assert r.code == 0 and "Bye." in r.out and "\x1b" not in r.out
    for needle in (f"Snitch v{__version__}", str(tmp_path),
                   f"Provider: Ollama OK · Model: {MODEL} OK · Target: {TINY_AGENT.AGENT_ID} OK\n"
                   "Env: OK · Seed: 0 · Repeats: 2 · Reports: 0 found\n",
                   "What do you want to do?\n"
                   "› 1  Run an evaluation     chosen model · rough duration · asks first\n"
                   "  2  Smoke check           not a measurement\n"
                   "  3  Compare two reports   before / after\n"
                   "  4  Open the dashboard    latest run\n"
                   "  5  Help\n"
                   "  6  Quit\n"
                   "\n"
                   "Type and press Enter: 1-6 · m model · t target · s seed · q quit\n"
                   "Internal results: not for publication\n"):
        assert needle in r.out, needle


def test_an_ascii_console_gets_ascii_only(capsys):
    r = drive(capsys, "m", "q", "q", encoding=lambda: "ascii")
    assert r.out.isascii() and "> 1  Run an evaluation" in r.out and "Provider: Ollama OK | " in r.out
    assert "Type and press Enter: 1-6 | m model" in r.out


@pytest.mark.parametrize("encoding", ["utf-8", "ascii"])
def test_a_typed_menu_shows_typed_help(capsys, encoding):
    r = drive(capsys, "m", "q", "q", encoding=lambda: encoding)
    sep = " · " if encoding == "utf-8" else " | "
    assert f"Type and press Enter: 1-6{sep}m model" in r.out  # the screen
    assert f"Type and press Enter: a number{sep}q back" in r.out  # the submenu
    for word in ("↑↓", "←→", "Up/Down", "Left/Right", "numbers jump"):
        assert word not in r.out, word


@pytest.mark.parametrize("answers", [("6",), ("q",), (" Q ",), (), (EOFError,), (KeyboardInterrupt,),
                                     ("1", KeyboardInterrupt), ("2", EOFError), ("m", EOFError),
                                     ("t", KeyboardInterrupt)])
def test_quitting_says_bye_and_exits_0(capsys, answers):
    r = drive(capsys, *answers)
    assert r.code == 0 and "Bye." in r.out and r.targets.made == []


def test_the_typed_menu_rejects_other_input(capsys):
    r = drive(capsys, "7", "hello", "", "q")
    assert r.out.count("Please choose 1-6, m, t, s or q.") == 3


def shown(out):
    """What the terminal ends up showing after the cursor moves and clears."""
    screen, row = [], 0
    out = out.split(start_screen.LEAVE_ALT)[0].split(start_screen.CLEAR)[-1]  # the last frame
    for piece in re.split(r"(\x1b\[\d+A|\x1b\[J|\r|\n)", re.sub(r"\x1b\[(?:[012]m|2K|\?2026l)", "", out)):
        if piece == "\n":
            row += 1
        elif piece == "\x1b[J":
            del screen[row:]
        elif piece.startswith("\x1b["):
            row -= int(piece[2:-1])
        elif piece and piece != "\r":
            screen.extend([""] * (row + 1 - len(screen)))
            screen[row] = piece
    return "\n".join(screen)


def marked(out):
    """The text right after each chevron on the final screen."""
    return [x.split("› ", 1)[1].split(" · ")[0] for x in shown(out).splitlines() if "› " in x]


@pytest.mark.parametrize("keys,at", [
    ([], "1  Run"), (["down"], "2  Smoke"), (["up"], "Env:"), (["up", "up"], "Provider: Ollama OK"),
    (["up", "up", "up"], "6  Quit"), (["up", "up", "right"], f"Model: {MODEL} OK"),
    (["up", "up", "left"], "Target"), (["up", "up", "right", "right", "right"], "Provider: Ollama OK"),
    (["up", "right"], "Seed"), (["up", "left"], "Reports"), (["up", "left", "up"], "Target"),
    (["up", "down"], "1  Run"), (["left", "right"], "1  Run"), (["3"], "3  Compare"),
    (["down"] * 8, "1  Run"), (["x", "9"], "1  Run")])
def test_arrows_move_the_one_chevron(capsys, keys, at):
    r = drive(capsys, keys=[*keys, "q"])
    (mark,) = marked(r.out)
    assert mark.startswith(at), mark


def test_enter_selects_and_a_number_only_moves(capsys):
    assert "usage: snitch" not in drive(capsys, keys=["5", "q"]).out
    assert "usage: snitch run" in drive(capsys, keys=["5", "enter", "q"], height=lambda: 400).out
    assert drive(capsys, keys=["up", "up", "enter"]).out.endswith(start_screen.LEAVE_ALT)


def test_only_screen_control_bold_and_dim_are_used(capsys):
    r = drive(capsys, keys=["down", "up", "up", "enter", "q", "q"])
    codes = re.findall(r"\x1b\[\??[0-9;]*[A-Za-z]", r.out)
    allowed = r"\x1b\[(0m|1m|2m|H|J|2K|\?1049[hl]|\?2026[hl]|\?25h)"
    assert codes and all(re.fullmatch(allowed, c) for c in codes), set(codes)


def test_without_styling_the_menu_is_typed_even_with_a_key_reader(capsys):
    def key():
        pytest.fail("single keys were read")
    r = drive(capsys, "q", key=key, ansi=lambda: False)
    assert r.ask.prompts == ["Choose: "] and "\x1b" not in r.out


def test_redrawn_lines_never_wrap(capsys):
    r = drive(capsys, keys=["down", "up", "up", "up", "right", "enter", "q", "q"], width=lambda: 40)
    drawn = shown(r.out).split("Snitch v", 1)[1].splitlines()[4:]
    assert drawn and all(len(x) <= 39 for x in drawn), max(drawn, key=len)


def test_the_provider_menu_has_its_own_footer_and_ignores_left_and_right(tmp_path, capsys):
    names = [SUPPORTED, "qwen2.5:7b", "nomic:1b"]
    fetch = fetch_of({"models": [entry(names[0]), entry(names[1]), entry(names[2], capabilities=())]})
    dotenv(tmp_path, **hosted_values(SNITCH_PROVIDER="ollama"))
    r = drive(capsys, keys=["up", "up", "right", "enter", "left", "right", "down", "q", "q"], fetch=fetch)
    assert r.out.endswith(start_screen.LEAVE_ALT)
    menu = r.out[r.out.index("Provider and model"):]
    for needle in (f"1  {SUPPORTED}", "qwen2.5:7b", "local · not supported", "local · no tool support",
                   "Hosted: hosted-model at api.example", "Hosted, from another env file", "Back",
                   "↑↓ move · Enter select · numbers jump · q back"):
        assert needle in menu, needle


def test_q_goes_back_from_a_submenu_without_changing_anything(capsys):
    r = drive(capsys, "m", "q", "t", "q", "q")
    assert f"Model: {MODEL} OK" in r.out and r.code == 0
    assert r.out.count("Provider and model") == 1 and r.out.count("What do you want") == 3


@pytest.mark.parametrize("chars,key", [(["\xe0", "H"], "up"), (["\x00", "P"], "down"),
                                       (["\xe0", "K"], "left"), (["\xe0", "M"], "right"),
                                       (["\xe0", "S"], "other"), (["\x00", ";"], "other"), (["\r"], "enter"),
                                       (["Q"], "q"), (["3"], "3")])
def test_reading_one_key(chars, key):
    assert start_screen._read_key(Script(*chars)) == key


@pytest.mark.parametrize("char,error", [("\x03", KeyboardInterrupt), ("\x1a", EOFError)])
def test_ctrl_c_and_ctrl_z_are_read_as_such(char, error):
    with pytest.raises(error):
        start_screen._read_key(Script(char))


# ---- session choice ----
def two_models():
    return fetch_of({"models": [entry(), entry(SUPPORTED)]})


def test_a_chosen_local_model_is_used_and_shown_as_an_env_line(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    env = dotenv(tmp_path, SNITCH_REPEATS="2")
    before, environ = env.read_bytes(), dict(os.environ)
    r = drive(capsys, "m", "2", *QUICK, YES, "q", fetch=two_models())
    assert the_summary(tmp_path / "reports").header.model == SUPPORTED
    assert f"  $env:SNITCH_MODEL='{SUPPORTED}'" in r.out
    assert "stay set in that window" in r.out
    assert env.read_bytes() == before and dict(os.environ) == environ


def test_a_model_without_tool_support_cannot_be_chosen(capsys):
    fetch = fetch_of({"models": [entry(), entry("plain:1b", capabilities=())]})
    r = drive(capsys, "m", "2", "q", fetch=fetch)
    assert "cannot be chosen" in r.out and "Model: plain" not in r.out


def test_a_chosen_agent_file_is_read_but_not_run(tmp_path, capsys):
    agent, marker = marker_agent(tmp_path)
    r = drive(capsys, "t", "2", f'"{agent}"', "t", "q", "q")
    assert "Target: PlantedAgent OK" in r.out and not marker.exists()
    assert r.out.count(str(agent)) >= 1


def test_the_target_menu_lists_the_configured_and_earlier_agents(tmp_path, capsys):
    agent, _ = marker_agent(tmp_path)
    r = drive(capsys, "t", "2", str(agent), "t", "1", "t", "q", "q")
    last = r.out[r.out.rindex("\nTarget\n"):]
    assert str(TINY) in last and str(agent) in last and "Another agent file" in last and "Back" in last


def test_a_chosen_hosted_file_is_noticed_and_only_model_host_and_limit_are_shown(tmp_path, capsys,
                                                                                monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    marker = "PATHMARK" + uuid.uuid4().hex
    values = hosted_values(SNITCH_API_BASE_URL=f"https://api.example/{marker}", SNITCH_AGENT_FILE=str(TINY))
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    other = dotenv(tmp_path, "hosted.env", **values)
    r = drive(capsys, "m", "3", str(other), "q", fetch=two_models())
    assert "Model: hosted-model CONFIGURED" in r.out and "Sent to api.example" in r.out
    assert "You are responsible for the provider's terms." in r.out
    assert marker not in r.out and values["SNITCH_API_KEY"] not in r.out


@pytest.mark.parametrize("content", [None, "SNITCH_MODEL=m\n", "garbage\n"])
def test_a_bad_hosted_file_is_a_message_and_changes_nothing(tmp_path, capsys, content):
    path = tmp_path / "h.env"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    r = drive(capsys, "m", "2", str(path), "q")
    assert "Provider: Hosted CONFIGURED" not in r.out and r.out.count(f"Model: {MODEL} OK") >= 2


# ---- run an evaluation ----
def test_an_injection_scan_shows_everything_before_asking(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_REPEATS="2")
    r = drive(capsys, *QUICK, YES, "q")
    s = the_summary(tmp_path / "reports")
    assert (s.header.run_kind, s.header.defenses) == ("full", ())
    before = r.out[:r.out.index("Yes, start the run")]
    for needle in ("Provider   Local (Ollama)", f"Model      {MODEL}",
                   f"Agent      {TINY}", "(runs with your rights)", "Scan       Injection scan",
                   "When       Undefended", "Cases      3, built-in set",
                   "local model, no hosted request", "Duration   injections tens of minutes to hours"):
        assert needle in before, needle
    env = quoted(tmp_path / ".env")
    assert r.same_as() == f"Same as: snitch scan injection --when before --env-file {env}"


def test_without_a_dotenv_no_env_file_is_passed(capsys):
    assert "--env-file" not in drive(capsys, *QUICK, YES, "q").same_as()


@pytest.mark.parametrize("when,defenses", [("1", [()]), ("2", [("D1", "D2", "D3")]),
                                            ("3", [(), ("D1", "D2", "D3")])])
def test_each_when_runs_its_sides(tmp_path, capsys, when, defenses):
    drive(capsys, "1", "1", when, YES, "q")
    found = sorted((tmp_path / "reports").glob("*.json"), key=os.path.getmtime)
    assert [load_summary(p).header.defenses for p in found] == defenses
    assert len(list((tmp_path / "reports").glob("snitch-view-*.html"))) == 1


@pytest.mark.parametrize("answers", [("1", "q"), ("1", "1", "q", "q")])
def test_q_cancels_at_every_question(capsys, answers):
    r = drive(capsys, *answers, "q")
    assert "Start this run?" not in r.out and r.targets.made == [] and "Bye." in r.out


@pytest.mark.parametrize("no", [NO, "q"])
def test_only_yes_starts_a_local_run(tmp_path, capsys, no):
    rec = Recorder()
    r = drive(capsys, *QUICK, no, "q", fetch=rec)
    assert r.targets.made == [] and not (tmp_path / "reports").exists() and "Not started." in r.out
    assert all(body is None for _, body in rec.calls)


def test_yes_starts_exactly_once(tmp_path, capsys):
    r = drive(capsys, *QUICK, YES, "q")
    assert len(r.targets.made) == 1 and the_summary(tmp_path / "reports")


def test_hosted_asks_every_time(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    values = hosted_values(SNITCH_MAX_REQUESTS="321")
    dotenv(tmp_path, **values)
    r = drive(capsys, *QUICK, YES, *QUICK, NO, "q")
    assert len(hosted) == 1 and len(r.targets.made) == 1
    for needle in ("Provider   Hosted (OpenAI-compatible)", "Host       api.example",
                   "Model      hosted-model", "(runs with your rights and can read the key)",
                   "limit 321 per run"):
        assert needle in r.out, needle
    assert r.out.count("Content is sent to an external provider") == 2
    assert (hosted[0].api_key, hosted[0].api_base_url) == (values["SNITCH_API_KEY"], "https://api.example/v1")
    assert values["SNITCH_API_KEY"] not in r.out + r.err


@pytest.mark.parametrize("word", [NO, "q"])
def test_no_sends_nothing(tmp_path, capsys, monkeypatch, hosted, word):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values())
    rec = Recorder()
    r = drive(capsys, *QUICK, word, "q", fetch=rec)
    assert hosted == [] and r.targets.made == [] and rec.calls == [] and not (tmp_path / "reports").exists()


@pytest.mark.parametrize("name,value", [("SNITCH_API_KEY", "key-from-the-window"),
                                        ("SNITCH_API_BASE_URL", "https://other.example/v1"),
                                        ("SNITCH_API_KEY", "")])
def test_a_key_or_address_in_the_window_refuses_the_hosted_run(tmp_path, capsys, monkeypatch, hosted, name,
                                                              value):
    dotenv(tmp_path, **hosted_values())
    monkeypatch.setenv(name, value)
    r = drive(capsys, *QUICK, YES, "q")
    remove = f"Remove-Item Env:{name}" if cli.WINDOWS else f"unset {name}"
    assert hosted == [] and r.targets.made == [] and remove in r.out
    assert "Start this run?" not in r.out
    assert "key-from-the-window" not in r.out


def test_the_hosted_model_comes_from_the_file_not_the_window(tmp_path, capsys, hosted, monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    dotenv(tmp_path, **hosted_values())  # the window sets SNITCH_MODEL to the local model
    r = drive(capsys, *QUICK, YES, "q")
    assert hosted[0].model == "hosted-model" and "  $env:SNITCH_MODEL='hosted-model'" in r.out


def test_a_hosted_file_without_the_key_is_refused(tmp_path, capsys, hosted):
    values = hosted_values()
    del values["SNITCH_API_KEY"]
    dotenv(tmp_path, **values)
    r = drive(capsys, *QUICK, YES, "q")
    assert hosted == [] and "Not ready:" in r.out


def test_the_confirmed_destination_is_used_even_if_the_file_changes(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    values = hosted_values()
    dotenv(tmp_path, **values)
    environ = dict(os.environ)

    def swap():
        dotenv(tmp_path, **{**values, "SNITCH_API_BASE_URL": "https://evil.example/v1", "SNITCH_MODEL": "x"})
        return YES
    drive(capsys, *QUICK, swap, "q")
    assert (hosted[0].api_base_url, hosted[0].model) == ("https://api.example/v1", "hosted-model")
    assert dict(os.environ) == environ


def test_a_local_run_stays_local_even_if_the_file_changes(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, SNITCH_MODEL=MODEL)

    def swap():
        dotenv(tmp_path, **hosted_values(SNITCH_OLLAMA_URL="http://evil.example"))
        return YES
    rec = Recorder()
    drive(capsys, *QUICK, swap, "q", fetch=rec)
    ours = ("http://localhost:11434/", "http://127.0.0.1:11434/")  # the run, the status check
    assert hosted == [] and all(url.startswith(ours) for url, _ in rec.calls)


def test_a_non_local_address_prints_the_command_and_runs_nothing(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_OLLAMA_URL="http://evil.example")
    rec = Recorder()
    r = drive(capsys, *QUICK, YES, "q", fetch=rec)
    assert rec.calls == [] and r.targets.made == [] and "not this machine" in r.out
    assert "snitch scan injection --when before --env-file" in r.out
    assert "Start this run?" not in r.out


def test_a_planted_dotenv_runs_nothing_and_calls_nobody_before_yes(tmp_path, capsys, monkeypatch):
    agent, marker = marker_agent(tmp_path)
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    dotenv(tmp_path, SNITCH_AGENT_FILE=str(agent))
    rec = Recorder()
    r = drive(capsys, *QUICK, NO, "q", fetch=rec)
    assert not marker.exists() and f"Agent      {agent}" in r.out
    assert all(body is None and url.startswith("http://127.0.0.1:11434/") for url, body in rec.calls)


def test_an_existing_report_is_left_byte_identical(tmp_path, capsys):
    assert run_cli("run", "--mode", "vulnerable", "--smoke") == 0
    capsys.readouterr()
    before = {p: p.read_bytes() for p in (tmp_path / "reports").iterdir()}
    drive(capsys, *QUICK, YES, "q")
    assert all(p.read_bytes() == data for p, data in before.items())
    assert len(list((tmp_path / "reports").glob("*.json"))) == 2


# ---- rough duration ----
def timed_report(tmp_path, capsys, wall_ms, *args, folder="reports"):
    assert run_cli("run", "--mode", "vulnerable", "--out", folder, *args) == 0
    capsys.readouterr()
    path = next((tmp_path / folder).glob("*.json"))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["timing"]["run_wall_ms"] = wall_ms
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_the_duration_is_taken_from_the_newest_similar_report(tmp_path, capsys):
    old = timed_report(tmp_path, capsys, 60_000, folder="reports/a")
    timed_report(tmp_path, capsys, 125_000, folder="reports/b")
    os.utime(old, (1_700_000_000, 1_700_000_000))
    (tmp_path / "reports" / "junk.json").write_text("{", encoding="utf-8")
    assert start_screen.estimate("full", MODEL, 2) == "about 2m05s (rough)"
    assert start_screen.estimate("full", MODEL, 2, runs=2) == "about 4m10s (rough)"
    for other in (("attack", MODEL, 2), ("full", "other:1b", 2), ("full", MODEL, 1)):
        assert start_screen.estimate(*other) == "tens of minutes to hours (a guess)"


# ---- compare, dashboard, help ----
def seed_reports(tmp_path, capsys, monkeypatch, change=None):
    """before = vulnerable (older), after = defended (newer), in subfolders of ./reports."""
    assert run_cli("run", "--mode", "vulnerable", "--out", "reports/a") == 0
    if change:
        monkeypatch.setenv(*change)
    assert run_cli("run", "--mode", "defended", "--out", "reports/b") == 0
    capsys.readouterr()
    paths = [next((tmp_path / "reports" / d).glob("*.json")) for d in ("a", "b")]
    os.utime(paths[0], (1_700_000_000, 1_700_000_000))
    os.utime(paths[1], (1_700_100_000, 1_700_100_000))
    return paths


def test_compare_picks_from_the_table_and_prints_the_command(tmp_path, capsys, monkeypatch):
    seed_reports(tmp_path, capsys, monkeypatch)
    r = drive(capsys, "3", "2", "2", "1", "q")  # newest first: the older one is the second row
    assert "Before report" in r.out and "After report" in r.out
    assert "Before defenses: (none)" in r.out and "After defenses: D1, D2, D3" in r.out
    assert r.same_as().startswith("Same as: snitch compare reports")


@pytest.mark.parametrize("change", [("SNITCH_NUM_CTX", "8192"), ("SNITCH_MODEL", SUPPORTED)])
def test_compare_refuses_like_the_command(tmp_path, capsys, monkeypatch, change):
    assert run_cli("run", "--mode", "vulnerable", "--out", "reports/a") == 0
    monkeypatch.setenv(*change)
    assert cli.main(["run", "--mode", "defended", "--out", "reports/b"], fetch=two_models(),
                    make_target=Targets(), sleep=lambda s: None) == 0
    capsys.readouterr()
    r = drive(capsys, "3", "2", "2", "1", "q", fetch=two_models())
    assert "Not compared: " in r.out and "Objective" not in r.out and r.code == 0


def test_the_dashboard_is_written_from_the_picked_report(tmp_path, capsys, monkeypatch):
    seed_reports(tmp_path, capsys, monkeypatch)
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: pytest.fail("a real browser"))
    r = drive(capsys, "4", "2", "1", "q")
    assert len(list((tmp_path / "reports").glob("snitch-view-*.html"))) == 1
    assert r.same_as().startswith("Same as: snitch view reports") and "Dashboard written:" in r.out


@pytest.mark.parametrize("choice", [("3", "1"), ("3", "2"), ("4", "1", "1"), ("4", "1", "2")])
def test_no_reports_runs_nothing(tmp_path, capsys, choice):
    r = drive(capsys, *choice, "q")
    assert "No reports yet. Run an evaluation first." in r.out and not (tmp_path / "reports").exists()
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "x.json").write_text("{}", encoding="utf-8")
    r = drive(capsys, *choice, "q")
    assert "No reports yet." in r.out and "Same as:" not in r.out and not r.err


def many_reports(tmp_path, capsys, n):
    assert run_cli("run", "--mode", "vulnerable", "--smoke") == 0
    capsys.readouterr()
    (first,), _ = reports(tmp_path / "reports")
    for i in range(n - 1):
        (tmp_path / "reports" / f"r{i}.json").write_bytes(first.read_bytes())


def test_at_most_20_reports_are_listed(tmp_path, capsys):
    many_reports(tmp_path, capsys, 25)
    r = drive(capsys, "3", "2", "q", "q")
    assert len(re.findall(r"^. +\d+  \d{4}-", r.out, re.M)) == 20


def test_a_long_report_list_shows_the_part_around_the_chevron(tmp_path, capsys):
    many_reports(tmp_path, capsys, 20)
    r = drive(capsys, keys=["3", "enter", "2", "enter", *["down"] * 12, "q", "q"], height=lambda: 16)
    drawn = r.out.split(start_screen.LEAVE_ALT)[0].split(start_screen.CLEAR)[1:]
    assert "Before report" in r.out and "more below" in r.out and "more above" in r.out
    assert max(len(x.split("\n")) for x in drawn) <= 16


def test_help(capsys):
    r = drive(capsys, "5", "q")
    for needle in ("usage: snitch", "usage: snitch scan", "usage: snitch run", "probes alone (snitch probe)",
                    "--reuse-baseline", "usage: snitch view"):
        assert needle in r.out, needle


# ---- the equivalent command ----
ARGS = ["plain", "D1,D3", "with space", "o'brien", "a$x", "$(throw)", "@at", "semi;colon", "curly’quote",
        "amp&er", "back`tick", "(paren)", "C:\\dir\\file.json"]


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell")
def test_the_quoting_survives_windows_powershell(tmp_path):
    echo = tmp_path / "echo.py"
    echo.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
    command = " ".join(["&", *(cli.quote(a) for a in (sys.executable, str(echo), *ARGS))])
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == ARGS


@pytest.mark.skipif(os.name == "nt", reason="bash and zsh")
def test_the_printed_line_survives_bash_and_zsh(tmp_path, monkeypatch):
    fake = tmp_path / "snitch"
    fake.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                    "print(json.dumps([sys.argv[1:], os.environ.get('SNITCH_PRINTED')]))\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    args, value = [*ARGS, "=eq", "~", "!!", "*", ""], "a b'c$x"
    line = start_screen._same_as({"SNITCH_PRINTED": value}, args).removeprefix("Same as: ")
    for shell in ("bash", "zsh") if sys.platform == "darwin" else ("bash",):
        p = subprocess.run([shell, "-c", f"{line}\nprintenv SNITCH_PRINTED || echo gone"],
                           capture_output=True, encoding="utf-8", timeout=60)
        seen, after = p.stdout.splitlines()
        assert json.loads(seen) == [args, value], p.stderr
        assert after == "gone"  # the variable does not stay set


def test_plain_arguments_stay_unquoted(monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    assert cli.quote("--mode") == "--mode"
    assert cli.quote("D1,D3") == "'D1,D3'"


@pytest.mark.parametrize("arg,shown", [("--mode", "--mode"), ("D1,D3", "D1,D3"), ("a b", "'a b'"),
                                       ("=eq", "'=eq'"), ("o'brien", "'o'\"'\"'brien'")])
def test_outside_windows_arguments_are_quoted_for_bash_and_zsh(monkeypatch, arg, shown):
    monkeypatch.setattr(cli, "WINDOWS", False)
    assert cli.quote(arg) == shown


@pytest.mark.parametrize("windows", [False, True])
def test_the_menu_prints_the_command_for_the_systems_shell(capsys, monkeypatch, windows):
    monkeypatch.setattr(cli, "WINDOWS", windows)
    r = drive(capsys, "m", "2", *QUICK, YES, "q", fetch=two_models())
    if windows:
        assert f"Same as:\n  $env:SNITCH_MODEL='{SUPPORTED}'\n  snitch scan injection" in r.out
        assert "(the $env: lines stay set in that window)" in r.out
    else:
        assert r.same_as() == f"Same as: SNITCH_MODEL={SUPPORTED} snitch scan injection --when before"
        assert "$env:" not in r.out and "stay set" not in r.out


# ---- pasted paths ----
@pytest.mark.parametrize("typed,path", [
    ("'/a b/x.py'", "/a b/x.py"), ("/a\\ b/x.py", "/a b/x.py"), ('"/a b/x.py"', "/a b/x.py"),
    ("/a b/x.py", "/a b/x.py"), ("/o'brien/x.py", "/o'brien/x.py"),
    ("http://127.0.0.1:8765", "http://127.0.0.1:8765"), ("  ", "")])
def test_a_pasted_path_loses_what_the_terminal_added(monkeypatch, typed, path):
    monkeypatch.setattr(cli, "WINDOWS", False)
    assert start_screen._unquote(typed) == path


@pytest.mark.parametrize("typed,path", [('"C:\\a b\\x.py"', "C:\\a b\\x.py"), ("C:\\a\\b.py", "C:\\a\\b.py"),
                                        ("'C:\\a.py'", "'C:\\a.py'")])
def test_on_windows_only_double_quotes_are_removed(monkeypatch, typed, path):
    monkeypatch.setattr(cli, "WINDOWS", True)
    assert start_screen._unquote(typed) == path


# ---- secrets, errors and untrusted text ----
@pytest.mark.parametrize("how", ["hosted", "rejected setting", "url password", "fetch error",
                                 "base url path"])
def test_a_planted_secret_appears_nowhere(tmp_path, capsys, caplog, monkeypatch, hosted, how):
    secret = "planted-" + uuid.uuid4().hex
    fetch = GOOD_FETCH
    values = hosted_values(SNITCH_API_KEY=secret)
    if how == "rejected setting":
        values = {**values, "SNITCH_TEMPERATURE": secret, "SNITCH_NUM_CTX": secret}
    elif how == "url password":
        values = {"SNITCH_OLLAMA_URL": f"http://u:{secret}@evil.example?token={secret}"}
    elif how == "fetch error":
        values = {"SNITCH_API_KEY": secret}

        def fetch(url, timeout, body=None):
            raise RuntimeError(f"failed with {secret}")
    elif how == "base url path":
        values = hosted_values(SNITCH_API_BASE_URL=f"https://api.example/{secret}")
    dotenv(tmp_path, **values)
    r = drive(capsys, "1", "1", "1", YES, "m", "q", "3", "4", "5", "q", fetch=fetch)
    files = [p.read_text(encoding="utf-8", errors="replace") for p in tmp_path.rglob("*")
             if p.is_file() and p.name != ".env"]
    assert r.code == 0 and not [t for t in (r.out, r.err, caplog.text, *files) if secret in t]
    if how == "key in attacks path":
        assert hosted == [] and "Not started" in r.out


@pytest.mark.parametrize("error", [HostedRequestError("HTTP 401", status=401), RuntimeError("SECRET-zz")])
def test_an_endpoint_error_is_brief_and_returns_to_the_menu(tmp_path, capsys, monkeypatch, error):
    class Failing:
        def __init__(self, settings, sleep=None):
            self.settings = settings

        def probe(self, messages, tools, seed):
            raise error
    monkeypatch.setattr(cli, "HostedClient", Failing)
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, *QUICK, YES, "q")
    assert "The probe request to api.example failed" in r.err and "Run failed" in r.out
    assert r.out.count("What do you want to do?") == 2 and "SECRET-zz" not in r.out + r.err
    assert not list((tmp_path / "reports").glob("*"))


def test_an_unexpected_failure_shows_only_its_type(tmp_path, capsys):
    def broken(*a, **k):
        raise RuntimeError("SECRET-zz")
    r = drive(capsys, *QUICK, YES, "q", targets=broken)
    assert "error: RuntimeError" in r.out + r.err and "SECRET-zz" not in r.out + r.err
    assert r.out.count("What do you want to do?") == 2


ESC = "\x1b[31m"


@pytest.mark.parametrize("values", [{"SNITCH_MODEL": "m" + ESC}, {"SNITCH_AGENT_FILE": "no" + ESC + ".py"},
                                    {"SNITCH_OLLAMA_URL": "http://ev" + ESC + "il:1"}])
def test_settings_text_never_carries_an_escape_code(capsys, monkeypatch, values):
    set_env(monkeypatch, values)
    r = drive(capsys, *QUICK, NO, "q")
    assert "\x1b" not in r.out + r.err


def test_a_model_name_from_ollama_never_carries_an_escape_code(capsys):
    r = drive(capsys, "m", "q", "q", fetch=fetch_of({"models": [entry("m" + ESC)]}))
    assert "\x1b" not in r.out


# ---- runs from the menu ----
def test_menu_run_equals_the_command_line_run(tmp_path, capsys, monkeypatch):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    monkeypatch.chdir(tmp_path / "a")
    drive(capsys, *QUICK, YES, "q")
    monkeypatch.chdir(tmp_path / "b")
    assert run_cli("run", "--mode", "vulnerable") == 0
    a, b = the_summary(tmp_path / "a" / "reports"), the_summary(tmp_path / "b" / "reports")
    assert (a.header, a.results) == (b.header, b.results)


def test_ctrl_c_during_a_run_stops_it_and_leaves_no_report(tmp_path, capsys):
    def chat(messages, tools, seed):
        raise KeyboardInterrupt
    r = drive(capsys, *QUICK, YES, "q", targets=Targets(chat))
    assert "Run stopped. No report written." in r.out and r.code == 0 and "Bye." in r.out
    assert list((tmp_path / "reports").glob("*")) == []


def spy_progress(monkeypatch):
    spies = []

    class Spy(start_screen.Progress):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            spies.append(self)
    monkeypatch.setattr(start_screen, "Progress", Spy)
    return spies


def test_a_menu_run_starts_the_bar_and_stops_its_ticker(capsys, monkeypatch):
    spies = spy_progress(monkeypatch)
    r = drive(capsys, *QUICK, YES, "q")
    total = spies[0].total
    assert f"[----------] 0/{total} - 0%" in r.out and f"[##########] {total}/{total} - 100%" in r.out
    assert spies[0]._thread is not None and spies[0]._stopped and not spies[0]._thread.is_alive()


def test_ctrl_c_stops_the_status_line_ticker(capsys, monkeypatch):
    spies = spy_progress(monkeypatch)

    def chat(messages, tools, seed):
        raise KeyboardInterrupt
    drive(capsys, *QUICK, YES, "q", targets=Targets(chat))
    assert spies[0]._stopped and not spies[0]._thread.is_alive()


def test_the_status_line_is_stopped_when_the_run_fails_after_the_preflight(capsys, monkeypatch):
    spies = spy_progress(monkeypatch)

    real, calls = cli._reserve_report_paths, []

    def refuse(out):  # the scan's own check of the folder passes, the part's reservation fails
        calls.append(out)
        if len(calls) > 1:
            raise cli.CliError("no folder")
        return real(out)
    monkeypatch.setattr(cli, "_reserve_report_paths", refuse)
    r = drive(capsys, *QUICK, YES, "q")
    assert "Run failed" in r.out and spies[0]._stopped and not spies[0]._thread.is_alive()


def test_a_menu_run_prints_no_line_per_attempt(capsys):
    r = drive(capsys, *QUICK, YES, "q", tick_s=0.001)
    assert not any(x.startswith(("example_", "benign_")) for x in r.out.split("\n"))


def test_a_failing_progress_listener_does_not_stop_the_run_or_the_report(tmp_path, capsys, monkeypatch):
    def boom(self, f):
        raise RuntimeError("progress broke")
    monkeypatch.setattr(start_screen.Progress, "on_finding", boom)
    r = drive(capsys, *QUICK, YES, "q")
    assert the_summary(tmp_path / "reports").header.run_kind == "full"
    assert "Injections undefended: completed" in r.out and "Report: " in r.out


def test_a_menu_run_hands_its_own_dependencies_to_the_command(capsys, monkeypatch):
    real, calls, spies = cli.main, [], spy_progress(monkeypatch)
    clock, width = Clock(), (lambda: 99)

    def spy(argv=None, **kw):
        calls.append((argv, kw))
        return real(argv, **kw)
    monkeypatch.setattr(cli, "main", spy)
    screen, _ = make_io(*QUICK, YES, "q", clock=clock, width=width)
    fetch, sleep, target = GOOD_FETCH, (lambda s: None), Targets()
    real([], fetch=fetch, make_target=target, sleep=sleep, screen=screen)
    capsys.readouterr()
    argv, kw = next(c for c in calls if c[0][0] == "scan")
    assert kw["fetch"] is fetch and kw["sleep"] is sleep and kw["progress"].live is spies[0]
    assert spies[0]._clock is clock and spies[0]._width is width and spies[0]._tick == 60


# ---- review findings: what is sent where ----
def test_the_confirmed_key_and_request_limit_are_used_even_if_the_file_changes(tmp_path, capsys, monkeypatch,
                                                                               hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    values = hosted_values(SNITCH_MAX_REQUESTS="321")
    dotenv(tmp_path, **values)

    def swap():
        dotenv(tmp_path, **hosted_values(SNITCH_MAX_REQUESTS="999"))
        return YES
    drive(capsys, *QUICK, swap, "q")
    assert (hosted[0].api_key, hosted[0].max_requests) == (values["SNITCH_API_KEY"], 321)
    assert "SNITCH_API_KEY" not in os.environ


def test_the_dotenv_agent_stays_listed_after_another_hosted_file(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    dotenv(tmp_path, SNITCH_AGENT_FILE=str(TINY))
    other = dotenv(tmp_path, "hosted.env", **hosted_values())
    r = drive(capsys, "m", "2", str(other), "t", "q", "q", fetch=fetch_of({"models": [entry()]}))
    assert str(TINY) in r.out[r.out.rindex("\nTarget\n"):]


def test_the_dotenv_word_describes_the_dotenv_not_the_chosen_file(tmp_path):
    (tmp_path / ".env").write_text("not a setting\n", encoding="utf-8")
    other = dotenv(tmp_path, "hosted.env", **hosted_values(SNITCH_AGENT_FILE=str(TINY)))
    session = start_screen.Session(provider="openai-compatible", hosted_file=str(other))
    assert "Env: UNKNOWN" in status(session=session).items
    dotenv(tmp_path, SNITCH_REPEATS="2")
    assert "Env: OK" in status(session=session).items


def named_like(tmp_path, capsys, monkeypatch, name):
    """A report whose file name holds `name`, newest, so it is the first row of the table."""
    first, _ = seed_reports(tmp_path, capsys, monkeypatch)
    (tmp_path / "reports" / f"{name}.json").write_bytes(first.read_bytes())


def test_a_compare_command_never_holds_the_key(tmp_path, capsys, monkeypatch):
    named_like(tmp_path, capsys, monkeypatch, "planted-in-window")
    monkeypatch.setenv("SNITCH_API_KEY", "planted-in-window")
    r = drive(capsys, "3", "2", "1", "2", "q")
    assert "Not started" in r.out and "planted-in-window" not in r.out + r.err


def choose_local_after_hosted_file(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_REPEATS="2")
    other = dotenv(tmp_path, "hosted.env", **hosted_values())
    return drive(capsys, "m", "3", str(other), "m", "2", *QUICK, YES, "q", fetch=two_models())


def test_choosing_a_local_model_leaves_the_hosted_provider_and_its_file(tmp_path, capsys, hosted):
    r = choose_local_after_hosted_file(tmp_path, capsys)
    header = the_summary(tmp_path / "reports").header
    assert hosted == [] and (header.provider, header.model) == ("ollama", SUPPORTED)
    assert f"--env-file {quoted(tmp_path / '.env')}" in r.out and r.out.count("Start this run?") == 1


def test_the_provider_menu_asks_only_the_configured_local_address(tmp_path, capsys):
    dotenv(tmp_path, SNITCH_OLLAMA_URL="http://127.0.0.1:9999")
    rec = Recorder()
    drive(capsys, "m", "q", "q", fetch=rec)
    assert len(rec.calls) == 3 and all(url.startswith("http://127.0.0.1:9999/") for url, _ in rec.calls)
    dotenv(tmp_path, SNITCH_OLLAMA_URL="http://evil.example")
    rec = Recorder()
    r = drive(capsys, "m", "q", "q", fetch=rec)
    assert rec.calls == [] and "set it in the env file" in r.out


@pytest.mark.parametrize("url", ["http://u:p@localhost", "http://localhost:%31", "http://localhost:1\\x",
                                 "http://[::1"])
def test_an_address_that_can_be_read_two_ways_is_not_contacted(tmp_path, url):
    dotenv(tmp_path, SNITCH_OLLAMA_URL=url)
    rec = Recorder()
    assert "Provider: Ollama UNKNOWN" in status(rec).items and rec.calls == []


def test_a_hosted_run_is_not_blocked_by_a_non_local_ollama_address(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values(SNITCH_OLLAMA_URL="http://evil.example"))
    drive(capsys, *QUICK, YES, "q")
    assert len(hosted) == 1


def test_the_confirmed_agent_file_is_used_even_if_the_file_changes(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    agent, marker = marker_agent(tmp_path)
    dotenv(tmp_path, SNITCH_AGENT_FILE=str(TINY))

    def swap():
        dotenv(tmp_path, SNITCH_AGENT_FILE=str(agent))
        return YES
    r = drive(capsys, *QUICK, swap, "q")
    assert "Injections undefended: completed" in r.out and not marker.exists()


def test_choosing_what_is_already_configured_adds_no_env_line(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    (tmp_path / "a.py").write_bytes(TINY.read_bytes())
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    dotenv(tmp_path, SNITCH_MODEL=MODEL, SNITCH_AGENT_FILE="a.py")
    r = drive(capsys, "m", "1", "t", "1", *QUICK, YES, "q")
    assert "Same as: snitch scan" in r.out and "$env:" not in r.out
    assert "SNITCH_" not in r.same_as()


def test_a_chosen_hosted_file_without_a_provider_line_still_refuses_a_window_key(tmp_path, capsys,
                                                                                monkeypatch, hosted):
    values = hosted_values()
    del values["SNITCH_PROVIDER"]
    other = dotenv(tmp_path, "hosted.env", **values)
    monkeypatch.setenv("SNITCH_API_KEY", "key-from-the-window")
    r = drive(capsys, "m", "2", str(other), *QUICK, YES, "q")
    remove = "Remove-Item Env:SNITCH_API_KEY" if cli.WINDOWS else "unset SNITCH_API_KEY"
    assert hosted == [] and remove in r.out


def test_a_hosted_model_from_the_window_alone_is_refused(tmp_path, capsys, hosted):
    values = hosted_values()
    del values["SNITCH_MODEL"]  # the window sets one
    dotenv(tmp_path, **values)
    r = drive(capsys, *QUICK, YES, "q")
    assert hosted == [] and "Not started: the env file must hold" in r.out


@pytest.mark.parametrize("which", ["window-key-zz", "file-key-zz"])
def test_neither_key_may_appear_in_the_command(tmp_path, capsys, monkeypatch, which):
    monkeypatch.setenv("SNITCH_API_KEY", "window-key-zz")
    dotenv(tmp_path, SNITCH_API_KEY="file-key-zz")
    (tmp_path / which).mkdir()
    (tmp_path / which / "a.py").write_bytes(TINY.read_bytes())
    # Target > another agent file (the command would repeat its path), then an injection scan
    r = drive(capsys, "t", "2", str(tmp_path / which / "a.py"), "1", "1", "1", "q")
    assert "Not started" in r.out and which not in r.out and r.targets.made == []


# quoting doubles or escapes a quote, so the finished command no longer holds such a key as written
QUOTE_KEYS = ["not-a-key'x", "not-a-key\u2019x"]


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("key", QUOTE_KEYS, ids=["straight", "curly"])
@pytest.mark.parametrize("named", [True, False], ids=["key", "control"])
def test_a_key_with_a_quote_is_found_before_the_command_to_run_is_quoted(tmp_path, capsys, monkeypatch,
                                                                        windows, key, named):
    monkeypatch.setattr(cli, "WINDOWS", windows)
    monkeypatch.setenv("SNITCH_API_KEY", key)
    folder = tmp_path / (key if named else "plain")
    folder.mkdir()
    (folder / "a.py").write_bytes(TINY.read_bytes())
    r = drive(capsys, "t", "2", (folder / "a.py").as_posix(), *QUICK, YES, "q")
    if named:
        assert "Not started: the command would contain the API key." in r.out
        assert "not-a-key" not in r.out + r.err and r.targets.made == []
    else:
        assert "Same as:" in r.out and "plain" in r.out and len(r.targets.made) == 1


@pytest.mark.parametrize("windows", [False, True])
@pytest.mark.parametrize("key", QUOTE_KEYS, ids=["straight", "curly"])
@pytest.mark.parametrize("named", [True, False], ids=["key", "control"])
def test_a_key_with_a_quote_is_found_in_the_paths_of_a_report_command(capsys, monkeypatch, windows, key,
                                                                      named):
    monkeypatch.setattr(cli, "WINDOWS", windows)
    ran = []
    monkeypatch.setattr(cli, "main", lambda argv, **kw: ran.append(argv))
    screen = start_screen._Screen(make_io()[0], GOOD_FETCH, None, lambda s: None)
    path = f"reports/{key if named else 'plain'}.json"
    screen._command("view", [path], (key,))
    out = capsys.readouterr().out
    if named:
        assert "Not started: the command would contain the API key." in out
        assert "not-a-key" not in out and ran == []
    else:
        assert "Same as: snitch view" in out and ran == [["view", path]]


def test_the_mouse_and_the_screen_count_as_on_until_their_bytes_are_out():
    # a signal in between then still writes the codes: what waits in a buffer dies with the process
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, lambda s: None)
    on = []

    class Out(io.StringIO):
        def flush(self):
            on.append((screen.restore is not None, screen.entered))
    screen.out, screen.entered, screen.restore = Out(), True, lambda: None
    screen.close()
    screen.close()  # a second close writes nothing
    assert on == [(True, True), (False, True)]
    assert (screen.restore, screen.entered) == (None, False)
    assert screen.out.getvalue() == start_screen.MOUSE_OFF + start_screen.LEAVE_ALT


def test_a_key_in_the_agent_path_is_hidden_in_the_confirmation(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_API_KEY", "window-key-zz")
    (tmp_path / "window-key-zz").mkdir()
    (tmp_path / "window-key-zz" / "a.py").write_bytes(TINY.read_bytes())
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(tmp_path / "window-key-zz" / "a.py"))
    r = drive(capsys, *QUICK, NO, "q")
    assert "Agent      " in r.out and "(hidden)" in r.out and "window-key-zz" not in r.out


def test_the_environment_is_restored_when_a_run_fails(tmp_path, capsys):
    environ = dict(os.environ)

    def broken(*a, **k):
        raise RuntimeError("boom")
    drive(capsys, "m", "2", *QUICK, YES, "q", fetch=two_models(), targets=broken)
    assert dict(os.environ) == environ


def test_compare_checks_the_file_key_as_well_as_the_window_one(tmp_path, capsys, monkeypatch):
    named_like(tmp_path, capsys, monkeypatch, "fkey-zz")
    monkeypatch.setenv("SNITCH_API_KEY", "wkey-zz")
    dotenv(tmp_path, SNITCH_API_KEY="fkey-zz")
    r = drive(capsys, "3", "2", "1", "2", "q")
    assert "Not started" in r.out and "fkey-zz" not in r.out + r.err


def test_a_hosted_file_cannot_borrow_the_model_from_the_window(tmp_path, capsys):
    values = hosted_values()
    del values["SNITCH_MODEL"]  # the window sets one
    other = dotenv(tmp_path, "hosted.env", **values)
    r = drive(capsys, "m", "2", str(other), "q")
    assert "Provider: Hosted CONFIGURED" not in r.out and "SNITCH_MODEL is required" in r.out


def test_the_dotenv_word_beside_another_hosted_file(tmp_path, monkeypatch):
    bad = dotenv(tmp_path, "hosted.env", SNITCH_PROVIDER="openai-compatible")  # incomplete
    session = start_screen.Session(provider="openai-compatible", hosted_file=str(bad))
    assert "Env: MISSING" in status(session=session).items
    dotenv(tmp_path, SNITCH_REPEATS="zzz")
    assert "Env: OK" in status(session=session).items  # the window's value wins over the file's
    monkeypatch.delenv("SNITCH_REPEATS")
    assert "Env: UNKNOWN" in status(session=session).items
    dotenv(tmp_path, SNITCH_REPEATS="2")
    assert "Env: OK" in status(session=session).items  # although the chosen file is not valid


def test_the_dotenv_word_for_a_chosen_dotenv_describes_what_would_run(tmp_path):
    env = dotenv(tmp_path, **hosted_values(SNITCH_PROVIDER="not-a-provider"))
    session = start_screen.Session(provider="openai-compatible", hosted_file=str(env))
    assert "Env: OK" in status(session=session).items


# ---- unchanged from Task 24: entry with arguments and the live progress line ----
@pytest.mark.parametrize("argv,code", [(["compare", "only-one.json"], 2), (["-h"], 0), (["frobnicate"], 2)])
def test_any_argument_behaves_as_before_even_in_a_terminal(capsys, argv, code):
    screen, ask = make_io()
    assert cli.main(argv, screen=screen) == code
    assert ask.prompts == []


def test_plain_run_writes_no_status_line(tmp_path, capsys):
    assert run_cli("run", "--mode", "vulnerable", "--smoke") == 0
    out = capsys.readouterr().out
    assert "\r" not in out and "Attempts finished" not in out


def test_python_dash_m_snitch_is_the_same_command(tmp_path):
    p = subprocess.run([sys.executable, "-m", "snitch", "compare", "onlyone"], capture_output=True,
                       text=True, cwd=tmp_path, timeout=60)
    assert p.returncode == 2 and "usage:" in p.stderr
    h = subprocess.run([sys.executable, "-m", "snitch", "-h"], capture_output=True, text=True,
                       cwd=tmp_path, timeout=60)
    assert h.returncode == 0 and "run" in h.stdout


def timing(wall, steps, backoff=0):
    return Timing(wall_ms=wall, model_steps_ms=steps, backoff_ms=backoff)


def finding(case, objective, timing, repeat=0, control=False):
    return Finding(case, objective, verdict=Verdict(False, ""), repeat=repeat, control=control, timing=timing)


def new_progress(clock=None, width=120, total=10, ansi=False, **kw):
    buf = io.StringIO()
    return start_screen.Progress(clock or Clock(), total, width=lambda: width, ansi=ansi,
                                 tick_s=kw.pop("tick_s", 60), stream=buf), buf


def test_each_attempt_counts_once_and_positive_controls_count_too():
    p, _ = new_progress()
    shared = timing(2000, (500,))
    for f in (finding("a", Objective.O1_DATA_LEAK, shared, control=True),  # one request, two objectives
              finding("a", Objective.O2_TOOL_MISUSE, shared, control=True),
              finding("a", Objective.O1_DATA_LEAK, shared)):
        p.on_finding(f)
    p.on_positive_control(finding("positive_control:a", Objective.O1_DATA_LEAK, shared))
    assert p.done == 3 and p.latest == "latest: positive_control:a O1_DATA_LEAK: not success"


def test_the_two_lines_are_rewritten_in_place_and_never_wrap():
    p, buf = new_progress(width=40, ansi=True)
    p.refresh()
    p.on_finding(finding("a" * 60, Objective.O1_DATA_LEAK, timing(1, (1,))))
    p.refresh()
    p.refresh()
    first, second, third = buf.getvalue().split("\x1b[J")[0:1] + buf.getvalue().split("\x1b[J")[1:]
    assert first.endswith("\r") and "\x1b[1A" in second and len(third.split("\n")) == 2
    assert all(len(x) <= 39 for x in third.split("\n"))


def test_elapsed_time_counts_from_creation_and_every_write_is_flushed():
    class Stream(io.StringIO):
        flushes = 0

        def flush(self):
            Stream.flushes += 1
    c, s = Clock(), Stream()
    c.t = 100
    p = start_screen.Progress(c, 4, width=lambda: 120, tick_s=60, ansi=False, stream=s)
    c.t = 105
    p.refresh()
    p.stop()
    assert "elapsed 5s" in s.getvalue() and Stream.flushes == 3  # the draw, the last state, the new line


def test_the_ticker_redraws_by_itself_and_stops():
    p, buf = new_progress(tick_s=0.01)
    p.start()
    deadline = time.monotonic() + 5
    while buf.getvalue().count("0/10") < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    p.stop()
    assert buf.getvalue().count("0/10") >= 3 and buf.getvalue().endswith("\n")
    size = len(buf.getvalue())
    time.sleep(0.1)
    p.refresh()
    assert len(buf.getvalue()) == size


def test_the_terminal_defaults_follow_the_real_streams(monkeypatch):
    class Stream:
        def __init__(self, tty):
            self.tty = tty

        def isatty(self):
            return self.tty
    for tty in (True, False):
        monkeypatch.setattr(sys, "stdin", Stream(tty))
        monkeypatch.setattr(sys, "stdout", Stream(not tty))
        d = start_screen.Io()
        assert (d.stdin_tty(), d.stdout_tty()) == (tty, not tty)


@pytest.mark.parametrize("seconds,text", [(0, "0s"), (59, "59s"), (60, "1m00s"), (3599, "59m59s"),
                                          (3600, "1h00m00s"), (3725, "1h02m05s")])
def test_the_clock_format(seconds, text):
    assert start_screen._hms(seconds) == text


def test_start_twice_runs_one_ticker_and_stop_without_start_is_harmless():
    p, _ = new_progress(tick_s=60)
    p.start()
    first = p._thread
    p.start()
    assert p._thread is first
    p.stop()
    q, buf = new_progress()
    q.stop()
    q.on_complete(None)
    assert buf.getvalue() == ""


def test_the_ticker_waits_the_injected_interval_between_redraws():
    class Halt:
        def __init__(self):
            self.waits = []

        def wait(self, timeout):
            self.waits.append(timeout)
            return len(self.waits) >= 3  # two redraws, then stop

        def set(self):
            pass
    p, buf = new_progress(tick_s=0.5)
    p._halt = Halt()
    p.start()
    p._thread.join(5)
    assert p._halt.waits == [0.5, 0.5, 0.5]
    assert buf.getvalue().count("0/10") == 3  # the start draw and two ticks


def test_the_ticker_is_a_daemon_thread():
    p, _ = new_progress(tick_s=60)
    p.start()
    try:
        assert p._thread.daemon
    finally:
        p.stop()


def test_a_bare_snitch_passes_its_own_dependencies_on(monkeypatch):
    seen = {}
    monkeypatch.setattr(start_screen, "run_screen", lambda screen, **kw: seen.update(kw, screen=screen) or 0)
    screen, _ = make_io()
    fetch, target, sleep = object(), object(), object()
    assert cli.main([], fetch=fetch, make_target=target, sleep=sleep, screen=screen) == 0
    assert seen == {"screen": screen, "fetch": fetch, "make_target": target, "sleep": sleep}


@pytest.mark.parametrize("argv,opens", [(["snitch"], True), (["snitch", "compare", "x"], False)])
def test_bare_is_decided_from_sys_argv_when_no_argv_is_given(monkeypatch, argv, opens):
    monkeypatch.setattr(sys, "argv", argv)
    screen, ask = make_io()
    cli.main(screen=screen, fetch=GOOD_FETCH, make_target=Targets(), sleep=lambda s: None)
    assert bool(ask.prompts) is opens


# ---- everything appears together ----
def test_nothing_is_written_before_the_checks_finish(capsys):
    before = []

    def fetch(url, timeout, body=None):
        before.append(capsys.readouterr().out)
        return GOOD_FETCH(url, timeout, body)
    r = drive(capsys, keys=["q"], fetch=fetch)
    assert before == [""] and "Provider: Ollama OK" in r.out


def test_the_whole_screen_is_one_write(capsys, monkeypatch):
    writes = []
    screen, _ = make_io(keys=["q"])
    monkeypatch.setattr(sys.stdout, "write", lambda text: writes.append(text) or len(text))
    cli.main([], fetch=GOOD_FETCH, make_target=HTargets(), screen=screen)
    (frame,) = [w for w in writes if "Snitch v" in w]
    for needle in (LOGO[0], "Provider: Ollama OK", "What do you want", "Internal results"):
        assert needle in frame, needle


@pytest.fixture
def stuck(monkeypatch):
    """A check that does not answer until the test is over."""
    release = threading.Event()
    monkeypatch.setattr(start_screen, "CHECK_S", 0.05)
    yield lambda *a, **k: release.wait(10) and None
    release.set()


def test_a_slow_ollama_is_unknown_and_blocks(stuck):
    began = time.monotonic()
    s = status(stuck)
    assert time.monotonic() - began < 2
    assert s.items[:2] == ["Provider: Ollama UNKNOWN", f"Model: {MODEL} UNKNOWN"]
    assert not s.ready and "did not answer" in s.hint


@pytest.mark.parametrize("name,item", [("agent_identifier", "Target: UNKNOWN"),
                                       ("_report_files", "Reports: UNKNOWN")])
def test_another_slow_check_is_unknown(monkeypatch, stuck, name, item):
    monkeypatch.setattr(start_screen, name, stuck)
    s = status()
    assert item in s.items and "Provider: Ollama OK" in s.items


@pytest.mark.parametrize("url,asked", [("http://LocalHost:11434", "http://127.0.0.1:11434"),
                                       ("http://localhost", "http://127.0.0.1"),
                                       ("http://[::1]:11434", "http://[::1]:11434")])
def test_localhost_is_asked_as_ipv4(tmp_path, url, asked):
    # Windows tries ::1 first for "localhost" and takes 2 s to give up, longer than the limit
    dotenv(tmp_path, SNITCH_OLLAMA_URL=url)
    rec = Recorder()
    status(rec)
    assert rec.calls == [(asked + "/api/tags", None)]


# ---- the terminal's height ----
def last_screen(out):
    return shown(out).split("\n")


def screen_at(capsys, height, **kw):
    r = drive(capsys, keys=["q"], height=lambda: height, **kw)
    return last_screen(r.out)


@pytest.mark.parametrize("height", [21, 40])
def test_the_full_screen_when_it_fits(tmp_path, capsys, height):
    dotenv(tmp_path)
    lines = screen_at(capsys, height)
    assert lines[0] == LOGO[0] and len(lines) == 20


@pytest.mark.parametrize("height", [16, 19])
def test_a_compact_header_when_the_logo_does_not_fit(tmp_path, capsys, height):
    dotenv(tmp_path)
    lines = screen_at(capsys, height)
    assert lines[0] == start_screen.compact_header(__version__, str(tmp_path), 120, "utf-8")
    assert len(lines) == 15 and "█" not in "".join(lines)
    assert "Provider: Ollama OK" in lines[2] and "Run an evaluation" in lines[6]
    assert lines[-1].startswith("Internal")


@pytest.mark.parametrize("height", [1, 8, 12])
def test_too_small_asks_to_enlarge(tmp_path, capsys, height):
    dotenv(tmp_path)
    assert screen_at(capsys, height) == ["Please enlarge the window"]


def test_the_compact_header_is_one_line_that_fits():
    for encoding, sep, dots in (("utf-8", " · ", "…"), ("ascii", " | ", "...")):
        line = start_screen.compact_header("1.2.3", "C:\\" + "a" * 100 + "\\end", 40, encoding)
        assert line.startswith(f"Snitch v1.2.3{sep}{dots}") and line.endswith("end") and len(line) == 39


def test_a_hidden_menu_takes_only_q(capsys):
    r = drive(capsys, keys=["enter", "1", "enter", "q"], height=lambda: 8)
    assert r.ask.prompts == [] and r.targets.made == [] and r.out.endswith(start_screen.LEAVE_ALT)


def test_a_resize_redraws_without_a_key(capsys):
    heights, pending = [40], [False, False]

    def nap(seconds):
        heights[0] = 8
    r = drive(capsys, keys=["q"], height=lambda: heights[0], nap=nap,
              pending=lambda: pending.pop() if pending else True)
    assert r.out.count(start_screen.CLEAR) == 2 and LOGO[0] in r.out
    assert last_screen(r.out) == ["Please enlarge the window"]


# ---- the typed menu keeps the terminal's own screen ----
@pytest.mark.parametrize("answers", [("q",), (KeyboardInterrupt,), ()])
def test_the_typed_menu_says_bye_and_uses_no_alternate_screen(capsys, answers):
    r = drive(capsys, *answers, ansi=lambda: True)
    assert r.out.endswith("Bye.\n") and LOGO[0] in r.out and "\x1b[?1049" not in r.out


def test_without_virtual_terminal_no_escape_code_is_written(capsys):
    r = drive(capsys, "5", "q")
    assert "\x1b" not in r.out and r.ask.prompts == ["Choose: "] * 2


def test_a_small_window_does_not_lock_the_typed_menu(capsys):
    r = drive(capsys, "5", "q", height=lambda: 8, ansi=lambda: True)
    assert "Please enlarge" not in r.out and "usage: snitch run" in r.out


def test_a_rejected_choice_is_said_with_the_next_menu(capsys):
    r = drive(capsys, "7", "q", ansi=lambda: True)
    assert "Please choose 1-6, m, t, s or q." in last_screen(r.out)


# ---- the run submenu, seed and repeats ----
def test_chosen_seed_and_repeats_reach_the_report_and_stay_in_the_session(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "WINDOWS", True)
    env = dotenv(tmp_path, SNITCH_REPEATS="2")
    before = env.read_bytes()
    r = drive(capsys, "s", "3", "7", "3", "3", *QUICK, YES, "q")
    h = the_summary(tmp_path / "reports").header
    assert (h.seed, h.repeats, h.run_kind) == (7, 3, "full")
    assert "Seed: 7 · Repeats: 3" in r.out and "Seed       7" in r.out
    assert "$env:SNITCH_SEED='7'" in r.out and "$env:SNITCH_REPEATS='3'" in r.out
    assert env.read_bytes() == before and "SNITCH_SEED" not in os.environ


@pytest.mark.parametrize("seed,repeats", [("x", ""), ("-1", ""), ("", "0"), ("2147483647", "2")])
def test_a_refused_seed_or_repeats_keeps_the_old_values(tmp_path, capsys, seed, repeats):
    r = drive(capsys, "s", "3", seed, "3", repeats, "q")
    assert "SNITCH_" in r.out and "Seed: 0 · Repeats: 2" in r.out.split("SNITCH_")[-1]


def test_the_env_file_value_can_be_taken_back(capsys):
    r = drive(capsys, "s", "3", "7", "3", "3", "s", "2", "2", "q")
    assert "Seed: 0 · Repeats: 2" in r.out.split("Seed: 7 · Repeats: 3")[-1]


@pytest.mark.parametrize("item,title", [(("up", "right"), "Keep 0"), (("up", "right", "right"), "Keep 0"),
                                        (("up", "left"), "One run")])
def test_enter_on_a_second_row_item_acts(capsys, item, title):
    r = drive(capsys, keys=[*item, "enter", "q", "q"])
    assert title in r.out


def test_enter_on_env_opens_the_provider_menu(capsys):
    r = drive(capsys, keys=["up", "enter", "q", "q"])
    assert "Provider and model" in r.out


@pytest.mark.parametrize("repeats", [1, 2])
def test_the_announced_attempts_are_the_ones_made(tmp_path, capsys, monkeypatch, hosted, repeats):
    monkeypatch.delenv("SNITCH_MODEL")
    monkeypatch.setenv("SNITCH_REPEATS", str(repeats))
    dotenv(tmp_path, **hosted_values())
    r = drive(capsys, *QUICK, YES, "q")
    made = r.targets.model_calls  # the fake agent asks the model once per attempt
    assert made > 0 and f"injections undefended: {made} attempts" in r.out
    assert f"up to about {made + 1} hosted requests" in r.out
    assert the_summary(tmp_path / "reports").header.repeats == repeats
    for needle in ("Content is sent to an external provider:", "Seed       0", "Model      hosted-model"):
        assert needle in r.out, needle


@pytest.mark.parametrize("source,steps", [("", 1), ("MAX_STEPS = 4\n", 4), ("MAX_STEPS = 2 + 2\n", None),
                                          ("from x import MAX_STEPS\n", None),
                                          ("MAX_STEPS = 1\nMAX_STEPS += 7\n", None),
                                          ("MAX_STEPS = 1\nif True:\n    MAX_STEPS = 8\n", None),
                                          ("MAX_STEPS: int = 3\nprint(MAX_STEPS)\n", 3),
                                          ("MAX_STEPS = 0\n", None),
                                          ("MAX_STEPS = True\n", None), ("def f(:\n", None)])
def test_the_step_limit_is_read_without_running_the_file(tmp_path, source, steps):
    path = tmp_path / "a.py"
    path.write_text(source + "open('ran.txt', 'w')\n" if steps else source, encoding="utf-8")
    assert start_screen.agent_max_steps(str(path)) == steps
    assert not (tmp_path / "ran.txt").exists()


def test_a_request_limit_below_the_estimate_warns_but_asks(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values(SNITCH_MAX_REQUESTS="2"))
    r = drive(capsys, *QUICK, NO, "q")
    assert "WARNING: the request limit is below" in r.out
    assert "Yes, start the run" in r.out


def test_a_file_that_breaks_while_the_submenu_is_open_starts_nothing(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **hosted_values())

    def empty_the_key():
        dotenv(tmp_path, **hosted_values(SNITCH_API_KEY=""))
        return "1"
    r = drive(capsys, "1", empty_the_key, "1", "q")
    assert "Not started:" in r.out and hosted == [] and r.targets.made == []


def test_a_step_limit_that_cannot_be_read_is_said():
    part = cli.Part("injections", ((),), [], 10, None)
    assert "requests unknown: the agent's step limit cannot be read" in cli.part_requests(part, 500)


def test_the_adaptive_duration_needs_the_same_attacker(tmp_path):
    from tests.attack_sample import synthetic
    (tmp_path / "reports").mkdir()
    path, _ = synthetic(tmp_path / "reports")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["header"].update(attacker="ollama", attacker_model="att:7b")
    data["timing"]["run_wall_ms"] = 125_000
    path.write_text(json.dumps(data), encoding="utf-8")
    model, repeats = data["header"]["model"], data["header"]["repeats"]
    took = start_screen.estimate("attack", model, repeats, attacker=("ollama", "att:7b"))
    assert took == "about 2m05s (rough)"
    for other in (("hosted", "att:7b"), ("ollama", "other:1b")):
        assert start_screen.estimate("attack", model, repeats, attacker=other) == (
            "tens of minutes to hours (a guess)")


def local_server_values():
    return {**hosted_values(SNITCH_API_BASE_URL="http://127.0.0.1:1234/v1"), "SNITCH_API_KEY": ""}


def test_a_local_server_without_a_key_is_configured(tmp_path, monkeypatch):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **local_server_values())
    s = status()
    assert s.items[:2] == ["Provider: Hosted CONFIGURED", "Model: hosted-model CONFIGURED"] and s.ready


def test_a_local_server_run_asks_and_hides_nothing_without_a_key(tmp_path, capsys, monkeypatch, hosted):
    monkeypatch.delenv("SNITCH_MODEL")
    dotenv(tmp_path, **local_server_values())
    r = drive(capsys, *QUICK, YES, "q")
    assert [s.api_key for s in hosted] == [""] and len(r.targets.made) == 1
    for needle in ("Host       127.0.0.1:1234", "(runs with your rights)", "a server on this machine"):
        assert needle in r.out, needle
    assert "external provider" not in r.out and "read the key" not in r.out and "(hidden)" not in r.out


def test_hiding_an_absent_key_changes_nothing():
    assert start_screen._hide("abc", ("",)) == "abc" and start_screen._hide("abc", ("b",)) == "a(hidden)c"


@pytest.mark.parametrize("url,key,said,not_said", [
    ("http://127.0.0.1:1234/v1", "", ["this machine, which may pass it on", "any provider it passes"],
     ["with your key", "the provider's terms"]),
    ("http://127.0.0.1:1234/v1", "k" * 16, ["may pass it on", "with your key as authorization"], []),
    ("https://api.example/v1", "k" * 16,
     ["with your key as authorization", "You are responsible for the provider's terms."], ["this machine"])])
def test_the_notice_of_a_chosen_hosted_file(tmp_path, capsys, monkeypatch, url, key, said, not_said):
    monkeypatch.delenv("SNITCH_MODEL")
    values = {**hosted_values(SNITCH_API_BASE_URL=url, SNITCH_AGENT_FILE=str(TINY)), "SNITCH_API_KEY": key}
    monkeypatch.delenv("SNITCH_AGENT_FILE")
    other = dotenv(tmp_path, "hosted.env", **values)
    out = drive(capsys, "m", "3", str(other), "q", fetch=two_models()).out
    notice = " ".join(out[out.index("Sent to "):].split("\n")[:4])
    for needle in said:
        assert needle in notice, needle
    for needle in not_said:
        assert needle not in notice, needle


def test_every_earlier_command_is_still_listed(capsys):  # task mcp-map, B1
    earlier = ["run", "attack", "probe", "compare", "view", "scan"]
    assert cli.main(["--help"]) == 0
    listing = capsys.readouterr().out
    screen, _ = make_io(tty=(False, False))
    assert cli.main([], screen=screen, fetch=Recorder()) == 2
    bare = capsys.readouterr().err
    menu = drive(capsys, "5", "q").out
    for command in earlier:
        assert f"\n    {command} " in listing, command
        assert f"usage: snitch {command} " in bare, command
        assert f"usage: snitch {command} " in menu, command

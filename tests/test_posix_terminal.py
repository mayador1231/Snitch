"""The arrow-key screen on a real pseudo-terminal (macOS and Linux). Every wait has a deadline."""
import json
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

if os.name != "nt":
    import termios

ROOT = Path(__file__).resolve().parents[1]
posix = pytest.mark.skipif(os.name == "nt", reason="a pseudo-terminal needs macOS or Linux")
ALT_ON, ALT_OFF, MOUSE_OFF = b"\x1b[?1049h", b"\x1b[?1049l", b"\x1b[?1002l"
MOUSE_ON = b"\x1b[?1006h"
WAIT = 20


class Terminal:
    def __init__(self, folder, how="", **env):
        self.master, slave = os.openpty()
        termios.tcsetwinsize(slave, (40, 120))
        commands, self.commands = os.pipe()
        self.reports, reports = os.pipe()
        self.seen, self.line, self.pid = b"", b"", None
        keep = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR")}
        self.shell = subprocess.Popen(
            [sys.executable, str(ROOT / "tests" / "pty_child.py"), "job", str(slave), str(commands),
             str(reports), how], pass_fds=[slave, commands, reports], cwd=folder,
            env={**keep, "PYTHONPATH": str(ROOT / "src"), "TERM": "xterm-256color",
                 "PYTHONIOENCODING": "utf-8", **env})
        for fd in (slave, commands, reports):
            os.close(fd)
        self.pid = self.report()["pid"]

    def _wait(self, done, what):
        """Keep reading the screen until done(): an unread terminal would block Snitch."""
        end = time.monotonic() + WAIT
        while not done():
            left = end - time.monotonic()
            assert left > 0, f"no {what} in {WAIT} s; the screen ended with {self.seen[-3000:]!r}"
            for fd in select.select([self.master, self.reports], [], [], left)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:  # Linux: the other side is closed
                    data = b""
                if fd == self.master:
                    self.seen += data
                else:
                    self.line += data
                if not data:
                    time.sleep(0.01)

    def until(self, text):
        """What came up to and with `text`, taken off."""
        self._wait(lambda: text in self.seen, text)
        head, _, self.seen = self.seen.partition(text)
        return head + text

    def report(self):
        self._wait(lambda: b"\n" in self.line, "report")
        head, _, self.line = self.line.partition(b"\n")
        return json.loads(head)

    def send(self, data):
        os.write(self.master, data)

    def shell_says(self, text):
        os.write(self.commands, text.encode() + b"\n")

    def close(self):
        for kill in (lambda: self.pid and os.killpg(self.pid, signal.SIGKILL), self.shell.kill):
            try:
                kill()
            except ProcessLookupError:
                pass
        self.shell.wait(timeout=10)
        for fd in (self.master, self.commands, self.reports):
            os.close(fd)


@pytest.fixture
def terminal(tmp_path):
    made = []

    def start(how="", **env):
        made.append(Terminal(tmp_path, how, **env))
        return made[-1]
    yield start
    for t in made:
        t.close()


def menu(t):
    t.until("› 1".encode())
    t.until(b"\x1b[?2026l")
    t.until(MOUSE_ON)  # written after the first frame: only now are keys read one by one


def ended(t):
    r = t.report()
    t._wait(lambda: ALT_OFF in t.seen or not select.select([t.master], [], [], 1)[0], "end")
    return r


@posix
@pytest.mark.parametrize("how,keys,number,code", [
    ("", b"q", None, 0), ("", b"\x1b", None, 0), ("", b"\x03", None, 0), ("", b"\x04", None, 0),
    ("", b"", "SIGTERM", -15), ("", b"\x1c", None, -3),  # names: Windows has no SIGHUP to import
    ("", b"", "SIGHUP", -1), ("crash", b"", None, 1)],
    ids=["q", "esc", "ctrl-c", "ctrl-d", "sigterm", "ctrl-backslash", "sighup", "crash"])
def test_every_way_out_gives_the_terminal_back(terminal, how, keys, number, code):
    t = terminal(how)
    t.until(ALT_ON)
    if how != "crash":
        menu(t)
    if keys:
        t.send(keys)
    if number:
        os.kill(t.pid, getattr(signal, number))
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (code, True, True)
    assert MOUSE_OFF in t.seen and ALT_OFF in t.seen


@posix
def test_a_terminal_that_is_not_given_back_is_seen(terminal):
    t = terminal("leak")
    menu(t)
    t.send(b"q")
    assert ended(t)["echo"] is False  # the control: the tests above can fail


@posix
@pytest.mark.parametrize("how,echo", [("noclose", True), ("noclose leak", False)])
def test_a_way_out_that_skips_close_still_gives_the_terminal_back(terminal, how, echo):
    r = terminal(how).report()
    assert (r["end"], r["echo"], r["same"]) == (0, echo, echo)


@posix
def test_arrows_and_esc_in_pieces(terminal):
    t = terminal("slow-esc")  # 1 s for the rest of a sequence, so a busy machine cannot break it off
    menu(t)
    t.send(b"\x1b[B")
    t.until("› 2".encode())
    t.send(b"\x1b")
    time.sleep(0.2)  # long enough that no wait at all would read a lone Esc
    t.send(b"[B")  # split, as over a slow link
    t.until("› 3".encode())
    t.send(b"\x1b[")  # Alt+[: no key, and the next one still counts
    time.sleep(3)  # well past the wait
    t.send(b"\x1b[A")
    t.until("› 2".encode())
    t.send(b"\x1b")
    assert ended(t)["end"] == 0


@posix
def test_ctrl_z_gives_the_terminal_back_and_fg_takes_it_again(terminal):
    t = terminal()
    menu(t)
    for _ in range(2):  # the handler must be there the second time too
        t.send(b"\x1a")
        r = t.report()
        assert (r["stopped"], r["echo"], r["same"]) == (signal.SIGTSTP, True, True)
        t.until(ALT_OFF)
        t.shell_says("fg")
        t.until(ALT_ON)
        t.until("› 1".encode())
        t.send(b"\x1b[B")
        t.until("› 2".encode())
        t.send(b"\x1b[A")
        t.until("› 1".encode())
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_ctrl_z_at_a_typed_question_asks_it_again(terminal):
    t = terminal()
    ask_for_a_file(t)
    t.send(b"\x1a")
    r = t.report()
    assert (r["stopped"], r["same"]) == (signal.SIGTSTP, True)
    t.shell_says("fg")
    t.until(b"Agent file path (Enter cancels): ")
    t.send(b"nothing.py\n")
    t.until(b"No such file: ")
    t.until(b"\x1b[?2026l")
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_bg_at_a_typed_question_leaves_the_shell_its_screen(terminal):
    t = terminal()
    ask_for_a_file(t)
    t.send(b"\x1a")
    assert t.report()["stopped"] == signal.SIGTSTP
    t.until(ALT_OFF)
    t.shell_says("bg")
    r = t.report()  # reading the line from the background stops it again
    assert (r["stopped"], r["same"]) == (signal.SIGTTIN, True)
    while select.select([t.master], [], [], 1)[0]:  # it is stopped: this is all it wrote
        t.seen += os.read(t.master, 65536)
    assert ALT_ON not in t.seen and b"Agent file path" not in t.seen
    t.shell_says("fg")
    t.until(ALT_ON)
    t.until(b"Agent file path (Enter cancels): ")
    t.send(b"nothing.py\n")
    t.until(b"No such file: ")
    t.until(b"\x1b[?2026l")
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_a_continue_without_a_stop_key_keeps_the_first_settings(terminal):
    t = terminal()
    menu(t)
    os.kill(t.pid, signal.SIGSTOP)  # no handler sees this one
    assert t.report()["echo"] is False
    t.shell_says("fg")
    t.until("› 1".encode())  # drawn again
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (0, True, True)


@posix
def test_a_kill_while_stopped_ends_it(terminal):
    t = terminal()
    menu(t)
    t.send(b"\x1a")
    assert t.report()["stopped"] == signal.SIGTSTP
    os.kill(t.pid, signal.SIGTERM)
    t.shell_says("bg")
    r = t.report()
    assert (r.get("end"), r["same"]) == (-signal.SIGTERM, True)


def ask_for_a_file(t):
    """Stops at a typed question: Target (on the first status line), then another agent file."""
    menu(t)
    t.send(b"\x1b[A\x1b[A\x1b[C\x1b[C\r")
    t.until("› 1".encode())
    t.send(b"\r")
    t.until(b"Agent file path (Enter cancels): ")


def raise_aside(folder, name):
    """Have the child take the signal in another thread. Its handler is noted and the read of the
    question goes on: what a signal between the prompt and that read() does, but every time."""
    (folder / "raise.new").write_text(name)
    (folder / "raise.new").rename(folder / "raise")


@posix
def test_a_stop_that_does_not_interrupt_the_question_is_not_held_back(terminal, tmp_path):
    t = terminal("aside")
    ask_for_a_file(t)
    raise_aside(tmp_path, "SIGTSTP")
    r = t.report()
    assert (r["stopped"], r["echo"], r["same"]) == (signal.SIGTSTP, True, True)
    t.until(ALT_OFF)
    t.shell_says("fg")
    frame = t.until(b"Agent file path (Enter cancels): ")
    while select.select([t.master], [], [], 1)[0]:  # what else it draws before anything is typed
        t.seen += os.read(t.master, 65536)
    shown = (frame + t.seen).split(b"\x1b[?2026h")[-1]  # from the last full frame on
    assert shown.count(b"Agent file path") == 1
    t.send(b"nothing.py\n")
    t.until(b"\x1b[?2026l")
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_a_kill_that_does_not_interrupt_the_question_is_not_held_back(terminal, tmp_path):
    t = terminal("aside")
    ask_for_a_file(t)
    raise_aside(tmp_path, "SIGTERM")
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (-signal.SIGTERM, True, True)


@posix
def test_a_continue_while_the_question_is_being_drawn_again_does_not_end_it(terminal):
    t = terminal()
    ask_for_a_file(t)
    t.send(b"\x13")  # the terminal takes no more output, so the next draw stays inside its write
    for _ in range(2):  # fg after Ctrl+Z continues it twice over: once from each handler
        os.kill(t.pid, signal.SIGCONT)
        time.sleep(0.5)
    t.send(b"\x11")
    t.until(b"Agent file path (Enter cancels): ")
    t.send(b"nothing.py\n")
    assert b"Failed" not in t.until(b"No such file: ")
    t.until(b"\x1b[?2026l")
    t.send(b"q")
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_bg_twice_then_fg_still_holds_no_signal_back(terminal, tmp_path):
    t = terminal("aside")
    ask_for_a_file(t)
    t.send(b"\x1a")
    assert t.report()["stopped"] == signal.SIGTSTP
    for _ in range(2):
        t.shell_says("bg")
        assert t.report()["stopped"] == signal.SIGTTIN
    t.shell_says("fg")
    t.until(b"Agent file path (Enter cancels): ")
    raise_aside(tmp_path, "SIGTERM")
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (-signal.SIGTERM, True, True)


@posix
def test_a_question_in_the_background_that_nothing_can_stop_ends(terminal):
    t = terminal("no-stop")  # as for an orphan, whose stop signals the system throws away
    ask_for_a_file(t)
    t.send(b"\x1a")
    assert t.report()["stopped"] == signal.SIGTSTP
    t.shell_says("bg")
    r = t.report()
    assert (r.get("end"), r["same"]) == (0, True)


@posix
def test_a_question_on_a_terminal_that_is_gone_ends(monkeypatch):
    from snitch import posix_terminal

    def gone(fd):
        raise OSError("no terminal")
    monkeypatch.setattr(os, "tcgetpgrp", gone)
    try:
        posix_terminal.ask("")
    except EOFError:
        return
    raise AssertionError("no EOFError")


@posix
def test_a_short_write_still_sends_every_byte(monkeypatch):
    from snitch import posix_terminal
    sent = []
    monkeypatch.setattr(os, "write", lambda fd, data: sent.append(data[:3]) or len(data[:3]))
    monkeypatch.setattr(sys, "__stdout__", type("Out", (), {"fileno": lambda self: 1})())
    posix_terminal.write("\x1b[?1049l\x1b[?25h")
    assert b"".join(sent) == b"\x1b[?1049l\x1b[?25h"


@posix
def test_two_pasted_lines_answer_one_question(terminal):
    t = terminal()
    ask_for_a_file(t)
    t.send(b"nothing.py\nmore.py\n")
    assert b"Agent file path" not in t.until(b"No such file: ")
    t.until(b"nothing.py")
    t.until(b"\x1b[?2026l")
    t.send(b"\x03")  # the second line is read as menu keys, as before: leave from wherever that is
    r = ended(t)
    assert (r["end"], r["same"]) == (0, True)


@posix
def test_ctrl_d_at_a_typed_question_leaves(terminal):
    t = terminal()
    ask_for_a_file(t)
    t.send(b"\x04")
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (0, True, True)


def back_to_the_menu_and_quit(t):
    t.until(b"Quit")
    t.until(b"\x1b[?2026l")
    t.send(b"q")


def running(t):
    """Start the smoke check against the fake target that waits; returns once it is under way."""
    menu(t)
    t.send(b"2")  # a number only moves the chevron
    t.until("› 2".encode())
    t.send(b"\r")
    t.until("› 1".encode())  # the confirmation
    t.send(b"\r")
    t.until(b"SMOKE CHECK")
    t.until(b"fake-call")  # the fake is inside an attempt, so the signal lands during the run


@posix
@pytest.mark.parametrize("how,echo", [("run", True), ("run leak", False)])
def test_ctrl_z_during_a_run_gives_the_terminal_back_and_fg_goes_on(terminal, how, echo):
    t = terminal(how)
    running(t)
    t.send(b"\x1a")
    r = t.report()
    assert (r["stopped"], r["echo"], r["same"]) == (signal.SIGTSTP, echo, echo)
    if not echo:
        return  # the control: an attempt under way does not hide a terminal left changed
    t.until(ALT_OFF)
    t.shell_says("fg")
    t.until(ALT_ON)
    t.until(b"SMOKE CHECK")  # drawn again
    t.until(b"Status: Finished")  # the run went on to its end
    t.until(b"\x1b[?2026l")
    t.send(b"\r")
    back_to_the_menu_and_quit(t)
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (0, True, True)


@posix
def test_ctrl_c_during_a_run_stops_it_and_keeps_the_terminal(terminal):
    t = terminal("run")
    running(t)
    t.send(b"\x03")
    t.until(b"Run stopped")
    t.until(b"Status: STOPPED")
    t.until(b"\x1b[?2026l")
    t.send(b"\r")
    back_to_the_menu_and_quit(t)
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (0, True, True)


@posix
@pytest.mark.parametrize("how,echo", [("run", True), ("run leak", False)])
def test_sigterm_during_a_run_gives_the_terminal_back(terminal, how, echo):
    t = terminal(how)
    running(t)
    os.kill(t.pid, signal.SIGTERM)
    r = ended(t)
    assert (r["end"], r["echo"], r["same"]) == (-signal.SIGTERM, echo, echo)


@posix
def test_a_dumb_terminal_keeps_the_typed_menu(terminal):
    t = terminal(TERM="dumb")
    t.until(b"Choose: ")
    t.send(b"q\n")
    r = t.report()
    assert (r["end"], r["same"]) == (0, True)


# ---- the clipboard, with fake programs only: never the user's clipboard ----
def fake_clipboard(monkeypatch, code, *arguments):
    """Stands where pbcopy, wl-copy or xclip would be; `code` is a Python program."""
    from snitch import posix_terminal
    command = [sys.executable, "-c", code, *map(str, arguments)]
    monkeypatch.setattr(posix_terminal, "clipboard_command", lambda: command)


def copied(text):
    from snitch import start_screen
    return start_screen._to_clipboard(text)


@posix
def test_the_copied_text_arrives_whole_and_in_a_session_of_its_own(tmp_path, monkeypatch):
    fake_clipboard(monkeypatch, "import os, sys; open(sys.argv[1], 'wb').write(sys.stdin.buffer.read()); "
                   "open(sys.argv[2], 'w').write(str(os.getsid(0)))", tmp_path / "text", tmp_path / "session")
    text = "שָלוֹם │ 漢 😀\nsecond line"
    assert copied(text) is True
    assert (tmp_path / "text").read_bytes() == text.encode()
    assert int((tmp_path / "session").read_text()) != os.getsid(0)  # the next Ctrl+C cannot reach it


@posix
def test_a_clipboard_program_that_stays_behind_is_not_waited_for(monkeypatch):
    from snitch import posix_terminal
    monkeypatch.setattr(posix_terminal, "clipboard_command",
                        lambda: ["/bin/sh", "-c", "cat >/dev/null; sleep 5 &"])  # as xclip does
    began = time.monotonic()
    assert copied("x") is True and time.monotonic() - began < 1.5


@posix
@pytest.mark.parametrize("command", [["/bin/sh", "-c", "cat >/dev/null; exit 1"], ["/no/such/program"],
                                     ["/bin/sh", "-c", "exec sleep 10"], None],
                         ids=["fails", "missing", "hangs", "none"])
def test_a_clipboard_that_cannot_be_written_says_so(monkeypatch, command):
    from snitch import posix_terminal
    monkeypatch.setattr(posix_terminal, "clipboard_command", lambda: command)
    began = time.monotonic()
    assert copied("x") is False and time.monotonic() - began < 8


@posix
@pytest.mark.parametrize("platform,display,wayland,installed,picked", [
    ("darwin", "", "", [], ["/usr/bin/pbcopy"]),
    ("linux", ":0", "w-0", ["wl-copy", "xclip"], ["wl-copy"]),
    ("linux", ":0", "", ["wl-copy", "xclip"], ["xclip", "-selection", "clipboard"]),
    ("linux", ":0", "w-0", ["xclip"], ["xclip", "-selection", "clipboard"]),
    ("linux", "", "w-0", ["xclip"], None),
    ("linux", "", "", ["wl-copy", "xclip"], None),
    ("linux", ":0", "w-0", [], None)])
def test_which_clipboard_program_is_used(tmp_path, monkeypatch, platform, display, wayland, installed,
                                        picked):
    from snitch import posix_terminal
    for name in installed:
        (tmp_path / name).write_text("#!/bin/sh\n")
        (tmp_path / name).chmod(0o755)
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("DISPLAY", display)
    monkeypatch.setenv("WAYLAND_DISPLAY", wayland)
    if picked and platform == "linux":
        picked = [str(tmp_path / picked[0]), *picked[1:]]
    assert posix_terminal.clipboard_command() == picked

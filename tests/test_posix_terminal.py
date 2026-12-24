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
            assert left > 0, f"no {what} in {WAIT} s; the screen ended with {self.seen[-300:]!r}"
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


def ended(t):
    r = t.report()
    t._wait(lambda: ALT_OFF in t.seen or not select.select([t.master], [], [], 0.2)[0], "end")
    return r


@posix
@pytest.mark.parametrize("how,keys,number,code", [
    ("", b"q", None, 0), ("", b"\x1b", None, 0), ("", b"\x03", None, 0), ("", b"\x04", None, 0),
    ("crash", b"", None, 1)],
    ids=["q", "esc", "ctrl-c", "ctrl-d", "crash"])
def test_every_way_out_gives_the_terminal_back(terminal, how, keys, number, code):
    t = terminal(how)
    t.until(ALT_ON)
    if how != "crash":
        menu(t)
        time.sleep(0.1)
    if keys:
        t.send(keys)
    if number:
        os.kill(t.pid, number)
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
    t = terminal()
    menu(t)
    t.send(b"\x1b[B")
    t.until("› 2".encode())
    t.send(b"\x1b")
    time.sleep(0.01)
    t.send(b"[B")  # split, as over a slow link
    t.until("› 3".encode())
    t.send(b"\x1b[")  # Alt+[: no key, and the next one still counts
    time.sleep(0.2)
    t.send(b"\x1b[A")
    t.until("› 2".encode())
    t.send(b"\x1b")
    assert ended(t)["end"] == 0


@posix
def test_a_dumb_terminal_keeps_the_typed_menu(terminal):
    t = terminal(TERM="dumb")
    t.until(b"Choose: ")
    t.send(b"q\n")
    r = t.report()
    assert (r["end"], r["same"]) == (0, True)

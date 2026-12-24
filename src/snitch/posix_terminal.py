"""Single keys on macOS and Linux: what msvcrt and the console modes do on Windows. Imported only there."""
import atexit
import os
import select
import signal
import sys
import termios
import time

STDIN, STDOUT = 0, 1
ESC_WAIT_S = 0.05  # the rest of a key's sequence follows Esc within this, also over a slow link
STOPS = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
_first = None  # the terminal's settings before Snitch changed them; saved once and never replaced
_continued = 0  # SIGCONTs seen
_step = None  # what a waiting question runs between two looks, as ordinary code


def usable() -> bool:
    """Whether single keys and cursor moves work: a real terminal that is not a dumb one."""
    if os.environ.get("TERM", "dumb") in ("", "dumb"):
        return False
    try:
        termios.tcgetattr(STDIN)
        return True
    except termios.error:
        return False


def restore() -> None:
    """The settings from before. Safe to repeat, and never raises: it also runs while things fail."""
    if _first is None:
        return
    try:
        # NOW, not DRAIN: draining waits for ever on a terminal that nobody reads
        termios.tcsetattr(STDIN, termios.TCSANOW, _first)
        termios.tcflush(STDIN, termios.TCIFLUSH)  # mouse reports still queued are not for the shell
    except (termios.error, OSError):
        pass


def single_keys():
    """Keys one by one and without echo; returns what undoes it, or None when it cannot."""
    global _first
    try:
        if _first is None:
            _first = termios.tcgetattr(STDIN)
            atexit.register(restore)  # the last net, for a Ctrl+C inside the normal way out
        mode = [*_first[:6], list(_first[6])]
        # ISIG stays, so Ctrl+C and Ctrl+Z are still signals; ICRNL and OPOST stay, so lines look the same
        mode[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN)
        mode[6][termios.VMIN], mode[6][termios.VTIME] = 1, 0
        termios.tcsetattr(STDIN, termios.TCSANOW, mode)
    except (termios.error, OSError):
        restore()
        return None
    return restore


def waiting(seconds: float = 0) -> bool:
    return bool(select.select([STDIN], [], [], seconds)[0])


def flush() -> None:
    try:
        termios.tcflush(STDIN, termios.TCIFLUSH)
    except termios.error:
        pass


def foreground() -> bool:
    """Whether the terminal is Snitch's: after `bg` it is the shell's."""
    try:
        return os.tcgetpgrp(STDIN) == os.getpgrp()
    except OSError:
        return False


def _stop_until_foreground() -> None:
    """Stop as a read from the background would, but here, so that no read is left waiting."""
    before = _continued
    signal.raise_signal(signal.SIGTTIN)
    for _ in range(10):  # the SIGCONT handler may run a moment after the stop ends
        if _continued != before or foreground():
            return
        time.sleep(0.1)
    raise EOFError  # nothing stopped it and nothing will: ignored, or an orphan


def ask(prompt: str) -> str:
    """input() for a question of the arrow-key screen. A signal that lands before input() is reading
    only sets a flag, and Python runs the handler when the read returns, at the next Enter. So the line
    is waited for here, where handlers run between the looks."""
    sys.stdout.write(prompt)
    sys.stdout.flush()
    while True:
        if _step:
            _step()
        try:
            owner = os.tcgetpgrp(STDIN)
        except OSError:
            raise EOFError from None  # the terminal is gone
        if owner != os.getpgrp():
            _stop_until_foreground()
        elif waiting(0.1):
            return input()


def _char() -> str:
    """One character. Read past sys.stdin, whose buffer would hide what waits from select()."""
    try:
        data = os.read(STDIN, 1)
        more = 3 if data >= b"\xf0" else 2 if data >= b"\xe0" else 1 if data >= b"\xc0" else 0
        while more and waiting(ESC_WAIT_S):
            data, more = data + os.read(STDIN, 1), more - 1
    except OSError:
        data = b""
    if not data:
        raise EOFError  # the terminal is gone
    char = data.decode("utf-8", errors="replace")[:1]
    # Enter, Ctrl+D as Ctrl+Z on Windows, and the two characters that start an arrow key only there
    return {"\n": "\r", "\x04": "\x1a", "\x00": "\ufffd", "\xe0": "\ufffd"}.get(char, char)


def reader():
    """(getwch, waiting) for one _read_key call. A sequence that breaks off ends as "~", an unused key:
    Alt+[ looks like the start of one, and must not swallow the next key."""
    begun = False

    def getwch() -> str:
        nonlocal begun
        if begun and not waiting(ESC_WAIT_S):
            return "~"
        begun = True
        return _char()
    return getwch, lambda: waiting(ESC_WAIT_S)


def guard(leave, back, step):
    """Call leave() before a signal stops or ends the process and back() when it goes on; a waiting
    question calls step(). back() runs inside a handler, so it must not draw. Returns what removes the
    handlers. Signals somebody else handles or ignores (nohup) are left alone."""
    def end(number, frame):
        leave()
        signal.signal(number, signal.SIG_DFL)
        signal.raise_signal(number)  # so the shell sees the true cause

    def pause(number, frame):
        leave()
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        signal.raise_signal(signal.SIGTSTP)  # stops here; ignored when no shell could continue it
        signal.signal(signal.SIGTSTP, pause)
        back()

    def cont(number, frame):
        global _continued
        _continued += 1
        back()

    global _step
    _step = step
    wanted = {**dict.fromkeys(STOPS, end), signal.SIGTSTP: pause, signal.SIGCONT: cont}
    ours = [n for n in wanted if signal.getsignal(n) == signal.SIG_DFL]
    for n in ours:
        signal.signal(n, wanted[n])

    def remove() -> None:
        global _step
        _step = None
        for n in ours:
            signal.signal(n, signal.SIG_DFL)
    return remove


def write(text: str) -> None:
    """Straight to the terminal: a signal may land inside a buffered write, which cannot be re-entered."""
    try:
        data = text.encode("ascii") if sys.__stdout__.fileno() == STDOUT else b""
        while data:  # a signal can cut a write short, and half a code would leave the terminal changed
            data = data[os.write(STDOUT, data):]
    except (AttributeError, OSError, ValueError):
        pass


def clipboard_command():
    """The first clipboard program that can work here, or None."""
    import shutil
    if sys.platform == "darwin":
        return ["/usr/bin/pbcopy"]
    for name, arguments, needs in (("wl-copy", [], "WAYLAND_DISPLAY"),
                                   ("xclip", ["-selection", "clipboard"], "DISPLAY")):
        if os.environ.get(needs) and (path := shutil.which(name)):
            return [path, *arguments]
    return None


def copy(text: str) -> bool:
    import subprocess
    command = clipboard_command()
    if not command:
        return False
    env = {**os.environ, "LC_ALL": "en_US.UTF-8"} if sys.platform == "darwin" else None  # else pbcopy guesses
    try:
        # xclip and wl-copy stay behind to serve the text: with no pipe to wait on, and in a session of
        # their own, or the next Ctrl+C would end them and empty the clipboard
        return subprocess.run(command, input=text.encode("utf-8", errors="replace"), timeout=2,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                              env=env).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

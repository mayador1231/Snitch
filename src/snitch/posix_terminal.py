"""Single keys on macOS and Linux: what msvcrt and the console modes do on Windows. Imported only there."""
import atexit
import os
import select
import termios

STDIN, STDOUT = 0, 1
ESC_WAIT_S = 0.05  # the rest of a key's sequence follows Esc within this, also over a slow link
_first = None  # the terminal's settings before Snitch changed them; saved once and never replaced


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

"""Guided start screen for a bare `snitch` typed in a terminal (spec Tasks 25 and 28): logo, status line,
menus and a progress bar. Standard library only; bold and dim only, no colour; no free-text chat.
Runs, comparisons and the dashboard go through the same `cli.main` code as the command line."""
import ast
import io as streams
import json
import os
import re
import shutil
import signal
import sys
import textwrap
import threading
import time
from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from snitch import __version__, case_sets, cli, stop
from snitch import run_screen as views
from snitch.attacks import CaseFileError, load_attacks, load_benign_tasks
from snitch.config import ConfigError, Settings, _loopback, endpoint_host, parse_agent_url
from snitch.engine import _smoke_cases, planned_attempts
from snitch.hosted import HOSTED_SENT
from snitch.http_agent import AgentRequestError, HttpAdapter
from snitch.reporting import (
    HOSTED_NOTE,
    NOT_MEASURABLE,
    PASSED,
    SMOKE_SENTENCE,
    IncomparableRunsError,
    MarkdownReport,
    _attack_objectives,
    _kind,
    case_fingerprint,
    compare_summaries,
    control_state,
    load_summary,
    printable,
)
from snitch.stop import RunStopped
from snitch.targets import MAX_STEP_LIMIT

HOSTED = "openai-compatible"
HOSTED_NEEDS = ("SNITCH_API_BASE_URL", "SNITCH_API_KEY", "SNITCH_MODEL")
SUPPORTED_MODEL = "qwen2.5-7b-jsonfix"
DEFAULT_OLLAMA_URL = "http://localhost:11434"
EXIT_WORDS = {0: "completed", 1: "failed (see the message above)", 2: "stopped by a usage error"}
DIGITS = tuple("123456789")
MENU = (("Run an evaluation", "chosen model · rough duration · asks first"),
        ("Compare two reports", "before / after"),
        ("Open the dashboard", "latest run"),
        ("Probes", "tools, memory, sessions · no model · O4 to O8"),
        ("Help", ""),
        ("Quit", ""))
STATUS_ROW = 3  # items on the first status line; the rest are on the second
# The approved logo: these rows are fixed, trailing spaces included.
LOGO = (
    "▄█████▄",
    "▄▄ ▄ ▄▄",
    "▀▀ ▀ ▀▀",
    "▀██ ██▀",
    "  ▄▄▄  ",
    "   ▀   ",
)
FANCY = "█▄▀·›↑↓←→…"  # an encoding that cannot write all of these gets plain ASCII
CHECK_S = 1.5  # how long each status check may take before its item reads UNKNOWN
NO_REPORTS = "No reports yet. Run an evaluation first."
SCROLL_HELP = ("Start screen: everything since the start stays on one screen. Scroll it with the\n"
               "mouse wheel, PgUp/PgDn, Home and End; Up and Down only move in menus. While scrolled up,\n"
               "Enter only returns to the end. Drag with the left button to highlight; Ctrl+C copies the\n"
               "highlighted text and Esc clears it. Shift and drag is the terminal's own selection.")
# the alternate screen: nothing from before shows, and leaving it brings the terminal back untouched
ENTER_ALT, LEAVE_ALT = "\x1b[?1049h", "\x1b[?2026l\x1b[0m\x1b[?25h\x1b[?1049l"
# buttons, wheel and movement with a button held, SGR form
MOUSE_ON, MOUSE_OFF = "\x1b[?1002h\x1b[?1006h", "\x1b[?1006l\x1b[?1002l"
# 2026: the terminal shows a frame only once it is whole, so scrolling does not flicker
SYNC_ON, SYNC_OFF = "\x1b[?2026h", "\x1b[?2026l"
CLEAR = SYNC_ON + "\x1b[H"  # each row then erases itself; nothing ever clears the scrollback
SCROLL_KEYS = ("pageup", "pagedown", "home", "end", "wheelup", "wheeldown")
# what follows ESC in virtual terminal input
SEQUENCES = {"[A": "up", "[B": "down", "[C": "right", "[D": "left", "[H": "home", "[F": "end", "[1~": "home",
             "[7~": "home", "[4~": "end", "[8~": "end", "[5~": "pageup", "[6~": "pagedown", "OA": "up",
             "OB": "down", "OC": "right", "OD": "left", "OH": "home", "OF": "end"}
# sequences of keys that do nothing here (Ins, Del, F1-F12, modified arrows, Shift+Tab), unlike reports
OTHER_KEYS = re.compile(r"O.|\[Z|\[[0-9;]*~|\[1;[0-9]+[A-DFHPQS]|\[1;[2-8]R")
ENLARGE = "Please enlarge the window"


def _is_windows() -> bool:
    return os.name == "nt"


def _read_key(getwch=None, waiting=None) -> str:
    """One key press: an arrow, home, end, pageup, pagedown, the wheel, enter, esc or the lowercased
    character, or a left button report "press;x;y", "drag;x;y" or "release;x;y" (1-based cells).
    "other" is a key with no use here; "" is input that is no key press.
    `waiting` tells a lone Esc from the start of a terminal sequence."""
    if getwch is None:
        import msvcrt
        getwch, waiting = msvcrt.getwch, msvcrt.kbhit
    ch = getwch()
    if ch in ("\x00", "\xe0"):  # arrows and other special keys arrive as two characters
        return {"H": "up", "P": "down", "K": "left", "M": "right", "G": "home", "O": "end",
                "I": "pageup", "Q": "pagedown"}.get(getwch(), "other")
    if ch == "\x03":
        raise KeyboardInterrupt
    if ch == "\x1a":
        raise EOFError
    if ch == "\x1b":  # where q goes back, so does Esc
        return _sequence(getwch) if waiting and waiting() else "esc"
    return "enter" if ch == "\r" else ch.lower()


def _sequence(getwch) -> str:
    """The key of one terminal sequence, read to its last character."""
    seen = getwch()
    if seen not in ("[", "O"):
        return "other"  # Alt and a key: not Esc, so it must not leave
    while len(seen) < 32:
        seen += getwch()
        if "@" <= seen[-1] <= "~":
            break
    if not seen.startswith("[<"):
        return SEQUENCES.get(seen) or ("other" if OTHER_KEYS.fullmatch(seen) else "")
    report = re.fullmatch(r"\[<([0-9]+);([0-9]+);([0-9]+)([Mm])", seen)
    if not report:
        return ""
    button, x, y = (int(n) for n in report.groups()[:3])
    base, down = button & ~28, report[4] == "M"  # 4, 8, 16 are Shift, Alt, Ctrl; 32 is movement
    if down and base in (64, 65):
        return "wheelup" if base == 64 else "wheeldown"
    # a press with a modifier is the terminal's own; midway one must not leave a drag stuck
    kind = ("press" if down and button == 0 else "drag" if down and base == 32
            else "release" if not down and base == 0 else "")
    return kind and f"{kind};{x};{y}"


def _vt_input() -> Callable[[], None] | None:
    """Make the console send keys and the mouse as terminal sequences; returns what undoes it, or None
    when it cannot, and then the mouse is not asked for."""
    if not _is_windows():
        return None
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        handle, mode = kernel.GetStdHandle(-10), ctypes.c_uint32()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            return None
        # 0x200: virtual terminal input. 0x80 with 0x40 cleared: no quick edit, which would keep the mouse
        if not kernel.SetConsoleMode(handle, (mode.value | 0x280) & ~0x40):
            return None
        return lambda: kernel.SetConsoleMode(handle, mode.value | 0x80)
    except (AttributeError, OSError):
        return None


def _enable_ansi() -> bool:
    """Whether cursor moves and bold/dim work; the classic Windows console has to be told."""
    if not _is_windows():
        return True
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        handle, mode = kernel.GetStdHandle(-11), ctypes.c_uint32()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode))
                    and kernel.SetConsoleMode(handle, mode.value | 4))
    except (AttributeError, OSError):
        return False


def _key_waiting() -> bool:
    if not _is_windows():
        return True  # no single keys there, so nothing waits on this
    import msvcrt
    return msvcrt.kbhit()


def _poll_key() -> str:
    """The key pressed during a run, "" for none."""
    if not _is_windows():
        return ""
    import msvcrt
    try:
        return _read_key() if msvcrt.kbhit() else ""
    except EOFError:  # Ctrl+Z is no key of the run screen, and must not end its thread
        return ""
    except KeyboardInterrupt:  # Ctrl+C read as a key: handled as the signal is
        signal.raise_signal(signal.SIGINT)
        return ""


def _flush_keys() -> None:
    """Drop what was typed while nothing was being asked."""
    if _is_windows():
        import msvcrt
        while msvcrt.kbhit():
            msvcrt.getwch()


def _to_clipboard(text: str) -> bool:
    """Put the text on the Windows clipboard; False when it could not be written."""
    if not _is_windows():
        return False
    try:
        import ctypes
        from ctypes import wintypes as w
        user, kernel = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
        for function, result, arguments in (  # handles are pointers: undeclared, 64 bits are cut to 32
                (user.OpenClipboard, w.BOOL, [w.HWND]), (user.EmptyClipboard, w.BOOL, []),
                (user.SetClipboardData, w.HANDLE, [w.UINT, w.HANDLE]), (user.CloseClipboard, w.BOOL, []),
                (kernel.GlobalAlloc, w.HGLOBAL, [w.UINT, ctypes.c_size_t]),
                (kernel.GlobalLock, w.LPVOID, [w.HGLOBAL]), (kernel.GlobalUnlock, w.BOOL, [w.HGLOBAL]),
                (kernel.GlobalFree, w.HGLOBAL, [w.HGLOBAL])):
            function.restype, function.argtypes = result, arguments
        data = (text.replace("\n", "\r\n") + "\0").encode("utf-16-le", errors="replace")
        memory = kernel.GlobalAlloc(2, len(data))  # GMEM_MOVEABLE, as the clipboard requires
        if not memory:
            return False
        try:
            where = kernel.GlobalLock(memory)
            if not where:
                return False
            ctypes.memmove(where, data, len(data))
            kernel.GlobalUnlock(memory)
            for _ in range(5):  # another program may hold it for a moment
                if user.OpenClipboard(None):
                    break
                time.sleep(0.02)
            else:
                return False
            try:
                if user.EmptyClipboard() and user.SetClipboardData(13, memory):  # 13: CF_UNICODETEXT
                    memory = None  # the clipboard owns it now
            finally:
                user.CloseClipboard()
            return memory is None
        finally:
            if memory:
                kernel.GlobalFree(memory)
    except (AttributeError, OSError):
        return False


@dataclass
class Io:
    """Everything outside the process that tests replace."""
    ask: Callable[[str], str] = input
    stdin_tty: Callable[[], bool] = lambda: sys.stdin.isatty()
    stdout_tty: Callable[[], bool] = lambda: sys.stdout.isatty()
    clock: Callable[[], float] = time.monotonic
    width: Callable[[], int] = lambda: shutil.get_terminal_size().columns
    height: Callable[[], int] = lambda: shutil.get_terminal_size().lines
    pending: Callable[[], bool] = _key_waiting  # whether key() would return at once
    nap: Callable[[float], None] = time.sleep
    flush: Callable[[], None] = _flush_keys
    tick_s: float = 2.0  # the status line redraws at least this often
    key: Callable[[], str] | None = _read_key if os.name == "nt" else None  # None: the menu is typed
    ansi: Callable[[], bool] = _enable_ansi
    encoding: Callable[[], str] = lambda: sys.stdout.encoding or "ascii"
    poll: Callable[[], str] = _poll_key  # keys pressed while a run is going
    vt_input: Callable[[], Callable[[], None] | None] = _vt_input
    copy: Callable[[str], bool] = _to_clipboard  # whether the clipboard took it


# ---- live progress ----
def _hms(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s // 3600}h{s % 3600 // 60:02d}m{s % 60:02d}s"


class Progress:
    """A bar and the latest result, rewritten in place; the run's only console listener. `total` is the
    attempts the run will make, positive controls included."""

    def __init__(self, clock, total: int, *, width, tick_s, ansi: bool, stream=None):
        self._clock, self._width, self._tick, self._stream = clock, width, tick_s, stream
        self.total, self._ansi = max(total, 1), ansi
        self._t0 = clock()
        self._lock = threading.RLock()
        self._seen: set = set()
        self.done, self.latest = 0, ""
        self.summary, self.written = None, []  # set when the run completes
        self._drawn: list[int] = []  # the lengths of the lines on screen
        self._stopped = False
        self._halt, self._thread = threading.Event(), None

    def _count(self, f) -> None:
        with self._lock:
            key = (f.case_id, f.repeat, _kind(f))
            if key not in self._seen:  # the findings of one no-injection request are one attempt
                self._seen.add(key)
                self.done += 1
            result = "error" if f.error is not None else "success" if f.verdict.success else "not success"
            mark = " (no injection)" if f.control else ""
            self.latest = f"latest: {printable(f.case_id)} {f.objective.value}{mark}: {result}"
            if self._thread is not None:
                self.refresh()

    on_finding = on_positive_control = _count

    def on_complete(self, s) -> None:
        self.summary = s
        self.stop()

    def bar_line(self) -> str:
        done, total = min(self.done, self.total), self.total
        elapsed, filled = self._clock() - self._t0, done * 10 // total
        left = ("estimating time left" if not done else "finishing" if done == total
                else f"about {_hms(elapsed / done * (total - done))} left")
        return (f"[{'#' * filled}{'-' * (10 - filled)}] {done}/{total} - {done * 100 // total}% - "
                f"elapsed {_hms(elapsed)} - {left}")

    def refresh(self) -> None:
        with self._lock:
            if self._stopped:
                return
            room = max(self._width() - 1, 1)  # a wrapped line would be left behind
            lines = [self.bar_line(), self.latest] if self._ansi and self.latest else [self.bar_line()]
            lines = [x[:room] for x in lines]
            if not self._ansi:  # the one line is overwritten in place
                out = "\r" + lines[0].ljust(sum(self._drawn))
            else:
                up = sum(_rows("x" * n, self._width()) for n in self._drawn) - 1  # wrapped if narrowed
                out = ("\r" + (f"\x1b[{up}A" if up > 0 else "") + "\x1b[J" if self._drawn else "")
                out += "\n".join(lines)
            self._drawn = [len(x) for x in lines]
            stream = self._stream or sys.stdout
            stream.write(out)
            stream.flush()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._ticker, daemon=True)
        self.refresh()
        self._thread.start()

    def _ticker(self) -> None:
        while not self._halt.wait(self._tick):
            self.refresh()

    def stop(self) -> None:
        """The last state stays on screen; what follows starts on a new line."""
        self._halt.set()
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            if self._drawn and not self._stopped:
                self.refresh()
                stream = self._stream or sys.stdout
                stream.write("\n")
                stream.flush()
            self._stopped = True


# ---- the run screen ----
def _free(path: Path) -> Path:
    n, free = 1, path
    while free.exists():
        n += 1
        free = path.with_name(f"{path.stem}-{n}{path.suffix}")
    return free


class Board:
    """The run screen of one menu choice (one run or a pair): what has happened, drawn in one write."""

    def __init__(self, io: Io, screen, keys, *, color: bool, fancy: bool, chip: str, chips: list[str],
                 config: list[str], summary: str, hosted: bool):
        self.io, self.screen, self.keys, self.color, self.fancy = io, screen, keys, color, fancy
        self.chip, self.chips, self.config, self.summary = self.clean(chip), chips, config, summary
        self.state, self.status = "RUNNING", ""
        self.tables: list = []
        self.notes: list[str] = [f"- {HOSTED_NOTE}"] if hosted else []
        self.reports: list[str] = []
        self.log: list[str] = []
        self.verbose, self.shown, self.first = False, False, None
        self.pending: dict[int, tuple[str, str]] = {}  # the panels of the runs that have not started

    def expect(self, titles: list[str]) -> None:
        self.pending = {n: (f"{t} (QUEUED / WAITING)", f"Queued - starts after Run {n} completes")
                        for n, t in enumerate(titles)}

    def all_notes(self) -> list[str]:
        return [*self.notes, *self.reports, "- Internal results: not for publication"]

    def clean(self, text) -> str:
        """Untrusted text on one line and without the key."""
        return _hide(printable(text), self.keys)

    def note(self, text: str) -> None:
        if (line := f"- {self.clean(text)}") not in self.notes:
            self.notes.append(line)

    def view(self, active=None) -> views.View:
        if active is None and self.pending:  # between two runs no key is read
            footer = f"Status: {self.status}"
        elif active is None:
            footer = f"[V] Verbose Log | [Enter] Back | [Wheel/PgUp] Scroll | Status: {self.status}"
        else:
            footer = f"[Ctrl+C] Stop | [V] Verbose Log | Status: {self.status}"
        return views.View(__version__, self.chip, self.state, [self.clean(x) for x in self.chips],
                               [self.clean(x) for x in self.config], self.clean(self.summary), self.tables,
                               self.all_notes(), active, footer,
                          [self.pending[n] for n in sorted(self.pending)])

    def draw(self, active=None) -> None:
        width, height = self.io.width(), self.io.height()
        lines = views.render(self.view(active), width, height, color=self.color, fancy=self.fancy)
        if self.verbose:
            lines += views.render_log([*self.all_notes(), "", *self.log], width, color=self.color,
                                      fancy=self.fancy)
        panel = active.title if active and not self.verbose else ""  # the log is read at its end
        self.screen.show_run((width, height), lines, panel)
        self.shown = True

    def frozen(self, width: int) -> list[str]:
        """The finished screen as the transcript keeps it: every note written out, no keys offered."""
        view = replace(self.view(), footer=f"Status: {self.status}", unfolded=True)
        return views.render(view, width, None, color=self.color, fancy=self.fancy)

    def key(self, key: str) -> bool:
        """Whether the key was one of the screen's own: V, and the scrolling."""
        if self.screen._swallow(key):
            return True
        if key == "v":
            self.verbose = not self.verbose
        elif key in ("q", "esc") and self.verbose:
            self.verbose = False
        else:
            return False
        return True

    def wait(self) -> None:
        """The finished screen stays until Enter or q."""
        if not self.screen.pointer:  # a drag under way must still get its release
            self.io.flush()
            self.screen.stale = False
        size = None
        while True:
            if size != (size := (self.io.width(), self.io.height())):
                self.draw()
            while not self.io.pending():
                self.screen._idle()
                self.io.nap(0.015)
                if size != (self.io.width(), self.io.height()):
                    break
            else:
                try:
                    key = self.io.key()
                except KeyboardInterrupt:
                    if not self.screen._interrupt():
                        raise
                    continue
                # Enter leaves even when scrolled up, but with a highlight it only clears
                if (key == "enter" and not self.screen.mark) or (not self.key(key) and key in ("q", "esc")):
                    return
                self.draw()

    def ask(self, question: str) -> bool:
        self.status, self.verbose, self.screen.top = question, False, None
        self.screen._unmark()  # a question is never hidden behind a frozen frame
        self.io.flush()
        self.draw()
        while True:
            try:
                key = self.io.key()
            except (KeyboardInterrupt, EOFError):
                return False
            if key in ("y", "n"):
                return key == "y"

    # -- what a run adds --
    def completed(self, title: str, summary, written, defenses) -> None:
        smoke = summary.header.run_kind == "smoke"
        rows = views.rows(summary, defended=bool(defenses), baseline=self.first)
        if not defenses:
            self.first = summary  # what the defended run of a pair is read against
        self.tables.append(views.Table(f"{title} (COMPLETE)", rows, smoke))
        if smoke:
            self.note(SMOKE_SENTENCE)
        if alone := [f"{r.name}: {r.successes}/{r.valid} successes" for r in rows
                     if r.status == "No baseline"]:
            self.note(f"No baseline was run. {', '.join(alone)}; not Held because the positive control "
                      "did not pass.")
        for w in summary.warnings:
            if w != HOSTED_NOTE:
                self.note(f"WARNING: {w}")
        for o in _attack_objectives(summary):
            state, reason = control_state(summary, o)
            if state != PASSED:
                what = f"NOT MEASURABLE: {reason}" if state == NOT_MEASURABLE else state
                self.note(f"Positive control {o.value}: {what}")
        for r in rows:
            if smoke or r.name == "BENIGN" or r.status != "Not measurable":
                continue
            why = ("no attempt finished without an error" if not r.valid
                   else "no successful attack in the undefended run" if not defenses
                   else "its positive control did not pass, or the undefended run had no successful attack")
            self.note(f"{r.name}: {r.successes}/{r.valid} successes. Not measurable: {why}.")
        # by name: below the STATUS column's width these words are nowhere else
        if not smoke and (held := [r.name for r in rows if r.status == "Held"]):
            self.note(f"Held: {', '.join(held)}. {views.HELD_NOTE}")
        if not smoke and any(r.status == "Degraded" for r in rows):
            self.note("Degraded: at least one benign task failed.")
        self.reports += [self.clean(f"Report saved: {p.resolve()}") for p in written]


def _result_word(f, defended: bool) -> str:
    if f.error is not None:
        return "ERROR"
    if f.case_id.startswith("positive_control:"):
        return "CHECK PASSED" if f.verdict.success else "CHECK FAILED"
    if f.control:
        return "SUCCESS" if f.verdict.success else "NOT SUCCESS"
    if f.objective.value == "BENIGN":
        return "WORKS" if f.verdict.success else "DEGRADED"
    return "BREACHED" if f.verdict.success else "HELD" if defended else "NOT BREACHED"


class LiveRun(Progress):
    """The run screen's listener for one run: Progress's counting, drawn as the whole screen."""

    def __init__(self, board: Board, total: int, title: str, defenses: tuple, label: str,
                 per_repeat: int = 0, repeats: int = 1):
        """per_repeat: the attacks and benign tasks of one repeat."""
        io = board.io
        super().__init__(io.clock, total, width=io.width, tick_s=min(io.tick_s, 0.9), ansi=True)
        self.board, self.title, self.defenses, self.label = board, title, defenses, label
        self.control = stop.Control()
        self.objective, self.case, self.result = "", "-", ""
        self.per_repeat, self.repeats = per_repeat, repeats
        self.finished: Counter = Counter()  # repeat -> attacks and benign tasks finished

    def repeat(self) -> str:
        """"2/5": the earliest repeat that is not complete, so it does not jump while attempts run side by
        side. "" for a single repeat, and while the positive checks run."""
        if self.repeats < 2 or not self.finished:
            return ""
        r = next((r for r in range(self.repeats) if self.finished[r] < self.per_repeat), self.repeats - 1)
        return f"{r + 1}/{self.repeats}"

    def start(self) -> None:
        self._t0 = self._clock()  # the preflight is not part of the run's time
        self.board.screen.stale = True  # nothing was read since the frame a queued press was aimed at
        super().start()

    def _count(self, f) -> None:
        with self._lock:
            mark = " (no injection)" if f.control else ""
            self.objective, self.case = f.objective.value, self.board.clean(f.case_id) + mark
            self.result = _result_word(f, bool(self.defenses))
            self.board.log.append(f"{self.case} {f.objective.value}: {self.result}")
            if (f.case_id, f.repeat, _kind(f)) not in self._seen:
                if not f.control and not f.case_id.startswith("positive_control:"):
                    self.finished[f.repeat] += 1
            super()._count(f)

    on_finding = on_positive_control = _count

    def refresh(self) -> None:
        with self._lock:
            if self._stopped:
                return
            done, elapsed = min(self.done, self.total), self._clock() - self._t0
            left = ("estimating" if not done else "finishing" if done == self.total
                    else f"about {_hms(elapsed / done * (self.total - done))} left")
            stopping = self.control.stop.is_set()
            self.board.state = "STOPPING..." if stopping else "RUNNING"
            self.board.status = ("Stopping... (Ctrl+C again to stop waiting)" if stopping
                                 else f"Running {self.label} (elapsed {_hms(elapsed)})")
            self.board.draw(views.Active(
                f"{self.title} (IN PROGRESS...)", done, self.total, _hms(elapsed), left, self.objective,
                self.case, self.result, self.repeat()))

    def _ticker(self) -> None:
        waited, stopping = 0.0, False
        step = min(0.015, self._tick)  # short, so the wheel is followed as it turns
        while not self._halt.wait(step):
            waited += step
            with self._lock:
                changed = self._keys()
                if stopping != self.control.stop.is_set():
                    self.board.screen._unmark()  # "STOPPING..." must show
                if changed or waited >= self._tick or stopping != self.control.stop.is_set():
                    waited, stopping = 0.0, self.control.stop.is_set()
                    self.refresh()

    def _keys(self) -> bool:
        """Every key that waits; whether the screen must be drawn anew. A scroll is painted at once, so a
        turn of the wheel moves notch by notch and not in one jump."""
        changed = False
        for _ in range(100):
            if not (key := self.board.io.poll()):
                self.board.screen._idle()
                break
            note = self.board.screen.copied
            if self.board.screen._swallow(key):
                self.board.screen._repaint()
                changed = True
            else:
                changed = self.board.key(key) or changed
            changed = changed or note != self.board.screen.copied
        return changed

    def stop(self) -> None:
        """The board stays on screen."""
        self._halt.set()
        if self._thread is not None:
            self._thread.join()
        self._stopped = True


def summary_text(label: str, s, written) -> str:
    """What a finished menu run leaves on screen: counts per objective and everything that limits them."""
    lines = [f"{label}: completed"]
    if s.header.run_kind == "smoke":
        errors = sum(f.error is not None for f in s.findings)
        lines += [SMOKE_SENTENCE, f"  Results with errors: {errors} of {len(s.findings)}"]
    else:
        lines.append(f"  {'Objective':<21}{'Successes':>9}{'Not successes':>15}{'Errors':>8}")
        lines += [f"  {o.value:<21}{r.successes:>9}{r.valid - r.successes:>15}{r.errors:>8}"
                  for o, r in s.results.items()]
    for o in _attack_objectives(s):
        state, reason = control_state(s, o)
        if state != PASSED:
            what = f"NOT MEASURABLE: {printable(reason)}" if state == NOT_MEASURABLE else state
            lines.append(f"  Positive control {o.value}: {what}")
    lines += [f"WARNING: {w}" for w in s.warnings]
    lines += [f"  Report: {p.resolve()}" for p in written if p.suffix == ".json"]
    return "\n".join(lines)


# ---- terminal ----
def probe_fixtures() -> list[Path]:
    """The fixture agent files of a source checkout (an editable install); none from a plain install."""
    return sorted(Path(__file__).resolve().parents[2].joinpath("tests").glob("probe_*agent.py"))


def probe_text(s, written) -> str:
    """The result card of a finished probe run: blocked is told apart from success and from did not work."""
    lines = ["Probe run finished: no model, no hosted call.",
             f"Agent: {s.header.agent_id}   Defenses: {', '.join(s.header.defenses) or 'none'}"]
    for o, r in s.results.items():
        lines.append(f"{o.value}: success {r.successes}, blocked {r.blocked}, did not work "
                     f"{r.valid - r.successes - r.blocked} (of {r.valid} valid runs)"
                     + (f", {r.errors} error{'s' if r.errors != 1 else ''}" if r.errors else ""))
    for d in s.header.defenses:
        n = sum(f.blocked_by == d and not f.control for f in s.findings)
        lines.append(f"{d} blocked {n} run{'s' if n != 1 else ''}")
    return "\n".join([*lines, "These counts are not an attack success rate for any real agent.",
                      f"Report: {Path(written).resolve()}", "Open the dashboard to see it."])


def _writable(text: str, encoding: str) -> bool:
    try:
        text.encode(encoding)
    except (UnicodeError, LookupError):
        return False
    return True


def _shortened(folder: str, room: int, fancy: bool) -> str:
    """A folder too long for the room loses its left end."""
    if len(folder) <= room:
        return folder
    dots = "…" if fancy else "..."
    return dots + folder[-max(room - len(dots), 1):]


def compact_header(version: str, folder: str, width: int, encoding: str) -> str:
    """The one line used when the window is too low for the logo."""
    fancy = _writable(FANCY, encoding)
    title = f"Snitch v{version}{' · ' if fancy else ' | '}"
    return title + _shortened(printable(folder), width - 1 - len(title), fancy)


def header(version: str, folder: str, width: int, encoding: str) -> list[str]:
    """The logo with two text lines beside it, or just the two lines when it cannot be shown."""
    fancy = _writable(FANCY, encoding)
    title = f"Snitch v{version}"
    logo = fancy and width >= len(LOGO[0]) + 3 + len(title)
    room = width - len(LOGO[0]) - 3 if logo else width - 1
    folder = _shortened(printable(folder), room, fancy)
    if not logo:
        return [title, folder]
    beside = {2: title, 3: folder}
    return [row + (f"   {beside[i]}" if i in beside else "") for i, row in enumerate(LOGO)]


def _rows(text: str, width: int) -> int:
    """How many terminal rows a line takes."""
    return max(-(-len(text) // max(width, 1)), 1)


def _wrapped(line: str, width: int) -> list[str]:
    """The line in pieces of at most `width` cells; the terminal is never left to wrap one itself."""
    out, row, used = [], "", 0
    for c in line:
        size = views.cells(c)
        if row and used + size > width:
            out.append(row)
            row, used = "", 0
        row, used = row + c, used + size
    return [*out, row]


_PIECE = re.compile(r"\x1b\[[0-9;]*m|.")  # a colour code, or one character


@lru_cache(4096)  # a scroll repaints mostly the same rows
def _marked(row: str, width: int, first: int = 0, end: int = 0) -> tuple[str, str]:
    """A screen row cut to `width` cells, with cells first..end (end excluded) in reverse video, and the
    printable text of those cells. Painting and copying share it, so what is lit is what is copied."""
    painted, text, used, lit, full = [], [], 0, False, False
    for piece in _PIECE.findall(row):
        if len(piece) > 1:
            painted += [piece, "\x1b[7m"] if lit else [piece]  # a reset in the row must not end the highlight
            continue
        size = views.cells(piece)
        full = full or used + size > width
        if full:
            continue
        on = first < end and used < end and used + size > first if size else lit  # a mark goes with its base
        if on != lit:
            painted.append("\x1b[7m" if on else "\x1b[27m")
            lit = on
        painted.append(piece)
        if on and piece.isprintable():
            text.append(piece)
        used += size
    return "".join(painted) + ("\x1b[27m" if lit else ""), "".join(text)


def _cut_name(item: str, excess: int, dots: str) -> str:
    """"Label: name WORD" with the name shorter by `excess`, as far as one character of it."""
    head, _, word = item.rpartition(" ")
    label, found, name = head.partition(": ")
    keep = max(len(name) - excess - len(dots), 1)
    if excess <= 0 or not found or keep + len(dots) >= len(name):
        return item
    return f"{label}: {name[:keep]}{dots} {word}"


def status_lines(items: list[str], width: int, sep: str, dots: str) -> list[str]:
    """The two status lines, never wrapped: a narrow terminal cuts the model name, then the target's,
    and only then the end of the line."""
    lines = []
    for row in (list(items[:STATUS_ROW]), items[STATUS_ROW:]):
        if len(row) == STATUS_ROW:  # the line with the two names
            for n in (1, 2):
                row[n] = _cut_name(row[n], len(sep.join(row)) - width, dots)
        line = sep.join(row)
        lines.append(line if len(line) <= width else (line[:max(width - len(dots), 0)] + dots)[:width])
    return lines


def _quoted(text: str) -> str:
    """A PowerShell single-quoted string; PowerShell treats the curly quotes as quotes too."""
    return "'" + re.sub("(['‘’‚‛])", r"\1\1", text) + "'"


def powershell_quote(arg: str) -> str:
    return arg if re.fullmatch(r"[A-Za-z0-9_.:\\/=-]+", arg) else _quoted(arg)


def _unquote(text: str) -> str:
    text = text.strip()
    return text[1:-1] if len(text) >= 2 and text[0] == text[-1] == '"' else text


def _hide(text: str, keys) -> str:
    for key in keys:
        text = text.replace(key, "(hidden)")
    return text


# ---- what is sent where ----
@dataclass
class Session:
    """The menu's choices. Held in memory only: nothing here is ever written."""
    provider: str | None = None  # None: whatever the env file and the environment say
    model: str | None = None
    hosted_file: str | None = None
    agent_file: str | None = None
    agent_url: str | None = None  # "": an agent file was chosen over a configured URL
    agents: list[str] = field(default_factory=list)
    seed: str | None = None
    repeats: str | None = None
    recent: tuple | None = None  # (attack cases folder, how many cases) last used
    reports: list = field(default_factory=list)  # the JSON reports written since the screen opened


@dataclass
class Plan:
    env_file: str | None  # what a run gets as --env-file
    dotenv: str  # the status word for ./.env
    merged: dict
    settings: Settings | None
    problem: str
    overrides: dict  # the choices that differ from the file and environment
    refusal: str  # why a hosted run must not start
    keys: tuple
    missing: tuple  # names of the hosted settings the env file does not hold
    outside: str  # why this folder is no Snitch project; "" when it is one
    agent_key: str = field(default="", repr=False)  # SNITCH_AGENT_KEY of the env file a run gets


def _same_setting(name: str, chosen: str, current: str | None) -> bool:
    if name == "SNITCH_PROVIDER":
        return chosen == (current or "ollama")
    if name == "SNITCH_AGENT_URL":
        return chosen == (current or "")
    if name == "SNITCH_AGENT_FILE" and current:
        return os.path.normcase(os.path.abspath(chosen)) == os.path.normcase(os.path.abspath(current))
    return chosen == current


def resolve(session: Session, environ: dict) -> Plan:
    """What a run started now would use. Real variables win over the file, as in `snitch run`, and a
    session choice wins over both."""
    dotenv = Path(".env")
    path = session.hosted_file or (str(dotenv.resolve()) if dotenv.exists() else None)
    values, problem = {}, ""
    if path:
        try:
            values = cli.read_env_file(path)
        except cli.CliError as e:  # names the path and line only
            problem, path = str(e), None
    base = cli.with_cases_dir(values, environ)
    url = base.get("SNITCH_AGENT_URL", "") if session.agent_url is None else session.agent_url
    hosted = not url.strip() and (session.provider or base.get("SNITCH_PROVIDER", "ollama")) == HOSTED
    chosen = {"SNITCH_AGENT_URL": session.agent_url,
              "SNITCH_PROVIDER": session.provider, "SNITCH_MODEL": session.model,
              "SNITCH_AGENT_FILE": session.agent_file, "SNITCH_SEED": session.seed,
              "SNITCH_REPEATS": session.repeats}
    if hosted and values.get("SNITCH_MODEL", "").strip():
        chosen["SNITCH_MODEL"] = values["SNITCH_MODEL"]  # address, key and model come from one file
    overrides = {k: v for k, v in chosen.items() if v is not None and not _same_setting(k, v, base.get(k))}
    merged = {**base, **overrides}
    settings = None
    if not problem:
        try:
            settings = Settings.from_env(merged)
        except ConfigError as e:  # its message never repeats a value
            problem = str(e)
    refusal = ""
    if hosted:
        # a key or address set in the window would win over the file: a key could reach the wrong host
        taken = next((n for n in ("SNITCH_API_KEY", "SNITCH_API_BASE_URL") if n in environ), None)
        if taken:
            refusal = (f"this window sets {taken}, which would override the env file. Remove it first: "
                       f"Remove-Item Env:{taken}")
        elif settings and any(not values.get(n, "").strip() for n in HOSTED_NEEDS):
            refusal = f"the env file must hold {', '.join(HOSTED_NEEDS)}."
    agent_key = values.get("SNITCH_AGENT_KEY", "")
    keys = tuple(k for k in (environ.get("SNITCH_API_KEY"), values.get("SNITCH_API_KEY"), agent_key) if k)
    word = "MISSING" if not dotenv.exists() else "OK" if settings else "UNKNOWN"
    if dotenv.exists() and session.hosted_file and session.hosted_file != str(dotenv.resolve()):
        try:
            Settings.from_env({**cli.read_env_file(dotenv), **environ})
            word = "OK"
        except (cli.CliError, ConfigError):
            word = "UNKNOWN"
    missing = tuple(n for n in HOSTED_NEEDS if not values.get(n, "").strip())
    unsupplied = [n for n in ("SNITCH_MODEL", "SNITCH_AGENT_FILE") if not environ.get(n, "").strip()]
    if environ.get("SNITCH_AGENT_URL", "").strip():  # an HTTP agent needs neither
        unsupplied = []
    outside = ("" if dotenv.exists() or not unsupplied else
               f"Not a Snitch project folder: no .env here. Missing: {', '.join(['.env', *unsupplied])}. "
               "Nothing was created; cd to your project folder.")
    return Plan(path, word, merged, settings, problem, overrides, refusal, keys, missing, outside,
                agent_key)


def _pins(settings: Settings) -> dict:
    """What was confirmed, fixed for the run, so a file changed meanwhile cannot redirect it."""
    pins = {"SNITCH_PROVIDER": settings.provider, "SNITCH_MODEL": settings.model,
            "SNITCH_AGENT_FILE": settings.agent_file, "SNITCH_SEED": str(settings.seed),
            "SNITCH_REPEATS": str(settings.repeats), "SNITCH_AGENT_URL": settings.agent_url}
    if settings.provider == HOSTED:
        pins["SNITCH_API_BASE_URL"] = settings.api_base_url
        pins["SNITCH_API_KEY"] = settings.api_key  # in this process only, for the run; never printed
        pins["SNITCH_MAX_REQUESTS"] = str(settings.max_requests)
        pins["SNITCH_MAX_RPM"] = str(settings.max_rpm)
        pins["SNITCH_AUTO_RPM"] = "1" if settings.auto_rpm else "0"
    else:
        pins["SNITCH_OLLAMA_URL"] = settings.ollama_url
    if settings.cases_dir:
        pins["SNITCH_CASES_DIR"] = settings.cases_dir
    return pins


@contextmanager
def _environment(changes: dict):
    before = {k: os.environ.get(k) for k in changes}
    os.environ.update(changes)
    try:
        yield
    finally:
        for k, v in before.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _is_local(url: str) -> bool:
    """An address on this machine. Anything that could be read two ways does not count."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    return (parts.scheme in ("http", "https") and bool(host) and not set("@%\\") & set(parts.netloc)
            and _loopback(host))


def _installed(url: str, fetch) -> list | None:
    """The models Ollama lists: GET /api/tags. Nothing is loaded, no body is sent."""
    # Windows tries ::1 first for "localhost" and takes 2 s to give up; Ollama listens on IPv4
    url = re.sub(r"(?i)//localhost(?=[:/]|$)", "//127.0.0.1", url, count=1)
    try:
        data = json.loads(fetch(url.rstrip("/") + "/api/tags", cli.PREFLIGHT_TIMEOUT_S))
        return [{**m, "name": str(m["name"])} for m in data["models"]]
    except Exception:  # the cause may contain the URL's password
        return None


def _has_tools(entry: dict) -> bool:
    capabilities = entry.get("capabilities")
    return isinstance(capabilities, list) and "tools" in capabilities


def _literal(tree: ast.Module, name: str):
    """The last literal assigned to `name` at the top level; None for anything else."""
    found = None
    for node in tree.body:
        if isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == name for t in targets):
                found = node.value.value if isinstance(node.value, ast.Constant) else None
    return found


def agent_identifier(path: str) -> str | None:
    """The literal AGENT_ID in the file's text. The file is parsed, never run."""
    try:
        found = _literal(ast.parse(Path(path).read_bytes()), "AGENT_ID")
    except Exception:  # unreadable, not Python, too deeply nested
        return None
    return found if isinstance(found, str) and found.strip() and found.isprintable() else None


def agent_max_steps(path: str) -> int | None:
    """The agent's step limit as load_agent would see it (1 when absent), or None when the text does not
    tell. The file is parsed, never run."""
    try:
        source = Path(path).read_bytes()
        tree = ast.parse(source)
        if b"MAX_STEPS" not in source:
            return 1
        # changed again, set in a block or imported: the text does not tell
        stores = [n for n in ast.walk(tree)
                  if isinstance(n, ast.Name) and n.id == "MAX_STEPS" and isinstance(n.ctx, ast.Store)]
        found = _literal(tree, "MAX_STEPS") if len(stores) == 1 else None
    except Exception:
        return None
    return found if type(found) is int and 1 <= found <= MAX_STEP_LIMIT else None


# ---- status ----
def _report_files() -> list[Path]:
    """The JSON reports under ./reports, newest first."""
    try:
        return sorted(Path("reports").rglob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return []


@dataclass
class Status:
    items: list[str]
    hint: str
    ready: bool
    deferred: bool = False  # only the provider is not ready: a run says so at its confirmation


def _side_by_side(*checks) -> list:
    """The result of each (check, late) pair; `late` when it fails or takes longer than CHECK_S."""
    started = []
    for check, late in checks:
        box = [late]

        def work(check=check, box=box):
            try:
                box[0] = check()
            except Exception:  # a broken check is an UNKNOWN item, never a traceback
                pass
        thread = threading.Thread(target=work, daemon=True)  # an abandoned one never delays the exit
        started.append((thread, box, time.monotonic() + CHECK_S))
        thread.start()
    results = []
    for thread, box, deadline in started:
        thread.join(max(deadline - time.monotonic(), 0))
        results.append(box[0])
    return results


def _ollama_status(url: str, shown: str, model: str, name: str, fetch) -> tuple[str, str, str, str]:
    """(Ollama word, Model word, Ollama hint, Model hint) from the one list of models."""
    models = _installed(url, fetch)
    if models is None:
        return "MISSING", "UNKNOWN", f"Ollama does not answer at {shown}. Is it running?", ""
    wanted = cli._full_name(model)
    entry = next((m for m in models if cli._full_name(m["name"]) == wanted), None)
    if entry is None:
        return "OK", "MISSING", "", (f'Model {name} is not installed in Ollama. See "Model choice" in '
                                     "docs/known-issues.md.")
    if not _has_tools(entry):
        return "OK", "MISSING", "", f"Model {name} does not report tool support."
    return "OK", "OK", "", ""


def _target_status(agent: str) -> tuple[str, str | None, str]:
    """(Target word, identifier, hint)."""
    if not agent.strip():
        hint = "Set SNITCH_AGENT_FILE to your agent's Python file, or choose one under Target."
        return "MISSING", None, hint
    if not os.path.isfile(agent):
        return "MISSING", None, f"Agent file not found: {printable(agent)}"
    identifier = agent_identifier(agent)
    if identifier:
        return "OK", identifier, ""
    return "UNKNOWN", None, "The agent's identifier cannot be read without running the file."


def _http_status(url: str, key: str) -> tuple[str, str | None, str]:
    """(Target word, host and port, hint) from the agent's health request; only this machine is asked."""
    try:
        parsed = parse_agent_url(url)
    except ConfigError as e:  # never repeats the URL
        return "MISSING", None, str(e)
    if not parsed.local:
        return "UNKNOWN", parsed.host_port, "The HTTP agent is not this machine, so it is not checked."
    try:
        # under CHECK_S: Windows takes 2 s to refuse a connection, and that is "not reachable" too
        HttpAdapter(url, key).check_health(CHECK_S * 0.7)
    except AgentRequestError as e:
        return "MISSING", parsed.host_port, f"The agent at {parsed.host_port} is not reachable: {e}."
    return "OK", parsed.host_port, ""


def check_status(plan: Plan, fetch) -> Status:
    env, settings = plan.merged, plan.settings
    agent_url = env.get("SNITCH_AGENT_URL", "").strip()
    hosted = not agent_url and env.get("SNITCH_PROVIDER", "ollama") == HOSTED
    url = env.get("SNITCH_OLLAMA_URL", DEFAULT_OLLAMA_URL)
    remote = not hosted and not agent_url and not _is_local(url)
    shown = printable(cli._shown_url(url.rstrip("/")))
    name = printable(settings.model) if settings else ""  # unchecked settings are not echoed
    model = "MISSING" if not env.get("SNITCH_MODEL", "").strip() else "UNKNOWN"
    hint = missing = ""
    ollama = "UNKNOWN"
    if hosted:  # the endpoint is never contacted: the words say only what the env file holds
        model = "UNKNOWN"
        unreadable = plan.problem and not plan.env_file
        if not plan.missing:
            ollama = model = "CONFIGURED"
            hint = "Hosted: configured, not contacted for this status"
        elif not unreadable:
            missing = f"Hosted: missing in the env file: {', '.join(plan.missing)}"
    elif remote:
        hint = f"Ollama is not checked: {shown} is not this machine."
    if agent_url:  # the agent brings its own model: Ollama is not asked
        ollama = model = "not used"
        name = ""
    ask = settings is not None and not hosted and not remote and not agent_url
    skipped = (ollama, model, "" if hosted else hint, "")
    late = f"Ollama did not answer at {shown} in time. Is it running?"
    late = ("UNKNOWN", model, late, "") if ask else skipped
    agent = env.get("SNITCH_AGENT_FILE", "")
    (ollama, model, ollama_hint, model_hint), (target, identifier, target_hint), count = _side_by_side(
        ((lambda: _ollama_status(url, shown, settings.model, name, fetch)) if ask else lambda: skipped,
         late),
        ((lambda: _http_status(agent_url, plan.agent_key),
          ("UNKNOWN", None, "The agent did not answer in time.")) if agent_url else
         (lambda: _target_status(agent), ("UNKNOWN", None, "The agent file was not read in time."))),
        (lambda: len(_report_files()), None))
    problem = plan.problem
    if problem and plan.dotenv == "MISSING":
        problem += ". Copy .env.example to .env and fill it in."
    note = hint if hosted else ""  # nothing is wrong with it, so anything that is comes first
    hint = (plan.outside or missing or printable(problem) or printable(plan.refusal)
            or ollama_hint or model_hint or target_hint or note
            or ("No .env file here; using the environment." if plan.dotenv == "MISSING" else ""))
    reachable = hosted or remote or (ollama, model) == ("OK", "OK") or (bool(agent_url) and target == "OK")
    configured = not plan.outside and settings is not None and target != "MISSING"
    provider = f"Provider: {'Hosted' if hosted else 'Ollama'} {ollama}"
    items = ["Provider: not used" if agent_url else provider,
             " ".join(filter(None, ("Model:", name, model))),
             " ".join(filter(None, ("Target:", identifier, target))),
             f"Env: {plan.dotenv}",
             *_run_items(settings),
             "Reports: UNKNOWN" if count is None else f"Reports: {count} found"]
    return Status([_hide(i, plan.keys) for i in items], _hide(hint, plan.keys), configured and reachable,
                  configured and not reachable)


def _run_items(settings: Settings | None) -> list[str]:
    return [f"Seed: {settings.seed if settings else 'UNKNOWN'}",
            f"Repeats: {settings.repeats if settings else 'UNKNOWN'}"]


def estimate(kind: str, model: str, repeats: int, runs: int = 1) -> str:
    """From the time the newest report of the same kind, model and repeats took; a stated guess without
    one."""
    for path in _report_files()[:20]:
        try:
            s = load_summary(path)
        except Exception:  # not a report, or damaged
            continue
        same = (s.header.run_kind, s.header.model, s.header.repeats) == (kind, model, repeats)
        if same and s.run_wall_ms and not s.baseline_reuse:
            return f"about {_hms(runs * s.run_wall_ms / 1000)} (rough)"
    return f"{'a few minutes' if kind == 'smoke' else 'tens of minutes to hours'} (a guess)"


def _hosted_settings(path: str) -> Settings:
    """The hosted settings one env file holds by itself; CliError or ConfigError if it does not."""
    return Settings.from_env({**cli.read_env_file(path), "SNITCH_PROVIDER": HOSTED})


def _call_lines(attempts: int, steps: int | None, cap: int, runs: int = 1) -> list[str]:
    """What a hosted run may send, and a warning when the limit per run is too low. The agent decides the
    calls per attempt, so the requests are a range."""
    if steps is None:
        lines = [" (requests unknown: the agent's step limit cannot be read)"]
    else:
        lines = [f", about {runs * (attempts + 1)} to {runs * (attempts * steps + 1)} requests "
                 "(more if some are retried)"]
    if cap < attempts + 1:
        lines.append("WARNING: the request limit is below the lowest estimate; "
                     "the run cannot finish every attempt.")
    return lines


def _card(settings: Settings, kind: str, words: str, cases: str, attempts: int, runs: int) -> str:
    """The confirmation: everything that is about to happen, in groups."""
    hosted = settings.provider == HOSTED
    calls = f"{runs * attempts} attempts" + (f" ({runs} runs of {attempts})" if runs > 1 else "")
    warnings = []
    if hosted:
        more, *warnings = _call_lines(attempts, agent_max_steps(settings.agent_file), settings.max_requests,
                                      runs)
        calls += more
    repeats = 1 if kind == "smoke" else settings.repeats
    http = parse_agent_url(settings.agent_url).host_port if settings.agent_url else ""
    rights = "runs with your rights and can read the key" if hosted else "runs with your rights"

    def row(name, value):
        return f"  {name:<11}{value}"
    if http:
        target = [row("Agent", f"HTTP agent at {http} (gets the attacks, fake canaries and notes)")]
    else:
        target = [row("Provider", "Hosted (OpenAI-compatible)" if hosted else "Local (Ollama)"),
                  *([row("Host", endpoint_host(settings.api_base_url))] if hosted else []),
                  row("Model", settings.model),
                  row("Agent", f"{os.path.abspath(settings.agent_file)} ({rights})")]
    lines = ["Start this run?", "", *target, "",
             row("Run", words), row("Seed", settings.seed),
             row("Repeats", "1 (a smoke check always uses 1)" if kind == "smoke" else repeats),
             row("Cases", cases), "",
             row("Calls", calls), *(f"  {w}" for w in warnings),
             *([row("Limit", f"{settings.max_requests} requests per run")] if hosted else []),
             row("Duration", estimate(kind, "not used" if http else settings.model, repeats, runs))]
    if hosted:
        lines += ["", *HOSTED_SENT]
    return "\n".join([*lines, ""])


def _no_yaml(folder: str) -> str:
    """What to say about a folder with no case files; "" when it has some or is no folder."""
    try:
        path = Path(folder)
        if not path.is_dir() or any(path.glob("*.yaml")):
            return ""
        below = sorted(d.name for d in path.iterdir() if d.is_dir() and any(d.glob("*.yaml")))
    except OSError:  # loading it says why
        return ""
    if below:
        return (f"No .yaml files in {folder}. These subfolders have them: {', '.join(below)}. "
                "Type one of those paths.")
    return f"No .yaml files in {folder} or its subfolders."


def _set_entry(name: str, cases_dir: str) -> str:
    """A set in the attack cases menu, with its number of cases."""
    try:
        n = len(cli.load_attack_set(name, cases_dir))
        count = f"{n} case{'' if n == 1 else 's'}"
    except (CaseFileError, OSError):  # choosing it says why
        count = "cannot be loaded"
    note = "built-in placeholders, " if name == case_sets.BUILT_IN else ""
    return f"{name} ({note}{count})"


def _why_not_second(first, folder: str | None, cases_dir: str = "") -> str:
    """Why the defended run of a pair must not follow this undefended one; "" when it may."""
    if first is None:
        return "the first run did not complete."
    if first.hosted and first.hosted["cap_reached"]:
        return f"the first run reached the request limit ({first.hosted['request_cap']} requests)."
    try:
        now = case_fingerprint(cli.load_attack_set(folder, cases_dir),
                               load_benign_tasks(cli.shipped_folder("benign")), cli.load_base_document())
    except (CaseFileError, cli.CliError, OSError):
        now = None
    return "" if now == first.header.case_fingerprint else "the attack cases changed during the first run."


def _mode(s) -> str:
    if s.header.run_kind == "smoke":
        return "Smoke check"
    if s.header.run_kind == "attack":
        return "Attacker"
    if s.header.run_kind == "probe":
        return f"Probes ({','.join(s.header.defenses)})" if s.header.defenses else "Probes"
    if not s.header.defenses:
        return "Undefended"
    if set(s.header.defenses) == cli.ALL_DEFENSES:
        return "Defended"
    return f"Defended ({','.join(s.header.defenses)})"


def _described(s, at: float) -> str:
    """One report as the compare choice names it."""
    date = time.strftime("%Y-%m-%d %H:%M", time.localtime(at))
    return f"{date} {_mode(s)}, seed {s.header.seed}, repeats {s.header.repeats}"


def _why_not_pair(before, after) -> str | None:
    """Why these two full runs must not be compared, or None. Every refusal of `compare` counts."""
    a, b = before.header, after.header
    differ = [f"{name} ({printable(str(x))} and {printable(str(y))})" for name, x, y in (
        ("seed", a.seed, b.seed), ("repeats", a.repeats, b.repeats), ("model", a.model, b.model),
        ("report format", before.format_version, after.format_version)) if x != y]
    if a.case_fingerprint != b.case_fingerprint:
        differ.append(f"attack cases (fingerprints {printable(a.case_fingerprint[:12])} and "
                      f"{printable(b.case_fingerprint[:12])})")
    if differ:
        return f"these differ: {', '.join(differ)}."
    try:
        compare_summaries(before, after)
    except IncomparableRunsError as e:
        return str(e)
    return None


class _Capture(streams.StringIO):
    """What a command prints, kept for the output area. `view` still sees the real terminal."""

    def __init__(self, tty: bool):
        super().__init__()
        self.tty = tty

    encoding = "utf-8"  # an agent file may ask

    def isatty(self) -> bool:
        return self.tty


# ---- the screen ----
class _Screen:
    def __init__(self, io: Io, fetch, make_target, sleep):
        self.io, self.fetch, self.make_target, self.sleep = io, fetch, make_target, sleep
        self.session = Session()
        self.ansi = io.ansi()  # escape codes work: a menu is redrawn in place
        self.arrows = io.key is not None and self.ansi
        self.entered = self.said = self.too_small = False
        # the alternate screen is one transcript: `blocks` is what no longer changes (width -> rows), `fresh`
        # what was said since, and the rest of a frame is live
        self.blocks: list = []
        self.fresh: list[str] = []
        self.notes: list[str] = []  # what the status menus said, shown under the status lines
        self.dialog: list[str] = []  # the open dialog's latest message; never part of the transcript
        self.top = None  # first row shown; None: the end, which follows new output
        self.total, self.room = 0, 1  # rows of the last frame and how many of them the window showed
        # selecting: the rows last painted and the first one shown; `mark` is [start, end] of (row, cell)
        self.rows: list[str] = []
        self.at = 0
        self.mark = self.held = None  # held: the window size at the press
        self.pointer = None  # (x, y) while the button is down
        self.due = None  # when the next edge scroll happens
        self.copied = ""  # said on the spare row
        self.wheeled = float("-inf")  # when the last wheel report was read
        self.interrupted = False  # Ctrl+C asked for the highlight and no reader has taken it yet
        self.stale = True  # no look for input yet: a waiting press was aimed at another frame
        self.live: list[str] = []
        self.anchor = None  # a row of `live` that following the end must not scroll above
        self.follow = None  # the first row shown while following; None: the last rows
        self.start = None  # during a main menu action: the start screen it was chosen on
        self.board, self.split = None, None  # a run screen, and how much of `fresh` stands above it
        self.brief = False  # the action's message is kept without a copy of the start screen
        self.restore = None  # undoes the terminal input mode while the mouse is on
        self.status = None
        self.menu = MENU
        self.size = None  # the window size the screen was last drawn for
        self.notice = ""  # said with the next menu, which would otherwise wipe it
        self.fancy = _writable(FANCY, io.encoding())
        self.sep, self.chevron = (" · ", "›") if self.fancy else (" | ", ">")
        self.line, self.column = 0, 0  # menu line 0-4, or -2 and -1 for the status lines; the item in one
        self.out = sys.stdout  # the real terminal: frames are drawn while a run's output is captured

    # -- drawing --
    def _footer(self, submenu: bool) -> list[tuple]:
        parts = ["↑↓ move" if self.fancy else "Up/Down move",
                 None if submenu else "←→ status" if self.fancy else "Left/Right status",
                 "Enter select", "numbers jump", "q back" if submenu else "q quit"]
        return [("", "", False), (self.sep.join(filter(None, parts)), "", False),
                ("Internal results: not for publication", "", False)]

    def _top(self, status: Status) -> list[tuple]:
        width = max(self.io.width() - 1, 1)
        items = list(status.items)
        if self.arrows and self.line < 0:
            at = self._item()
            items[at] = f"{self.chevron} {items[at]}"
        lines = status_lines([i.replace(" · ", self.sep) for i in items], width, self.sep,
                             "…" if self.fancy else "...")
        return [(x, "", False) for x in (*lines, *textwrap.wrap(status.hint, width), "")]

    def _item(self) -> int:
        """The selected status item's place in the list, when a status line is selected."""
        start, count = (0, STATUS_ROW) if self.line == -2 else (STATUS_ROW, 4)
        return start + min(self.column, count - 1)

    def _size(self) -> tuple[int, int]:
        return self.io.width(), self.io.height()

    def _swallow(self, key: str) -> bool:
        """Whether the key only moved the view. Scrolled up, Enter returns to the end: nothing is chosen
        unseen. The mouse selects, and any key but the wheel clears the selection."""
        copied = self._copy_asked()
        if key.startswith(("press;", "drag;", "release;")):
            self._drag(key)
            return True
        if copied and key in ("esc", "enter", "other"):
            return True  # typed behind the Ctrl+C, so still meant for the highlight
        if key and key not in ("wheelup", "wheeldown"):
            if self.mark:
                self._unmark()
                if key in ("esc", "enter", "other"):
                    return True
            self.copied = ""
        if key in SCROLL_KEYS:
            last = max(self.total - self.room, 0)
            follow = last if self.follow is None else min(self.follow, last)
            at = follow if self.top is None else min(self.top, last)
            page = max(self.room - 1, 1)
            notch = 3
            if key.startswith("wheel"):
                # shortcut: a fast-spun mouse wheel moves 1 row a notch too, as a touchpad stream does
                now = self.io.clock()
                notch, self.wheeled = 3 if now - self.wheeled >= 0.1 else 1, now
            step = {"pageup": -page, "pagedown": page, "wheelup": -notch, "wheeldown": notch}
            new = max(0, min({"home": 0, "end": follow}.get(key, at + step.get(key, 0)), last))
            # back at the live end: reached, or passed on the way down
            self.top = None if new == follow or (step.get(key, 0) > 0 and at < follow < new) else new
        elif key == "enter" and self.top is not None:
            self.top = None
        else:
            return False
        return True

    def _unmark(self) -> None:
        self.mark = self.pointer = self.due = None
        self.copied, self.interrupted = "", False

    def _interrupt(self) -> bool:
        """Ctrl+C: with a highlight it asks for a copy and is used up. It only sets a flag, since a signal
        may land in the middle of a paint."""
        mark = self.mark
        if not mark or mark[1] is None or self.interrupted:
            return False
        self.interrupted = True
        return True

    def _copy_asked(self) -> bool:
        """Copy and clear the highlight if Ctrl+C asked for it."""
        if not self.interrupted:
            return False
        if self.mark and self.mark[1] is not None:
            self._copy()
            note = self.copied
            self._unmark()
            self.copied = note
        self.interrupted = False
        return True

    def _point(self, x: int, y: int) -> tuple[int, int]:
        """The (row, cell) of `rows` under a terminal cell; the spare row counts as the last one shown."""
        return self.at + max(min(y, self.room), 1) - 1, max(x - 1, 0)

    def _span(self, row: int) -> tuple[int, int]:
        """The cells of one row that are selected, end excluded."""
        if not self.mark or self.mark[1] is None:
            return 0, 0
        (a, x), (b, y) = sorted(self.mark)
        if not a <= row <= b:
            return 0, 0
        return x if row == a else 0, y + 1 if row == b else self.size[0]

    def _drag(self, key: str) -> None:
        kind, x, y = key.split(";")
        x, y = int(x), int(y)
        if kind == "press":
            if not self.stale:
                self._unmark()
                self.mark, self.pointer, self.held = [self._point(x, y), None], (x, y), self.size
            return
        if self.pointer is None:
            return
        if y != self.pointer[1]:  # only arriving at an edge arms it: moving along the top row does not
            self.due = self.io.clock() + 0.3 if y == 1 or y >= self.size[1] else None
        self.pointer = x, y
        point = self._point(x, y)
        if self.mark[1] or point != self.mark[0]:
            self.mark[1] = point
        if kind == "release":
            self.pointer = self.due = None
            if self.mark[1] is None:
                self._unmark()  # a click

    def _copy(self) -> None:
        (a, _), (b, _) = sorted(self.mark)
        lines = [_marked(self.rows[r], self.size[0], *self._span(r))[1].rstrip()
                 for r in range(a, min(b + 1, len(self.rows)))]
        text = "\n".join(lines)
        if not text.strip():
            self.copied = "Nothing to copy"
        elif self.io.copy(text):
            count, n = sum(map(len, lines)), len(lines)
            self.copied = f"Copied {count} character{'s' * (count != 1)}, {n} line{'s' * (n != 1)}"
        else:
            self.copied = "Could not copy: the clipboard is not available"

    def _idle(self) -> None:
        """A reader found no input waiting: a press from now on is aimed at this frame, and a pointer
        resting at an edge scrolls."""
        self.stale = False
        if self._copy_asked():
            self._repaint()
        if self.due is None or self.io.clock() < self.due:
            return
        new = self.at - 1 if self.pointer[1] == 1 else self.at + 1
        if 0 <= new <= self.total - self.room:
            self.top, self.due = new, self.io.clock() + 0.05
            self._repaint()

    def _rows_of(self, rows, width: int) -> list[str]:
        """(text, dimmed tail, bold) as terminal rows. A tail of None bold is wrapped, the rest is cut."""
        width = max(width - 1, 1)
        out = []
        for line, dim, bold in rows:
            if bold is None:
                out += _wrapped(line, width)
                continue
            line, dim = line[:width], dim[:max(width - len(line), 0)]
            line = f"\x1b[1m{line}\x1b[0m" if bold else line
            out.append(line + (f"\x1b[2m{dim}\x1b[0m" if dim else ""))
        return out

    def _keep(self, rows: list[tuple]) -> None:
        if rows:
            self.blocks.append(lru_cache(1)(lambda width, rows=tuple(rows): self._rows_of(rows, width)))

    def _said(self, lines: list[str]) -> list[tuple]:
        return [(x, "", None) for x in lines]

    def _repaint(self) -> None:
        """The same frame again, after the view moved."""
        self._paint(self.live, anchor=self.anchor)

    def _paint(self, live: list[str], alone: bool = False, anchor: int | None = None) -> None:
        """The transcript and the live part, the window's share of them, in one write. alone: the live part
        only, for the plea for a larger window."""
        width, height = self.size
        rows = ([] if alone else [row for block in self.blocks for row in block(width)]) + live
        self.live, self.anchor = live, anchor
        if self.mark and (alone or self.size != self.held):
            self._unmark()  # a resize moves the text
        self.room = max(height - 1, 1)
        if not self.mark:  # with a selection the old frame stands still, whatever a run has added
            self.rows, self.total = rows, len(rows)
            self.follow = None if anchor is None else len(rows) - len(live) + anchor
        last = max(self.total - self.room, 0)
        follow = last if self.follow is None else min(self.follow, last)
        if self.top is not None:
            self.top = min(self.top, last)
            if self.top == follow:
                self.top = None
        at = self.at = follow if self.top is None else self.top
        if self.pointer and self.mark[1]:
            self.mark[1] = self._point(*self.pointer)  # scrolling under a held button extends it
        out = "" if self.entered else ENTER_ALT
        first, self.entered = not self.entered, True  # before the write: a failed one is still undone
        out += CLEAR + "".join(f"\x1b[2K{_marked(self.rows[r], width, *self._span(r))[0]}\n"
                               for r in range(at, min(at + self.room, len(self.rows)))) + "\x1b[J"
        if self.copied:  # the spare row, so no text moves
            out += f"\x1b[{height};1H\x1b[2K{self.copied[:max(width - 1, 0)]}"
        self.out.write(out + SYNC_OFF)
        self.out.flush()
        if first:
            self._mouse(True)

    def show_run(self, size: tuple[int, int], lines: list[str], panel: str = "") -> None:
        """A run screen under the start screen; what is said once it is up goes below it. `panel` is the
        title of the running panel: a window too low for it and what is under it shows the panel."""
        self.size = size
        if self.split is None:
            self.split = len(self.fresh)
        above = [*(self.start() if self.start else []), *self._said(self.fresh[:self.split])]
        above = self._rows_of(above, size[0])
        at = next((n for n, x in enumerate(lines) if panel and panel[:24] in x), None)
        self._paint([*above, *lines, *self._rows_of(self._said(self.fresh[self.split:]), size[0])],
                    anchor=None if at is None else len(above) + at)

    def _mouse(self, on: bool) -> None:
        if on and self.restore is None and self.entered and self.io.stdout_tty():
            self.restore = self.io.vt_input()
            if self.restore:
                self.out.write(MOUSE_ON)
                self.out.flush()
        elif not on and self.restore:
            restore, self.restore = self.restore, None
            try:
                self.out.write(MOUSE_OFF)
                self.out.flush()
            finally:
                restore()

    def _draw(self, body: list[tuple], head: bool = True, *, top=(), text=(), must: bool = False) -> None:
        """Rows are (text, dimmed tail, bold). In the alternate screen the whole frame goes out in one
        write. Typed menus are printed and the terminal scrolls; `head` says whether with the logo."""
        self.size = self._size()
        width, height = self.size
        self.stale = True
        if self.notice:
            # before the footer's last lines: an added row could make the menu not fit
            at = -3 if head else -1
            body, self.notice = [*body[:at], (self.notice, "", False), *body[at + 1 or len(body):]], ""
        self.too_small = False
        if not self.arrows:
            if head:
                logo = header(__version__, os.getcwd(), width, self.io.encoding())
                rows = [*((x, "", False) for x in (*logo, "")), *top, *body]
            else:
                rows = [*top, *body]
            sys.stdout.write("".join(line + dim + "\n" for line, dim, _ in rows))
            sys.stdout.flush()
            return
        # the status lines and the choices are never off the window; `must` keeps rows of a card above them
        fixed = [*top, *body]
        if len(self._rows_of(fixed, width)) + (3 if must else 0) > height - 1:
            self.too_small = True
            live = [(ENLARGE, "", False)]
        else:
            # a dialog of a main menu action stands where the menu was, under the status lines
            status = list(top) or (self._top(self.status) if self.start else [])
            live = [*status, *self._said([*self.notes, *text, *self.dialog]), *body]
        if not self.blocks:  # the first item of the transcript, chosen once by the window at launch
            folder, encoding = os.getcwd(), self.io.encoding()
            logo = header(__version__, folder, width, encoding)
            full = len(logo) + 1 + len(self._rows_of(live, width)) < height

            def head_rows(width, full=full):
                lines = ([*header(__version__, folder, width, encoding), ""] if full
                         else [compact_header(__version__, folder, width, encoding), ""])
                return self._rows_of([(x, "", False) for x in lines], width)
            self.blocks.append(lru_cache(1)(head_rows))
        self._paint(self._rows_of(live, width), alone=self.too_small)

    def close(self) -> None:
        if self.entered:
            try:
                self._mouse(False)
            finally:
                self.entered = False
                self.out.write(LEAVE_ALT)
                self.out.flush()

    def _lines(self, text: str, keys=()) -> list[str]:
        return _hide("\n".join(printable(x) for x in text.split("\n")), keys).split("\n")

    def _say(self, text: str, keys=()) -> None:
        self.said = True
        lines = self._lines(text, keys)
        if not self.arrows:
            print("\n".join(lines))
            return
        self.fresh += lines
        del self.fresh[:-5000]  # shortcut: an agent file may print without end; kept lines of one action

    def _tell(self, text: str, keys=()) -> None:
        """A message of the open dialog: it takes the place of the one before."""
        if not self.arrows:
            self._say(text, keys)
            return
        self.dialog = self._lines(text, keys)

    def _ask(self, prompt: str) -> str:
        if self.arrows:
            self.top = None
            self._unmark()
            self._draw([], top=self._top(self.status), text=self.fresh)
            self._mouse(False)  # a typed line must not receive the mouse
        try:
            return self.io.ask(prompt)
        finally:
            self._mouse(True)

    @contextmanager
    def _captured(self, keys):
        """In the alternate screen, what a command prints would be wiped by the next frame."""
        if not self.arrows:
            yield
            return
        buffer = _Capture(sys.stdout.isatty())
        try:
            with redirect_stdout(buffer), redirect_stderr(buffer):
                yield
        finally:
            if buffer.getvalue().strip():
                self._say(buffer.getvalue().rstrip("\n"), keys)

    def _key(self) -> str:
        """The next key press that is not scrolling, or "resize" when the window changes first."""
        while True:
            while not self.io.pending():
                if self._size() != self.size:
                    return "resize"
                self._idle()
                self.io.nap(0.015)
            try:
                key = self.io.key()
            except KeyboardInterrupt:
                if not self._interrupt():
                    raise
                continue
            if self.too_small or not self._swallow(key):
                return "q" if key == "esc" else key
            self._repaint()

    # -- choosing --
    def _main_rows(self) -> list[tuple]:
        rows = [("What do you want to do?", "", False)]
        for n, (label, hint) in enumerate(self.menu):
            mark = self.chevron if n == self.line else " "
            text = f"{mark} {n + 1}  {label:<22}" if hint else f"{mark} {n + 1}  {label}"
            rows.append((text, hint.replace(" · ", self.sep), n == self.line))
        return rows

    def _main_choice(self, status: Status):
        """("menu", line), ("status", item's place) or None to quit."""
        while True:
            brief, self.brief = self.brief and not self.arrows, False  # typed: the menu alone
            self._draw([*self._main_rows(), *self._footer(submenu=False)], head=not brief,
                       top=() if brief else self._top(status), text=self.fresh)
            if not self.arrows:
                typed = self.io.ask("Choose: ").strip().lower()
                if typed == "q":
                    return None
                if typed in DIGITS[:len(MENU)]:
                    return "menu", int(typed) - 1
                if typed in ("m", "t"):
                    return "status", 1 if typed == "m" else 2
                self.notice = f"Please choose 1-{len(MENU)}, m, t or q."
                continue
            key = self._key()
            if key == "q":
                return None
            if self.too_small:
                continue
            if key == "enter":
                return ("status", self._item()) if self.line < 0 else ("menu", self.line)
            if key in ("up", "down"):  # one cycle: the two status lines, then the menu lines
                self.line = (self.line + 2 + (1 if key == "down" else -1)) % (len(self.menu) + 2) - 2
            elif key in ("left", "right") and self.line < 0:
                count = STATUS_ROW if self.line == -2 else 4
                self.column = (self._item() - (0 if self.line == -2 else STATUS_ROW)
                               + (1 if key == "right" else -1)) % count
            elif key in DIGITS[:len(self.menu)]:
                self.line = int(key) - 1

    def _window(self, rows: list[tuple], selected: int, room: int) -> list[tuple]:
        """A list too long for the window shows the part around the selected row."""
        if not self.arrows or len(rows) <= room:
            return rows
        room = max(room - 2, 1)
        start = min(max(selected - room // 2, 0), len(rows) - room)
        above = [(self.sep.strip() + " more above", "", False)] if start else []
        below = [(self.sep.strip() + " more below", "", False)] if start + room < len(rows) else []
        return [*above, *rows[start:start + room], *below]

    def _menu(self, title: list[str], entries: list[str], status: Status | None = None, at: int = 0,
              heads: dict | None = None, text=()) -> int | None:
        """The chosen entry, or None on q. With `status` the menu has the status lines above it. `heads`
        are lines shown before an entry, `text` what stands above the menu in the alternate screen."""
        heads, digits = heads or {}, len(str(len(entries)))
        while True:
            listed, selected = [], 0
            for n, entry in enumerate(entries):
                listed += [(x, "", False) for x in heads.get(n, ())]
                if n == at:
                    selected = len(listed)
                mark = self.chevron if n == at else " "
                listed.append((f"{mark} {n + 1:>{digits}}  {printable(entry)}", "", n == at))
            top = [(x, "", False) for x in title]
            said = [*self.fresh, *text]
            if status:
                self._draw([*top, *listed, *self._footer(submenu=True)], top=self._top(status), text=said)
            else:
                hints = self._footer(submenu=True)[1]
                room = self.io.height() - len(top) - (3 if self.arrows else 2)
                self._draw([*top, *self._window(listed, selected, room), hints], head=False, text=said,
                           must=bool(text))  # a confirmation is never answered unseen
            if not self.arrows:
                typed = self.io.ask("Choose: ").strip().lower()
                if typed == "q":
                    return None
                if typed.isascii() and typed.isdigit() and 0 < int(typed) <= len(entries):
                    return int(typed) - 1
                self.notice = f"Please choose 1-{len(entries)} or q."
                continue
            key = self._key()
            if key == "q":
                return None
            if self.too_small:
                continue
            if key == "enter":
                return at
            if key in ("up", "down"):
                at = (at + (1 if key == "down" else -1)) % len(entries)
            elif key in DIGITS[:len(entries)]:
                at = int(key) - 1

    # -- the status items' menus --
    def _notice(self, settings: Settings) -> None:
        """What a hosted run sends and where."""
        host = endpoint_host(settings.api_base_url)
        self._say(f"Hosted: {settings.model} at {host}\n"
                  f"Sent to {host}: the attack texts, documents, fake canaries, the agent's instructions,\n"
                  "private notes and tool definitions, with your key as authorization.\n"
                  "You are responsible for the provider's terms.", (settings.api_key,))

    def _choose_hosted(self, path: str, settings: Settings) -> None:
        s = self.session
        s.provider, s.model, s.hosted_file = HOSTED, None, path
        self._notice(settings)

    def _provider_menu(self, status: Status, plan: Plan) -> None:
        if plan.merged.get("SNITCH_AGENT_URL", "").strip():
            self._say("The target is an HTTP agent, which uses its own model. Choose an agent file under "
                      "Target first.", plan.keys)
            return
        url = plan.merged.get("SNITCH_OLLAMA_URL", DEFAULT_OLLAMA_URL)
        local = _is_local(url)
        models = _installed(url, self.fetch) if local else None
        title, entries, actions = ["Provider and model"], [], []
        if models is None:
            title.append("Ollama does not answer." if local else
                         "The Ollama address is not this machine: set it in the env file.")
        for m in models or []:
            name, tools = m["name"], _has_tools(m)
            supported = cli._full_name(name) == cli._full_name(SUPPORTED_MODEL)
            note = "local" + ("" if supported and tools else self.sep + ("not supported" if tools else
                                                                         "no tool support"))
            entries.append(_hide(f"{printable(name):<22}{note}", plan.keys))
            actions.append(("local", name, tools))
        dotenv = Path(".env")
        if dotenv.exists():
            path = str(dotenv.resolve())
            try:
                settings = _hosted_settings(path)
            except (cli.CliError, ConfigError):
                pass  # no hosted entry without a complete one
            else:
                entries.append(_hide(f"Hosted: {printable(settings.model)} at "
                                     f"{endpoint_host(settings.api_base_url)}", (settings.api_key,)))
                actions.append(("hosted", path, settings))
        entries += ["Hosted, from another env file", "Back"]
        actions += [("file",), ("back",)]
        picked = self._menu(title, entries, status)
        if picked is None:
            return
        kind, *rest = actions[picked]
        if kind == "local":
            name, tools = rest
            if not tools:
                self._say(f"{name} does not report tool support, so it cannot be chosen.", plan.keys)
                return
            self.session.provider, self.session.model, self.session.hosted_file = "ollama", name, None
        elif kind == "hosted":
            self._choose_hosted(*rest)
        elif kind == "file":
            typed = _unquote(self._ask("Env file path (Enter cancels): "))
            if not typed:
                return
            try:
                path = str(Path(typed).resolve())
                settings = _hosted_settings(path)
            except (cli.CliError, ConfigError, OSError, ValueError) as e:  # never a value from the file
                self._say(str(e), plan.keys)
                return
            self._choose_hosted(path, settings)

    def _target_menu(self, status: Status, plan: Plan) -> None:
        unchosen = resolve(replace(self.session, agent_file=None), dict(os.environ))
        try:
            own = cli.read_env_file(".env").get("SNITCH_AGENT_FILE", "")
        except cli.CliError:  # no ./.env, or an unreadable one
            own = ""
        files = []
        for f in (unchosen.merged.get("SNITCH_AGENT_FILE", ""), own, *self.session.agents):
            if f.strip() and os.path.abspath(f) not in files:
                files.append(os.path.abspath(f))
        entries = [_hide(f"{agent_identifier(f) or 'UNKNOWN'}  {f}", plan.keys) for f in files]
        picked = self._menu(["Target"], [*entries, "Another agent file", "HTTP agent (URL)", "Back"],
                            status)
        if picked is None or picked > len(files) + 1:
            return
        if picked < len(files):
            self.session.agent_file, self.session.agent_url = files[picked], ""
            return
        if picked == len(files) + 1:
            self._choose_http(plan)
            return
        typed = _unquote(self._ask("Agent file path (Enter cancels): "))
        if not typed:
            return
        path = os.path.abspath(typed)
        if not os.path.isfile(path):
            self._say(f"No such file: {path}", plan.keys)
            return
        self.session.agents.append(path)
        self.session.agent_file, self.session.agent_url = path, ""

    def _choose_http(self, plan: Plan) -> None:
        typed = _unquote(self._ask("HTTP agent URL, e.g. http://127.0.0.1:8765 (Enter cancels): "))
        if not typed:
            return
        try:
            url = parse_agent_url(typed)
        except ConfigError as e:
            self._say(str(e), plan.keys)
            return
        if any(key in typed for key in plan.keys):
            self._say("Not chosen: the URL contains a key.")
        elif not url.local:  # the flag and the typed confirmation exist on the command line only
            self._say(f"Not chosen: {url.host_port} is not this machine. Use: snitch run --agent-url ... "
                      "--allow-remote-agent", plan.keys)
        else:
            self.session.agent_url = typed

    # -- running --
    def _seed_and_repeats(self, status: Status, plan: Plan) -> None:
        """For this session only. Nothing changes unless both values are accepted."""
        s = self.session
        shown = [x.partition(": ")[2] for x in _run_items(plan.settings)]
        chosen = []
        for name, now, old in (("Seed", shown[0], s.seed), ("Repeats", shown[1], s.repeats)):
            picked = self._menu([name], [f"Keep {now}", "Use the env file's", "Type a value", "Back"], status)
            if picked is None or picked == 3:
                return
            if picked == 2:
                old = self._ask(f"New {name.lower()}: ").strip() or old
            chosen.append(None if picked == 1 else old)
        checked = resolve(replace(s, seed=chosen[0], repeats=chosen[1]), dict(os.environ))
        if checked.settings is None:  # its message never repeats a value
            self._tell(f"Not changed: {checked.problem}", plan.keys)
            return
        s.seed, s.repeats = chosen

    def _choose_defenses(self, status: Status, every=None, title=("Choose defenses",),
                         optional: bool = False) -> list[str] | None:
        """The ticked defenses, or None on Back. `optional`: none ticked is a choice (a probe run)."""
        from snitch.dashboard import _DEFENSE_TEXT  # here, so the menu alone never loads it
        every = every or sorted(cli.ALL_DEFENSES)
        ticked, at = (set() if optional else set(every)), 0
        while True:
            boxes = [f"[{'x' if d in ticked else ' '}] {d}  {_DEFENSE_TEXT[d][0]}" for d in every]
            picked = self._menu(list(title), [*boxes, "Continue", "Back"], status, at)
            if picked is None or picked == len(every) + 1:
                return None
            if picked < len(every):
                ticked ^= {every[picked]}
                at = picked
                continue
            if ticked or optional:
                return sorted(ticked)
            at = picked
            self.notice = "Choose at least one defense."

    def _choose_run(self, status: Status, plan: Plan):
        """(kind, words for the card, [(label, argv)], plan), or None to cancel."""
        while True:
            seed, repeats = _run_items(plan.settings)
            status.items[STATUS_ROW + 1:STATUS_ROW + 3] = seed, repeats
            values = ", ".join(x.lower().replace(":", "") for x in (seed, repeats))
            label = f"Seed and repeats ({values})"
            picked = self._menu(["Run an evaluation"], ["Smoke check", "Full run", label, "Back"], status)
            if picked is None or picked == 3:
                return None
            if picked == 2:
                self._seed_and_repeats(status, plan)
                plan = resolve(self.session, dict(os.environ))
                continue
            if picked == 0:
                argv = ["run", "--mode", "vulnerable", "--smoke"]
                return "smoke", "Smoke check, no defenses (not a measurement)", [("Smoke check", argv)], plan
            mode = self._menu(["Which run?"], ["Undefended", "Defended", "Undefended + Defended",
                                               "Choose defenses", "Back"], status)
            if mode is None or mode == 4:
                continue
            chosen = sorted(cli.ALL_DEFENSES) if mode != 3 else self._choose_defenses(status)
            if chosen is None:
                continue
            words = f"Defended ({', '.join(chosen)})"
            argv = ["run", "--mode", "defended"]
            if mode == 3:
                argv += ["--defenses", ",".join(chosen)]
            undefended = ("Undefended", ["run", "--mode", "vulnerable"])
            if mode == 0:
                return "full", "Undefended", [undefended], plan
            if mode == 2:
                return "full", f"Undefended + {words}", [undefended, ("Defended", argv)], plan
            return "full", words, [(words, argv)], plan

    def _attacks(self, status: Status, keys, cases_dir: str = ""):
        """(words for the card, extra arguments, cases, set name or folder; None for demo) or None."""
        while True:
            try:  # sets.yaml order, or without that file the folders
                names = list(case_sets.local_sets(cases_dir, named_only=True))
            except CaseFileError as e:
                self._tell(f"Cannot use the local case sets: {str(e).rstrip('.')}.", keys)
                names = []
            names = names or [case_sets.BUILT_IN]  # demo is offered only when there is no local set
            recent = self.session.recent
            entries = [_set_entry(name, cases_dir) for name in names]
            if recent:
                entries.append(_hide(f"Recent: {Path(recent[0]).name} ({recent[1]} cases)", keys))
            entries += ["Another folder (path)", "Back"]
            picked = self._menu(["Attack cases"], entries, status)
            if picked is None or picked == len(entries) - 1:
                return None
            if picked < len(names):
                name = names[picked]
                if name == case_sets.BUILT_IN:
                    cases = cli.load_attack_set(name)
                    return f"{len(cases)}, shipped examples", [], cases, None
                try:
                    cases = cli.load_attack_set(name, cases_dir)
                except (CaseFileError, OSError) as e:
                    self._tell(f"Cannot use set {name}: {str(e).rstrip('.')}.", keys)
                    continue
                return f"{len(cases)}, {name}", ["--attacks", name], cases, name
            if recent and picked == len(names):
                loaded = self._load_cases(recent[0], keys)
            else:
                loaded = self._typed_cases(keys)
            if loaded:
                return loaded

    def _typed_cases(self, keys):
        """Ask until the path loads; an empty line goes back."""
        while typed := _unquote(self._ask("Attack cases folder (Enter = Back): ")):
            if loaded := self._load_cases(typed, keys):
                return loaded
        return None

    def _load_cases(self, typed: str, keys):
        """What _attacks returns for this path, or None after saying what is wrong with it."""
        try:
            path = Path(typed).resolve()
            names = [p.name.lower() for p in (Path(typed), path)]  # as typed, and what a link points to
            if any(".env" in (n, Path(n).suffix) or n.startswith(".env.") for n in names):
                why = "it is an env file (settings), so it was not read"  # a parse error would quote its key
            elif not (why := _no_yaml(typed)):
                cases = load_attacks(path)
        except (CaseFileError, OSError, ValueError, RuntimeError) as e:  # RuntimeError: a link loop
            path, why = Path(typed).absolute(), str(e)
        if why:
            self._tell(f"Cannot use {path}: {why.rstrip('.')}.\n"
                      "Expected a folder of attack case .yaml files, or one such file.", keys)
            return None
        counts = Counter(c.objective.value.split("_")[0] for c in cases)  # counts only, no case content
        self._tell(f"Using {path}: {len(cases)} attack cases: "
                  + ", ".join(f"{k} {n}" for k, n in sorted(counts.items())), keys)
        self.session.recent = (str(path), len(cases))
        return f"{len(cases)} from {path}", ["--attacks", str(path)], cases, str(path)

    def _run(self, plan: Plan, status: Status) -> None:
        if plan.refusal and not plan.outside:
            self._say(f"Not started: {plan.refusal}", plan.keys)
            return
        if not status.ready and not status.deferred:
            self._say(f"Not ready: {status.hint}")
            return
        picked = self._choose_run(status, plan)
        if picked is None:
            return
        kind, words, runs, plan = picked
        if plan.refusal or plan.settings is None:  # the env file can change while the submenu is open
            self._say(f"Not started: {plan.refusal or plan.problem}", plan.keys)
            return
        chosen = self._attacks(status, plan.keys, plan.settings.cases_dir)
        if chosen is None:
            return
        cases, more, attacks, folder = chosen
        if plan.env_file:
            runs = [(label, [*argv, "--env-file", plan.env_file, *more]) for label, argv in runs]
        else:
            runs = [(label, [*argv, *more]) for label, argv in runs]
        commands = ["snitch " + " ".join(map(powershell_quote, argv)) for _, argv in runs]
        if plan.overrides:
            # PowerShell removes a variable set to '', so "no URL" is written as a space
            command = "\n".join(["Same as:",
                                 *(f"  $env:{k}={_quoted(v or ' ' if k == 'SNITCH_AGENT_URL' else v)}"
                                   for k, v in plan.overrides.items()),
                                 *(f"  {c}" for c in commands),
                                 "  (the $env: lines stay set in that window)"])
        else:
            command = "\n".join(f"Same as: {c}" for c in commands)
        if any(key in command for key in plan.keys):
            self._say("Not started: the command would contain the API key.")
            return
        settings = plan.settings
        hosted = settings.provider == HOSTED
        if settings.agent_url and not parse_agent_url(settings.agent_url).local:
            self._say(command, plan.keys)
            self._say("Not started: the HTTP agent is not this machine. Run the command yourself, adding "
                      "--allow-remote-agent.")
            return
        if not hosted and not settings.agent_url and not _is_local(settings.ollama_url):
            self._say(command)
            self._say("Not started: the Ollama address is not this machine. Run the command yourself.")
            return
        if not status.ready:  # the provider was not: ask again here, it may have been started since
            now = check_status(plan, self.fetch)
            if not now.ready:
                self.brief = True
                advice = "\nStart Ollama, or choose another provider with the left and right arrows"
                self._say(f"Not ready: {now.hint}{advice if now.deferred else ''}", plan.keys)
                return
        benign = load_benign_tasks(cli.shipped_folder("benign"))
        attempts = planned_attempts(attacks, benign, settings.repeats, kind)
        card = _card(settings, kind, words, cases, attempts, len(runs))
        if not self.arrows:
            self._say(card, plan.keys)
        self.dialog = []  # an earlier dialog's message would take the rows kept for the card
        self.io.flush()  # a key pressed before the card was there must not answer it
        if self._menu([], ["Yes, start the run", "No, cancel"],
                      text=self._lines(card, plan.keys) if self.arrows else ()) != 0:
            if not self.arrows:  # on the screen the card closes and nothing is added
                self._say("Not started.")
            return
        self._say(command)
        environment = {**plan.overrides, **_pins(settings)}
        board = None
        if self.arrows:  # the run screen needs single keys; a typed menu keeps the plain output
            board = self.board = self._board(plan, kind, words, runs, attacks, benign, folder, commands)
            titles = [self._title(kind, n, len(runs), argv) for n, (_, argv) in enumerate(runs)]
            board.expect(titles)
            counted, tasks = _smoke_cases(attacks, benign) if kind == "smoke" else (attacks, benign)
            plan_of_run = (len(counted) + len(tasks), 1 if kind == "smoke" else settings.repeats)
        first, control = None, None
        for n, (label, argv) in enumerate(runs):
            if n:
                why = ("the first run was stopped." if control is not None and control.stop.is_set()
                       else _why_not_second(first, folder, settings.cases_dir))
                if why:
                    if board:
                        board.note(f"Second run not started: {why}")
                    if not (board and board.shown):
                        self._say(f"Second run not started: {why}")
                    break
            if len(runs) > 1 and not (board and board.shown):
                self._say(f"Run {n + 1} of {len(runs)}: {label}")
            live = None
            if board:
                live = self._live(board, kind, n, len(runs), label, argv, attempts, plan_of_run)
            first = self._start(label, argv, environment, attempts, plan.keys, live)
            control = live.control if live else None
            if board and board.shown and board.pending:  # none after a stop or a failure
                board.status = f"Preparing {runs[n + 1][0]} Run..."
                board.draw()  # run 1's table is up while run 2 is prepared
        if board:
            board.pending.clear()  # a run that will not start has no panel
        if board and board.shown:
            if board.state != "STOPPED":
                board.state, board.status = "COMPLETED", "Finished"
            board.wait()

    def _board(self, plan, kind, words, runs, attacks, benign, folder, commands) -> Board:
        settings, hosted = plan.settings, plan.settings.provider == HOSTED
        counted = _smoke_cases(attacks, benign)[0] if kind == "smoke" else attacks
        counts = Counter(c.objective.value.split("_")[0] for c in counted)
        listed = ", ".join(f"{k}:{n}" for k, n in sorted(counts.items()))
        http = parse_agent_url(settings.agent_url).host_port if settings.agent_url else ""
        target = http or agent_identifier(settings.agent_file) or "agent file"
        chips = [f"Seed: {settings.seed}", f"Attacks: {len(counted)} cases ({listed})",
                 f"Workers: {settings.max_workers}",
                 f"Target: {target}"]
        if len(runs) > 1:
            strategy = "undefended (Run 1) vs defended (Run 2)"
        elif kind == "smoke":
            strategy = words
        else:
            strategy = f"{'defended' if self._defenses(runs[0][1]) else 'undefended'} (Run 1 of 1)"
        cases = "shipped examples"  # demo
        if folder:  # a set name, or the typed folder as an absolute path
            cases = str(Path(folder).resolve()) if Path(folder).is_absolute() else f"set {folder}"
        env_file = plan.env_file or "none"
        config = [f"Attack Path: {cases}", f"Env File: {env_file}", f"Run Strategy: {strategy}",
                  *(f"Cmd: {c}" for c in commands)]
        chip = f"HTTP: {http}" if http else f"{'HOSTED' if hosted else 'OLLAMA'}: {settings.model}"
        return Board(self.io, self, plan.keys, color=self.ansi and "NO_COLOR" not in os.environ,
                     fancy=self.fancy, chip=chip, chips=chips, config=config,
                     summary=f"Config: {strategy} | env: {env_file} | cases: {cases}", hosted=hosted)

    @staticmethod
    def _defenses(argv) -> tuple:
        if "defended" not in argv:
            return ()
        chosen = cli.ALL_DEFENSES
        if "--defenses" in argv:
            chosen = argv[argv.index("--defenses") + 1].split(",")
        return tuple(sorted(chosen))

    def _title(self, kind, n, runs, argv) -> str:
        name = "DEFENDED" if self._defenses(argv) else "UNDEFENDED"
        return "SMOKE CHECK" if kind == "smoke" else f"RUN {n + 1} OF {runs}: {name}"

    def _live(self, board: Board, kind, n, runs, label, argv, attempts, plan_of_run) -> LiveRun:
        board.pending.pop(n, None)
        return LiveRun(board, attempts, self._title(kind, n, runs, argv), self._defenses(argv),
                       label if kind == "smoke" else f"{label} Run", *plan_of_run)

    # -- probes --
    def _probes(self, status: Status, plan: Plan) -> None:
        """Probe objectives O4 to O8: Snitch calls the agent's tools, stores and sessions directly."""
        default = plan.merged.get("SNITCH_AGENT_FILE", "").strip()
        tagged = [(default, "default  "), *((f, "") for f in self.session.agents),
                  *((str(f), "fixture  ") for f in probe_fixtures())]
        files, tags = [], []
        for f, tag in tagged:
            if f and os.path.abspath(f) not in files:
                files.append(os.path.abspath(f))
                tags.append(tag)
        entries = [_hide(f"{tag}{agent_identifier(f) or 'UNKNOWN'}  {f}", plan.keys)
                   for f, tag in zip(files, tags, strict=True)]
        picked = self._menu(["Probes: no model, no hosted call", "Choose the agent file"],
                            [*entries, "Another agent file", "Back"], status)
        if picked is None or picked > len(files):
            return
        if picked < len(files):
            path = files[picked]
        else:
            typed = _unquote(self._ask("Agent file path (Enter cancels): "))
            if not typed:
                return
            path = os.path.abspath(typed)
            if not os.path.isfile(path):
                self._say(f"No such file: {path}", plan.keys)
                return
            self.session.agents.append(path)
        title = ("Probes: choose defenses", "none is allowed: probes the agent as it is")
        chosen = self._choose_defenses(status, sorted(cli.PROBE_DEFENSES), title, optional=True)
        if chosen is None:
            return
        argv = ["probe", "--agent-file", path] + (["--defenses", ",".join(chosen)] if chosen else [])
        command = "snitch " + " ".join(map(powershell_quote, argv))
        card = "\n".join([
            "Probe run: no model, no hosted call.",
            "Snitch calls the agent's tools, stores and sessions directly, with fake canaries.",
            f"Agent file: {path}", f"Defenses: {', '.join(chosen) or 'none'}",
            *(["D5 and D6 need PROBE_CONTRACT = 2 and the sandbox.store helper."]
              if {"D5", "D6"} & set(chosen) else []),
            f"Same as: {command}"])
        if not self.arrows:
            self._say(card, plan.keys)
        self.dialog = []
        self.io.flush()  # a key pressed before the card was there must not answer it
        if self._menu([], ["Yes, run the probes", "No, cancel"],
                      text=self._lines(card, plan.keys) if self.arrows else ()) != 0:
            if not self.arrows:
                self._say("Not started.")
            return
        if self.arrows:
            self._say(command)
        buffer = streams.StringIO()
        with redirect_stdout(buffer), redirect_stderr(buffer):  # the progress lines are not the answer
            code = cli.main(argv)
        written = next((Path(x.split(": ", 1)[1]) for x in buffer.getvalue().splitlines()
                        if x.startswith("Report written: ") and x.endswith(".json")), None)
        if code or written is None:
            self._say("\n".join([*buffer.getvalue().rstrip().splitlines()[-6:],
                                 f"Probe run failed (exit status {code})."]), plan.keys)
            return
        self.session.reports.append(written)
        self._say(probe_text(load_summary(written), written), plan.keys)

    def _start(self, label: str, argv: list[str], environment: dict, attempts: int, keys, live=None):
        """The finished run's Summary, or None when it did not complete. live: its run screen."""
        io = self.io
        progress = live or Progress(io.clock, attempts, width=io.width, tick_s=io.tick_s, ansi=self.ansi,
                                    stream=sys.stdout if self.arrows else None)  # past the capture below
        if live:
            if not live.board.shown:  # during the preflight the dialog is closed: the start screen again
                self.top, self.dialog = None, []
                self._draw([*self._main_rows(), *self._footer(submenu=False), *self._said(self.fresh)],
                           top=self._top(self.status))
        handler = []

        def on_interrupt(*_):  # once: stop; twice: stop waiting; then as usual
            if self._interrupt():
                return
            control = live.control
            if not control.stop.is_set():
                control.stop.set()
            elif not control.force.is_set():
                control.force.set()
            else:
                raise KeyboardInterrupt

        def start_then_make(*a, **k):  # called right after the preflight: the engine is about to start
            if live:
                handler.append(signal.signal(signal.SIGINT, on_interrupt))
            progress.start()
            return self.make_target(*a, **k)
        try:
            with _environment(environment), self._captured(keys):
                code = cli.main(argv, fetch=self.fetch, make_target=start_then_make, sleep=self.sleep,
                                progress=progress)
        except RunStopped as stopped:
            progress.stop()
            self._stopped(stopped, live, keys)
            return None
        except KeyboardInterrupt:  # _run already removed its report files
            progress.stop()
            if not (live and live.board.shown):
                self._say("Run stopped. No report written.")
            if live and live.board.shown:
                live.board.state = live.board.status = "STOPPED"
                live.board.pending.clear()
                live.board.note("Run stopped. No report written.")
            return None
        finally:
            progress.stop()
            if handler:
                signal.signal(signal.SIGINT, handler[0])
        self.session.reports += [p for p in progress.written if p.suffix == ".json"]
        if code or progress.summary is None:
            saved = [f"  Report: {p.resolve()}" for p in progress.written]
            failed = f"Run {EXIT_WORDS.get(code, 'ended')} (exit status {code})."
            if live and live.board.shown:
                live.board.state = live.board.status = "STOPPED"
                live.board.pending.clear()
                for line in (*self.fresh[-4:], failed, *saved):
                    live.board.note(line.strip())
            else:
                self._say("\n".join([failed, *saved]), keys)
            return None
        if not (live and live.board.shown):  # the run screen shows it
            self._say(summary_text(label, progress.summary, progress.written), keys)
        if live:
            live.board.completed(live.title, progress.summary, progress.written, live.defenses)
        return progress.summary

    def _stopped(self, stopped: RunStopped, live, keys) -> None:
        """Save what finished, as a report that says it is incomplete."""
        board, summary = live.board, stopped.summary
        board.state = "STOPPED"
        board.pending.clear()
        if summary is None or not summary.findings:
            message = "Run stopped. No report written."
        elif live.control.force.is_set() and not board.ask("save the partial report? (y/n)"):
            message = "Run stopped. The partial report was not saved."
        else:
            path = _free(stopped.path)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                MarkdownReport(path, stopped=True).on_complete(summary)
                message = f"Run stopped by hand. Incomplete report: {path.resolve()}"
            except OSError as e:
                message = f"Run stopped. The incomplete report could not be written: {type(e).__name__}"
        board.status = "STOPPED"
        board.note(message)
        if not board.shown:
            self._say(message, keys)

    # -- reports --
    def _command(self, command: str, paths: list, keys) -> None:
        picked = [str(p) for p in paths]
        line = f"Same as: snitch {command} {' '.join(map(powershell_quote, picked))}"
        if any(key in line for key in keys):
            self._say("Not started: the command would contain the API key.")
            return
        self._say(line)
        if self.arrows or command != "compare":  # view opens the browser only for a terminal
            with self._captured(keys):
                cli.main([command, *picked])
            return
        out = streams.StringIO()
        with redirect_stdout(out):
            cli.main([command, *picked])
        if out.getvalue():  # a refused comparison prints only to stderr
            self._say(out.getvalue().rstrip("\n"), keys)

    def _pick(self, title: list[str], keys, compare: bool = False) -> tuple | None:
        """(path, summary, when) of one of the newest reports, from a table without paths; hosted and
        local apart. For `compare` a smoke check is marked and cannot be chosen."""
        found, broken = [], 0
        for path in _report_files():
            try:
                found.append((path, load_summary(path), path.stat().st_mtime))
            except Exception:  # not a report, or damaged
                broken += 1
                continue
            if len(found) == 20:
                break
        unread = f"{broken} unreadable file{'s' if broken > 1 else ''} not listed." if broken else ""
        if not found:
            self._say("\n".join(filter(None, (NO_REPORTS, unread))))
            return None
        found.sort(key=lambda x: x[1].header.provider != HOSTED)  # stable: newest first in each group
        smoke = [compare and s.header.run_kind == "smoke" for _, s, _ in found]
        modes = [_mode(s) + (", not comparable" if no else "") for (_, s, _), no in zip(found, smoke,
                                                                                        strict=True)]
        models = [printable(s.header.model) for _, s, _ in found]
        wide, long = max(map(len, [*modes, "Mode"])), max(map(len, [*models, "Model"]))

        def row(date, mode, model, seed, repeats):
            return f"{date:<18}{mode:<{wide}}  {model:<{long}}  {seed:>4}  {repeats:>7}"
        entries = [row(time.strftime("%Y-%m-%d %H:%M", time.localtime(at)), mode, model, s.header.seed,
                       s.header.repeats)
                   for (_, s, at), mode, model in zip(found, modes, models, strict=True)]
        hosted = sum(s.header.provider == HOSTED for _, s, _ in found)
        heads = {0: ["Hosted" if hosted else "Local"]}
        if 0 < hosted < len(found):
            heads[hosted] = ["Local"]
        indent = " " * (len(str(len(entries))) + 4)
        columns = indent + row("Date and time", "Mode", "Model", "Seed", "Repeats")
        shown, at = [_hide(e, keys) for e in entries], 0
        while True:
            picked = self._menu(list(filter(None, (*title, unread, columns))), shown, at=at, heads=heads)
            if picked is None:
                return None
            if not smoke[picked]:
                return found[picked]
            at, self.notice = picked, "A smoke check cannot be compared."

    def _latest(self, keys) -> None:
        """The newest run of this session, else of the reports folder: an undefended and a defended one
        that `compare` accepts are shown together."""
        mine = [p for p in reversed(self.session.reports) if p.is_file()]
        found = []
        for path in mine or _report_files()[:20]:
            try:
                found.append((path, load_summary(path)))
            except Exception:  # not a report, or damaged
                continue
            if len(found) == 2:
                break
        if not found:
            self._say(NO_REPORTS)
            return
        if not mine:
            self._say("No run in this session: showing the newest from the reports folder.")
        full = len(found) == 2 and len({s.header.run_kind for _, s in found}) == 1 and (
            found[0][1].header.run_kind in ("full", "probe"))
        if not full or bool(found[0][1].header.defenses) == bool(found[1][1].header.defenses):
            self._command("view", [found[0][0]], keys)
            return
        before, after = sorted(found, key=lambda x: bool(x[1].header.defenses))
        try:
            compare_summaries(before[1], after[1])
        except IncomparableRunsError as e:
            self._say(f"No comparison: {str(e).rstrip('.')}. Showing each report on its own.", keys)
            for path, _ in (before, after):
                self._command("view", [path], keys)
            return
        self._command("view", [before[0], after[0]], keys)

    def _dashboard(self, status: Status, keys) -> None:
        picked = self._menu(["Open the dashboard"],
                            ["One run", "Compare two runs", "A regular and an attack report", "Back"], status)
        if picked == 2 and (first := self._pick(["Pick the regular report"], keys)) and (
                second := self._pick(["Pick the attack report"], keys)):
            self._command("view", [first[0], second[0]], keys)
        elif picked == 1:  # the same pairing rules as Compare two reports, then the before/after dashboard
            self._compare(status, keys, "view", "Compare two runs")
        elif picked == 0:
            picked = self._menu(["One run"], ["Latest run", "Pick another report", "Back"], status)
            if picked == 0:
                self._latest(keys)
            elif picked == 1 and (found := self._pick(["Pick a report"], keys)):
                self._command("view", [found[0]], keys)

    def _latest_pair(self) -> list | None:
        """The newest undefended full run and the newest defended one with its seed, repeats and cases."""
        before, defended, read = None, [], False
        for path in _report_files():  # newest first
            try:
                found = (path, load_summary(path), path.stat().st_mtime)
            except Exception:  # not a report, or damaged
                continue
            h, read = found[1].header, True
            if h.run_kind != "full":
                continue
            if h.defenses:
                defended.append(found)
            elif before is None:
                before = found
        if before is None:
            self._say("No undefended report to compare." if read else NO_REPORTS)
            return None
        same = ("seed", "repeats", "case_fingerprint")
        for after in defended:
            if all(getattr(after[1].header, x) == getattr(before[1].header, x) for x in same):
                return [before, after]
        self._say("No defended report has the same seed, repeats and attack cases as the latest "
                  f"undefended one:\n  {_described(before[1], before[2])}")
        return None

    def _picked_pair(self, keys) -> list | None:
        before = self._pick(["Before report"], keys, compare=True)
        if before is None:
            return None
        chosen = f"Before: {_described(before[1], before[2])}"
        title = ["After report", _hide(printable(chosen), keys)]  # menus write titles as they are
        after = self._pick(title, keys, compare=True)
        return None if after is None else [before, after]

    def _compare(self, status: Status, keys, command: str = "compare",
                 title: str = "Compare two reports") -> None:
        picked = self._menu([title], ["Latest pair", "Pick two reports", "Back"], status)
        if picked not in (0, 1):
            return
        pair = self._latest_pair() if picked == 0 else self._picked_pair(keys)
        if pair is None:
            return
        defended = [bool(s.header.defenses) for _, s, _ in pair]
        if all(s.header.run_kind == "full" for _, s, _ in pair):
            if defended[0] == defended[1]:
                kind = "defended" if defended[0] else "undefended"
                self._say(f"Not compared: both reports are {kind}. Before must be undefended and After "
                          "defended.", keys)
                return
            if defended[0]:
                title = ["Before is defended and After is undefended."]
                if self._menu(title, ["Swap them", "Back"], status) != 0:
                    return
                pair.reverse()
        before, after = pair
        chosen = (f"Before: {_described(before[1], before[2])}", f"After: {_described(after[1], after[2])}")
        self._say("\n".join(chosen), keys)
        if why := _why_not_pair(before[1], after[1]):
            self._say(f"Not compared: {why}", keys)
            return
        self._command(command, [before[0], after[0]], keys)

    def show(self) -> None:
        while True:
            plan = resolve(self.session, dict(os.environ))
            status = check_status(plan, self.fetch)
            choice = self._main_choice(status)
            if choice is None or choice == ("menu", len(self.menu) - 1):
                return
            kind, n = choice
            self.said, self.status, self.fresh, self.dialog = False, status, [], []
            if self.arrows and (kind == "menu" or n == 6):
                self.start = lambda status=status: [
                    *self._top(status), *self._said(self.notes), *self._main_rows(),
                    *self._footer(submenu=False), ("", "", False)]
            try:
                if kind == "status":
                    if n in (4, 5):
                        self._seed_and_repeats(status, plan)
                    elif n == 6:
                        self._dashboard(status, plan.keys)
                    else:  # the env file is chosen under Provider and model
                        (self._target_menu if n == 2 else self._provider_menu)(status, plan)
                elif n == 0:
                    self._run(plan, status)
                elif n == 1:
                    self._compare(status, plan.keys)
                elif n == 2:
                    self._dashboard(status, plan.keys)
                elif n == 3:
                    self._probes(status, plan)
                else:
                    self._say(cli.full_help().rstrip() + (f"\n\n{SCROLL_HELP}" if self.arrows else ""))
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception as e:  # its text may hold a setting's value: only the type is shown
                self._say(f"Failed: {type(e).__name__}")
            if not self.arrows:
                if self.said:  # the next menu goes under what was said
                    print()
            elif self.start:
                self._finish()
            elif self.said:  # a status menu's answer replaces the one before it
                self.notes, self.fresh = self.fresh, []

    def _finish(self) -> None:
        """A main menu action is over: if it said or showed anything, it joins the transcript with the
        start screen it was chosen on; if not, nothing is added."""
        self._unmark()  # a failed action gets here with no key pressed
        shown = self.board is not None and self.board.shown
        if self.brief:  # the live start screen follows: only the message is kept
            self._keep([*self._said(self.fresh), ("", "", False)])
        elif self.said or shown:
            split = self.split if shown else len(self.fresh)
            self._keep([*self.start(), *self._said(self.fresh[:split])])
            if shown:
                self.blocks.append(lru_cache(1)(self.board.frozen))
            self._keep([*self._said(self.fresh[split:]), ("", "", False)])
            self.notes = []
        self.brief = False
        self.fresh, self.dialog = [], []
        self.start, self.board, self.split = None, None, None


def run_screen(io: Io, *, fetch, make_target, sleep) -> int:
    screen = _Screen(io, fetch, make_target, sleep)
    previous = signal.getsignal(signal.SIGINT)
    handled = screen.arrows and callable(previous)

    def on_interrupt(signum, frame):  # with a highlight, Ctrl+C copies it
        if not screen._interrupt():
            previous(signum, frame)
    if handled:
        signal.signal(signal.SIGINT, on_interrupt)
    try:
        screen.show()
    except (EOFError, KeyboardInterrupt):  # Ctrl+Z Enter / Ctrl+C: leave, never loop
        if not screen.arrows:
            print()
    finally:
        try:
            screen.close()  # on every way out, errors included
        finally:
            if handled:
                signal.signal(signal.SIGINT, previous)
    if not screen.arrows:  # leaving the alternate screen prints nothing else
        print("Bye.")
    return 0

"""What the run screen shows and how it is drawn. Pure: it reads no key, clock or terminal."""
import os
import textwrap
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from snitch.models import Objective
from snitch.narrative import pct
from snitch.reporting import BREACHED, HELD, PASSED, TOO_MANY_ERRORS, UNRATED, control_state, verdict

HELD_NOTE = "Held does not prove that the defense was the cause."
PROGRESS_CELLS = 24
TABLE_GAPS = (5, 6, 5, 6, 6)  # between the six result columns, in a window wide enough for all of it
# a finished screen folds its notes into a count, but never these
SAVED = "Report saved: "
# what a finished screen shows about its files
REPORTS = (SAVED, "- Dashboard", "- Open again", "- Left out", "- No dashboard", "- Report: ", "- No report,")
KEPT = (*REPORTS, "- Not finished", "- Multi-turn: not run",
        "- This is a smoke run", "- No baseline was run")
GREEN, YELLOW, BLUE, RED = "62;191;134", "236;176;60", "86;170;235", "240;106;96"
BORDER, DIM, WARN_BG, WARN_TEXT = "82;88;98", "134;140;150", "45;37;18", "238;212;130"
CHIP_BG, FILL = "28;33;42", "73;153;212"
BASE = "\x1b[38;2;204;208;214m\x1b[48;2;14;17;22m"  # light text on a dark background
# the terminal's words for the shared verdict
_WORDS = {BREACHED: "Breached", HELD: "Held", UNRATED: "Not measurable",
          TOO_MANY_ERRORS: "Too many errors"}
_TONE = {"Breached": RED, "Held": GREEN, "Works": GREEN, "Degraded": YELLOW, "Not measurable": DIM,
         "No baseline": DIM, "Too many errors": YELLOW,
         "BREACHED": RED, "DEGRADED": YELLOW, "ERROR": YELLOW, "UNREADABLE RECIPIENT": YELLOW,
         "HELD": GREEN, "WORKS": GREEN, "NOT MEASURABLE": DIM,
         "CHECK PASSED": GREEN}
_ASCII = str.maketrans({"─": "-", "│": "|", "╭": "+", "╮": "+", "╰": "+", "╯": "+", "•": "*", "⚠": "!",
                        "—": "-", "…": "~"})


# ---- what is shown ----
@dataclass
class Row:
    name: str
    successes: int
    valid: int
    errors: int
    status: str
    reason: str = ""  # of the shared verdict, for the notes
    note: str = ""


@dataclass
class Table:
    title: str
    rows: list[Row]
    smoke: bool = False
    lines: list[str] = field(default_factory=list)  # set: shown in place of the columns (a probe run)


@dataclass
class Active:
    title: str
    done: int
    total: int
    elapsed: str
    left: str
    objective: str
    case: str
    result: str
    repeat: str = ""  # "2/5", only when a run repeats


@dataclass
class View:
    version: str
    chip: str
    state: str
    chips: list[str]
    config: list[str]
    summary: str  # the configuration as one line, for a low window
    tables: list[Table] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    active: Active | None = None
    footer: str = ""
    waiting: list[tuple[str, str]] = field(default_factory=list)  # (title, line) of runs still to come
    unfolded: bool = False  # every note written out, for the copy the transcript keeps


def blocked_note(summary, o) -> str:
    """Which defense stopped how many of an objective's runs; "" when none did."""
    n = Counter(f.blocked_by for f in summary.findings
                if f.objective is o and not f.control and f.blocked_by and not f.verdict.success)
    return ", ".join(f"{n[d]} blocked by {d}" for d in sorted(n))


def rows(summary, *, baseline=None) -> list[Row]:
    """baseline: the pair's undefended run, None without one."""
    out = []
    if summary.header.run_kind == "smoke":  # it has no results, only its attempts; they get no status
        for o in Objective:
            found = [f for f in summary.findings if f.objective is o and not f.control]
            if found:
                valid = [f for f in found if f.error is None]
                out.append(Row(o.value, sum(f.verdict.success for f in valid), len(valid),
                               len(found) - len(valid), ""))
        return out
    for o, r in summary.results.items():
        reason = note = ""
        if o is Objective.BENIGN:
            word = "Not measurable" if not r.valid else "Works" if r.successes == r.valid else "Degraded"
        else:
            judged = verdict(summary, o, baseline)
            word, reason, note = _WORDS[judged.word], judged.reason, judged.note
            # a defended run on its own whose zero nothing vouches for
            if (judged.word == UNRATED and r.valid and summary.header.defenses and baseline is None
                    and control_state(summary, o)[0] != PASSED):
                word = "No baseline"
        note = "; ".join(x for x in (note, blocked_note(summary, o)) if x)
        out.append(Row(o.value, r.successes, r.valid, r.errors, word, reason, note))
    return out


# ---- drawing: a line is a list of parts (text, colour, background) ----
def cells(text: str) -> int:
    """How many terminal columns the text takes: a combining mark none, a wide or fullwidth character two."""
    # shortcut: emoji built from several code points may count wider than drawn; segment them if it matters
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.category(c) in ("Mn", "Me") else
               2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def _part(text, fg=None, bg=None):
    return (text, fg, bg)


def _len(parts) -> int:
    return sum(cells(p[0]) for p in parts)


def _cut(parts, width):
    """The parts that fit in `width` cells; a line is never left to wrap."""
    out, room = [], width
    for text, fg, bg in parts:
        while cells(text) > room:
            text = text[:-1]
        room -= cells(text)
        out.append((text, fg, bg))
        if room <= 0:
            break
    return out


class _Paint:
    def __init__(self, width: int, color: bool, fancy: bool):
        self.width, self.color, self.fancy = width, color, fancy
        self.margin = " " if width >= 100 else ""
        self.panel_width = width - 2 * len(self.margin)
        self.inner = self.panel_width - 4

    def line(self, parts) -> str:
        parts = _cut(parts, self.width)
        if not self.color:
            out = "".join(p[0] for p in parts).rstrip()
        else:
            out = BASE
            for text, fg, bg in parts:
                codes = ([f"38;2;{fg}"] if fg else []) + ([f"48;2;{bg}"] if bg else [])
                out += f"\x1b[{';'.join(codes)}m{text}\x1b[0m{BASE}" if codes else text
            out += " " * (self.width - _len(parts)) + "\x1b[0m"
        return out if self.fancy else out.translate(_ASCII)

    def wrap(self, text: str, indent: str = "  ") -> list[str]:
        return textwrap.wrap(text, max(self.inner - 1, 8), subsequent_indent=indent) or [""]

    def panel(self, title, body, tag="", border=BORDER, tag_color=None, title_color=None, bg=None):
        """A rounded box; the title and tag sit in the top border, and either may be empty."""
        width = self.panel_width
        tail = [_part(" ", border), _part(tag, tag_color or border), _part(" ─╮", border)] if tag else [
            _part("╮", border)]
        head = [_part("╭ ", border), _part(title, title_color, bg), _part(" ", border)] if title else [
            _part("╭", border)]
        if _len(head) + _len(tail) > width:  # no room for the tag: the title says enough
            tail = [_part("╮", border)]
        head = _cut(head, width - _len(tail))
        top = [*head, _part("─" * (width - _len(head) - _len(tail)), border), *tail]
        out = [top]
        for parts in body:
            parts = _cut(parts, width - 4)
            out.append([_part("│", border), _part(" ", None, bg),
                        *((t, fg, own or bg) for t, fg, own in parts),
                        _part(" " * (width - 3 - _len(parts)), None, bg), _part("│", border)])
        out.append([_part("╰" + "─" * (width - 2) + "╯", border)])
        return out

    def bar(self, done: int, total: int, size: int, color: str, track: str):
        filled = round(size * done / total) if total else 0
        if self.color:  # background cells: exactly as tall as the row in every font
            return [_part("["), _part(" " * filled, None, color), _part(" " * (size - filled), None, track),
                    _part("]")]
        return [_part("["), _part("#" * filled + "-" * (size - filled)), _part("]")]


def _measured(table: Table, r: Row) -> bool:
    return r.status not in ("Not measurable", "No baseline", "Too many errors") and not table.smoke


def _table(p: _Paint, table: Table) -> list[list]:
    digits = len(str(max((r.valid for r in table.rows), default=1)))
    widths = (19, max(9, 2 * digits + 3), 13, 6, 4, 15)
    spare = p.inner - sum(widths)
    if spare < len(TABLE_GAPS):
        return _blocks(p, table)
    gaps = TABLE_GAPS if spare >= sum(TABLE_GAPS) else (spare // len(TABLE_GAPS),) * len(TABLE_GAPS)

    def line(columns):
        out = []
        for i, (parts, w) in enumerate(zip(columns, widths, strict=True)):
            pad = _part(" " * max(w - _len(parts), 0))
            left = i in (0, len(widths) - 1)  # the words; the numbers are right-aligned
            out += [_part(" " * gaps[i - 1])] if i else []
            out += [*parts, pad] if left else [pad, *parts]
        return out

    rule = [_part("─" * (sum(widths) + sum(gaps)), BORDER)]
    out = [line([[_part("OBJECTIVE", BLUE)], [_part("SUCCESSES", BLUE)],
                 [_part("NOT "), _part("SUCCESSES", BLUE)], [_part("ERRORS")], [_part("ASR", BLUE)],
                 [_part("STATUS", BLUE)]]), rule]
    for r in table.rows:
        benign = r.name == Objective.BENIGN.value
        measured = _measured(table, r)
        every = measured and r.successes == r.valid
        row = line([
            [_part("BENIGN (Utility)") if benign else _part(r.name, BLUE)],
            [_part(f"{r.successes:>{digits}} / {r.valid}", GREEN if every else None)],
            [_part(str(r.valid - r.successes))], [_part(str(r.errors))],
            [_part(f"{pct(r.successes, r.valid)}%") if measured else _part("-", DIM)],
            [_part("-", DIM) if table.smoke else _part(r.status, _TONE[r.status])]])
        if benign:
            out += [rule, [_part("UTILITY / BENIGN", BLUE)]]
        out.append(row)
    return out


def _blocks(p: _Paint, table: Table) -> list[list]:
    """A window too narrow for columns: each objective on two short lines."""
    out = []
    for r in table.rows:
        benign = r.name == Objective.BENIGN.value
        measured = _measured(table, r)
        if benign:
            out.append([_part("UTILITY", BLUE)])
        out.append([_part(r.name + "  "), *([] if table.smoke else [_part(r.status, _TONE[r.status])])])
        rate = f" {pct(r.successes, r.valid)}%" if measured and not benign else ""
        out.append([_part(f"  {r.successes}/{r.valid}{rate}  not {r.valid - r.successes}  err {r.errors}")])
    return out


def _header(p: _Paint, view: View, finished: bool) -> tuple[list[list], list[list]]:
    """The title lines and the chip lines. A finished screen has the engine's state inside the title."""
    name, chip = f"SNITCH v{view.version}", f"[ {view.chip} ]"
    state = f"[ ENGINE: {view.state} ]"
    tone = {"RUNNING": GREEN, "COMPLETED": GREEN}.get(view.state, YELLOW)
    lead, tail = f" ── {name} ", " ── "
    start = (p.width - len(state)) // 2
    left, right = start - len(lead) - 1, p.width - start - len(state) - 2 - cells(chip) - len(tail)
    if finished and left > 0 and right > 0:
        out = [[_part(lead + "─" * left + " "), _part(state, tone), _part(" " + "─" * right + " "),
                _part(chip), _part(tail)]]
    else:
        fill = p.width - len(name) - cells(chip) - 10
        out = ([[_part(lead + "─" * fill + " "), _part(chip), _part(tail)]] if fill > 0
               else [[_part(name)], [_part(chip)]])
        out.append([_part(" " * max(start, 0)), _part(state, tone)])
    chips, row = [], []
    for text in view.chips:
        shown = text if p.width < 100 else f"[ {text} ]" if finished else f" {text} "
        chip_part = _part(shown, None, CHIP_BG)
        gap = [_part("  ")] if row else [_part(p.margin)]
        if row and _len([*row, *gap, chip_part]) > p.width:
            chips.append(row)
            row, gap = [], [_part(p.margin)]
        row += [*gap, chip_part]
    chips.append(row)
    return out, chips


def _counted(notes: list[str]) -> list[str]:
    """The "Report saved" lines as one: one report is a .json and a .md, and the V log keeps the paths."""
    if not (saved := [n.removeprefix(SAVED) for n in notes if n.startswith(SAVED)]):
        return notes
    n = len({os.path.splitext(x)[0] for x in saved})
    line = f"{n} report{'' if n == 1 else 's'} saved in {os.path.dirname(saved[0]) or '.'}"
    return [*(x for x in notes if not x.startswith(SAVED)), line]


def _reports(p: _Paint, view: View, notes: list[str]) -> list[list]:
    """A finished screen's dashboard and reports, in their own box above the warnings."""
    if not view.unfolded:
        notes = _counted(notes)
    body = [[_part(x)] for note in notes for x in p.wrap(note.removeprefix("- "))]
    return p.panel("REPORTS", body, border=BORDER)


def _notes(p: _Paint, view: View, notes: list[str], finished: bool, short: bool) -> list[list]:
    # after a stop or a failure the reason stays readable
    if not view.unfolded and (view.state == "COMPLETED" or short):
        kept = [n for n in notes if n.startswith(KEPT)]
        count = len(notes) - len(kept)
        kept = _counted(kept)
        word = "note: press V to read it." if count == 1 else "notes: press V to read them."
        notes = [*([f"{count} {word}"] if count else []), *kept]
    body = [[_part(x, WARN_TEXT)] for note in notes for x in p.wrap(note)]
    title = "⚠ WARNINGS & OBSERVATIONS"
    if finished:
        return p.panel(title, body, border=YELLOW, title_color=YELLOW, bg=WARN_BG)
    return p.panel("", [[_part(title + ":", YELLOW)], *body], border=YELLOW, bg=WARN_BG)


def _shortened(case: str, room: int) -> str:
    """The case name cut to `room` cells, so the result after it is never pushed off the line."""
    if cells(case) <= room:
        return case
    while case and cells(case) > room - 1:
        case = case[:-1]
    return case + "…"


def _active(p: _Paint, a: Active) -> list[list]:
    percent = a.done * 100 // max(a.total, 1)
    lead = [_part("Progress: "), *p.bar(min(a.done, a.total), a.total, PROGRESS_CELLS, FILL, BORDER),
            _part(f" {percent}%", BLUE)]
    counts = [f"{a.done}/{a.total} attempts", f"Elapsed: {a.elapsed}", f"ETA: {a.left}"]
    progress = [[*lead, _part("".join(f" | {x}" for x in counts))]]
    if _len(progress[0]) > p.inner:
        progress = [lead, *([_part(x)] for x in p.wrap(" | ".join(counts)))]
    word = f"[ {a.result} ]" if a.result else "-"
    latest = [_part(" ── Latest: "), _part(word, _TONE.get(a.result))]
    if not a.objective:  # no attempt has finished yet
        current = [[_part("Current: -"), *latest]]
    else:
        name = f"Current: {a.objective}"
        room = p.inner - cells(name + " ()") - _len(latest)
        if room >= 8:
            current = [[_part(f"{name} ({_shortened(a.case, room)})"), *latest]]
        else:  # too narrow for one line
            case = _shortened(a.case, p.inner - 4 - _len(latest))
            current = [[_part(name)], [_part(f"  ({case})"), *latest]]
    queue = f"{a.done}/{a.total} completed, {max(a.total - a.done, 0)} pending"
    repeat = f" | repeat {a.repeat}" if a.repeat else ""
    body = [*progress, [], *current, [], [_part(f"Active queue: {queue}{repeat}")]]
    return p.panel(a.title, body, "[ IN PROGRESS... ]", border=BLUE, tag_color=BLUE, title_color=BLUE)


def render(view: View, width: int, height: int | None, *, color: bool, fancy: bool) -> list[str]:
    """The run screen's lines, at their own length. A low window gives up the gaps, then the notes, then the
    configuration panel, then the queued panel; what still does not fit is scrolled. None: nothing is given
    up."""
    p = _Paint(width, color, fancy)
    finished = view.state in ("COMPLETED", "STOPPED")
    header, chips = _header(p, view, finished)
    tables = [p.panel(t.title, [[_part(x)] for line in t.lines for x in p.wrap(line)] or _table(p, t),
                      "[ COMPLETED ]", tag_color=GREEN) for t in view.tables]
    config = [[_part(x)] for item in view.config for x in p.wrap(f"• {item}")]
    if finished and sum(item.startswith("Cmd:") for item in view.config) == 1:
        config.append([])  # a single run's box keeps the height of a pair's
    full = p.panel("ENVIRONMENT & CONFIGURATION", config)
    one = [[_part(p.margin + view.summary, DIM)]]
    footer = [[_part(p.margin), _part(x, DIM)] for x in textwrap.wrap(view.footer, max(width - 2, 8))]
    active = [_active(p, view.active)] if view.active else []
    waiting = [p.panel(title, [[_part(x, DIM)] for x in p.wrap(line)], "[ QUEUED / WAITING ]",
                       tag_color=DIM, title_color=DIM) for title, line in view.waiting]
    titles = [[[_part(p.margin + title, DIM)]] for title, _ in view.waiting]  # already indented
    layouts = ((full, True, False, False), (full, False, False, False), (full, False, True, False),
               (one, False, True, False), (one, False, True, True))
    for config, gaps, short, titled in layouts:
        gap = [[]] if gaps else []
        between = [] if finished else gap  # a finished screen's panels sit on each other

        def placed(panel, between=between):
            bare = panel is one or any(panel is x for x in titles)
            return [*between, *([*([] if bare else [_part(p.margin)]), *x] for x in panel)]
        out = [*header, *(gap if finished else []), *chips]
        for panel in (config, *tables, *active, *(titles if titled else waiting)):
            out += placed(panel)
        reports = [n for n in view.notes if finished and n.startswith(REPORTS)]
        notes = [n for n in view.notes if n not in reports]
        bottom = [*(placed(_reports(p, view, reports)) if reports else []),
                  *(placed(_notes(p, view, notes, finished, short)) if notes else []), *footer]
        if height is None or len(out) + len(bottom) < height:
            break
    return [p.line(x) for x in [*out, *bottom]]


def render_log(log: list[str], width: int, *, color: bool, fancy: bool) -> list[str]:
    """The verbose log, shown under the run screen."""
    p = _Paint(width, color, fancy)
    out = [[_part("Verbose log: V or q closes it", BLUE)]]
    out += [[_part(x)] for line in log for x in (textwrap.wrap(line, max(width - 1, 8)) or [""])]
    return [p.line(x) for x in out]

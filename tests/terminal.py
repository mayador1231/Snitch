"""A small replay of the sequences the start screen writes: what the terminal and its scrollback hold."""
import re

RESTORE = "\x1b[0m\x1b[?25h"  # the last thing written on the way out
_TOKEN = re.compile(r"(\x1b\[\d+A|\x1b\[J|\x1b\[2K|\r|\n)")


def snapshots(out: str) -> list[str]:
    """Scrollback and screen together after each write (a write ends by clearing what is below it)."""
    lines, row, seen = [], 0, []
    for piece in _TOKEN.split(re.sub(r"\x1b\[[0-9;]*m|\x1b\[\?25h", "", out)):
        if piece == "\n":
            row += 1
        elif piece == "\x1b[J":
            del lines[row:]
            seen.append("\n".join(lines))
        elif piece == "\x1b[2K":
            if row < len(lines):
                lines[row] = ""
        elif piece.startswith("\x1b["):
            row -= int(piece[2:-1])
            assert row >= 0, "the cursor moved above the first line"
        elif piece and piece != "\r":
            lines.extend([""] * (row + 1 - len(lines)))
            lines[row] = piece
    return seen


def frames(out: str) -> list[str]:
    """The snapshots while the screen was open: without the one that takes the live area away."""
    seen = snapshots(out)
    return seen[:-1] if out.endswith(RESTORE) else seen


def ups(out: str) -> list[int]:
    """How far each redraw moved the cursor back up."""
    return [int(n) for n in re.findall(r"\x1b\[(\d+)A", out)]

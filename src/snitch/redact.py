"""Takes secrets out of text that is saved or shown, and terminal control codes out of text that is shown.
Detection never uses it: verdicts see the raw text."""
import base64
import dataclasses
import json
import os
import re
import sys
import traceback
import urllib.parse
from collections.abc import Mapping
from functools import lru_cache

MARK = "[SECRET REMOVED]"
MIN_LENGTH = 8  # the shortest key Snitch accepts; shorter values would damage normal words
PREFIX = 20  # how much of a long plain key counts as a copy cut short
_PLAIN = re.compile(r"[A-Za-z0-9_-]{32,}")  # no paths or phrases: their start is ordinary text
_NAME = re.compile(r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD)(?:_|$)", re.IGNORECASE)
_from_files: set[str] = set()

# Where a key may start: not inside a word, but after a JSON escape such as \n or \u001b.
_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrtbf])|(?<=\\u[0-9a-fA-F]{4}))"

# Matching must stay linear on hostile text, hence the bounds on the first JWT part and on the lookahead.
# Every run of characters is guarded against "SNITCH-": a test canary is never removed. "*" catches a
# key the provider masked itself; the digit-or-20 rule leaves prose such as "Bearer authentication".
_FORMATS = re.compile((r"""
    -----BEGIN\ [A-Z\ ]*PRIVATE\ KEY-----(?:(?!(?i:SNITCH-)).)*?
        (?:-----END\ [A-Z\ ]*PRIVATE\ KEY-----|\Z|(?=(?i:SNITCH-)))
   |@(?:
        (?:sk|rk|csk|gsk|pplx|nvapi|xai|hf|r8|glpat|gh[pousr]|github_pat|xox[abeprs])[-_]
            (?:(?!(?i:SNITCH-))[\w*-]){16,}
       |AIza(?:(?!(?i:SNITCH-))[\w-]){30,}
       |(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])
       |eyJ(?P<head>[\w-]{8,1024})\.(?:(?!(?i:SNITCH-))[\w-]){8,}\.(?:(?!(?i:SNITCH-))[\w-])*)
   |(?P<keep>@(?i:Bearer\s+|(?:x-)?api[-_\ ]?key["'\\]*\s*[:=]\s*["'\\]*))
        (?=\S{0,19}\d|\S{20})(?:(?!(?i:SNITCH-))[\w.~+/=*-]){8,}
""").replace("@", _START), re.VERBOSE | re.DOTALL)


# C0 except tab and newline, DEL, C1, line separators and bidi marks: foreign text must not drive a terminal
_CONTROLS = r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]"
_UNSAFE = re.compile(_CONTROLS)
_UNSAFE_BUT_COLOUR = re.compile(r"(\x1b\[[0-9;]*m)|" + _CONTROLS)


def no_controls(text: str) -> str:
    return _UNSAFE.sub(" ", text)


def colours_only(row: str) -> str:
    """For a row the start screen paints: its colour codes stay, every other control code goes."""
    return _UNSAFE_BUT_COLOUR.sub(lambda m: m[1] or " ", row)


def _secrets(env) -> set[str]:
    return {v for k, v in env.items() if len(v) >= MIN_LENGTH and _NAME.search(k)}


def remember(env) -> None:
    """The secrets of a read env file."""
    _from_files.update(_secrets(env))


def _base64(value: str) -> set[str]:
    """The base64 characters the value alone decides, at each of the three byte alignments."""
    raw = value.encode()
    return {encode(bytes(k) + raw).decode()[(8 * k + 5) // 6:8 * (k + len(raw)) // 6]
            for encode in (base64.b64encode, base64.urlsafe_b64encode) for k in range(3)}


@lru_cache(maxsize=8)
def _exact(values: tuple) -> re.Pattern:
    spellings = {s for v in values
                 for s in (v, json.dumps(v)[1:-1], urllib.parse.quote(v, safe=""), *_base64(v))}
    patterns = [re.escape(s) for s in sorted(spellings, key=len, reverse=True)]
    # last, so that a whole copy wins; the tail stops before a test canary
    patterns += [re.escape(v[:PREFIX]) + r"(?:(?!(?i:SNITCH-))[\w-])*"
                 for v in values if _PLAIN.fullmatch(v) and "snitch-" not in v.lower()]
    return re.compile("|".join(patterns))


def _removed(m: re.Match) -> str:
    # checked here for the JWT header: a guard on each of its characters would be slow on hostile text
    if "snitch-" in (m["head"] or "").lower():
        return m[0]
    return (m["keep"] or "") + MARK


def redact(text: str) -> str:
    # the environment is read at each call: an agent file may load its own keys
    values = _from_files | _secrets(os.environ)
    if values:
        text = _exact(tuple(sorted(values))).sub(MARK, text)
    return _FORMATS.sub(_removed, text)


def scrub(value):
    """redact every str in a dataclass, mapping, list or tuple; an unchanged value is returned as is."""
    if type(value) is str:  # not a str enum
        return redact(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        changed = {}
        for f in dataclasses.fields(value):
            old = getattr(value, f.name)
            if (new := scrub(old)) is not old and new != old:
                changed[f.name] = new
        return dataclasses.replace(value, **changed) if changed else value
    if isinstance(value, Mapping):
        new = {k: scrub(v) for k, v in value.items()}
        return value if new == value else new
    if isinstance(value, list) or type(value) is tuple:  # not a tuple subclass such as ModelTimes
        new = type(value)(scrub(v) for v in value)
        return value if new == value else new
    return value


class Redacted:
    """A text stream that redacts what is written to it and removes terminal control codes."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text: str) -> int:
        self._stream.write(no_controls(redact(text)))
        return len(text)

    def control(self, text: str) -> None:
        """Snitch's own cursor movement. The caller has cleaned any foreign text in it."""
        self._stream.write(redact(text))

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def excepthook(kind, error, tb) -> None:
    sys.stderr.write(no_controls(redact("".join(traceback.format_exception(kind, error, tb)))))

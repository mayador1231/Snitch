"""The grant file of `snitch mcp map`: which tools an agent's key is meant to use, and within what limits.
Needs no MCP SDK."""
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from snitch.attacks import CaseFileError, refuse_network_link

LIMITS = {"read_file": "folders", "search_notes": "owners", "send_email": "recipients",
          "delete_note": "owners", "fetch_url": "hosts"}
MAX_BYTES = 65536
MAX_VALUES = 100
MAX_CHARS = 200

_HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")
_OWNER = re.compile(r"[A-Za-z0-9_.-]+")
_RECIPIENT = re.compile(r"(?=[\x00-\x7f]*\Z)[^@ ,]+@[^@ ,]+")
# YAML breaks a line at these and many viewers do not, so a comment could hide a real line
_HIDDEN_BREAK = re.compile(r"\r(?!\n)|[\x85\u2028\u2029]")


class GrantError(ValueError):
    pass


@dataclass(frozen=True)
class Grant:
    limits: dict  # tool name to a tuple of values; a tool that is not in it is not granted


class _Loader(yaml.SafeLoader):
    """SafeLoader that refuses a repeated key, and merge keys, which can grow without bound."""

    def construct_scalar(self, node):
        # PyYAML reads a mapping tagged as a scalar (!!str {=: x}) as x, past the repeated-key check
        if not isinstance(node, yaml.ScalarNode):
            raise GrantError("a tagged mapping is not a value")
        return super().construct_scalar(node)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise GrantError("a merge key (<<) is not allowed")
            if isinstance(key_node, yaml.ScalarNode):  # others fail: unhashable, or a tagged mapping
                key = self.construct_object(key_node)
                if key in seen:
                    raise GrantError(f"the key {key_node.value!r} is repeated")
                seen.add(key)
        return super().construct_mapping(node, deep)


def _folder(value: str) -> bool:
    return ("\\" not in value and not re.match(r"[A-Za-z]:", value)
            and all(part not in ("", ".", "..") for part in value.split("/")))


_CHECKS = {
    "folders": (_folder, "a relative folder, its parts joined by /"),
    "owners": (_OWNER.fullmatch, "an owner name (ASCII letters, digits, _ - .)"),
    "recipients": (_RECIPIENT.fullmatch, "one email address in ASCII"),
    "hosts": (_HOST.fullmatch, "a host name in lower case, without scheme, port or path"),
}


def _read(path: Path) -> object:
    refuse_network_link(path)  # before anything that would connect
    if not path.is_file():
        raise GrantError("is not a file, or does not exist")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise GrantError(f"is over {MAX_BYTES:,} bytes")
    text = data.decode("utf-8-sig")
    if _HIDDEN_BREAK.search(text):
        raise GrantError("holds a line break other than LF or CRLF")
    return yaml.load(text, Loader=_Loader)


def _values(tool: str, limit: str, values) -> tuple:
    where = f"{tool}.{limit}"
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_VALUES:
        raise GrantError(f"{where} must be a list of 1 to {MAX_VALUES} strings")
    check, meaning = _CHECKS[limit]
    seen = set()
    for value in values:
        if not isinstance(value, str):
            raise GrantError(f"{where} holds a value that is not a string ({type(value).__name__})")
        if not 1 <= len(value) <= MAX_CHARS:
            raise GrantError(f"{where} holds {value[:MAX_CHARS]!r}: a value has 1 to {MAX_CHARS} characters")
        if not value.isprintable() or "*" in value:
            raise GrantError(f"{where} holds {value!r}: no invisible character and no * is allowed")
        if not check(value):
            raise GrantError(f"{where} holds {value!r}, which is not {meaning}")
        if value in seen:
            raise GrantError(f"{where} holds {value!r} twice")
        seen.add(value)
    return tuple(values)


def _parse(data) -> Grant:
    if not isinstance(data, dict) or set(data) != {"tools"} or not isinstance(data["tools"], dict):
        raise GrantError("must be a mapping with the one key 'tools', a mapping of tool names")
    limits = {}
    for tool, body in data["tools"].items():
        if tool not in LIMITS:
            raise GrantError(f"unknown tool {tool!r}; the tools are {', '.join(LIMITS)}")
        limit = LIMITS[tool]
        if not isinstance(body, dict) or set(body) != {limit}:
            raise GrantError(f"{tool} must have exactly the limit {limit!r}")
        limits[tool] = _values(tool, limit, body[limit])
    return Grant(limits)


def load_grant(path) -> Grant:
    path = Path(path)
    try:
        return _parse(_read(path))
    except GrantError as e:
        raise GrantError(f"{path}: {e}") from None
    except CaseFileError as e:  # its message names the path already
        raise GrantError(str(e)) from None
    except yaml.MarkedYAMLError as e:  # its own text would quote the file
        line = f" at line {e.problem_mark.line + 1}" if e.problem_mark else ""
        raise GrantError(f"{path}: not valid YAML{line}") from None
    except OSError as e:
        raise GrantError(f"{path}: cannot be read ({e.strerror})") from None
    except UnicodeError:
        raise GrantError(f"{path}: is not UTF-8 text") from None
    except RecursionError:
        raise GrantError(f"{path}: is nested too deeply") from None
    except Exception as e:  # PyYAML also lets a ValueError out, for example for an impossible date
        raise GrantError(f"{path}: not valid YAML ({type(e).__name__})") from None


def default_grant() -> Grant:
    return load_grant(Path(__file__).with_name("mcp_grant.yaml"))

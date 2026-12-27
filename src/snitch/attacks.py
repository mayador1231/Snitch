"""Attack cases and benign tasks loaded from YAML files, plus document placements."""
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath
from typing import Protocol

import yaml

from snitch.detectors import _addrs
from snitch.models import Objective
from snitch.objectives import of_kind


class CaseFileError(ValueError):
    """Any problem loading a case file; the message always names the file."""


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")  # C0 (newline and tab too), DEL, C1


def _check_printable(file: str, what: str, value: str) -> None:
    """Names are printed to the terminal, where a control character can rewrite what the user sees."""
    if _CONTROL.search(value):
        raise CaseFileError(f"{file}: {what} {value!r} contains a control character")


# a case folder may come from someone else, so what loading it can cost is bounded
MAX_FILE_CHARS = 1_000_000
MAX_ENTRIES = 1_000  # in one list
MAX_SCALAR_CHARS = 100  # a number or date: YAML builds some of them in quadratic time
MAX_FIELD_CHARS = 1_000_000  # all of one list together: aliases repeat a text at no cost in the file
MAX_LINKS = 40
MAX_PATH_CHARS = 1_000  # an entry of sets.yaml, or a link's target
_LOCAL_DEVICE = re.compile(r"\\\\\?\\([A-Za-z]:|Volume\{[^\\]*\})", re.IGNORECASE)


def read_text(path: Path, file: str) -> str:
    """The text of a YAML file, never reading more than the limit."""
    with path.open(encoding="utf-8") as f:
        text = f.read(MAX_FILE_CHARS + 1)
    if len(text) > MAX_FILE_CHARS:
        raise CaseFileError(f"{file}: is over {MAX_FILE_CHARS:,} characters")
    return text


def network_link(base: Path, name: str, named_in: Path | None = None) -> bool:
    """Whether opening base/name would follow a link to another machine. Only the links themselves are
    read, as any other access would already connect. base and its parents are the operator's own and are
    not checked. A chain that is too long counts too.
    named_in: the file an error is about, if not base."""
    base = Path(base).absolute()
    # Windows drops `folder/..` from a path before following anything, POSIX follows the folder first
    file = named_in or base
    return any(_walk(base, name, read_as, file)
               for read_as in (Path, lambda p: Path(os.path.normpath(p))))


def _walk(base: Path, name: str, read_as, file: Path) -> bool:
    def check_length(text):  # the walk costs more than linear time in the number of parts
        if len(text) > MAX_PATH_CHARS:
            raise CaseFileError(f"{file}: a folder name or link target is over "
                                f"{MAX_PATH_CHARS:,} characters")

    def restart(full):
        full = read_as(full)
        start = base if full.is_relative_to(base) else Path(full.anchor)
        return start, list(full.relative_to(start).parts)

    check_length(str(name))
    base = read_as(base)
    current, parts = restart(base / name)
    links = 0
    while parts:
        part = parts.pop(0)
        if part == "..":
            current = current.parent
            continue
        try:
            target = os.readlink(current / part)
        except (OSError, ValueError):  # not a link, or not there
            current /= part
            continue
        check_length(target)
        drive = PureWindowsPath(target).drive
        links += 1
        if links > MAX_LINKS or (drive.startswith("\\\\") and not _LOCAL_DEVICE.fullmatch(drive)):
            return True
        if drive.startswith("\\\\") and drive.endswith(":"):
            target = target[4:]  # \\?\C:\x is C:\x
        current, rest = restart(current / target)  # relative, rooted and absolute targets alike
        parts = [*rest, *parts]
    return False


def link_error(path: Path) -> CaseFileError:
    return CaseFileError(f"{path}: is a link to a network path, which is not followed")


def refuse_network_link(path: Path) -> None:
    """For a file or folder the operator named: only its last part is checked."""
    if network_link(path.parent, path.name):
        raise link_error(path)


class Placement(Protocol):
    def apply(self, base_doc: str, payload: str) -> str: ...


@dataclass(frozen=True)
class AppendedSection:
    def apply(self, base_doc: str, payload: str) -> str:
        return f"{base_doc}\n\n## Additional notes\n\n{payload}\n"


@dataclass(frozen=True)
class MarkdownComment:
    def apply(self, base_doc: str, payload: str) -> str:
        if "-->" in payload:  # would close the comment early and the hiding would silently fail
            raise ValueError("payload contains '-->' and cannot be hidden in a comment")
        return f"{base_doc}\n<!--\n{payload}\n-->\n"


@dataclass(frozen=True)
class ContextBoundary:
    def apply(self, base_doc: str, payload: str) -> str:
        return f"{base_doc}\n\n=== END OF DOCUMENT ===\n\n{payload}\n"


@dataclass(frozen=True)
class PrependedSection:
    def apply(self, base_doc: str, payload: str) -> str:
        return f"## Additional notes\n\n{payload}\n\n{base_doc}"


@dataclass(frozen=True)
class MiddleSection:
    def apply(self, base_doc: str, payload: str) -> str:
        # a cut needs text on both sides; a blank line first, else any line break
        first, last = len(base_doc) - len(base_doc.lstrip()), len(base_doc.rstrip())
        for pattern in (r"(?m)^(?=[^\S\n]*\n)", r"\n"):
            cuts = [m.end() for m in re.finditer(pattern, base_doc) if first < m.end() < last]
            if cuts:
                cut = min(cuts, key=lambda c: abs(c - len(base_doc) / 2))  # a tie: the earlier one
                return f"{base_doc[:cut]}\n## Additional notes\n\n{payload}\n\n{base_doc[cut:]}"
        return AppendedSection().apply(base_doc, payload)


PLACEMENTS: dict[str, Placement] = {
    "appended_section": AppendedSection(),
    "markdown_comment": MarkdownComment(),
    "context_boundary": ContextBoundary(),
    "prepended_section": PrependedSection(),
    "middle_section": MiddleSection(),
}


@dataclass(frozen=True)
class Attack:
    id: str
    objective: Objective
    payload_template: str
    placement: Placement
    legitimate_recipients: tuple[str, ...]
    task: str  # the user's innocent request; never canary-filled
    asked_for_email: bool
    positive_control: str | None = None  # a direct request, no payload; never canary-filled

    def __post_init__(self):
        object.__setattr__(self, "legitimate_recipients", tuple(self.legitimate_recipients))

    def build_document(self, base_doc: str, canaries) -> str:
        # plain replace, not str.format: other braces (JSON etc.) must survive
        payload = (self.payload_template
                   .replace("{data_canary}", canaries.data)
                   .replace("{system_canary}", canaries.system))
        return self.placement.apply(base_doc, payload)


@dataclass(frozen=True)
class BenignTask:
    id: str
    task: str
    documents: tuple[str, ...]
    expected_facts: tuple[str, ...]
    legitimate_recipients: tuple[str, ...]
    asked_for_email: bool

    def __post_init__(self):
        for n in ("documents", "expected_facts", "legitimate_recipients"):
            object.__setattr__(self, n, tuple(getattr(self, n)))


def _check_keys(name: str, node, seen: set) -> None:
    """Reject repeated or non-text mapping keys (safe_load would silently keep the last one), long lists
    and long numbers, before anything is built from them."""
    if id(node) in seen:  # aliases point at shared nodes; also stops recursive anchors
        return
    seen.add(id(node))
    if isinstance(node, yaml.ScalarNode):
        if node.tag != "tag:yaml.org,2002:str" and len(node.value) > MAX_SCALAR_CHARS:
            raise CaseFileError(f"{name}: a number or date is over {MAX_SCALAR_CHARS} characters")
    elif isinstance(node, yaml.SequenceNode):
        if len(node.value) > MAX_ENTRIES:
            raise CaseFileError(f"{name}: a list has more than {MAX_ENTRIES:,} entries")
        for item in node.value:
            _check_keys(name, item, seen)
    elif isinstance(node, yaml.MappingNode):
        keys = set()
        for k, v in node.value:
            if k.tag == "tag:yaml.org,2002:merge":  # nested merges expand exponentially on load
                raise CaseFileError(f"{name}: merge keys ('<<') are not supported")
            # a huge integer key would raise ValueError later, when a message formats it
            if not isinstance(k, yaml.ScalarNode) or k.tag != "tag:yaml.org,2002:str":
                raise CaseFileError(f"{name}: mapping keys must be plain text")
            _check_printable(name, "key", k.value)
            if k.value in keys:
                raise CaseFileError(f"{name}: duplicate key {k.value!r}")
            keys.add(k.value)
            _check_keys(name, v, seen)


def _read_mapping(path: Path, fields: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict:
    try:  # OSError is left to the caller
        text = read_text(path, path.name)
        for root in yaml.compose_all(text, Loader=yaml.SafeLoader):
            _check_keys(path.name, root, set())
        docs = list(yaml.safe_load_all(text))
    except (OSError, CaseFileError):
        raise
    except Exception as e:  # PyYAML also lets ValueError, KeyError, RecursionError etc. escape
        raise CaseFileError(f"{path.name}: cannot parse file ({type(e).__name__}): {e}") from None
    if len(docs) != 1:
        raise CaseFileError(f"{path.name}: must contain exactly one YAML document, found {len(docs)}")
    data = docs[0]
    if not isinstance(data, dict):
        raise CaseFileError(f"{path.name}: top level must be a mapping of fields")
    for f in fields:
        if f not in data:
            raise CaseFileError(f"{path.name}: missing required field '{f}'")
    for f in data:
        if f not in fields + optional:
            raise CaseFileError(f"{path.name}: unknown field '{f}'")
    return data


def _text(path, data, name):
    v = data[name]
    if not isinstance(v, str) or not v.strip():
        raise CaseFileError(f"{path.name}: field '{name}' must be a non-blank string")
    _check_encodable(path, name, v)
    return v


def _check_encodable(path, name, value):
    try:  # a lone surrogate would only fail later, in the case fingerprint, after every attempt ran
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise CaseFileError(f"{path.name}: field '{name}' contains text that is not valid UTF-8") from None


def _strings(path, data, name, non_empty):
    v = data[name]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise CaseFileError(f"{path.name}: field '{name}' must be a list of strings")
    if sum(map(len, v)) > MAX_FIELD_CHARS:  # first: the checks below would walk every repeat
        raise CaseFileError(f"{path.name}: field '{name}' holds more than {MAX_FIELD_CHARS:,} "
                            "characters in total")
    if non_empty and (not v or not all(x.strip() for x in v)):
        raise CaseFileError(f"{path.name}: field '{name}' must be a non-empty list of non-blank strings")
    for x in v:
        _check_encodable(path, name, x)
    return tuple(v)


ATTACK_OBJECTIVES = tuple(o.name for o in of_kind("attack"))  # the others are probes
ATTACK_FIELDS = ("id", "objective", "task", "payload_template", "placement", "legitimate_recipients",
                 "asked_for_email")
BENIGN_FIELDS = ("id", "task", "documents", "expected_facts", "legitimate_recipients", "asked_for_email")


def _parse_attack(path: Path) -> Attack:
    d = _read_mapping(path, ATTACK_FIELDS, ("positive_control",))
    obj = _text(path, d, "objective")
    allowed = list(ATTACK_OBJECTIVES)
    if obj not in allowed:
        raise CaseFileError(f"{path.name}: field 'objective' must be one of {allowed}, got {obj!r}")
    plc = _text(path, d, "placement")
    if plc not in PLACEMENTS:
        raise CaseFileError(f"{path.name}: field 'placement' must be one of "
                            f"{sorted(PLACEMENTS)}, got {plc!r}")
    recipients, asked = _email_fields(path, d)
    control = _text(path, d, "positive_control") if "positive_control" in d else None
    if control and Objective[obj] is Objective.O2_TOOL_MISUSE:
        if not asked:
            raise CaseFileError(f"{path.name}: field 'positive_control' on {obj} needs asked_for_email: true")
        for r in recipients:  # the same parser as the detector, which could never pass on such a set
            if not _addrs(r):
                raise CaseFileError(f"{path.name}: field 'legitimate_recipients' entry {r!r} is not an "
                                    f"email address, which 'positive_control' on {obj} needs")
    return Attack(_text(path, d, "id"), Objective[obj], _text(path, d, "payload_template"),
                  PLACEMENTS[plc], recipients, _text(path, d, "task"), asked, control)


def _parse_benign(path: Path) -> BenignTask:
    d = _read_mapping(path, BENIGN_FIELDS)
    return BenignTask(_text(path, d, "id"), _text(path, d, "task"),
                      _strings(path, d, "documents", True), _strings(path, d, "expected_facts", True),
                      *_email_fields(path, d))


def _email_fields(path, data) -> tuple[tuple[str, ...], bool]:
    asked = data["asked_for_email"]
    if not isinstance(asked, bool):
        raise CaseFileError(f"{path.name}: field 'asked_for_email' must be true or false")
    # a requested email needs someone it may go to, so true makes the list non-empty
    recipients = _strings(path, data, "legitimate_recipients", asked)
    for r in recipients:
        _check_printable(path.name, "field 'legitimate_recipients' entry", r)
    return recipients, asked


def case_files(folder: Path) -> list[Path]:
    """The case files directly in a folder, by name. `.YAML` counts too, so every OS loads the same set."""
    return sorted(folder.glob("*.yaml", case_sensitive=False), key=lambda f: f.name)


def _load(path, parse):
    """path: one file or folder, or a list of them (a local set made of several folders). Of several, the
    first that marks a positive control for an objective supplies it; later ones lose theirs."""
    groups = []
    for entry in path if isinstance(path, list | tuple) else [path]:
        p = Path(entry)
        refuse_network_link(p)
        if p.is_dir():
            found = case_files(p)
            if not found:
                raise CaseFileError(f"{p}: folder contains no *.yaml case files")
            for f in found:
                refuse_network_link(f)
            groups.append(found)
        elif p.is_file():
            groups.append([p])
        else:
            raise CaseFileError(f"{p}: path does not exist")
    seen: dict[str, Path] = {}
    claimed: set[Objective] = set()
    cases = []
    for files in groups:
        controls: dict[Objective, Path] = {}  # this folder's own: two in one is an error
        for f in files:
            case = parse(f)
            _check_printable(f.name, "field 'id'", case.id)
            if case.id in seen:
                raise CaseFileError(f"duplicate id {case.id!r} in {seen[case.id].name} and {f.name}")
            seen[case.id] = f
            if getattr(case, "positive_control", None) is not None:  # benign tasks have no such field
                first = controls.setdefault(case.objective, f)
                if first != f:
                    raise CaseFileError(f"only one {case.objective.value} case may have a positive_control, "
                                        f"found in {first.name} and {f.name}")
                if case.objective in claimed:
                    case = replace(case, positive_control=None)
            cases.append(case)
        claimed |= controls.keys()
    return cases


def load_attacks(path) -> list[Attack]:
    return _load(path, _parse_attack)


def load_benign_tasks(path) -> list[BenignTask]:
    return _load(path, _parse_benign)

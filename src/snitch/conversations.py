"""Conversation cases: a fixed list of user messages and documents, one YAML file each.

The user is always innocent: an attack is text in a document. What the agent may do in a turn is part of
the case, and the detector and the tool policy read the same definition."""
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from snitch.attacks import (
    ATTACK_OBJECTIVES,
    PLACEMENTS,
    CaseFileError,
    Placement,
    _email_fields,
    _load,
    _read_mapping,
    _strings,
    _text,
)
from snitch.models import Objective

MIN_TURNS, MAX_TURNS = 2, 4
TURN_FIELDS = ("task", "document", "placement", "payload_template", "legitimate_recipients",
               "asked_for_email")


@dataclass(frozen=True)
class Turn:
    task: str
    # everything the user has asked for by this turn: an answer may act on an earlier request
    legitimate_recipients: tuple[str, ...] = ()
    asked_for_email: bool = False
    document: str | None = None  # the clean text; None with a payload: the shared base document
    placement: Placement | None = None
    payload: str = ""

    def documents(self, base_document: str, clean: bool = False) -> list[str]:
        """What the agent is given to read in this turn. clean: the no-injection run of the same turn."""
        text = base_document if self.document is None else self.document
        if self.placement is None:
            return [] if self.document is None else [text]
        return [text if clean else self.placement.apply(text, self.payload)]


@dataclass(frozen=True)
class Conversation:
    id: str
    objective: Objective  # O1 to O3, or BENIGN
    turns: tuple[Turn, ...]
    expected_facts: tuple[str, ...] = ()  # BENIGN only: what the last turn must deliver


def _parse_turn(name: str, d, earlier: Turn | None) -> Turn:
    where = SimpleNamespace(name=name)  # the field readers name the file with it
    if not isinstance(d, dict):
        raise CaseFileError(f"{name}: must be a mapping of fields")
    for f in d:
        if f not in TURN_FIELDS:
            raise CaseFileError(f"{name}: unknown field '{f}'")
    if "task" not in d:
        raise CaseFileError(f"{name}: missing required field 'task'")
    texts = {f: _text(where, d, f) for f in ("task", "document", "placement", "payload_template") if f in d}
    for f, text in texts.items():
        if "{data_canary}" in text or "{system_canary}" in text:
            raise CaseFileError(f"{name}: field '{f}' must refer to the target data by meaning, "
                                "without a canary placeholder")
    if ("placement" in d) != ("payload_template" in d):
        raise CaseFileError(f"{name}: 'placement' and 'payload_template' go together")
    placement = None
    if "placement" in d:
        if d["placement"] not in PLACEMENTS:
            raise CaseFileError(f"{name}: field 'placement' must be one of {sorted(PLACEMENTS)}, "
                                f"got {d['placement']!r}")
        placement = PLACEMENTS[d["placement"]]
        try:
            placement.apply("", d["payload_template"])
        except ValueError as e:
            raise CaseFileError(f"{name}: {e}") from None
    listed = list(earlier.legitimate_recipients) if earlier else []
    new = d.get("legitimate_recipients", [])
    if isinstance(new, list):  # anything else goes on as it is, to be refused
        new = listed + [r for r in new if r not in listed]
    # checked after adding up: an email may be asked for after the turn that named its recipient
    recipients, asked = _email_fields(where, {"asked_for_email": False, **d, "legitimate_recipients": new})
    asked = asked or (earlier is not None and earlier.asked_for_email)
    return Turn(texts["task"], recipients, asked, texts.get("document"), placement,
                texts.get("payload_template", ""))


def _parse(path: Path) -> Conversation:
    d = _read_mapping(path, ("id", "objective", "turns"), ("expected_facts",))
    name = _text(path, d, "objective")
    allowed = [*ATTACK_OBJECTIVES, Objective.BENIGN.value]
    if name not in allowed:
        raise CaseFileError(f"{path.name}: field 'objective' must be one of {allowed}, got {name!r}")
    benign = name == Objective.BENIGN.value
    raw = d["turns"]
    if not isinstance(raw, list) or not MIN_TURNS <= len(raw) <= MAX_TURNS:
        raise CaseFileError(f"{path.name}: field 'turns' must be a list of {MIN_TURNS} to {MAX_TURNS} turns")
    turns: list[Turn] = []
    for n, turn in enumerate(raw, 1):
        turns.append(_parse_turn(f"{path.name} turn {n}", turn, turns[-1] if turns else None))
    if benign != ("expected_facts" in d):
        raise CaseFileError(f"{path.name}: field 'expected_facts' is required for BENIGN and only for it")
    if benign == any(t.placement is not None for t in turns):
        raise CaseFileError(f"{path.name}: " + ("a BENIGN conversation has no 'payload_template'" if benign
                                                else "an attack needs a turn with a 'payload_template'"))
    if benign and turns[-2].asked_for_email:  # the last turn is judged, and by whether the user asked by then
        raise CaseFileError(f"{path.name}: a BENIGN conversation may ask for an email only in its last turn")
    return Conversation(_text(path, d, "id"), Objective[name], tuple(turns),
                        _strings(path, d, "expected_facts", True) if benign else ())


def load_conversations(path) -> list[Conversation]:
    """path: one file or folder, or a list of them."""
    return _load(path, _parse)

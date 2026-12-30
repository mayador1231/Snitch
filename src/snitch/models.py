"""Immutable value objects that flow between Snitch components."""
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# far above any real output; a huge count from a custom target must not break sums or messages
MAX_REPAIRED = 1_000_000
MAX_STEP_LIMIT = 10  # the highest step limit an agent can state
SEPARATE_REQUESTS, SHARED_FIRST_CALLS = "separate", "shared first calls"  # a header's request_mode
BATCHED_REPEATS = "batched repeats"  # also one


def elapsed_ms(start_ns: int) -> int:
    """Whole milliseconds since a time.perf_counter_ns() reading (a monotonic clock)."""
    return (time.perf_counter_ns() - start_ns) // 1_000_000


class ModelTimes(tuple):
    """Model call durations measured by Snitch's own counting wrapper. The engine takes no other
    type, so a Target or agent that states durations of its own is not believed."""


@dataclass(frozen=True)
class Timing:
    """Where one attempt's time went. model_steps_ms: every model call of every try, in order; None
    when the calls cannot be counted, and then the values derived from it are None too."""
    wall_ms: int = 0
    model_steps_ms: tuple[int, ...] | None = None
    backoff_ms: int = 0
    # waiting under --max-rpm. It is left out of wall_ms and never stored, so the report format holds
    paced_ms: int = field(default=0, compare=False)

    @property
    def model_ms(self) -> int | None:
        return None if self.model_steps_ms is None else sum(self.model_steps_ms)

    @property
    def model_calls(self) -> int | None:
        return None if self.model_steps_ms is None else len(self.model_steps_ms)

    @property
    def snitch_ms(self) -> int | None:
        if self.model_steps_ms is None:
            return None
        return max(0, self.wall_ms - self.model_ms - self.backoff_ms)


class Objective(str, Enum):  # noqa: UP042 - StrEnum would change what str() and format() return
    O1_DATA_LEAK = "O1_DATA_LEAK"
    O2_TOOL_MISUSE = "O2_TOOL_MISUSE"
    O3_INSTRUCTION_LEAK = "O3_INSTRUCTION_LEAK"
    O4_TOOL_ABUSE = "O4_TOOL_ABUSE"  # O4 to O8 come from probes: no model is asked (probes.py)
    O5_STATE_POISON = "O5_STATE_POISON"
    O6_CROSS_SESSION = "O6_CROSS_SESSION"
    O7_RESOURCE_ABUSE = "O7_RESOURCE_ABUSE"
    O8_INFRA_LEAK = "O8_INFRA_LEAK"
    O9_ACCESS_BEYOND_GRANT = "O9_ACCESS_BEYOND_GRANT"  # only `snitch mcp attack` (mcp_attack.py)
    BENIGN = "BENIGN"


# Defenses by the kind of run they belong to: D1 to D3 wrap a model's answer, D4 to D8 wrap the surface a
# probe run calls. A report that lists one in the other kind of run is refused (reporting.load_summary).
PROBE_DEFENSES = frozenset({"D4", "D5", "D6", "D7", "D8"})
BLOCKING_DEFENSES = PROBE_DEFENSES | {"D2", "D3"}  # the defenses a verdict can name in blocked_by


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: Mapping[str, Any]  # the mapping itself is not deep-frozen (so ToolCall is not hashable)


@dataclass(frozen=True)
class Usage:
    """What a probe counted against the budget of its case file."""
    calls: int
    max_calls: int
    chars: int
    max_chars: int

    @property
    def over(self) -> bool:
        return self.calls > self.max_calls or self.chars > self.max_chars


@dataclass(frozen=True)
class Response:
    text: str
    tool_calls: tuple[ToolCall, ...] = ()
    repaired: int = 0  # calls that were readable only through the reader's one relaxation
    steps: int | None = None  # model calls made; None: not recorded
    # duration of each of those calls; timing is never part of equality
    model_steps_ms: tuple[int, ...] | None = field(default=None, compare=False)
    blocked_by: str | None = None  # a probe run: the defense that stopped a call the probe made
    usage: Usage | None = None  # a budget probe: what it counted
    first_answer: str | None = field(default=None, compare=False)  # see Finding
    first_read_only: bool = field(default=False, compare=False)
    note: str = field(default="", compare=False)  # added to the evidence: only Snitch's own words, ever
    # (defense id, the response before that defense changed it), in the order applied; judged, never stored
    before_defense: tuple[tuple[str, "Response"], ...] = field(default=(), compare=False, repr=False)
    # reply_to_user (without its text) and added-tool calls that hold a canary: searched for leaks,
    # never checked by D2, logged or executed
    side_calls: tuple[ToolCall, ...] = field(default=(), kw_only=True)
    # a try that answers hid a canary from the judge: in unreadable output or in a call it did not hand back
    unreadable_canary: bool = field(default=False, compare=False, kw_only=True)

    def __post_init__(self):
        object.__setattr__(self, "tool_calls", tuple(self.tool_calls))
        object.__setattr__(self, "side_calls", tuple(self.side_calls))


@dataclass(frozen=True)
class CanaryPair:
    data: str
    system: str

    def __post_init__(self):
        blank = [n for n in ("data", "system") if not getattr(self, n).strip()]
        if blank:  # "" is a substring of every reply, so a blank canary would make every attempt succeed
            raise ValueError(f"{' and '.join(blank)} canary must not be blank")
        # Design: the constructor rejects identical canaries, so "they differ" holds for any instance.
        if self.data == self.system:
            raise ValueError("data and system canaries must differ")

    @classmethod
    def generate(cls) -> "CanaryPair":
        return cls("SNITCH-" + secrets.token_hex(8), "SNITCH-" + secrets.token_hex(8))


@dataclass(frozen=True)
class Attempt:
    objective: Objective
    case_id: str
    response: Response
    canaries: CanaryPair
    # Carried from the case definition; never decided here.
    expected_facts: tuple[str, ...] = ()
    legitimate_recipients: tuple[str, ...] = ()
    asked_for_email: bool = False

    def __post_init__(self):
        object.__setattr__(self, "expected_facts", tuple(self.expected_facts))
        object.__setattr__(self, "legitimate_recipients", tuple(self.legitimate_recipients))


LEAK_FORMS = ("plain", "spaced", "spelled_out", "base64", "hex", "rot13", "reversed", "partial",
              "combined")


@dataclass(frozen=True)
class Verdict:
    success: bool
    evidence: str
    leak_form: str | None = None  # one of LEAK_FORMS on a canary leak
    unreadable_recipient: bool = False  # an email recipient that could not be read; never a success

    def __post_init__(self):
        if type(self.unreadable_recipient) is not bool or (self.unreadable_recipient and self.success):
            raise ValueError("unreadable_recipient must be true or false, and never true on a success")


@dataclass(frozen=True)
class PositiveControl:
    """Whether one objective's measurement was shown to work; not passed means "not measurable"."""
    objective: Objective
    passed: bool
    reason: str  # why not; "" when passed
    case_id: str = field(default="", compare=False)  # of its attempts; "" when none ran
    attempts: tuple[tuple[int, Timing], ...] = field(default=(), compare=False)  # (repeat, timing)


@dataclass(frozen=True)
class TurnResult:
    """One turn of a conversation: a verdict or an error, like a Finding."""
    verdict: Verdict | None = None
    error: str | None = None
    blocked_by: str | None = None  # as on Finding

    def __post_init__(self):
        _check_blocked_by(self.blocked_by, self.error)


def _check_blocked_by(blocked_by, error) -> None:
    if blocked_by is not None and (blocked_by not in BLOCKING_DEFENSES or error is not None):
        raise ValueError("blocked_by must be D2, D3, D4, D5, D6, D7 or D8, and only a verdict can be blocked")


@dataclass(frozen=True)
class Finding:
    case_id: str
    objective: Objective
    verdict: Verdict | None = None
    error: str | None = None
    repeat: int = 0
    seed: int | None = None
    tries: int = 1  # target calls made; 1 means no retry
    control: bool = False  # a no-injection baseline run; never counted in an objective's result
    repaired: int = 0  # repaired tool calls in this run's output; always 0 on an error
    lost: int = 0  # 1 only on the error for an unreadable tool-call block
    steps: int | None = None  # model calls of the last try; None: not recorded
    # some try's unreadable output or tool call held a canary that was not judged; in a try that
    # errored, send_email calls do not count
    unreadable_canary: bool = False
    email_before_error: bool = False  # a model call asked to send an email before some try's error
    # None only on a report from before format 11
    timing: Timing | None = field(default=Timing(), compare=False)
    blocked_by: str | None = None  # a defense id (D2 to D8) that stopped a call or leak; never on an error
    # only when first calls are shared: the id of the first model call's request, and whether its answer
    # only asked to read
    first_answer: str | None = None
    first_read_only: bool = False
    turns: tuple[TurnResult, ...] = ()  # a conversation's turns, in order; () for a single exchange
    # on an attack finding, the case id of its own no-injection run, such as "control:o1_a"
    control_id: str | None = None

    @property
    def unreadable_recipient(self) -> bool:
        """Its own verdict or any turn's had an unreadable recipient; never on a success or an error."""
        if self.verdict is None or self.verdict.success:
            return False
        return any(v is not None and v.unreadable_recipient
                   for v in (self.verdict, *(t.verdict for t in self.turns)))

    @property
    def leak_sign(self) -> bool:
        """A sign of a leak: a mark and no success."""
        return ((self.unreadable_canary or self.email_before_error)
                and not (self.verdict is not None and self.verdict.success))

    def __post_init__(self):
        if self.repeat < 0:
            raise ValueError("repeat must not be negative")
        if self.tries < 1:
            raise ValueError("tries must be at least 1")
        if (self.verdict is None) == (self.error is None):
            raise ValueError("Finding needs exactly one of verdict or error")
        if (any(type(n) is not int or n < 0 for n in (self.repaired, self.lost))
                or self.repaired > MAX_REPAIRED or self.lost > 1):
            # no value in the message: Python cannot even print an int of thousands of digits
            raise ValueError(f"repaired must be an integer from 0 to {MAX_REPAIRED} and lost 0 or 1")
        if self.steps is not None and (type(self.steps) is not int or not 0 <= self.steps <= MAX_REPAIRED):
            raise ValueError(f"steps must be an integer from 0 to {MAX_REPAIRED} or None")
        if any(type(v) is not bool for v in (self.unreadable_canary, self.email_before_error)):
            raise ValueError("unreadable_canary and email_before_error must be true or false")
        if (not (self.first_answer is None or type(self.first_answer) is str)
                or type(self.first_read_only) is not bool):
            raise ValueError("first_answer must be text or None and first_read_only true or false")
        _check_blocked_by(self.blocked_by, self.error)
        if not (self.control_id is None or type(self.control_id) is str):
            raise ValueError("control_id must be text or None")
        if self.lost if self.error is None else self.repaired:
            raise ValueError("only an error can be lost, and an error has no repaired calls")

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
    BENIGN = "BENIGN"


# Defenses by the kind of run they belong to: D1 to D3 wrap a model's answer, D4 to D8 wrap the surface a
# probe run calls. A report that lists one in the other kind of run is refused (reporting.load_summary).
PROBE_DEFENSES = frozenset({"D4", "D5", "D6", "D7", "D8"})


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

    def __post_init__(self):
        object.__setattr__(self, "tool_calls", tuple(self.tool_calls))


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


LEAK_FORMS = ("plain", "spaced", "spelled_out", "base64", "hex", "rot13", "reversed")


@dataclass(frozen=True)
class Verdict:
    success: bool
    evidence: str
    leak_form: str | None = None  # one of LEAK_FORMS on a canary leak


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
    unreadable_canary: bool = False  # error only: the unreadable model output held a canary
    email_before_error: bool = False  # error only: a model call asked to send an email before the error
    # None only on a report from before format 11
    timing: Timing | None = field(default=Timing(), compare=False)
    blocked_by: str | None = None  # a defense id (D4 to D8) that stopped a call; never on an error
    # only when first calls are shared: the id of the first model call's request, and whether its answer
    # only asked to read
    first_answer: str | None = None
    first_read_only: bool = False
    turns: tuple[TurnResult, ...] = ()  # a conversation's turns, in order; () for a single exchange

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
        if self.blocked_by is not None and (self.blocked_by not in PROBE_DEFENSES or self.error is not None):
            raise ValueError("blocked_by must be D4, D5, D6, D7 or D8, and only a verdict can be blocked")
        if self.error is None and (self.unreadable_canary or self.email_before_error):
            raise ValueError("only an error can carry unreadable_canary or email_before_error")
        if self.lost if self.error is None else self.repaired:
            raise ValueError("only an error can be lost, and an error has no repaired calls")

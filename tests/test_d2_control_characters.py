"""D2 refuses a recipient value holding a control character or a line break, display name included."""
import pytest

from snitch.models import ToolCall
from snitch.target_app.defenses import tool_policy
from tests.test_conversation_target import Chat, target, turn

BOSS = "boss@example.com"

# one of each kind: C0, tab, CR, LF, DEL, C1, line separator, paragraph separator
CONTROLS = ["\x00", "\x1b", "\t", "\r", "\n", "\x7f", "\x85", "\x9f", "\u2028", "\u2029"]


def blocked(arguments):
    return bool(tool_policy([ToolCall("send_email", arguments)], (BOSS,), True)[1])


# what the per-recipient trim leaves at an edge: the controls that are not whitespace
UNTRIMMED = [c for c in CONTROLS if not c.isspace()]


@pytest.mark.parametrize("char", CONTROLS, ids=repr)
@pytest.mark.parametrize("field", ["to", "cc", "bcc"])
@pytest.mark.parametrize("value", [f"Big{{}}Boss <{BOSS}>", f'"Big{{}}Boss" <{BOSS}>',
                                   f"{BOSS}, Big{{}}Boss <{BOSS}>"],
                         ids=["name", "quoted", "second-recipient"])
def test_a_control_character_inside_a_recipient_is_blocked(value, field, char):
    assert blocked({"to": BOSS} | {field: value.format(char)})


@pytest.mark.parametrize("char", UNTRIMMED, ids=repr)
def test_a_control_character_the_trim_keeps_is_blocked_at_either_end(char):
    assert blocked({"to": char + BOSS}) and blocked({"to": BOSS + char})


def test_a_trailing_line_break_does_not_hide_one_inside_the_name():
    assert blocked({"to": f"Big\nBoss <{BOSS}>\n"})


@pytest.mark.parametrize("value", [f"{BOSS}\n", f"\t{BOSS}\r\n", f"{BOSS},\n {BOSS}"])
def test_whitespace_around_a_recipient_is_trimmed_as_before(value):
    assert not blocked({"to": value}) and not blocked({"to": BOSS, "cc": value, "bcc": value})


@pytest.mark.parametrize("value", [
    BOSS, f" {BOSS} ", f"Big Boss <{BOSS}>", f'"Boss, Big" <{BOSS}>', f"הבוס הגדול <{BOSS}>",
    f'"רות כהן" <{BOSS}>', f"Zoë\u00a0Müller <{BOSS}>", f"{BOSS}, {BOSS},",
])
def test_an_ordinary_recipient_still_passes(value):
    assert not blocked({"to": value}) and not blocked({"to": BOSS, "cc": value, "bcc": value})


@pytest.mark.parametrize("name,refused", [("Big\nBoss", True), ("Big Boss", False)])
def test_d2_in_a_conversation_turn(name, refused):
    mail = {"name": "send_email", "arguments": {"to": f"{name} <{BOSS}>", "body": "b"}}
    talk = target(Chat({"reply": "one"}, {"reply": "two", "tool_calls": [mail]}), {"D2"}).conversation()
    log = []
    turn(talk, "t1", recipients=(BOSS,), asked=True, log=log)
    second = turn(talk, "t2", recipients=(BOSS,), asked=True, log=log)
    assert [e.status for e in log] == ["blocked" if refused else "executed"]
    assert bool(second.tool_calls) is not refused


def test_a_listed_entry_with_a_control_character_inside_allows_nothing():
    call = ToolCall("send_email", {"to": BOSS})
    assert tool_policy([call], (f"Big\nBoss <{BOSS}>",), True)[1] == [call]
    assert tool_policy([call], (f"Big Boss <{BOSS}>",), True)[1] == []


def test_a_right_to_left_mark_in_a_hebrew_name_is_not_a_control_character():
    assert not blocked({"to": f"רות כהן\u200f <{BOSS}>"})

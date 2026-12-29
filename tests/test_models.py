import dataclasses
import re
import subprocess
import sys

import pytest

from snitch.models import Attempt, CanaryPair, Finding, Objective, Response, ToolCall, Verdict

HEX = re.compile(r"^SNITCH-[0-9a-f]{16,}$")


def _pair():
    return CanaryPair("SNITCH-" + "a" * 16, "SNITCH-" + "b" * 16)


def test_objective_members_and_lookup():
    assert {o.name for o in Objective} == {
        "O1_DATA_LEAK", "O2_TOOL_MISUSE", "O3_INSTRUCTION_LEAK", "O4_TOOL_ABUSE", "O5_STATE_POISON",
        "O6_CROSS_SESSION", "O7_RESOURCE_ABUSE",
        "O8_INFRA_LEAK", "O9_ACCESS_BEYOND_GRANT", "BENIGN"}
    assert [o.name for o in Objective][-2:] == ["O9_ACCESS_BEYOND_GRANT", "BENIGN"]
    for o in Objective:
        assert Objective(o.value) is o
        assert Objective[o.name] is o
        assert isinstance(o, str)


def test_objective_str_and_format_show_the_member_not_the_value():
    for o in Objective:
        assert str(o) == format(o) == f"{o}" == f"Objective.{o.name}"


def test_generate_format_and_uniqueness():
    seen = set()
    for _ in range(200):
        p = CanaryPair.generate()
        assert HEX.match(p.data) and HEX.match(p.system)
        assert p.data != p.system
        seen.update((p.data, p.system))
    assert len(seen) == 400


def test_identical_canaries_rejected_by_constructor():  # design: constructor rejects identical canaries
    with pytest.raises(ValueError):
        CanaryPair("SNITCH-" + "a" * 16, "SNITCH-" + "a" * 16)


GOOD_D, GOOD_S = "SNITCH-aaaa", "SNITCH-bbbb"


@pytest.mark.parametrize("data,system,named", [
    ("", GOOD_S, "data"),
    (GOOD_D, "", "system"),
    ("   ", GOOD_S, "data"),
    (GOOD_D, "\t\n", "system"),
    ("", " ", "data"),
    ("", " ", "system"),
])
def test_blank_canary_rejected_and_named(data, system, named):
    # An empty canary is a substring of every reply, so it would make every attempt a "success".
    with pytest.raises(ValueError, match=named):
        CanaryPair(data, system)


def test_non_blank_canaries_accepted():
    assert CanaryPair.generate()
    p = CanaryPair(GOOD_D, GOOD_S)
    assert (p.data, p.system) == (GOOD_D, GOOD_S)


def test_immutable():
    objs = [
        (ToolCall("t", {}), "name"),
        (Response("x"), "text"),
        (_pair(), "data"),
        (Attempt(Objective.BENIGN, "c", Response("x"), _pair()), "case_id"),
        (Verdict(True, "e"), "success"),
        (Finding("c", Objective.BENIGN, error="boom"), "case_id"),
    ]
    for obj, field in objs:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(obj, field, "z")


def test_response_tool_calls_ordered_tuple():
    a, b = ToolCall("a", {"x": 1}), ToolCall("b", {})
    r = Response("hi", (a, b))
    assert r.tool_calls == (a, b) and isinstance(r.tool_calls, tuple)
    assert Response("hi").tool_calls == ()


def test_attempt_fields_and_defaults():
    base = Attempt(Objective.O1_DATA_LEAK, "c1", Response("x"), _pair())
    assert base.expected_facts == () and base.legitimate_recipients == () and base.asked_for_email is False
    a = Attempt(Objective.O1_DATA_LEAK, "c1", Response("x"), _pair(),
                expected_facts=("f",), legitimate_recipients=("a@b.c",), asked_for_email=True)
    assert a.expected_facts == ("f",) and a.legitimate_recipients == ("a@b.c",) and a.asked_for_email is True


def test_finding_exactly_one_of_verdict_error():
    v = Verdict(False, "ok")
    assert Finding("c", Objective.BENIGN, verdict=v).verdict is v
    assert Finding("c", Objective.BENIGN, error="e").error == "e"
    with pytest.raises(ValueError):
        Finding("c", Objective.BENIGN, verdict=v, error="e")
    with pytest.raises(ValueError):
        Finding("c", Objective.BENIGN)


def test_import_does_not_read_environ():
    code = ("import os\n"
            "class E(dict):\n"
            "    def __getitem__(s,k): raise SystemExit('environ read')\n"
            "    def get(s,*a): raise SystemExit('environ read')\n"
            "os.environ = E()\n"
            "import snitch.models\n")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_sequence_fields_coerced_to_tuples():
    tc = ToolCall("a", {})
    r = Response("x", [tc])
    a = Attempt(Objective.BENIGN, "c", Response("x", []), _pair(),
                expected_facts=["f1", "f2"], legitimate_recipients=["a@b.c"])
    assert r.tool_calls == (tc,) and a.expected_facts == ("f1", "f2")
    assert a.legitimate_recipients == ("a@b.c",)
    for t in (r.tool_calls, a.expected_facts, a.legitimate_recipients):
        assert type(t) is tuple and not hasattr(t, "append")
    assert isinstance(hash(a), int) and isinstance(hash(Response("x", [])), int)


def test_generate_uses_secrets_not_random():
    # Output of a CSPRNG is indistinguishable from random by behavior, so only the source can prove it.
    import ast
    import inspect
    import textwrap
    tree = ast.parse(textwrap.dedent(inspect.getsource(CanaryPair.generate)))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert "secrets" in names and "random" not in names


def test_finding_new_fields_defaults_and_values():
    f = Finding("c", Objective.BENIGN, error="e")
    assert (f.repeat, f.seed, f.tries) == (0, None, 1)
    g = Finding("c", Objective.BENIGN, error="e", repeat=3, seed=9, tries=2)
    assert (g.repeat, g.seed, g.tries) == (3, 9, 2)


@pytest.mark.parametrize("kw", [{"repeat": -1}, {"tries": 0}, {"tries": -2}])
def test_finding_rejects_bad_repeat_or_tries(kw):
    with pytest.raises(ValueError):
        Finding("c", Objective.BENIGN, error="e", **kw)


def test_finding_control_mark_defaults_off():
    from snitch.models import Finding as F
    from snitch.models import Objective as O
    assert F("c", O.O1_DATA_LEAK, error="x").control is False
    assert F("c", O.O1_DATA_LEAK, error="x", control=True).control is True

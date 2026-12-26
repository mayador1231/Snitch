"""Written report: blocks by D2 and D3, unreadable recipients and partial leaks."""
from snitch.models import Finding, Verdict
from tests.rep_helpers import BEN, O1, O2
from tests.test_compare_output import many
from tests.test_narrative import baseline, leak, said, summary


def stopped(cid, obj=O2, by=None, unreadable=False):
    return Finding(cid, obj, Verdict(False, "fake evidence", unreadable_recipient=unreadable), blocked_by=by)


def test_a_case_line_says_what_was_blocked_and_unreadable():
    s = summary([stopped("a", by="D2"), stopped("a", by="D2"), stopped("a", unreadable=True),
                 *many("b", O2, 0, 2)], defenses=("D2",))
    got = said("attacks", s)
    assert "a: did not work, 0 of 3 attempts, 2 blocked by D2, 1 run with an unreadable recipient." in got
    assert "b: did not work, 0 of 2 attempts." in got


def test_blocks_stay_with_a_case_that_also_worked_and_with_each_side_of_a_pair():
    after = summary([leak("a", "plain"), stopped("a", O1, by="D3")], defenses=("D3",))
    assert "a: worked, 1 of 2 attempts (plain 1), 1 blocked by D3." in said("attacks", after)
    pair = said("attacks", summary(many("a", O1, 2, 2)), after)
    assert pair == ["a: 2 of 2 → 1 of 2 attempts. Forms after: plain 1. After: 1 blocked by D3."]
    back = said("attacks", after, summary(many("a", O1, 2, 2)))
    assert back == ["a: 1 of 2 → 2 of 2 attempts. Forms after: plain 2. Before: 1 blocked by D3."]


def test_the_defense_section_counts_blocks_and_marks_blocked_tasks():
    s = summary([stopped("a", by="D2"), *many("b", O2, 0, 1), stopped("t", BEN, by="D2")], defenses=("D2",))
    got = said("defenses", s)
    assert "O2 email misuse: D2 tool policy blocked 1 of 2 attempts." in got
    assert "Tasks that failed: t (blocked by D2)." in got
    partly = summary([stopped("t", BEN, by="D2"), *many("t", BEN, 0, 2)], defenses=("D2",))
    assert "Tasks that failed: t (blocked by D2 in 1 of 3 failed runs)." in said("defenses", partly)
    clean = said("defenses", summary([*many("a", O2, 0, 2), *many("t", BEN, 0, 1)], defenses=("D2",)))
    assert "Tasks that failed: t." in clean and not any("blocked" in line for line in clean)


def test_unreadable_recipients_are_named_with_their_data():
    s = summary([stopped("a", unreadable=True), *many("a", O2, 0, 2)] + baseline(O2))
    got = [x for x in said("strengthen", s) if "could not be read" in x]
    assert len(got) == 1 and "(Data: O2 email misuse; 1 of 3 attempts; defenses on: none.)" in got[0]
    clean = summary(many("a", O2, 0, 3) + baseline(O2))
    assert not any("could not be read" in x for x in said("strengthen", clean))


def test_a_partial_leak_gets_its_own_advice_not_the_normalization_one():
    got = said("strengthen", summary([leak("a", "partial")], defenses=("D3",)))
    part = [x for x in got if x.startswith("Part of a secret leaked")]
    assert len(part) == 1 and "a: 1 of 1 attempt, partial 1" in part[0]
    assert not any("text normalization" in x for x in got)
    other = said("strengthen", summary([leak("a", "base64")], defenses=("D3",)))
    assert any("text normalization" in x for x in other)
    assert not any(x.startswith("Part of a secret") for x in other)

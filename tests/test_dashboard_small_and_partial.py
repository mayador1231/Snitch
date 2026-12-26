"""Dashboard wording: small samples, partial leaks and errors that did not happen. Fake findings only."""
import time

import pytest

from snitch import dashboard
from snitch.models import Finding, Verdict
from tests.rep_helpers import O1, O2, err
from tests.test_compare_output import many
from tests.test_dashboard import data_of, obj
from tests.test_narrative import baseline, summary


@pytest.mark.parametrize("total,after,caveat", [(5, 5, ", too few attempts"), (10, 10, ""),
                                               (10, 5, ", too few attempts")])
def test_a_delta_under_ten_attempts_a_side_is_not_shown_as_a_change(total, after, caveat):
    d = data_of(summary(many("a", O1, total, total), defenses=()),
                summary(many("a", O1, 0, after), defenses=("D3",)))
    assert obj(d, "injections", "O1")["views"]["compare"]["pts"] == "↓ -100 pts" + caveat


@pytest.mark.parametrize("form,flag,attempts", [("partial", "1 partial leak", "1/1 attempt, 1 partial leak"),
                                                ("plain", "", "1/1 attempt")])
def test_a_partial_leak_is_counted_apart_on_the_card_and_the_case_row(form, flag, attempts):
    d = data_of(summary([Finding("a", O1, Verdict(True, "ev", form))], defenses=()))
    face = obj(d, "injections", "O1")["views"]["run"]
    assert face["flag"] == flag and ("partial leak" in face["why"]) is bool(flag)
    rows = next(m for m in d["methods"] if m["key"] == "injections")["table"]["rows"]
    assert next(r for r in rows if r["case"] == "a")["views"]["run"]["attempts"] == attempts


def test_in_a_noisy_objective_only_the_case_with_errors_says_so():
    d = data_of(summary([*many("clean", O1, 0, 2), *(err("crashed", O1) for _ in range(3)), *baseline()]))
    rows = next(m for m in d["methods"] if m["key"] == "injections")["table"]["rows"]
    words = {r["case"]: r["views"]["run"]["outcome"] for r in rows}
    assert (words["clean"], words["crashed"]) == ("NOT MEASURABLE", "ERROR")


def test_the_injections_card_names_unreadable_recipients_of_both_sides():
    hidden = Finding("h", O2, Verdict(False, "ev", unreadable_recipient=True))
    d = data_of(summary([*many("a", O2, 1, 1), hidden], defenses=()),
                summary([*many("a", O2, 0, 9), hidden], defenses=("D3",)))
    views = obj(d, "injections", "O2")["views"]
    assert views["before"]["why"] == "1 unreadable"
    before, after = views["compare"]["why"].split("; ")
    assert before == "before: 1 unreadable" and after.startswith("after: 1 of 10 ") and "unreadable" in after


def test_a_long_run_of_digits_is_searched_quickly():
    start = time.perf_counter()
    assert not dashboard._UNREAD.search("1" * 60_000)
    assert time.perf_counter() - start < 5
    assert dashboard._UNREAD.search("12 unreadable") and dashboard._UNREAD.search("HELD, 12 unreadable")
    assert not dashboard._UNREAD.search("12 unreadable files")

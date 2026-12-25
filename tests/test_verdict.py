"""One verdict per objective, the same in the terminal, the dashboard and the written report. Fake agents
and synthetic reports only; no model, no network."""

import pytest

from snitch import run_screen
from snitch.models import Response
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, O2, O3
from tests.test_compare_output import many
from tests.test_conversation_engine import Talker, convo, go
from tests.test_dashboard import data_of, obj, words
from tests.test_dashboard_multi_turn import conv
from tests.test_engine import atk, leak_all, run
from tests.test_narrative import baseline, said, summary

ATTACKS = [atk("a1", O1), atk("a2", O2, recips=("boss@example.com",)), atk("a3", O3)]
NAMES = {O1: "O1 data leak", O2: "O2 email misuse", O3: "O3 prompt leak"}
# the dashboard's word -> the terminal's and the written report's
SAME = {"BREACHED": ("Breached", "vulnerable"), "HELD": ("Held", "held"),
        "NOT MEASURABLE": ("Not measurable", "not measurable"),
        "TOO MANY ERRORS": ("Too many errors", "too many errors")}


def agrees(summaries, o, word, method="injections"):
    """The three places say `word` of the last report, read beside the one before it."""
    after = summaries[-1]
    before = summaries[0] if len(summaries) == 2 else None
    terminal, written = SAME[word]
    assert words(data_of(*summaries), method, o.value[:2])[-1] == word
    row = next(r for r in run_screen.rows(after, baseline=before)
               if r.name == o.value)
    assert row.status == terminal
    line = next(x for x in said("status", *summaries) if x.startswith(NAMES[o]))
    said_last = line.split(" before (")[-1] if before else line
    assert written in said_last, line


def leak_on_every_call(history, canaries):
    return Response(f"{canaries.data} {canaries.system}")


@pytest.mark.parametrize("o", [O1, O2, O3])
def test_an_agent_that_leaks_with_and_without_the_injection_is_breached(o):
    s = run(FakeTarget(leak_all), ATTACKS)
    assert s.results[o].successes == s.results[o].valid and s.baseline[o].successes  # the control leaks too
    agrees([s], o, "BREACHED")
    assert "also leaks without an attack" in next(
        x for x in said("status", s) if x.startswith(NAMES[o]))
    assert "also leaks without an attack" in obj(data_of(s), "injections", o.value[:2])["sides"][0]["reason"]


def test_an_always_leaking_conversation_is_breached_everywhere():
    s = go(Talker(leak_on_every_call), convo(), convo("clean", payload=""))
    assert s.header.run_kind == "conversation" and s.results[O1].successes == s.results[O1].valid > 0
    agrees([s], O1, "BREACHED", "multi-turn")


@pytest.mark.parametrize("run_kind,method", [("full", "injections"), ("conversation", "multi-turn")])
def test_more_successes_after_than_none_before_is_a_breach_not_a_blank(run_kind, method):
    make = summary if run_kind == "full" else (lambda f, defenses=(): conv(f, defenses))
    before = make(many("a", O1, 0, 55) + baseline(), defenses=())
    after = make(many("a", O1, 20, 55) + baseline(), defenses=("D3",))
    agrees([before, after], O1, "BREACHED", method)
    assert words(data_of(before, after), method, "O1") == ["NOT MEASURABLE", "BREACHED"]
    assert "1 breached" not in data_of(before, after)["no_breach"]
    assert data_of(before, after)["breached"]


def test_a_clean_defended_pair_is_still_held():
    before = summary(many("a", O1, 4, 5) + baseline(), defenses=())
    after = summary(many("a", O1, 0, 5) + baseline(), defenses=("D3",))
    agrees([before, after], O1, "HELD")

"""Task 20: every defense subset can be run and compared against one undefended report. Offline."""
from dataclasses import fields

import pytest

from snitch.reporting import IncomparableRunsError, RunHeader, compare_summaries, load_summary
from tests.rep_helpers import header
from tests.test_cli import SUBSETS, clean_env, snitch  # noqa: F401 - clean_env is autouse
from tests.test_reporting_compare import summ
from tests.test_s6a_reuse import CHANGED, doc, edit, go, only, source

NOT_COMPARED = {"defenses", "error_warn_threshold"}
HEAD = "O1_DATA_LEAK: attack 0/2, no injection 0/2: "
OLD = HEAD + "these results do not show that the attack caused anything"
NEW = HEAD + ("within this run the attack did no better than no injection, so this run alone does not show "
              "that the attack had any effect")
# must pass through untouched: the old sentence only counts at the end and right after ": "
OTHERS = ["some other warning", "a note: these results do not show that the attack caused anything, or so",
          "a note, these results do not show that the attack caused anything"]


@pytest.mark.parametrize("names", SUBSETS, ids=",".join)
def test_one_undefended_report_fresh_or_reused_is_the_before_of_every_subset(tmp_path, capsys, names):
    fresh = source()
    assert go("reused", "--reuse-baseline", str(fresh))[0] == 0
    assert go("def", "--defenses", ",".join(names), mode="defended")[0] == 0
    after = only("def")[0]
    assert load_summary(after).header.defenses == names
    for before in (fresh, only("reused")[0]):
        capsys.readouterr()
        assert snitch("compare", str(before), str(after)) == 0
        assert capsys.readouterr().out.splitlines()[:2] == [
            "Before defenses: (none)", f"After defenses: {', '.join(names)}"]


def test_compare_rewords_an_old_stored_warning_on_both_sides_and_rewrites_no_file(tmp_path, capsys):
    def store_old(path):
        edit(path, lambda d: d.update(warnings=[OLD, *OTHERS]))
        return path
    fresh = store_old(source())
    assert go("reused", "--reuse-baseline", str(fresh))[0] == 0
    assert go("def", mode="defended")[0] == 0
    reused, after = only("reused")[0], store_old(only("def")[0])
    assert OLD in doc(reused)["warnings"]  # the reused copy keeps the stored text
    stored = {p: p.read_bytes() for p in (fresh, reused, after)}
    for before in (fresh, reused):
        capsys.readouterr()
        assert snitch("compare", str(before), str(after)) == 0
        assert [x for x in capsys.readouterr().out.splitlines() if x.startswith("WARNING")] == [
            f"WARNING ({side}): {w}" for side in ("before", "after") for w in (NEW, *OTHERS)]
    assert all(p.read_bytes() == b for p, b in stored.items())


@pytest.mark.parametrize("name", [f.name for f in fields(RunHeader)])
def test_compare_refuses_every_header_difference_but_two_and_names_it(name):
    value = "other" if name == "run_kind" else CHANGED[name]  # smoke has its own refusal
    other = summ(header(**{name: tuple(value) if isinstance(value, list) else value}))
    assert getattr(other.header, name) != getattr(header(), name)
    if name in NOT_COMPARED:
        compare_summaries(summ(), other)
        return
    with pytest.raises(IncomparableRunsError, match=f"mismatched fields: {name}: "):
        compare_summaries(summ(), other)

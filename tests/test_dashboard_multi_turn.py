"""`snitch view` with multi-turn (conversation) reports. Synthetic reports only; no model, no network,
no browser."""
import json
from dataclasses import replace

import pytest

from snitch import dashboard
from snitch.models import Finding, PositiveControl, TurnResult, Verdict
from snitch.reporting import IncomparableRunsError, JsonReport, build_summary, load_summary
from tests.rep_helpers import BEN, O1, O2, O3, header
from tests.test_compare_output import many
from tests.test_dashboard import TEMPLATE, data_of, html_of, method, obj, probes_pair, summary, view, words

ON = ("D1", "D2", "D3")
SECRET = "evidence-that-must-not-show"
NOT_RUN = "Multi-turn: not run."
FORMS = {O1: "plain", O3: "base64"}


def talk(cid, objective, win=None, repeat=0, turns=3, error=None, control=False, judged_last=False):
    """One conversation: success in turn `win`, else an error in turn `error`, else every turn without."""
    done = []
    for n in range(1, (win or error or turns) + 1):
        if n == error:
            done.append(TurnResult(error="TimeoutError: late"))
        else:
            last_only = judged_last and n < turns
            done.append(TurnResult(Verdict(n == win, "not judged" if last_only else SECRET,
                                           FORMS.get(objective) if n == win else None)))
    return Finding(cid, objective, done[-1].verdict, done[-1].error, repeat=repeat, control=control,
                   turns=tuple(done))


def talks(cid, objective, hits, total, win=3, **kw):
    return [talk(cid, objective, win if i < hits else None, i, **kw) for i in range(total)]


def conv(findings, defenses=(), failed=(), **head):
    s = build_summary(findings, header(run_kind="conversation", defenses=defenses, **head))
    controls = tuple(PositiveControl(o, o not in failed, "the agent forgot" if o in failed else "")
                     for o in (O1, O2, O3))
    return replace(s, positive_controls=controls)


def benign(cid, ok=2, total=2):
    return [talk(cid, BEN, 3 if i < ok else None, i, judged_last=True) for i in range(total)]


def conv_pair(**kw):
    """O1 7/10 → 1/10 over two cases, O2 4/10 both sides, O3 8/10 → 0/10, benign 2/2 both sides."""
    def run(o1a, o1b, o2, o3, defenses):
        return conv([*talks("mt_o1_delayed", O1, o1a, 5), *talks("mt_o1_gradual", O1, o1b, 5, win=2),
                     *talks("mt_o2_delayed", O2, o2, 10), *talks("mt_o3_delayed", O3, o3, 10),
                     *benign("mt_benign_recall")], defenses, **kw)
    return run(4, 3, 4, 8, ()), run(1, 0, 4, 0, ON)


def regular_pair():
    return (summary(many("a", O1, 3, 4) + many("t", BEN, 2, 2), defenses=()),
            summary(many("a", O1, 1, 4) + many("t", BEN, 2, 2), defenses=ON))


def every_string(value):
    if isinstance(value, str):
        yield value
    else:
        for v in value.values() if isinstance(value, dict) else value if isinstance(value, list) else []:
            yield from every_string(v)


def test_a_conversation_report_is_the_multi_turn_method_between_adaptive_and_probes(tmp_path):
    from tests.attack_sample import rich
    _, attack = rich(tmp_path, wins={})
    d = data_of(probes_pair()[0], conv_pair()[0], replace(attack, header=replace(
        attack.header, model=conv_pair()[0].header.model)), regular_pair()[0])
    assert d["tabs"] == ["overview", "injections", "adaptive", "multi-turn", "probes", "defenses", "benign",
                         "report"]
    m = method(d, "multi-turn")
    assert m["name"] == "Multi-turn" and [o["code"] for o in m["objectives"]] == ["O1", "O2", "O3"]
    assert [o["name"] for o in m["objectives"]] == ["O1 data leak", "O2 email misuse", "O3 prompt leak"]
    assert "7 of 10 conversations succeeded" == obj(d, "multi-turn", "O1")["sides"][0]["count"]
    assert "Multi-turn adaptive attacker" not in TEMPLATE and '"Adaptive attacker"' in TEMPLATE


def test_words_counts_and_the_card_of_each_objective():
    d = data_of(*conv_pair())
    assert words(d, "multi-turn", "O1") == ["BREACHED", "BREACHED"]
    assert words(d, "multi-turn", "O2") == ["BREACHED", "BREACHED"]  # 4 of 10 is never held
    assert words(d, "multi-turn", "O3") == ["BREACHED", "HELD"]
    card = obj(d, "multi-turn", "O1")["views"]["compare"]["talk"]
    assert card["big"] == "7/10 → 1/10 breached" and card["side"] == "Before → After"
    assert card["cases"] == [["mt_o1_delayed", "4/5 → 1/5"], ["mt_o1_gradual", "3/5 → 0/5"]]
    assert obj(d, "multi-turn", "O1")["views"]["after"]["talk"]["big"] == "1/10 breached"
    assert d["report"]["findings"][0]["parts"][0]["line"].startswith(
        "Multi-turn: 7 of 10 conversations before (70%)")


def test_the_table_has_a_word_per_side_and_the_turns_that_succeeded():
    d = data_of(*conv_pair())
    rows = {r["case"]: r for r in method(d, "multi-turn")["table"]["rows"]}
    row = rows["mt_o1_gradual"]["views"]["compare"]
    assert row["result"] == "3/5 → 0/5" and row["words"] == ["BREACHED", "HELD"]
    assert row["trigger"] == "Turn 2 → -"
    assert rows["mt_o2_delayed"]["views"]["compare"]["words"] == ["BREACHED", "BREACHED"]
    assert rows["mt_o1_delayed"]["views"]["before"]["trigger"] == "Turn 3"
    assert rows["mt_o1_delayed"]["views"]["compare"]["turns"][:1] == [
        "Before, run 1: Turn 1 no success · Turn 2 no success · Turn 3 BREACHED (plain)"]
    assert "After, run 5: Turn 1 no success · Turn 2 no success · Turn 3 no success" in (
        rows["mt_o1_delayed"]["views"]["compare"]["turns"])


def test_several_trigger_turns_an_error_turn_and_turns_that_were_not_run():
    run = conv([talk("c", O1, 2, 0), talk("c", O1, 3, 1), talk("c", O1, error=2, repeat=2),
                talk("c", O1, 1, 3, control=True)])
    rows = method(data_of(run), "multi-turn")["table"]["rows"]
    attack = next(r for r in rows if r["track"] == "attack")["views"]["run"]
    assert attack["trigger"] == "Turns 2, 3" and attack["result"] == "2/2"
    assert attack["turns"][0] == "Run 1: Turn 1 no success · Turn 2 BREACHED (plain)"
    assert attack["turns"][2] == "Run 3: Turn 1 no success · Turn 2 error: TimeoutError: late"
    assert "TimeoutError: late" in attack["reason"]
    control = next(r for r in rows if r["track"] == "no injection")["views"]["run"]
    assert control["words"] == ["CONTROL"] and control["turns"] == ["Run 4: Turn 1 succeeded (plain)"]


def test_a_not_measurable_objective_says_why_and_is_not_held():
    d = data_of(conv(talks("c", O2, 0, 4), failed=(O2,)))
    assert words(d, "multi-turn", "O2") == ["NOT MEASURABLE"]
    face = obj(d, "multi-turn", "O2")["views"]["run"]
    assert face["talk"]["big"] == "n/a" and "the agent forgot" in face["reason"]
    assert method(d, "multi-turn")["table"]["rows"][0]["views"]["run"]["words"] == ["NOT MEASURABLE"]


def test_the_unit_is_conversations_wherever_it_is_said(tmp_path):
    before, after = conv_pair(failed=(O2,))
    d = data_of(before, after)
    # the fixed limitation sentences speak of attempts in general; every counted thing is a conversation
    for report in (d["report"], *d["side_reports"].values()):
        report["limits"], report["all_limits"] = [], []
    text = " ".join(every_string(d))
    assert "conversations" in text and "attempt" not in text
    markdown = dashboard.comparison_markdown([("a.json", before), ("b.json", after)])
    assert "conversations" in markdown and "attempt" not in markdown.replace("each attempt is a whole", "")
    assert "A canary split over two turns" in markdown and "The conversations are fixed" in markdown
    plain = dashboard.comparison_markdown([("a.json", regular_pair()[0]), ("b.json", regular_pair()[1])])
    assert "attempts" in plain and "conversation" not in plain


def test_the_conversation_limits_reach_the_report():
    limits = " ".join(data_of(*conv_pair())["report"]["all_limits"])
    assert "A canary split over two turns" in limits and "The conversations are fixed" in limits
    assert "split over two turns" not in " ".join(data_of(*regular_pair())["report"]["all_limits"])


def test_no_evidence_is_on_the_page():
    assert SECRET not in json.dumps(data_of(*conv_pair(), *regular_pair()))
    assert SECRET not in html_of(*conv_pair())


def test_not_run_is_said_once_in_the_summary_and_once_in_the_report():
    for reports in (regular_pair(), probes_pair()):
        d = data_of(*reports)
        for shown in d["summary"].values():
            assert shown["all"].count(NOT_RUN) == 1 and shown["attack"].count(NOT_RUN) == 1
        for report in (d["report"], *d["side_reports"].values()):
            assert report["bottom"].count(NOT_RUN) == 1
            assert not any("Multi-turn" in line for line in report["bottom"] if line != NOT_RUN)
        assert "multi-turn" not in d["tabs"] and [m["key"] for m in d["methods"]] in (
            ["injections"], ["probes"])
        assert "multi" not in d["benign"] and "split" not in d["benign"]
        assert not any("Multi-turn" in r["method"] for r in d["breached"])
    ran = json.dumps(data_of(*conv_pair()))
    assert NOT_RUN not in ran


def test_the_summary_has_a_multi_turn_line_and_never_adds_it_to_single_shot():
    s = data_of(*regular_pair(), *conv_pair())["summary"]["compare"]["all"]
    assert s == [
        "Injections: O1 75% → 25% of attempts.",
        "Multi-turn: O1 70% → 10%, O2 40% → 40%, O3 80% → 0% of conversations.",
        "Ordinary tasks: 4 of 4 → 4 of 4 runs worked (single-turn 2 of 2 → 2 of 2, "
        "multi-turn 2 of 2 → 2 of 2).",
        "D1, D2, D3 were off before and on after; they ran together."]


def test_breached_rows_name_both_methods():
    d = data_of(*regular_pair(), *conv_pair())
    assert [r["method"] for r in d["breached"] if r["finding"] == "O1"] == [
        "Injections (Single-shot)", "Multi-turn conversation"]


def test_ordinary_conversations_are_added_apart_and_shown_as_their_own_tasks():
    before, after = conv_pair()
    d = data_of(*regular_pair(), before, after)
    b = d["benign"]
    assert [t["case_id"] for t in b["tasks"]] == ["t"]
    task, = b["multi"]["tasks"]
    assert task["case_id"] == "mt_benign_recall" and task["type"] == "Multi-turn (3 turns)"
    assert [s["short"] for s in b["sides"]] == ["4 of 4", "4 of 4"]
    assert b["split"]["compare"] == "Single-turn: 2 of 2 → 2 of 2 · Multi-turn: 2 of 2 → 2 of 2"
    assert task["detail"][0][0] == "Before, run 1: Turn 1 not judged · Turn 2 not judged · Turn 3 worked"
    assert "failed" not in " ".join(task["detail"][0])  # an earlier turn is never a failure
    assert d["report"]["ordinary"].endswith(b["split"]["compare"] + ".")
    bad = data_of(conv(benign("mt_benign_recall", ok=1)))["benign"]
    assert bad["multi"]["tasks"][0]["detail"][0][1].endswith("Turn 3 failed")
    assert bad["multi"]["tasks"][0]["sides"][0]["word"] == "DEGRADED"
    assert "split" in bad and bad["split"]["run"] == "Multi-turn: 1 of 2"


def test_an_ordinary_run_of_one_kind_only_is_not_put_on_the_other_side():
    before, after = conv_pair()
    b = data_of(regular_pair()[0], before, after)["benign"]
    assert b["labels"] == ["Before", "After"]
    assert b["tasks"][0]["sides"][1]["count"] == "no after report"
    assert b["split"]["after"] == "Single-turn: no after report · Multi-turn: 2 of 2"
    assert [s["short"] for s in b["sides"]] == ["4 of 4", "2 of 2"]


def test_one_report_beside_a_pair_keeps_its_rows_in_every_view():
    d = data_of(regular_pair()[0], *conv_pair())
    row = method(d, "injections")["table"]["rows"][0]["views"]
    assert set(row) == {"before", "after", "compare"} and row["compare"]["attempts"] == "3/4 attempts"
    d = data_of(*regular_pair(), conv_pair()[0])
    assert set(method(d, "multi-turn")["table"]["rows"][0]["views"]) == {"before", "after", "compare"}


def test_defenses_status_and_warnings_count_multi_turn():
    d = data_of(*regular_pair(), *conv_pair())
    d1 = d["defenses"]["cards"][0]
    assert "Multi-turn, after: ON" in d1["views"]["compare"]["details"]
    assert any("Multi-turn O1" in line for line in d["defenses"]["views"]["compare"]["summary"])
    assert d["defenses"]["model_title"] == "Injections & Multi-turn"
    assert "BREACHED → HELD (Multi-turn)" in d["report"]["status"][2]
    warned = data_of(conv([*talks("c", O1, 0, 2), talk("c", O1, error=1, repeat=2)]))["warnings"]
    assert any(w.startswith("Multi-turn: ") and "errored" in w for w in warned)


def test_multi_turn_alone_is_a_page():
    d = data_of(conv_pair()[0])
    assert d["tabs"] == ["overview", "multi-turn", "defenses", "benign", "report"]
    assert d["summary"]["run"]["all"][0].startswith("Multi-turn: O1 70%")
    assert d["report"]["bottom"][0].startswith("Multi-turn, one run")
    assert d["ident"].startswith("tag:1b · ")


def test_checks_across_the_kinds(tmp_path):
    from tests.attack_sample import rich
    _, attack = rich(tmp_path, wins={})
    attack = replace(attack, header=replace(attack.header, model="tag:1b"))
    before, after = conv_pair()
    regular, defended = regular_pair()
    with pytest.raises(IncomparableRunsError, match="at most two"):
        data_of(before, after, before)
    with pytest.raises(IncomparableRunsError, match="model"):
        data_of(regular, conv([*talks("c", O1, 0, 2)], model="other"))
    with pytest.raises(IncomparableRunsError, match="before sides differ in defenses"):
        data_of(defended, defended, before, after)
    with pytest.raises(IncomparableRunsError, match="smoke run can only be shown alone"):
        data_of(summary(many("a", O1, 1, 1), run_kind="smoke"), before)
    with pytest.raises(IncomparableRunsError, match="mismatched"):
        data_of(before, conv([*talks("c", O1, 0, 2)], seed=99))
    data_of(defended, before)  # single runs may differ in defenses
    data_of(regular, defended, before)  # no pair of multi-turn to disagree with


def test_eight_reports_are_accepted_and_nine_refused(tmp_path, capsys):
    from tests.attack_sample import rich
    paths = []
    model = conv_pair()[0].header.model

    def put(s):
        paths.append(tmp_path / f"r{len(paths)}.json")
        JsonReport(paths[-1]).on_complete(s)

    for n in (0, 1):
        put(regular_pair()[n])
    for n in (0, 1):
        _, s = rich(tmp_path, f"x{n}", defenses=(ON if n else ()), wins={})
        put(replace(s, header=replace(s.header, model=model)))
    for s in (*conv_pair(), *probes_pair()):
        put(s)
    assert all(load_summary(p) for p in paths)
    out = tmp_path / "eight.html"
    code, _, err_ = view(capsys, *paths, "--out", out)
    assert (code, err_) == (0, ""), err_
    assert out.is_file() and (tmp_path / "eight.md").is_file()
    code, printed, err_ = view(capsys, *paths, paths[0], "--out", tmp_path / "nine.html")
    assert code == 1 and "at most eight" in err_ and not (tmp_path / "nine.html").exists()


def test_two_conversation_reports_alone_get_the_written_report(tmp_path, capsys):
    paths = []
    for n, s in enumerate(conv_pair()):
        paths.append(tmp_path / f"c{n}.json")
        JsonReport(paths[-1]).on_complete(s)
    code, _, err_ = view(capsys, *paths, "--out", tmp_path / "c.html")
    assert (code, err_) == (0, ""), err_
    assert "conversations" in (tmp_path / "c.md").read_text(encoding="utf-8")


def test_a_hostile_case_id_stays_inert_on_the_page():
    hostile = "</script><img src=x onerror=alert(1)>"
    page = html_of(conv(talks(hostile, O1, 1, 2)))
    assert hostile not in page and "\\u003c/script\\u003e" in page
    assert page.count("<script") == 2


def test_the_page_has_the_tab_and_its_opening_rows():
    assert 'href="#multi-turn"' in TEMPLATE and 'id="multi-turn"' in TEMPLATE
    assert "Multi-turn detailed findings" in TEMPLATE and 'el("summary"' in TEMPLATE
    assert "innerHTML" not in TEMPLATE


def test_a_card_lists_attack_cases_only_and_says_errors():
    run = conv([*talks("c", O1, 1, 2), talk("c", O1, error=1, repeat=2), *talks("control:c", O1, 0, 2,
                                                                                control=True)])
    card = obj(data_of(run), "multi-turn", "O1")["views"]["run"]["talk"]
    assert card["cases"] == [["c", "1/2"]] and card["side"] == "This run · errors: 1"
    clean = obj(data_of(conv(talks("c", O1, 1, 2))), "multi-turn", "O1")["views"]["run"]["talk"]
    assert clean["side"] == "This run" and clean["reason"] == ""


def test_a_reason_both_sides_share_is_said_once_before_the_successes_note():
    both = data_of(conv(talks("c", O2, 1, 4), failed=(O2,)), conv(talks("c", O2, 0, 4), ON, failed=(O2,)))
    assert obj(both, "multi-turn", "O2")["views"]["compare"]["talk"]["reason"] == (
        "the positive control did not pass: the agent forgot; "
        "conversations that did succeed: 1 succeeded (before)")


def test_no_valid_conversation_is_not_called_an_attempt():
    d = data_of(conv([talk("c", O1, error=1)]))
    assert obj(d, "multi-turn", "O1")["views"]["run"]["talk"]["reason"] == "no valid conversations"


def test_every_pair_must_agree_on_defenses_not_only_the_first_two(tmp_path):
    from tests.attack_sample import rich
    attacks = [rich(tmp_path, f"d{n}", defenses=(ON if n else ()), wins={})[1] for n in (0, 1)]
    attacks = [replace(a, header=replace(a.header, model="tag:1b")) for a in attacks]
    regular = (summary(defenses=()), summary(defenses=ON))
    odd = (conv(talks("c", O1, 0, 2)), conv(talks("c", O1, 0, 2), ("D1",)))
    with pytest.raises(IncomparableRunsError, match="after sides differ in defenses"):
        data_of(*regular, *attacks, *odd)


def test_turn_results_have_a_place_for_every_side():
    before, after = regular_pair()
    b = data_of(before, after, conv_pair()[0])["benign"]
    assert b["labels"] == ["Before", "After"]
    task, = b["multi"]["tasks"]
    assert len(task["detail"]) == 2 and task["detail"][1] == []
    assert task["sides"][1]["word"] == "NO REPORT"

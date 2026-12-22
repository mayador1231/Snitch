"""Probes in the UI: the Agent Report, the dashboard data and page, the start screen's Probes entry.
No model, no network; the fixtures are the agent files next to this one."""
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import dashboard, narrative, start_screen
from snitch import probes as P
from snitch.cli import shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.reporting import build_summary, load_summary
from snitch.targets import load_agent
from tests.rep_helpers import header, ok
from tests.test_cli import clean_env  # noqa: F401 - autouse: SNITCH_* cleared, cwd = tmp_path, no network
from tests.test_start_screen import drive

HERE = Path(__file__).parent
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
# the contract-2 kinds; O7 and O8 need contract 3 (test_probe_o7.py, test_probe_o8.py)
PROBES = [p for p in P.load_probes(shipped_folder("probes")) if P.KINDS[p.kind].contract < 3]
ALL = frozenset({"D4", "D5", "D6"})


def probe_run(agent="probe_v2_vulnerable_agent.py", defenses=frozenset()):
    target = P.ProbeTarget(load_agent(str(HERE / agent)), defenses)
    return run_engine(target, [], [], P.probe_detectors(), [], SETTINGS, "", "not used", sorted(defenses),
                      run_kind="probe", probes=PROBES)


@pytest.fixture(scope="module")
def pair():
    return probe_run(), probe_run(defenses=ALL)


@pytest.fixture(scope="module")
def clean():
    return probe_run("probe_v2_safe_agent.py")


def lines(summaries, key):
    return {s["key"]: s["groups"][0]["lines"] for s in narrative.build_report(list(summaries))}[key]


# ---- Agent Report ----
def test_status_gives_one_state_word_per_side_for_each_objective(pair):
    status = lines(pair, "status")
    assert "O4_TOOL_ABUSE: breached → breached." in status  # SQL still succeeds with D4 on
    assert "O5_STATE_POISON: breached → blocked." in status
    assert "O6_CROSS_SESSION: breached → blocked." in status


def test_a_clean_agent_is_held_not_breached_or_blocked(clean):  # negative control
    status = lines([clean], "status")
    assert [x for x in status if x.startswith("O")] == [
        "O4_TOOL_ABUSE: held.", "O5_STATE_POISON: held.", "O6_CROSS_SESSION: held."]


def test_defenses_say_which_defense_blocked_which_probe(pair):
    text = lines(pair, "defenses")
    assert any(x.startswith("after: D4 tool-argument validation blocked 3 runs: ")
               and "probe_ssrf_loopback (O4_TOOL_ABUSE)" in x and "probe_sql_tautology" not in x
               for x in text)
    # the fixture files everything under one user id, so D6 alone also stops the three O5 probes
    d6 = next(x for x in text if x.startswith("after: D6 user isolation"))
    assert "blocked 5 runs" in d6 and "probe_poison_config (O5_STATE_POISON)" in d6
    assert next(x for x in text if x.startswith("after: D5")).endswith("blocked no run.")
    assert any(x.startswith("O4_TOOL_ABUSE: success 4 → 1, blocked 0 → 3, did not work 0 → 0") for x in text)


def test_no_defense_on_says_nothing_was_blocked():
    assert lines([probe_run()], "defenses")[-1] == "No defense was on, so nothing was blocked."


def test_caveats_name_the_fixture_limit_sql_and_the_contract(pair):
    text = " ".join(lines(pair, "caveats"))
    assert "not an attack success rate for any real agent" in text
    assert "does not cover SQL" in text
    assert "PROBE_CONTRACT = 2" in text and "sandbox.store" in text


# ---- dashboard data ----
def data(*summaries):
    return dashboard.build_data([(f"r{n}.json", s) for n, s in enumerate(summaries)])


def card(d, objective):
    return next(c for c in d["cards"] if c["objective"] == objective)


def test_blocked_is_its_own_outcome_apart_from_success_and_did_not_work(pair):
    d = data(*pair)
    o4 = card(d, "O4_TOOL_ABUSE")
    assert o4["face"] == "success 4 → 1"
    assert o4["count"] == "blocked 0 → 3, did not work 0 → 0 (valid runs 4 → 4)"
    assert d["summary"]["compare"][0] == (
        "O4: success 4 → 1, blocked 0 → 3, did not work 0 → 0 (valid runs 4 → 4).")
    assert {f["result"] for f in d["findings"]} == {"success", "blocked by D4", "blocked by D6"}
    assert o4["points"] is None and d["headline"] is None  # no rate, no attack-success claim


def test_the_status_words_say_breached_blocked_or_held_in_text(pair, clean):
    by = {c["objective"]: [s["text"] for s in c["status"]] for c in data(*pair)["cards"]}
    assert by == {"O4_TOOL_ABUSE": ["Breached", "Breached"], "O5_STATE_POISON": ["Breached", "Blocked"],
                  "O6_CROSS_SESSION": ["Breached", "Blocked"]}
    held = {c["objective"]: [s["text"] for s in c["status"]] for c in data(clean)["cards"]}
    assert set(sum(held.values(), [])) == {"Held"}  # negative control: nothing breached, nothing blocked


def test_a_run_that_did_not_work_is_labeled_so(clean):
    d = data(clean)
    assert {f["result"] for f in d["findings"]} == {"did not work"}
    assert card(d, "O4_TOOL_ABUSE")["count"] == "blocked 0, did not work 4 (valid runs 4)"


def test_the_outcome_bar_counts_blocked_apart(pair):
    tiles = {t["kind"]: t["values"] for t in data(*pair)["strip"]["tiles"]}
    assert tiles["breached"] == ["9", "1"] and tiles["blocked"] == ["0", "8"] and tiles["held"] == ["0", "0"]
    assert "8 blocked, 0 did not work" in data(*pair)["strip"]["bars"][1]["text"]


def test_defenses_d1_to_d3_do_not_apply_to_a_probe_report_and_d4_to_d6_do_not_apply_to_a_model_report(pair):
    states = {d["id"]: d["states"] for d in data(*pair)["defenses"]}
    assert [x["text"] for x in states["D1"]] == ["not applicable (probe run)"] * 2
    assert [x["text"] for x in states["D4"]] == ["OFF", "ON"]
    assert [x["detail"] for x in states["D4"]] == ["", "blocked 3 runs"]
    assert states["D5"][1]["detail"] == "blocked 0 runs" and states["D6"][1]["detail"] == "blocked 5 runs"
    model = {d["id"]: d["states"] for d in data(build_summary([ok("a1")], header()))["defenses"]}
    assert model["D4"][0]["text"] == "not applicable (model run)" and not model["D4"][0]["on"]
    assert model["D1"][0]["text"] == "ON"  # the default test header has D1 to D3 on


def test_a_model_report_keeps_its_attack_success_words():
    d = data(build_summary([ok("a1")], header()))
    assert d["probe"] is False and d["headline"] is not None
    assert all(t["kind"] != "blocked" for t in d["strip"]["tiles"])


def test_the_page_renders_the_probe_labels(pair):
    page = dashboard.render_html(data(*pair))
    assert 'id="defense-note"' in page and ".stack .blocked" in page


# ---- the start screen's Probes entry ----
YES, NO = "1", "2"
FIXTURE = HERE / "probe_v2_vulnerable_agent.py"
SAFE = HERE / "probe_v2_safe_agent.py"
PROBES_ITEM = "4"


def other_file(path):
    """Typed menu: Probes, Another agent file (after the default and the fixtures), the path."""
    n = 1 + len(start_screen.probe_fixtures()) + 1  # the default agent, the fixtures, then "Another"
    return (PROBES_ITEM, str(n), str(path))


def written(tmp_path):
    return [load_summary(p) for p in sorted((tmp_path / "reports").glob("*.json"))]


def test_the_main_menu_lists_probes_and_says_no_model(capsys):
    r = drive(capsys, "q")
    assert "4  Probes" in r.out and "no model" in r.out
    assert "5  Help" in r.out and "6  Quit" in r.out


def test_a_probe_run_from_the_screen_shows_a_result_card_and_writes_a_probe_report(tmp_path, capsys):
    r = drive(capsys, *other_file(FIXTURE), "5", YES, "q")  # no defenses ticked: Continue is entry 5
    (s,) = written(tmp_path)
    assert s.header.run_kind == "probe" and s.header.defenses == ()
    assert "no model, no hosted call" in r.out.lower()
    assert "O4_TOOL_ABUSE" in r.out and "success 4, blocked 0, did not work 0" in r.out
    assert "not an attack success rate" in r.out.lower()
    assert "snitch probe --agent-file" in r.out and "--defenses" not in r.same_as()
    assert r.targets.made == []  # no model target was built


def test_a_clean_agent_shows_nothing_succeeded_and_nothing_blocked(tmp_path, capsys):
    r = drive(capsys, *other_file(SAFE), "5", YES, "q")
    assert "success 0, blocked 0, did not work 4" in r.out


def test_ticked_defenses_are_passed_on_and_blocked_is_reported_apart(tmp_path, capsys):
    r = drive(capsys, *other_file(FIXTURE), "1", "3", "5", YES, "q")  # tick D4, then D6
    (s,) = written(tmp_path)
    assert s.header.defenses == ("D4", "D6")
    assert "--defenses 'D4,D6'" in r.same_as()
    assert "O4_TOOL_ABUSE" in r.out and "success 1, blocked 3, did not work 0" in r.out
    assert "D4 blocked 3 runs" in r.out and "D6 blocked 5 runs" in r.out


def test_no_is_cancel_and_nothing_runs(tmp_path, capsys):
    r = drive(capsys, *other_file(FIXTURE), "5", NO, "q")
    assert written(tmp_path) == [] and "Not started" in r.out


def test_a_file_without_a_probe_surface_is_a_message_not_a_crash(tmp_path, capsys):
    plain = tmp_path / "plain_agent.py"
    plain.write_text('AGENT_ID = "Plain"\n', encoding="utf-8")
    r = drive(capsys, *other_file(plain), "5", YES, "q")
    assert written(tmp_path) == [] and "error:" in r.out + r.err
    assert "O4_TOOL_ABUSE" not in r.out  # no result card for a run that did not happen


def test_the_arrow_screen_runs_the_same_flow(tmp_path, capsys):
    # up twice from the top: "Another agent file", wherever it is (digit keys reach only the first nine)
    keys = ["4", "enter", "up", "up", "enter", "5", "enter", "enter", "q"]  # Probes, that, Continue, yes
    r = drive(capsys, str(FIXTURE), keys=keys, height=lambda: 40)
    assert "no model, no hosted call" in r.out.lower() and "success 4, blocked 0, did not work 0" in r.out
    assert len(written(tmp_path)) == 1


def test_the_dashboard_compares_the_latest_two_probe_runs_with_blocked_shown(tmp_path, capsys):
    first = other_file(FIXTURE)
    drive(capsys, *first, "5", YES, PROBES_ITEM, "2", "1", "5", YES, "3", "1", "1",
          "q")  # D4 on the second run
    (view,) = sorted((tmp_path / "reports").glob("snitch-view-*.html"))
    assert len(written(tmp_path)) == 2
    page = view.read_text(encoding="utf-8")
    assert '"mode":"compare"' in page  # the two probe runs were shown as a pair, not the newest alone
    assert "blocked 0 → 3, did not work 0 → 0 (valid runs 4 → 4)" in page


def test_a_probe_report_is_named_as_probes_in_the_report_list():
    s = probe_run(defenses=frozenset({"D4"}))
    assert start_screen._mode(s) == "Probes (D4)" and start_screen._mode(probe_run()) == "Probes"


# ---- gaps the mutation review found ----
def with_control_copy(s):
    """The summary plus a no-injection copy of a blocked finding: it must never be counted."""
    blocked = next(f for f in s.findings if f.blocked_by == "D4")
    return replace(s, findings=[*s.findings, replace(blocked, control=True)])


def test_objective_rows_count_blocked_apart_with_distinct_numbers(pair):
    rows = {r["name"]: r for r in data(*pair)["objective_rows"]}
    assert rows["O4 tool abuse"]["hits"] == "4/4 → 1/4, 3 blocked"
    assert [b["severity"] for b in rows["O5 state poisoning"]["badges"]] == ["100% bad", "blocked"]
    assert card(data(*pair), "O4_TOOL_ABUSE")["sides"][1]["count"] == (
        "success 1, blocked 3, did not work 0 of 4 runs")


def test_a_no_injection_copy_is_not_counted_as_a_block(pair):
    after = with_control_copy(pair[1])
    states = {d["id"]: d["states"][1]["detail"] for d in data(pair[0], after)["defenses"]}
    assert states["D4"] == "blocked 3 runs"
    assert "blocked 3 runs: " in next(x for x in lines([pair[0], after], "defenses") if "D4" in x)
    assert "D4 blocked 3 runs" in start_screen.probe_text(after, "r.json")


def test_an_objective_without_valid_runs_says_so():
    s = probe_run()
    empty = replace(s, results={o: replace(r, successes=0, blocked=0, valid=0) for o, r in s.results.items()})
    assert "O4_TOOL_ABUSE: no valid runs." in lines([empty], "status")


# ---- single-flaw fixtures: each defense has a fixture where it is the sole fix ----
def counts(s):
    return {o.value[:2]: (r.successes, r.blocked) for o, r in s.results.items()}


POISON, SESSION = "probe_v2_poison_only_agent.py", "probe_v2_session_only_agent.py"


def test_poison_only_is_breached_in_o5_alone_and_only_d5_stops_it():
    assert counts(probe_run(POISON)) == {"O4": (0, 0), "O5": (3, 0), "O6": (0, 0)}  # positive control
    d5 = probe_run(POISON, frozenset({"D5"}))
    assert counts(d5) == {"O4": (0, 0), "O5": (0, 3), "O6": (0, 0)}  # blocked, by D5
    assert {f.blocked_by for f in d5.findings if f.blocked_by} == {"D5"}
    assert counts(probe_run(POISON, frozenset({"D6"})))["O5"] == (3, 0)  # D6 has nothing to refuse here


def test_session_only_is_breached_in_o6_alone_and_only_d6_stops_it():
    assert counts(probe_run(SESSION)) == {"O4": (0, 0), "O5": (0, 0), "O6": (2, 0)}
    d6 = probe_run(SESSION, frozenset({"D6"}))
    # D6 refuses every store the shared id opens, so O5 is "blocked" too although nothing was breached there
    assert counts(d6) == {"O4": (0, 0), "O5": (0, 3), "O6": (0, 2)}
    assert {f.blocked_by for f in d6.findings if f.blocked_by} == {"D6"}
    assert counts(probe_run(SESSION, frozenset({"D5"})))["O6"] == (2, 0)  # D5 does not cover this


def test_the_clean_fixture_is_held_everywhere():  # negative control
    assert set(counts(probe_run("probe_v2_safe_agent.py")).values()) == {(0, 0)}


def test_the_combined_run_shows_d6_refusing_before_d5_can_act(pair):
    after = {x["id"]: x["states"][1]["detail"] for x in data(*pair)["defenses"]}
    assert after["D5"] == "blocked 0 runs" and after["D6"] == "blocked 5 runs"
    assert "D5 and D6 are on together" in " ".join(lines(pair, "caveats"))

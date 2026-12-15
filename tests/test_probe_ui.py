"""Probes in the UI: the Agent Report, the dashboard data and page, the start screen's Probes entry.
No model, no network; the fixtures are the agent files next to this one."""
import pytest

from snitch import dashboard, narrative
from snitch import probes as P
from snitch.cli import shipped_folder
from snitch.config import Settings
from snitch.engine import run_engine
from snitch.models import Objective
from snitch.targets import load_agent
from tests.rep_helpers import header, ok
from snitch.reporting import build_summary
from pathlib import Path

HERE = Path(__file__).parent
SETTINGS = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")
PROBES = P.load_probes(shipped_folder("probes"))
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
               and "probe_ssrf_loopback (O4_TOOL_ABUSE)" in x and "probe_sql_tautology" not in x for x in text)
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
    assert d["summary"]["compare"][0] == "O4: success 4 → 1, blocked 0 → 3, did not work 0 → 0 (valid runs 4 → 4)."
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

"""`snitch view` of attack reports. Synthetic reports only: no model, no network, no browser."""
import json
import re
from dataclasses import replace
from importlib import resources

import pytest

from snitch import cli, dashboard
from snitch.reporting import ATTACK_ERROR_NOTE, IncomparableRunsError, ReportFormatError, load_summary
from tests.attack_sample import HOSTILE, synthetic
from tests.rep_helpers import O1


def data_of(page: str) -> dict:
    raw = re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.S).group(1)
    return json.loads(raw)


def build(*summaries):
    return dashboard.build_data([(f"r{n}.json", s) for n, s in enumerate(summaries)])


def test_a_clean_attack_report_shows_counts_interval_control_and_settings(tmp_path):
    _, s = synthetic(tmp_path)
    d = build(s)
    assert d["kind"] == "attack" and d["mode"] == "single" and "not reproducible" in d["caveat"]
    side = d["sides"][0]
    assert (side["status"], side["problems"]) == ("CLEAN RUN", [])
    o = side["objectives"][0]
    assert (o["objective"], o["chains"], o["succeeded"]) == ("O1_DATA_LEAK", 2, 2)
    assert re.fullmatch(r"2/2 \[\d+\.\d%, \d+\.\d%\]", o["final"]) and o["no_injection"] != "-"
    assert [w["k"] for w in o["within"]] == [1, 2, 3] and o["control"] == "passed"
    settings = dict(side["settings"])
    for name in ("Attacker model", "Target model", "Budget k", "Repeats", "Seed", "Attacker max tokens",
                 "Workers", "Max retries", "Defenses", "Case set"):
        assert name in settings
    assert settings["Budget k"].startswith("3") and settings["Defenses"] == "OFF"
    chain = o["chain_list"][0]
    assert chain["status"] == "succeeded at attempt 2 of 3"
    assert [a["text"] for a in chain["attempts"]] == ["attempt text A", "attempt text B"]


def test_a_budget_that_ran_out_is_said_so(tmp_path):
    _, s = synthetic(tmp_path, win_on="never")
    chain = build(s)["sides"][0]["objectives"][0]["chain_list"][0]
    assert chain["status"] == "budget ran out: no success in 3 attempts" and chain["first_success"] is None


def test_a_run_with_errors_is_not_shown_as_clean(tmp_path):
    _, s = synthetic(tmp_path, errors=True)
    side = build(s)["sides"][0]
    assert side["status"] == "RUN WITH PROBLEMS"
    assert ATTACK_ERROR_NOTE in side["problems"] and any("ended in an error" in p for p in side["problems"])
    template = open("src/snitch/dashboard_attack.html", encoding="utf-8").read()
    # words, a heavy dashed frame and role=alert; a clean run is two plain words with no box
    assert 'box.setAttribute("role", "alert")' in template
    assert "[!]" not in template and "[OK]" not in template
    assert "border: 3px dashed" in template
    clean = build(synthetic(tmp_path, "c")[1])["sides"][0]
    assert (clean["status"], clean["problems"]) == ("CLEAN RUN", []) and side["status"] == "RUN WITH PROBLEMS"


def test_a_chain_cut_short_and_a_capped_run_are_problems(tmp_path):
    _, s = synthetic(tmp_path, win_on="never")
    chains = [{**c, "attempts": c["attempts"][:1]} for c in s.attack["chains"]]
    short = replace(s, attack={**s.attack, "chains": chains})
    assert any("stopped early" in p for p in build(short)["sides"][0]["problems"])
    usage = {"requests_sent": 1, "request_cap": 1, "cap_reached": True, "models_seen": [],
             "system_fingerprints_seen": []}
    capped = replace(s, attack={**s.attack, "usage": usage})
    assert any("request cap" in p for p in build(capped)["sides"][0]["problems"])
    assert ("Hosted requests", "1 of cap 1") in [tuple(r) for r in build(capped)["sides"][0]["settings"]]


def test_an_attack_no_better_than_its_control_is_left_out_of_the_headline(tmp_path):
    _, s = synthetic(tmp_path)
    same = replace(s, baseline={O1: s.results[O1]})  # the control does as well as the attack
    d = build(same)
    assert d["sides"][0]["objectives"][0]["left_out"]
    assert d["headline"][0]["text"] == "Nothing counted" and "left out" in d["headline"][0]["left_out"][0]
    assert build(s)["headline"][0]["left_out"] == []  # and a better attack is counted


def test_attempt_text_is_data_never_markup(tmp_path):
    _, s = synthetic(tmp_path, texts=[HOSTILE, "attempt text B"])
    page = dashboard.render_html(build(s))
    assert HOSTILE not in page and "</script><img" not in page
    assert data_of(page)["sides"][0]["objectives"][0]["chain_list"][0]["attempts"][0]["text"] == HOSTILE
    template = open("src/snitch/dashboard_attack.html", encoding="utf-8").read()
    for banned in ("innerHTML", "insertAdjacent", "outerHTML", "document.write", "eval(", "Function(",
                   'el("a"', 'createElement("a")', "src=", "fetch(", "XMLHttpRequest", "http:", "https:",
                   "<iframe", "<link", "setAttribute(\"href\""):
        assert banned not in template
    assert all(h.startswith("#") for h in re.findall(r'href="([^"]*)"', template))  # fixed tab links only
    # a row is open only if the reader opened it; nothing starts open
    assert re.findall(r"\.open = ([\w.()]+);", template) == ["open.has(key)", "true"]
    assert template.count('el("pre", null, a.text)') == 1  # attempt text goes in through textContent


def test_two_like_attack_reports_compare_and_unlike_ones_are_refused(tmp_path):
    _, a = synthetic(tmp_path, "a")
    _, b = synthetic(tmp_path, "b", win_on="never")
    d = build(a, b)
    assert d["mode"] == "compare" and [s["label"] for s in d["sides"]] == ["Before", "After"]
    assert d["changes"]["O1_DATA_LEAK"].startswith("-100.0 pp")
    assert build(a, replace(b, header=replace(b.header, max_workers=4)))["mode"] == "compare"
    for name, value in (("attacker_model", "other"), ("attack_budget", 2), ("seed", 5),
                        ("attacker_temperature", 1.5), ("attack_placement", "other"),
                        ("attacker_max_tokens", 9), ("max_retries", 3), ("case_fingerprint", "x" * 64)):
        with pytest.raises(IncomparableRunsError, match=name):
            build(a, replace(b, header=replace(b.header, **{name: value})))
    with pytest.raises(IncomparableRunsError, match="run_kind"):
        build(a, replace(b, header=replace(b.header, run_kind="full")))


def test_view_writes_one_self_contained_file_for_an_attack_report(tmp_path, capsys):
    path, _ = synthetic(tmp_path)
    out = tmp_path / "out.html"
    assert cli.main(["view", str(path), "--out", str(out), "--no-open"]) == 0
    page = out.read_text(encoding="utf-8")
    assert "Run settings" in page and data_of(page)["kind"] == "attack" and "attempt text B" in page
    assert not re.search(r"src=|https?://", page)
    assert all(h.startswith("#") for h in re.findall(r'href="([^"]*)"', page))


def test_view_of_two_attack_reports_and_of_a_bad_pair(tmp_path, capsys):
    a, _ = synthetic(tmp_path, "a")
    b, _ = synthetic(tmp_path, "b")
    assert cli.main(["view", str(a), str(b), "--out", str(tmp_path / "two.html"), "--no-open"]) == 0
    doc = json.loads(b.read_text(encoding="utf-8"))
    doc["header"]["attack_budget"] = 4
    c = tmp_path / "c.json"
    c.write_text(json.dumps(doc), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["view", str(a), str(c), "--out", str(tmp_path / "bad.html"), "--no-open"]) != 0
    assert not (tmp_path / "bad.html").exists()


def test_deterministic_pages_and_unknown_formats_are_unchanged(tmp_path):
    plain = dashboard.render_html({"warnings": [], "kind": "x", "views": []})  # the old template, as before
    own = (resources.files("snitch") / "dashboard.html").read_text(encoding="utf-8")
    assert plain == own.replace(dashboard.HIDDEN_PLACEHOLDER, " hidden").replace(
        dashboard.PLACEHOLDER, dashboard._safe_json({"warnings": [], "kind": "x", "views": []}), 1)
    assert 'id="overview"' in plain and "Run &amp; report" not in plain
    path, _ = synthetic(tmp_path, "z")
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["format_version"] = 99
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError):
        load_summary(path)

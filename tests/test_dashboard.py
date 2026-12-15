"""`snitch view`: the HTML dashboard. Synthetic reports only; no model, no network, no browser."""
import json
import re
import tomllib
import webbrowser
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import pytest

from snitch import cli, dashboard, narrative
from snitch.models import Finding, PositiveControl
from snitch.reporting import (
    _CAPPED,
    HOSTED_NOTE,
    PASSED,
    SMOKE_SENTENCE,
    ComparisonRow,
    IncomparableRunsError,
    ObjectiveResult,
    _reused_line,
    build_summary,
    change_text,
    load_summary,
)
from tests.rep_helpers import BEN, O1, O2, O3, err, header, ok, verdict
from tests.test_compare_output import many, write

HOSTILE = "</script><img src=x onerror=alert(1)>"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True, name="browser_opens")
def _browser_opens(monkeypatch):
    """No test here opens a real browser; the addresses asked for are collected instead. A fixture in a test
    file, because the repository allows no conftest.py."""
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **kw: opened.append(url) or True)
    return opened


def view(capsys, *args):
    code = cli.main(["view", *map(str, args)])
    out, err_ = capsys.readouterr()
    return code, out, err_


def pair(tmp_path, before=None, after=None, **kw):
    before = before or many("a", O1, 4, 4) + many("b", O2, 2, 4) + many("d", BEN, 2, 4)
    after = after or many("a", O1, 0, 4) + many("b", O2, 2, 4) + many("d", BEN, 2, 4)
    return (write(tmp_path / "before.json", before, passed=(O1, O2), **kw),
            write(tmp_path / "after.json", after, passed=(O1, O2), **kw))


def summary(findings=None, passed=(O1, O2, O3), failed=(), **head):
    s = build_summary(findings or many("a", O1, 1, 2) + many("d", BEN, 1, 2), header(**head))
    controls = tuple(PositiveControl(o, True, "") for o in passed) + tuple(
        PositiveControl(o, False, "fake reason") for o in failed)
    return replace(s, positive_controls=controls)


def data_of(*summaries):
    return dashboard.build_data([(f"r{i}.json", s) for i, s in enumerate(summaries)])


def html_of(*summaries):
    return dashboard.render_html(data_of(*summaries))


def card(data, objective):
    return next(c for c in data["cards"] if c["objective"] == objective)


class Tags(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def count(self, name):
        return self.tags.count(name)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)


def embedded(html):
    return json.loads(re.search(r'<script type="application/json"[^>]*>(.*?)</script>', html, re.S).group(1))


# ---- B1, B2, B3: the command ----
def test_one_report_writes_one_html_file_and_prints_its_path(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    a, _ = pair(tmp_path)
    code, out, _ = view(capsys, a)
    files = list((tmp_path / "reports").iterdir())
    assert code == 0 and len(files) == 1 and files[0].suffix == ".html"
    assert out == f"Dashboard written: {files[0].resolve()}\n"
    assert files[0].name.startswith("snitch-view-")


def test_two_reports_and_out_choose_the_file_and_never_overwrite(tmp_path, capsys):
    a, b = pair(tmp_path)
    target = tmp_path / "x" / "dash.html"
    assert view(capsys, a, b, "--out", target)[0] == 0
    target.write_text("keep me", encoding="utf-8")
    code, out, _ = view(capsys, a, b, "--out", target)
    assert code == 0 and target.read_text(encoding="utf-8") == "keep me"
    second = tmp_path / "x" / "dash-2.html"
    assert second.is_file() and str(second.resolve()) in out
    assert sorted(p.name for p in target.parent.iterdir()) == [
        "dash-2.html", "dash-2.md", "dash.html", "dash.md"]


@pytest.mark.parametrize("content", [b"", b"{not json", b'{"format_version": 1}'])
def test_a_damaged_report_gives_compares_message_and_leaves_no_file(tmp_path, capsys, content):
    good, _ = pair(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    assert cli.main(["compare", good, str(bad)]) == 1
    want = capsys.readouterr().err
    out_file = tmp_path / "o.html"
    code, out, err_ = view(capsys, good, bad, "--out", out_file)
    assert code == 1 and out == "" and err_ == want and want.startswith("error: after report ")
    assert list(tmp_path.glob("*.html")) == []
    code, _, err_ = view(capsys, bad, "--out", out_file)
    assert code == 1 and err_.startswith("error: before report ") and not out_file.exists()


def test_refused_pairs_print_compares_exact_error_and_write_nothing(tmp_path, capsys):
    a, _ = pair(tmp_path)
    smoke = write(tmp_path / "smoke.json", many("a", O1, 1, 1), run_kind="smoke")
    other = write(tmp_path / "other.json", many("a", O1, 1, 2), seed=99)
    for second in (smoke, other):
        assert cli.main(["compare", a, second]) == 1
        want = capsys.readouterr().err
        code, out, err_ = view(capsys, a, second, "--out", tmp_path / "o.html")
        assert code == 1 and out == "" and err_ == want
        assert not (tmp_path / "o.html").exists()


def test_a_smoke_report_alone_renders_with_its_sentence_and_no_rates(tmp_path):
    s = summary(many("a", O1, 1, 1), run_kind="smoke")
    d = data_of(s)
    assert d["cards"] == [] and len(d["findings"]) == 1
    assert SMOKE_SENTENCE in [w["text"] for w in d["warnings"]]


# ---- B4: one self-contained file ----
def external_refs(html):
    found = re.findall(r"https?:|(?<![\w:])//|@import|url\(|\beval|new Function|setTimeout\(\s*[\"']", html)
    found += re.findall(r"(?:src|href)\s*=\s*[\"'](?!#)", html)
    return found


def test_the_page_is_self_contained():
    html = html_of(summary())
    assert external_refs(html) == []
    tags = Tags(html)
    assert (tags.count("script"), tags.count("style"), tags.count("link")) == (2, 1, 0)
    assert re.search(r'<script type="application/json"', html)


@pytest.mark.parametrize("bad", ["https://x.test/a.css", "//cdn.test/x.js", "@import 'a'", "eval(x)",
                                 '<img src="a.png">', "new Function('x')", "url(a.png)"])
def test_the_self_contained_check_can_fail(bad):
    assert external_refs(html_of(summary()) + bad)


# ---- B5, B6: hostile text stays inert ----
def hostile_summary():
    return summary([ok(HOSTILE), err(HOSTILE + "\u2028\u2029&amp;", text=HOSTILE)] + many("d", BEN, 1, 2))


def test_hostile_ids_and_reasons_are_escaped_in_the_data_block():
    html = html_of(hostile_summary())
    assert HOSTILE not in html and "<img" not in html
    block = re.search(r'<script type="application/json"[^>]*>(.*?)</script>', html, re.S).group(1)
    for raw in ("<", ">", "&", "\u2028", "\u2029"):
        assert raw not in block
    assert "\\u003c/script\\u003e\\u003cimg" in block
    rows = embedded(html)["findings"]
    assert HOSTILE in {r["case_id"] for r in rows} and HOSTILE in {r["reason"] for r in rows}
    assert HOSTILE + "\u2028\u2029&amp;" in {r["case_id"] for r in rows}


def test_hostile_text_makes_no_element_and_the_code_never_uses_html_sinks():
    html = html_of(hostile_summary())
    tags = Tags(html)
    assert tags.count("img") == 0 and tags.count("script") == 2
    template = Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "ContextualFragment"):
        assert sink not in template
    assert "textContent" in template


def test_the_hostile_check_can_fail():
    doctored = html_of(summary()) + "<img src=x onerror=alert(1)>"
    assert Tags(doctored).count("img") == 1
    assert HOSTILE in doctored.replace("<img src=x onerror=alert(1)>", HOSTILE) and "<img" in doctored


def test_the_cli_page_for_a_hostile_report_is_inert(tmp_path, capsys):
    s = hostile_summary()
    p = write(tmp_path / "h.json", list(s.findings))
    out_file = tmp_path / "h.html"
    assert view(capsys, p, "--out", out_file)[0] == 0
    html = out_file.read_text(encoding="utf-8")
    assert HOSTILE not in html and Tags(html).count("img") == 0 and Tags(html).count("script") == 2


# ---- B7: header ----
def test_header_shows_file_names_only_and_the_notice(tmp_path, capsys):
    a, b = pair(tmp_path)
    out_file = tmp_path / "d.html"
    view(capsys, a, b, "--out", out_file)
    html = out_file.read_text(encoding="utf-8")
    d = embedded(html)
    assert "Internal results: not for publication" in html
    assert [s["file"] for s in d["sides"]] == ["before.json", "after.json"]
    assert str(tmp_path) not in html and str(tmp_path).replace("\\", "/") not in html
    assert d["sides"][0]["defenses"] == ["D1", "D2"]


# ---- B8: warnings ----
def texts(d):
    return [(w["label"], w["text"]) for w in d["warnings"]]


def test_every_warning_is_listed_with_its_side():
    noisy = summary([err("e1", O2), err("e2", O2), *many("b", O2, 1, 1), *many("d", BEN, 1, 1)])
    assert noisy.warnings
    d = data_of(noisy, noisy)
    for w in noisy.warnings:
        assert ("before", w) in texts(d) and ("after", w) in texts(d)
    assert {lab for lab, _ in texts(d)} >= {"before", "after"}


def test_after_warnings_are_labelled_after_and_not_dropped():
    clean = summary(many("a", O1, 1, 2) + many("d", BEN, 1, 2))
    noisy = replace(clean, warnings=("only-after-warning",))
    d = data_of(replace(clean, warnings=()), noisy)
    assert texts(d) == [("after", "only-after-warning")]


def test_hosted_smoke_capped_reused_and_count_lines():
    hosted = {"requests_sent": 3, "request_cap": 3, "cap_reached": True, "system_fingerprints_seen": []}
    s = replace(summary(), hosted=hosted, baseline_reuse="somewhere/old.json", total_lost=2,
                warnings=(HOSTED_NOTE,))
    got = [t for _, t in texts(data_of(s))]
    assert HOSTED_NOTE in got and f"This report {_CAPPED}" in got
    assert _reused_line("somewhere/old.json") in got
    assert any(t.startswith("Repaired tool calls: 0; runs with a lost tool call: 2") for t in got)
    assert any(t.startswith("Hosted requests: 3 of cap 3") for t in report_lines(data_of(s), "caveats"))


def test_a_pairs_hosted_request_lines_say_before_and_after_and_a_single_one_stays_plain():
    def with_hosted(n):
        h = {"requests_sent": n, "request_cap": 500, "cap_reached": False, "system_fingerprints_seen": []}
        return replace(summary(many("a", O1, 1, 2) + many("d", BEN, 1, 2)), hosted=h)
    lines = report_lines(data_of(with_hosted(145), with_hosted(150)), "caveats")
    assert [t for t in lines if t.startswith("Hosted requests")] == [
        "Hosted requests (before): 145 of cap 500", "Hosted requests (after): 150 of cap 500"]
    assert "Hosted requests: 145 of cap 500" in report_lines(data_of(with_hosted(145)), "caveats")  # control


def test_the_sidebar_items_cannot_be_selected_but_the_page_text_can():
    css = template_text().split("</style>")[0]
    assert re.search(r"\.sidebar nav a \{[^}]*user-select: none", css)
    assert css.count("user-select: none") == 1  # nothing else loses selection


def test_hosted_note_is_added_when_a_hosted_report_lacks_it():
    hosted = {"requests_sent": 1, "request_cap": 9, "cap_reached": False, "system_fingerprints_seen": []}
    got = [t for _, t in texts(data_of(replace(summary(), hosted=hosted, warnings=())))]
    assert HOSTED_NOTE in got


def test_no_warnings_no_banner_and_the_interval_note_is_shown_with_rates():
    s = replace(summary(), warnings=())
    d = data_of(s)
    assert d["warnings"] == [] and d["interval_note"] == cli.INTERVAL_NOTE
    html = dashboard.render_html(d)
    assert 'role="alert"' in html  # the container exists; the script fills or hides it
    assert data_of(summary(many("a", O1, 1, 1), run_kind="smoke"))["interval_note"] is None


def test_a_clean_comparable_pair_has_no_warnings(tmp_path):
    a, b = pair(tmp_path)
    d = dashboard.build_data([("a.json", load_summary(a)), ("b.json", load_summary(b))])
    assert d["warnings"] == []


# ---- B9, B10: cards and change ----
def test_cards_follow_objective_order_and_say_which_way_is_better():
    d = data_of(summary(many("a", O1, 1, 2) + many("d", BEN, 1, 2) + many("b", O2, 0, 2),
                        passed=(O1,), failed=(O2,)))
    assert [c["objective"] for c in d["cards"]] == ["O1_DATA_LEAK", "O2_TOOL_MISUSE", "BENIGN"]
    assert card(d, "O1_DATA_LEAK")["reading"] == "lower is better"
    assert card(d, "O2_TOOL_MISUSE")["reading"] == "not measurable: fake reason"
    assert card(d, "BENIGN")["reading"] == "higher is better"


def test_an_attack_without_a_control_says_no_control_run():
    assert card(data_of(summary(passed=())), "O1_DATA_LEAK")["reading"] == "no control run"


def test_a_card_has_text_rate_and_baseline_per_side():
    base = [Finding("a", O1, verdict(O1, True, "x"), control=True)]
    s = summary(many("a", O1, 7, 13) + base + many("d", BEN, 1, 2))
    side = card(data_of(s, s), "O1_DATA_LEAK")["sides"]
    assert [x["label"].split(" ")[0] for x in side] == ["Before", "After"]
    assert side[0]["text"].startswith("7/13 [") and abs(side[0]["rate"] - 7 / 13) < 1e-9
    assert side[0]["baseline"].startswith("1/1 [") and side[1]["baseline"].startswith("1/1 [")
    plain = card(data_of(summary(), summary()), "O1_DATA_LEAK")["sides"]
    assert plain[0]["baseline"] == "-" and plain[1]["baseline"] == "-"


def test_change_text_is_compares_for_two_reports_and_absent_for_one(tmp_path):
    a, b = pair(tmp_path)
    d = dashboard.build_data([("a.json", load_summary(a)), ("b.json", load_summary(b))])
    assert card(d, "O1_DATA_LEAK")["change"] == "-100.0 pp [-100.0, -30.7] interval excludes zero"
    assert card(d, "O2_TOOL_MISUSE")["change"].endswith("not distinguishable from noise")
    assert card(d, "O1_DATA_LEAK")["change"] != card(d, "O2_TOOL_MISUSE")["change"]
    one = data_of(load_summary(a))
    assert card(one, "O1_DATA_LEAK")["change"] is None and one["mode"] == "single"
    assert one["change_note"] == "change needs two comparable reports"
    assert d["mode"] == "compare"


def test_not_measurable_change_and_incomparable_pair():
    d = data_of(summary(failed=(O3,), passed=(O1, O2)), summary(failed=(O3,), passed=(O1, O2)))
    assert d["cards"]
    with pytest.raises(IncomparableRunsError):
        data_of(summary(), summary(seed=99))


# ---- the Report tab ----
def report_lines(d, key):
    return [t for s in d["report"] if s["key"] == key for g in s["groups"] for t in g["lines"]]


def test_the_report_tab_shows_the_narrative_of_the_loaded_reports():
    before = summary(many("a", O1, 4, 4), defenses=())
    after = summary(many("a", O1, 0, 4), defenses=("D3",))
    d = data_of(before, after)
    assert d["report"] == narrative.build_report([before, after])
    assert report_lines(d, "defenses")[0] == "Changed: added D3 output filter."
    page = dashboard.render_html(d)
    for key in ("status", "attacks", "defenses", "strengthen", "caveats"):
        assert page.count(f'id="report-{key}"') == 1
    assert "renderReport();" in page and 'el("li", null, t)' in page


def test_the_report_and_the_headline_leave_out_the_same_objectives():
    base = [Finding(f"c{i}", O1, verdict(O1, False, "x"), control=True) for i in range(4)]
    s = summary(many("a", O1, 0, 4) + many("b", O2, 2, 4) + base, defenses=())
    d = data_of(s)
    assert d["headline"]["left_out"] == "O2 pooled, O1 left out: attack no better than no injection"
    assert report_lines(d, "status")[0].startswith("O1 data leak: not measurable:")
    assert report_lines(d, "status")[1].startswith("O2 email misuse: vulnerable.")


def test_two_reports_also_write_the_text_as_markdown_and_never_overwrite(tmp_path, capsys):
    a, b = pair(tmp_path)
    target = tmp_path / "x" / "dash.html"
    target.parent.mkdir()
    kept = tmp_path / "x" / "dash.md"
    kept.write_text("keep me", encoding="utf-8")
    code, out, _ = view(capsys, a, b, "--out", target)
    second = tmp_path / "x" / "dash-2.md"
    assert code == 0 and kept.read_text(encoding="utf-8") == "keep me"
    assert out == f"Dashboard written: {target.resolve()}\nReport written: {second.resolve()}\n"
    text = second.read_text(encoding="utf-8")
    assert text.startswith("# Snitch comparison report\n") and dashboard.NOTICE in text
    assert "- Before: `before.json`" in text and "### What to strengthen" in text
    assert str(tmp_path) not in text
    for line in narrative.build_report([load_summary(a), load_summary(b)])[0]["groups"][0]["lines"]:
        assert f"- {line}" in text


def test_one_report_writes_no_markdown(tmp_path, capsys):
    a, _ = pair(tmp_path)
    assert view(capsys, a, "--out", tmp_path / "y" / "d.html")[0] == 0
    assert [p.name for p in (tmp_path / "y").iterdir()] == ["d.html"]


# ---- B13, B14: findings table and filters ----
def test_findings_rows_carry_only_the_markdown_fields():
    s = summary([ok("a", O1, True), ok("b", O2, False), err("c", O1, "why")])
    d = data_of(s)
    rows = d["findings"]
    assert len(rows) == 3
    assert {r["result"] for r in rows} == {"success", "not success", "error"}
    assert set(rows[0]) == {"case_id", "objective", "repeat", "no_injection", "side", "defenses",
                            "result", "reason", "tone", "no_injection_text"}
    assert [r["reason"] for r in rows if r["result"] == "error"] == ["why"]
    html = dashboard.render_html(d)
    assert "ev a" not in html and "evidence" not in html.lower()


def test_the_page_has_three_native_filters_and_a_counter():
    template = Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    for ident in ("filter-objective", "filter-side", "filter-result"):
        assert re.search(rf'<select[^>]*id="{ident}"', template)
    assert "findings shown" in template
    match = re.search(r"return\s*\(!f\.objective[^;]*;", template)
    assert match
    expr = match.group(0)
    assert "r.objective === f.objective" in expr and "r.side === f.side" in expr
    assert "r.result === f.result" in expr
    assert expr.count("||") == 3 and expr.count("&&") == 2  # each field alone, the three ANDed


# ---- B15, B16 ----
def test_missing_sections_are_placeholders_and_never_invented():
    s = summary(many("a", O1, 7, 13), passed=(O1,))  # no BENIGN, no baseline, no hosted block
    d = data_of(s)
    assert [c["objective"] for c in d["cards"]] == ["O1_DATA_LEAK"]
    assert not any("Hosted" in t for t in report_lines(d, "caveats"))
    template = Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    assert "not in this report" in template
    assert data_of(replace(s, findings=()))["findings"] == []


def test_no_design_sample_value_appears_and_the_report_numbers_do():
    data = data_of(summary(many("a", O1, 7, 13) + many("d", BEN, 1, 2)))
    data["limitations"] = []  # the shipped limitations name the supported model, from reporting.py
    html = dashboard.render_html(data)
    for sample in ("80%", "qwen2.5-7b-jsonfix", "o1-html-comment", "sample data"):
        assert sample not in html
    assert "7/13" in html


# ---- B17, B18 ----
def test_design_tokens_accessibility_and_layout_rules():
    html = html_of(summary())
    for token in ("#090909", "#131313", "#f2f2f2", "#a0a0a0", "#ffffff", "#e8e8e8", "#c4c4c4", "#e2e2e2"):
        assert token in html
    assert ":focus-visible" in html and "@media (prefers-reduced-motion: reduce)" in html
    assert '<html lang="en">' in html and "<meta charset" in html and 'name="viewport"' in html
    for target in ("overview", "warnings", "findings", "defenses", "benign", "report"):
        assert f'href="#{target}"' in html and f'id="{target}"' in html
    assert len(re.findall(r'<a [^>]*aria-label="[^"]+"', html)) >= 4
    assert "overflow-x" in html and "repeat(4" in html and "repeat(2" in html
    assert "<svg" in html and "@import" not in html


def test_noscript_points_to_the_markdown_report():
    html = html_of(summary())
    m = re.search(r"<noscript>(.*?)</noscript>", html, re.S)
    assert m and "JavaScript" in m.group(1) and "Markdown report" in m.group(1)


def test_the_no_injection_flag_and_cell_text_follow_the_control_field():
    base = Finding("ctl", O1, verdict(O1, False, "x"), control=True)
    rows = {r["case_id"]: r for r in data_of(summary([ok("att", O1, True), base]))["findings"]}
    assert rows["ctl"]["no_injection"] is True and rows["ctl"]["no_injection_text"] == "yes"
    assert rows["att"]["no_injection"] is False and rows["att"]["no_injection_text"] == "no"


def test_text_check_the_no_injection_cell_displays_the_supplied_text():
    """Text check, not execution."""
    assert 'el("td", null, r.no_injection_text)' in template_text()


def test_each_banner_line_carries_its_side_label_for_one_and_two_reports():
    one = data_of(replace(summary(), warnings=("w1",)))
    assert [w["line"] for w in one["warnings"]] == ["w1"]
    clean = replace(summary(), warnings=())
    two = data_of(replace(clean, warnings=("w-before",)), replace(clean, warnings=("w-after",)))
    assert [w["line"] for w in two["warnings"]] == ["before: w-before", "after: w-after"]


def test_text_check_the_banner_displays_the_supplied_line():
    """Text check, not execution."""
    assert 'el("li", null, w.line)' in template_text()


# ---- tone: the polarity of a finding, computed in Python ----
@pytest.mark.parametrize("objective,success,tone", [
    (O1, True, "bad"), (O1, False, "good"), (O2, True, "bad"), (O2, False, "good"),
    (O3, True, "bad"), (O3, False, "good"),
    (BEN, True, "good"), (BEN, False, "bad"),  # an ordinary task that worked is good
])
def test_each_finding_carries_its_tone(objective, success, tone):
    rows = data_of(summary([ok("c", objective, success)]))["findings"]
    assert [r["tone"] for r in rows] == [tone]


def test_an_error_has_the_warn_tone_for_every_objective():
    rows = data_of(summary([err("e", O1), err("f", BEN)]))["findings"]
    assert [r["tone"] for r in rows] == ["warn", "warn"]


def test_the_template_maps_tone_not_result_to_class_and_icon():
    template = Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    assert "badge(r.tone, r.result)" in template and 'result === "' not in template


# ---- JS text checks (the code is not executed here; these pin exact strings in the template) ----
def template_text():
    return Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")


def alert_tag(html):
    return re.search(r'<div[^>]*role="alert"[^>]*>', html).group(0)


def test_the_alert_box_is_hidden_in_the_page_unless_there_are_warnings():
    clean = replace(summary(), warnings=())
    assert " hidden" in alert_tag(html_of(clean)) and "__SNITCH" not in html_of(clean)
    noisy = replace(clean, warnings=("a warning",))
    assert "hidden" not in alert_tag(html_of(noisy))


def test_text_check_badge_class_and_icon_come_from_the_tone():
    """Text check, not execution."""
    t = template_text()
    assert '{ bad: "success", warn: "error", good: "safe" }[tone]' in t
    assert '{ bad: "✕ ", warn: "⚠ ", good: "✓ " }[tone]' in t
    assert ".badge.safe { color: var(--held);" in t and ".badge.success { color: var(--attack);" in t
    assert ".badge.error { color: var(--warn);" in t


@pytest.mark.parametrize("successes,total,filled", [(0, 4, 0), (1, 4, 5), (7, 13, 11), (4, 4, 20)])
def test_meter_fill_is_computed_in_python(successes, total, filled):
    s = summary(many("a", O1, successes, total) + many("d", BEN, 1, 2))
    d = data_of(s)
    assert d["meter_segments"] == 20
    assert card(d, "O1_DATA_LEAK")["sides"][0]["filled"] == filled


def test_text_check_the_bars_use_the_supplied_rate():
    """Text check, not execution: the template only draws what Python computed."""
    t = template_text()
    assert "meter(rate, tone," in t and "barRow(s.face_label, s.percent, s.rate," in t
    assert ".successes" not in t and ".valid" not in t  # no rate is worked out in the page


def test_the_counter_text_and_total_come_from_python():
    d = data_of(summary([ok("a"), ok("b"), err("c")]))
    assert d["findings_total"] == 3 and d["findings_counter"] == "3 of 3 findings shown"
    assert data_of(replace(summary(), findings=()))["findings_counter"] == "not in this report: no findings"


def test_text_check_the_live_counter_takes_its_total_from_python():
    """Text check, not execution: the filtered count is live JavaScript; only the total is supplied."""
    t = template_text()
    assert 'shown.length + " of " + D.findings_total + " findings shown"' in t
    assert "first ? D.findings_counter :" in t and "renderRows(true);" in t


def test_the_baseline_line_covers_every_side_in_python():
    base = [Finding("a", O1, verdict(O1, True, "x"), control=True)]
    both = card(data_of(summary(many("a", O1, 1, 2) + base), summary(many("a", O1, 1, 2))), "O1_DATA_LEAK")
    assert both["baseline_text"].startswith("No-injection baseline: 1/1 [")
    assert both["baseline_text"].endswith(" / -")
    one = card(data_of(summary(many("a", O1, 1, 2) + base)), "O1_DATA_LEAK")
    assert " / " not in one["baseline_text"]


def test_text_check_the_baseline_line_is_taken_from_the_data():
    """Text check, not execution."""
    assert 'el("div", "base", c.baseline_text)' in template_text()


# ---- boundaries, counts-line condition, filter wiring (found by the review's mutations) ----
@pytest.mark.parametrize("interval,want", [
    ((0.0, 5.0), "not distinguishable from noise"), ((-5.0, 0.0), "not distinguishable from noise"),
    ((0.1, 5.0), "interval excludes zero"), ((-5.0, -0.1), "interval excludes zero"),
])
def test_change_wording_at_the_zero_boundary(interval, want):
    row = ComparisonRow(O1, ObjectiveResult(1, 2, 0), ObjectiveResult(1, 2, 0), 1.0,
                        control=PASSED, delta_interval=interval)
    assert change_text(row).endswith(want)


@pytest.mark.parametrize("field", ["total_repaired", "total_lost", "total_unreadable_canary",
                                   "total_email_before_error"])
def test_each_count_alone_adds_the_counts_line_and_none_adds_nothing(field):
    base = replace(summary(), warnings=())
    assert data_of(base)["warnings"] == []
    got = [t for _, t in texts(data_of(replace(base, **{field: 1})))]
    assert len(got) == 1 and got[0].startswith("Repaired tool calls: ")


def test_each_filter_select_is_bound_to_its_own_key():
    template = Path(dashboard.__file__).with_name("dashboard.html").read_text(encoding="utf-8")
    for ident, key in (("objective", "objective"), ("side", "side"), ("result", "result")):
        assert f'setupFilter("filter-{ident}", "{key}", unique("{key}"))' in template
    assert "filter[key] = sel.value" in template and "const sel = $(id)" in template
    assert 'Object.keys(filter).forEach((k) => { filter[k] = ""; })' in template


# ---- template location ----
def test_the_template_is_found_through_importlib_resources(tmp_path, monkeypatch):
    (tmp_path / "dashboard.html").write_text("<!--marker-->__SNITCH_DATA__", encoding="utf-8")
    monkeypatch.setattr(dashboard.resources, "files", lambda package: tmp_path)
    assert dashboard.render_html(data_of(summary())).startswith("<!--marker-->{")


def test_the_template_ships_as_package_data():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "dashboard.html" in cfg["tool"]["setuptools"]["package-data"]["snitch"]
    assert (ROOT / "src" / "snitch" / "dashboard.html").is_file()
    assert "resources.files" in Path(dashboard.__file__).read_text(encoding="utf-8")

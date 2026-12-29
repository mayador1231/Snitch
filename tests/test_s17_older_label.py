"""A report judged by older rules (before format 25) is labelled everywhere it is shown."""
import json
from dataclasses import replace

import pytest

from snitch import cli, dashboard
from snitch.models import PositiveControl
from snitch.reporting import JsonReport, build_summary, load_summary, older_rules_note
from tests.dashboard_helpers import probe, run_of
from tests.rep_helpers import O1, header, ok, older_format

LABEL = "was judged by older rules"


def save(path, version=None, **head):
    s = build_summary([ok("a", O1, False)], header(**head))
    JsonReport(path).on_complete(replace(s, positive_controls=(PositiveControl(O1, True, ""),)))
    if version:
        path.write_text(json.dumps(older_format(json.loads(path.read_text(encoding="utf-8")), version)),
                        encoding="utf-8")
    return path


@pytest.mark.parametrize("version,old", [(22, True), (23, True), (24, True), (None, False)])
def test_compare_view_and_written_report_label_only_older_formats(tmp_path, capsys, version, old):
    paths = [save(tmp_path / "a.json", version), save(tmp_path / "b.json", version, defenses=("D3",))]
    assert cli.main(["compare", *map(str, paths)]) == 0
    assert capsys.readouterr().out.count(LABEL) == old
    loaded = [(p.name, load_summary(p)) for p in paths]
    assert bool(older_rules_note(loaded[0][1])) is old
    for named in (loaded[:1], loaded):  # one report, and before and after
        page = dashboard.build_data(named)
        for shown in (page["warnings"], page["report"]["limits"],
                      *(side["limits"] for side in page["side_reports"].values())):
            assert any(LABEL in line for line in shown) is old
    assert dashboard.comparison_markdown(loaded).count(LABEL) == old


@pytest.mark.parametrize("version,old", [(22, True), (23, True), (24, True), (25, False)])
def test_probe_reports_are_labelled_too(version, old):
    s = replace(probe([run_of(O1, "p1")]), format_version=version)
    named = [("p.json", s)]
    page = dashboard.build_data(named)
    assert any(LABEL in line for line in page["warnings"]) is old
    assert any(LABEL in line for line in page["report"]["limits"]) is old
    assert (LABEL in dashboard.comparison_markdown(named * 2)) is old

"""F15: at temperature 0 repeats are copies of one request, so a report says they are not independent."""
import json

import pytest

from snitch.reporting import JsonReport, build_summary, independence_warnings, load_summary
from tests.rep_helpers import header, ok, older_format


def test_temperature_zero_with_repeats_warns():
    h = header(temperature=0.0, repeats=3)
    (warning,) = independence_warnings(h)
    assert "not independent" in warning and "count cases, not attempts" in warning
    assert warning in build_summary([ok("a1")], h).warnings


@pytest.mark.parametrize("change", [
    {"temperature": 0.7}, {"repeats": 1}, {"run_kind": "smoke"},
    {"run_kind": "probe", "temperature": "not used"}, {"adapter_kind": "http"},
    {"api_extra": '{"temperature":null}'}])
def test_no_warning_where_it_would_be_wrong(change):
    assert independence_warnings(header(**{"temperature": 0.0, "repeats": 3, **change})) == ()


@pytest.mark.parametrize("change", [{"run_kind": "attack"}, {"api_extra": '{"seed":null}'}])
def test_other_temperature_zero_runs_still_warn(change):
    assert independence_warnings(header(temperature=0.0, repeats=3, **change))


@pytest.mark.parametrize("temperature, expected", [(0.0, 1), (0.7, 0)])
def test_an_older_report_gets_the_warning_when_loaded(tmp_path, temperature, expected):
    path = tmp_path / "r.json"
    h = header(temperature=temperature, repeats=3)
    JsonReport(path).on_complete(build_summary([ok("a1")], h))
    doc = older_format(json.loads(path.read_text(encoding="utf-8")), 22)
    doc["warnings"] = [w for w in doc["warnings"] if "not independent" not in w]  # written before F15
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert sum("not independent" in w for w in load_summary(path).warnings) == expected

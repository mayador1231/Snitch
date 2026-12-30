"""Task 12 item 3: every Target states its identity, and the report carries it (format 8)."""
import io
import json
import tomllib
from dataclasses import replace
from pathlib import Path

import pytest

import snitch
from snitch.engine import TargetIdentityError, run_engine
from snitch.models import Response
from snitch.reporting import (
    ConsoleProgress,
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    compare_summaries,
    load_summary,
)
from snitch.targets import AdapterTarget
from tests.agents import needs_real, real_target, tiny_target
from tests.fake_target import FakeTarget
from tests.rep_helpers import header, ok
from tests.test_cli import clean_env, reports  # noqa: F401 - clean_env is an autouse fixture here too
from tests.test_cli import snitch as snitch_cli
from tests.test_engine import CFG, Collect, atk, run

FIELDS = ("adapter_kind", "agent_id")
BUILT_IN = ("python-import", "DocAssistant")  # what format 5 loads as
TINY_ID = ("python-import", "TinyTestAgent")


def identity(h):
    return h.adapter_kind, h.agent_id


class Target:
    """Answers every call; states only the identity it is given."""

    def __init__(self, **stated):
        self.calls = 0
        vars(self).update(stated)

    def run(self, *args):
        self.calls += 1
        return Response("")


# ---- the engine asks the Target ----
@pytest.mark.parametrize("kind,agent", [BUILT_IN, ("http", "SomeOtherAgent")])
def test_the_header_holds_the_targets_own_identity(kind, agent):
    s = run(Target(adapter_kind=kind, agent_id=agent), [atk("a1")])
    assert identity(s.header) == (kind, agent)


@pytest.mark.parametrize("make,want", [
    (tiny_target, TINY_ID), pytest.param(real_target, BUILT_IN, marks=needs_real)], ids=["tiny", "real"])
def test_a_loaded_agent_states_its_own_identity(make, want):
    target = make(CFG, chat_fn=lambda *a: {"reply": "ok"})
    assert identity(run(target, [atk("a1")]).header) == want


def test_the_identity_is_asked_once_before_any_target_call():
    events = []

    class Asked:
        @property
        def adapter_kind(self):
            events.append("kind")
            return "fake"

        @property
        def agent_id(self):
            events.append("agent")
            return "Asked"

        def run(self, *args):
            events.append("run")
            return Response("")
    run(Asked(), [atk("a1")])
    assert events[:2] == ["kind", "agent"] and events[2:] == ["run"] * 6


@pytest.mark.parametrize("name", FIELDS)
@pytest.mark.parametrize("value", ["absent", None, 7, b"x", "", " \t\n"], ids=ascii)
def test_a_target_without_an_identity_fails_the_run_before_any_call(name, value):
    stated = {"adapter_kind": "fake", "agent_id": "Fake"}
    if value == "absent":
        del stated[name]
    else:
        stated[name] = value
    target, listener, failures = Target(**stated), Collect(), []
    listener.on_complete = lambda s: pytest.fail("a report was completed")
    with pytest.raises(TargetIdentityError, match=name) as e:
        run_engine(target, [atk("a1")], [], {}, [listener], CFG, "base", "digest", [],
                   listener_failures=failures)
    assert target.calls == 0 and listener.seen == [] and failures == []
    assert all(other not in str(e.value) for other in FIELDS if other != name)


def test_an_adapter_without_an_identity_gets_no_default():
    class Nameless:
        def answer(self, *args):
            raise AssertionError("called")
    with pytest.raises(TargetIdentityError, match="adapter_kind and agent_id"):
        run(AdapterTarget(Nameless()), [atk("a1")])


# ---- shown and stored ----
def summary(**kw):
    return build_summary([ok("a")], header(**kw))


def written(tmp_path, s=None, name="r.json"):
    p = tmp_path / name
    JsonReport(p).on_complete(s or summary(adapter_kind="kind-x", agent_id="agent-y"))
    return p, json.loads(p.read_text(encoding="utf-8"))


def stored(p, d):
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


def test_both_fields_are_shown_everywhere(tmp_path):
    s = summary(adapter_kind="kind|x", agent_id="[agent](http://e.test)")
    out = io.StringIO()
    ConsoleProgress(out).on_complete(s)
    line = next(x for x in out.getvalue().splitlines() if x.startswith("Run settings:"))
    assert "adapter_kind=kind|x" in line and "agent_id=[agent](http://e.test)" in line
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    md = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "\n| adapter_kind | `kind¦x` |\n" in md
    assert "\n| agent_id | `[agent](http://e.test)` |\n" in md
    p, d = written(tmp_path, s)
    assert d["format_version"] == 26
    assert (d["header"]["adapter_kind"], d["header"]["agent_id"]) == ("kind|x", "[agent](http://e.test)")
    assert load_summary(p) == s


def no_fingerprint(s):
    """What an older report loads as (Tasks 15, 16, 21 and 23)."""
    findings = tuple(replace(f, verdict=replace(f.verdict, leak_form=None)) for f in s.findings)
    return replace(s, findings=findings, header=replace(
        s.header, agent_fingerprint="unknown", agent_fingerprint_method="unknown", agent_max_steps="unknown",
        endpoint_host="not recorded"))


def as_format_5(tmp_path, name="old.json", **stored_fields):
    p, d = written(tmp_path, summary(), name)
    d["format_version"] = 5
    for field in FIELDS:
        del d["header"][field]
    d["header"].update(stored_fields)
    return stored(p, d)


@pytest.mark.parametrize("extra", [{}, {"adapter_kind": "http", "agent_id": "Other"}],
                         ids=["as-written", "stray-fields"])
def test_a_format_5_report_loads_as_the_built_in_agent(tmp_path, extra):
    loaded = load_summary(as_format_5(tmp_path, **extra))
    assert identity(loaded.header) == BUILT_IN
    assert loaded == no_fingerprint(summary(adapter_kind=BUILT_IN[0], agent_id=BUILT_IN[1]))


def as_format(version, d):
    d["format_version"] = version
    if version == 6:  # as Task 12 wrote it: no positive control section
        del d["positive_controls"]
    return d


def test_a_format_6_report_keeps_its_own_identity(tmp_path):
    s = summary(adapter_kind="http", agent_id="Other")
    p, d = written(tmp_path, s)
    loaded = load_summary(stored(p, as_format(6, d)))
    assert identity(loaded.header) == ("http", "Other") and loaded == no_fingerprint(s)


@pytest.mark.parametrize("version", [4, 3, 27, "5", 5.0, True])
def test_other_versions_fail_with_the_unknown_version_message(tmp_path, version):
    p, d = written(tmp_path)
    d["format_version"] = version
    refusal = r"unknown format_version .* \(expected 5, 6, .*16, 17, 18, 19, 20, 21, 22, 23, 24, 25 or 26\)"
    with pytest.raises(ReportFormatError, match=refusal):
        load_summary(stored(p, d))


@pytest.mark.parametrize("version", [6, 7, 8, 9])
@pytest.mark.parametrize("name", FIELDS)
@pytest.mark.parametrize("value,needle", [
    ("absent", "missing field"), (None, "wrong type"), (7, "wrong type"), (["x"], "wrong type"),
    ("", "is blank"), ("  \n", "is blank")], ids=ascii)
def test_a_format_6_to_9_report_needs_both_fields(tmp_path, version, name, value, needle):
    p, d = written(tmp_path)
    as_format(version, d)
    if value == "absent":
        del d["header"][name]
    else:
        d["header"][name] = value
    with pytest.raises(ReportFormatError, match=needle) as e:
        load_summary(stored(p, d))
    assert name in str(e.value)


# ---- compare ----
@pytest.mark.parametrize("name", FIELDS)
def test_compare_refuses_each_field_alone(name):
    before, after = summary(), summary(**{name: "something-else"})
    assert compare_summaries(before, before).rows
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(before, after)
    message = str(e.value)
    assert f"{name}: before={getattr(before.header, name)!r} after='something-else'" in message
    assert all(other not in message for other in FIELDS if other != name)


def test_the_version_is_0_1_8():
    project = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text("utf-8"))
    assert snitch.__version__ == project["project"]["version"] == "0.1.25"


# ---- the command ----
def test_a_run_reports_the_agents_identity(tmp_path):
    assert snitch_cli("run", "--mode", "vulnerable") == 0
    (js,), _ = reports(tmp_path / "reports")
    assert identity(load_summary(js).header) == TINY_ID


def test_a_run_with_a_nameless_target_exits_1_and_leaves_no_report(tmp_path, capsys):
    made = []

    def nameless(settings, defenses, *, agent):
        made.append(Target(adapter_kind="fake"))
        return made[-1]
    assert snitch_cli("run", "--mode", "vulnerable", targets=nameless) == 1
    out, err = capsys.readouterr()
    assert err.startswith("error: ") and "agent_id" in err and len(err.splitlines()) == 1
    assert "Traceback" not in out + err and "Results:" not in out
    assert made[0].calls == 0 and reports(tmp_path / "reports") == ([], [])
    assert list((tmp_path / "reports").iterdir()) == []


def test_fake_targets_state_their_own_identity():
    assert identity(run(FakeTarget(lambda *a: Response("")), [atk("a1")]).header) == (
        "fake", "FakeTarget")

"""Task 15: the agent fingerprint. Offline: files in a temporary folder, only HTTP faked."""
import codecs
import hashlib
import importlib.util
import json
import os
import py_compile
from dataclasses import replace
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from snitch.models import Response
from snitch.reporting import (
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    build_summary,
    compare_summaries,
    load_summary,
)
from snitch.targets import AdapterTarget, LocalAgentTarget, PythonImportAdapter, load_agent
from tests.agents import SETTING, TINY, TINY_AGENT
from tests.rep_helpers import header, ok
from tests.test_agent_file import GOOD, run_cli, write
from tests.test_cli import clean_env, reports  # noqa: F401 - clean_env is an autouse fixture here too
from tests.test_engine import CFG, atk, run

FIELDS = ("agent_fingerprint", "agent_fingerprint_method")
METHOD = "sha256 of the agent file's raw bytes, read once and executed as read"
UNKNOWN = ("unknown", "unknown")
NOT_CONFIRMED = "the agent fingerprint is unknown, so comparability cannot be confirmed"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stated(thing):
    return tuple(getattr(thing, name) for name in FIELDS)


def local(path):
    return LocalAgentTarget(CFG, chat_fn=lambda *a: {"reply": "ok"}, agent=load_agent(str(path)))


# ---- positive controls ----
def test_a_run_through_the_command_line_records_the_files_hash(tmp_path, monkeypatch):
    assert run_cli(monkeypatch, TINY_AGENT)[0] == 0
    (js,), (md,) = reports(tmp_path / "reports")
    want = (sha(TINY.read_bytes()), METHOD)
    assert stated(load_summary(js).header) == want
    text = md.read_text(encoding="utf-8")
    assert f"\n| agent_fingerprint | `{want[0]}` |\n" in text
    assert f"\n| agent_fingerprint_method | `{METHOD}` |\n" in text


def test_every_byte_of_the_file_counts(tmp_path):
    lf = GOOD.encode()
    files = {"lf": lf, "edited": lf.replace(b"'ok'", b"'oK'"), "crlf": lf.replace(b"\n", b"\r\n")}
    got = {}
    for name, data in files.items():
        (tmp_path / f"{name}.py").write_bytes(data)
        got[name] = local(tmp_path / f"{name}.py").agent_fingerprint
    assert got == {name: sha(data) for name, data in files.items()}
    assert len(set(got.values())) == 3


# ---- the code that ran ----
def test_the_bytes_are_compiled_as_read_under_the_files_own_name(tmp_path):
    path = tmp_path / "bom.py"
    path.write_bytes(codecs.BOM_UTF8 + GOOD.encode())  # decoded as text, the mark would not compile
    agent = load_agent(str(path))
    assert agent.SNITCH_FINGERPRINT == sha(path.read_bytes())  # the mark is hashed too
    assert agent.run_agent.__code__.co_filename == str(path)  # tracebacks name the agent file


def test_cached_bytecode_is_not_executed(tmp_path):
    path = write(tmp_path, GOOD.replace("Written", "Cached"))
    before = path.stat()
    py_compile.compile(str(path), doraise=True)
    write(tmp_path, GOOD.replace("Written", "Source"))  # same size
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    spec = importlib.util.spec_from_file_location("_planted", path)
    planted = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(planted)
    assert planted.AGENT_ID == "Cached"  # the plant works: a plain import runs it
    target = local(path)
    assert (target.agent_id, target.agent_fingerprint) == ("Source", sha(path.read_bytes()))


def test_the_code_run_and_the_hash_come_from_the_first_read(tmp_path, monkeypatch):
    path = write(tmp_path, GOOD.replace("Written", "First"))
    first = path.read_bytes()

    def then_changed(real):
        def read(*args):
            data = real(*args)
            path.write_text(GOOD.replace("Written", "Second"), encoding="utf-8")
            return data
        return read
    # both ways the file can be read: by the loader itself, or by the import machinery
    monkeypatch.setattr(Path, "read_bytes", then_changed(Path.read_bytes))
    monkeypatch.setattr(SourceFileLoader, "get_data", then_changed(SourceFileLoader.get_data))
    target = local(path)
    assert path.read_text(encoding="utf-8") != first.decode()  # the change happened
    assert (target.agent_id, target.agent_fingerprint) == ("First", sha(first))


# ---- negative controls ----
@pytest.mark.parametrize("name", ["SNITCH_FINGERPRINT", *FIELDS])
def test_the_agent_file_cannot_choose_its_fingerprint(tmp_path, name):
    path = write(tmp_path, GOOD + f"{name} = 'chosen'\n")
    assert stated(local(path)) == (sha(path.read_bytes()), METHOD)


class Stating:
    adapter_kind, agent_id = "fake", "Fake"

    def __init__(self, **values):
        vars(self).update(values)

    def run(self, *args):
        return Response("x")


def test_a_targets_own_statement_is_recorded():
    s = run(Stating(agent_fingerprint="abc", agent_fingerprint_method="its own way"), [atk("a1")])
    assert stated(s.header) == ("abc", "its own way")


@pytest.mark.parametrize("name", FIELDS)
@pytest.mark.parametrize("value", ["absent", None, 7, b"x", "", " \t", "a\nb", "a\x1b"], ids=ascii)
def test_a_missing_or_malformed_statement_is_unknown_in_both_fields(name, value):
    values = dict.fromkeys(FIELDS, "fine")
    if value == "absent":
        del values[name]
    else:
        values[name] = value
    s = run(Stating(**values), [atk("a1")])
    assert stated(s.header) == UNKNOWN and all(f.error is None for f in s.findings)


def test_an_adapter_built_from_a_function_states_none():
    adapter = PythonImportAdapter(lambda *a: ("ok", []), "Fn", lambda *a: None)
    s = run(AdapterTarget(adapter), [atk("a1")])
    assert stated(s.header) == UNKNOWN and all(f.error is None for f in s.findings)


def test_the_report_holds_no_part_of_the_agent_files_path(tmp_path, monkeypatch):
    folder = tmp_path / "zqfolder"
    folder.mkdir()
    path = write(folder, TINY.read_text(encoding="utf-8"), "zqname.py")
    monkeypatch.setenv(SETTING, str(path))
    assert run_cli(monkeypatch, load_agent(str(path)))[0] == 0
    (js,), (md,) = reports(tmp_path / "reports")
    assert load_summary(js).header.agent_fingerprint == sha(path.read_bytes())
    for report in (js, md):
        assert "zq" not in report.read_text(encoding="utf-8")


# ---- loading ----
def saved(tmp_path, name="r.json", **kw):
    path = tmp_path / name
    JsonReport(path).on_complete(build_summary([ok("a")], header(**kw)))
    return path, json.loads(path.read_text(encoding="utf-8"))


def rewritten(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_format_9_round_trips(tmp_path):
    path, doc = saved(tmp_path)
    assert doc["format_version"] == 20
    assert load_summary(path) == build_summary([ok("a")], header())
    MarkdownReport(tmp_path / "r.md").on_complete(load_summary(path))


def test_a_format_8_report_keeps_its_stored_fingerprint(tmp_path):
    path, doc = saved(tmp_path)
    doc["format_version"] = 8
    del doc["header"]["agent_max_steps"]
    for finding in doc["findings"]:
        del finding["steps"]
    assert stated(load_summary(rewritten(path, doc)).header) == ("fake-fingerprint", "fake method")


@pytest.mark.parametrize("name", FIELDS)
@pytest.mark.parametrize("value,needle", [
    ("absent", "missing field"), (None, "wrong type"), (7, "wrong type"), (["x"], "wrong type"),
    ("", "is blank"), ("  \n", "is blank")], ids=ascii)
def test_a_format_8_report_needs_both_fields(tmp_path, name, value, needle):
    path, doc = saved(tmp_path)
    if value == "absent":
        del doc["header"][name]
    else:
        doc["header"][name] = value
    with pytest.raises(ReportFormatError, match=needle) as e:
        load_summary(rewritten(path, doc))
    assert name in str(e.value)


def older(tmp_path, version, name="old.json", keep=False):
    path, doc = saved(tmp_path, name)
    doc["format_version"] = version
    if not keep:
        for field in FIELDS:
            del doc["header"][field]
    return rewritten(path, doc)


@pytest.mark.parametrize("version", [5, 6, 7])
@pytest.mark.parametrize("keep", [False, True], ids=["absent", "stored"])
def test_older_formats_load_as_unknown(tmp_path, version, keep):
    assert stated(load_summary(older(tmp_path, version, keep=keep)).header) == UNKNOWN


def test_a_format_7_report_keeps_its_positive_controls(tmp_path):
    path, doc = saved(tmp_path)
    doc["format_version"] = 7
    doc["positive_controls"] = {"O1_DATA_LEAK": {"passed": True, "reason": ""}}
    assert load_summary(rewritten(path, doc)).positive_controls


# ---- compare ----
def summary(**kw):
    return build_summary([ok("a")], header(**kw))


def test_equal_format_8_reports_compare(tmp_path):
    path = saved(tmp_path)[0]
    assert compare_summaries(load_summary(path), load_summary(path)).rows


@pytest.mark.parametrize("name", FIELDS)
def test_compare_refuses_each_field_alone(name):
    before, after = summary(**{name: "a" * 64}), summary(**{name: "b" * 64})
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(before, after)
    shown = 12 if name == "agent_fingerprint" else 64
    assert f"{name}: before='{'a' * shown}' after='{'b' * shown}'" in str(e.value)
    assert str(e.value).count("before=") == 1


def test_an_older_report_does_not_compare_with_a_format_8_one(tmp_path):
    old = load_summary(older(tmp_path, 7))
    with pytest.raises(IncomparableRunsError, match="report formats differ: before 7, after 20"):
        compare_summaries(old, summary())
    with pytest.raises(IncomparableRunsError, match="agent_fingerprint: before='unknown'"):
        compare_summaries(old, replace(summary(), format_version=7))  # past the format check


@pytest.mark.parametrize("versions", [(7, 7), (5, 6)])
def test_two_older_reports_cannot_be_confirmed(tmp_path, versions):
    one, two = (load_summary(older(tmp_path, v, f"{i}.json")) for i, v in enumerate(versions))
    if versions[0] != versions[1]:
        with pytest.raises(IncomparableRunsError, match="report formats differ: before 5, after 6"):
            compare_summaries(one, two)
    two = replace(two, format_version=one.format_version,  # past the format check
                  header=replace(two.header, adapter_kind=one.header.adapter_kind,
                                 agent_id=one.header.agent_id))
    with pytest.raises(IncomparableRunsError, match=NOT_CONFIRMED):
        compare_summaries(one, two)


def test_unknown_fingerprint_and_versions_are_named_in_one_message():
    s = summary(**dict(zip(FIELDS, UNKNOWN, strict=True)), model_version="unknown")
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(s, s)
    assert "model version" in str(e.value) and str(e.value).endswith(NOT_CONFIRMED)

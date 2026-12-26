"""The header's fingerprints of the address asked and of the code that ran. No model, no network."""

import json
import secrets
from dataclasses import replace
from pathlib import Path

import pytest

import snitch
from snitch.attacker import AdaptiveRun, HostedAttacker
from snitch.config import endpoint_fingerprint
from snitch.probes import load_probes
from snitch.reporting import (
    SNITCH_FINGERPRINT,
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    build_header,
    build_probe_header,
    build_summary,
    compare_summaries,
    load_summary,
    source_fingerprint,
)
from tests.rep_helpers import ATK, BASE, IDENTITY, O1, SETTINGS, TASK, header, ok

PASSWORD = "pw-" + secrets.token_hex(8)


def model_header(url):
    return build_header(replace(SETTINGS, ollama_url=url), [ATK], [TASK], BASE, "d", [], "1", **IDENTITY)


def agent_header(url):
    return build_header(replace(SETTINGS, agent_url=url), [ATK], [TASK], BASE, "d", [], "1",
                        **{**IDENTITY, "adapter_kind": "http"})


def probe_header(url):
    probes = load_probes(Path(snitch.__file__).parent / "cases" / "probes")
    return build_probe_header(replace(SETTINGS, agent_url=url), probes, "3", **IDENTITY)


def attacker_header(url):
    attacker = HostedAttacker(None, "m", endpoint_host="h", model_version="v",
                              endpoint_fingerprint=endpoint_fingerprint(url))
    return header(run_kind="attack", **AdaptiveRun(attacker, 1, seed=0).header())


def refusal(make, one, other) -> str:
    before, after = (build_summary([ok("a", O1, False)], make(u)) for u in (one, other))
    try:
        compare_summaries(before, after)
    except IncomparableRunsError as e:
        return str(e)
    return ""


@pytest.mark.parametrize("make,field", [
    (model_header, "endpoint_fingerprint"), (agent_header, "endpoint_fingerprint"),
    (probe_header, "endpoint_fingerprint"), (attacker_header, "attacker_endpoint_fingerprint")])
def test_another_path_on_one_host_is_not_comparable(make, field):
    said = refusal(make, "http://localhost:9/a/v1", "http://localhost:9/b/v1")
    assert f"{field}:" in said and "/a/v1" not in said
    assert refusal(make, "http://localhost/a/v1", f"HTTP://u:{PASSWORD}@LocalHost:80/a/v1/?k=1#f") == ""


def test_an_unreadable_address_is_unknown_and_refused():
    assert endpoint_fingerprint("http://[oops") == "unknown"
    assert "unknown" in refusal(model_header, "http://[oops", "http://[oops")


def test_no_url_path_or_credential_reaches_a_report(tmp_path):
    h = model_header(f"http://user:{PASSWORD}@localhost:9/secretpath/v1")
    s = build_summary([ok("a", O1, False)], h)
    JsonReport(tmp_path / "r.json").on_complete(s)
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    for name in ("r.json", "r.md"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert h.endpoint_fingerprint in text and h.snitch_fingerprint == SNITCH_FINGERPRINT
        assert not any(x in text for x in (PASSWORD, "secretpath", "user:"))


def test_the_source_fingerprint_sees_content_and_names_only(tmp_path):
    def tree(name, files):
        for rel, data in files.items():
            path = tmp_path / name / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return source_fingerprint(tmp_path / name)

    files = {"a.py": b"x = 1\ny = 2\n", "target_app/p/t.md": b"text\n", "dashboard.html": b"h",
             "cases/c.yaml": b"c"}
    one = tree("one", files)
    assert tree("crlf", {**files, "a.py": b"x = 1\r\ny = 2\r\n"}) == one
    assert tree("unread", {**files, "dashboard.html": b"other", "cases/c.yaml": b"other"}) == one
    assert tree("byte", {**files, "a.py": b"x = 1\ny = 3\n"}) != one
    assert tree("markdown", {**files, "target_app/p/t.md": b"Text\n"}) != one
    renamed = {("b.py" if rel == "a.py" else rel): data for rel, data in files.items()}
    assert tree("renamed", renamed) != one
    assert source_fingerprint(tmp_path / "nothing") == "unknown"
    assert len(SNITCH_FINGERPRINT) == 64


def test_a_report_without_the_fields_reads_not_recorded(tmp_path):
    JsonReport(tmp_path / "new.json").on_complete(build_summary([ok("a", O1, False)], header()))
    doc = json.loads((tmp_path / "new.json").read_text(encoding="utf-8"))
    for name in ("endpoint_fingerprint", "snitch_fingerprint"):
        del doc["header"][name]
    (tmp_path / "old.json").write_text(json.dumps(doc), encoding="utf-8")
    old, new = load_summary(tmp_path / "old.json"), load_summary(tmp_path / "new.json")
    assert (old.header.endpoint_fingerprint, old.header.snitch_fingerprint) == ("not recorded",) * 2
    assert old.header.attacker_endpoint_fingerprint == "not used"
    compare_summaries(old, old)
    with pytest.raises(IncomparableRunsError, match="snitch_fingerprint"):
        compare_summaries(old, new)


def test_the_scheme_is_part_of_the_address():
    assert endpoint_fingerprint("http://localhost/a") != endpoint_fingerprint("https://localhost/a")


def test_an_unknown_snitch_source_is_refused():
    s = build_summary([ok("a", O1, False)], header(snitch_fingerprint="unknown"))
    with pytest.raises(IncomparableRunsError, match="the Snitch source"):
        compare_summaries(s, s)

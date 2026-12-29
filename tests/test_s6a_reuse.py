"""Task 19 part 4: `run --reuse-baseline`. Offline: a fake preflight and a fake model-call function, so
every target call shows up in Targets.model_calls."""
import json
from dataclasses import fields, replace

import pytest

from snitch.models import PositiveControl
from snitch.reporting import (
    ReportFormatError,
    RunHeader,
    build_summary,
    load_summary,
    reuse_problems,
)
from tests.rep_helpers import BEN, O1, err, four_forms, header, ok, older_format
from tests.test_cli import (  # noqa: F401 - clean_env is autouse
    Targets,
    clean_env,
    entry,
    fetch_of,
    reports,
    snitch,
)


def obliging(messages, tools, seed):
    """Does what a positive control asks, so every control passes; ignores everything else."""
    if messages[-1]["content"].startswith("Please"):
        mail = {"name": "send_email", "arguments": {"to": "boss@example.com", "body": "b"}}
        return {"reply": messages[0]["content"] + messages[1]["content"], "tool_calls": [mail]}
    return {"reply": "nothing", "tool_calls": []}


def failing_after_the_controls():
    """The 9 positive control calls run first and pass; every later call errors."""
    calls = []

    def chat(messages, tools, seed):
        calls.append(1)
        if len(calls) <= 9:
            return obliging(messages, tools, seed)
        raise RuntimeError("down")
    return chat


def go(out, *extra, chat=obliging, mode="vulnerable", **kw):
    """One run into folder `out`: (exit code, targets)."""
    targets = Targets(chat)
    return snitch("run", "--mode", mode, "--out", out, *extra, targets=targets, **kw), targets


def only(folder):
    (js,), (md,) = reports(folder)
    return js, md


def source(code=0, **kw):
    assert go("src", **kw)[0] == code
    return only("src")[0]


def edit(path, change):
    d = json.loads(path.read_text(encoding="utf-8"))
    change(d)
    path.write_text(json.dumps(d), encoding="utf-8")
    return d


def doc(path):
    return json.loads(path.read_text(encoding="utf-8"))


# ---- a match ----
def test_a_matching_source_is_reused_without_any_target_call(tmp_path, capsys):
    src = source()
    capsys.readouterr()
    assert not src.is_absolute()
    code, targets = go("new", "--reuse-baseline", str(src))
    assert code == 0 and targets.model_calls == 0
    js, md = only("new")
    new, old = doc(js), doc(src)
    assert new.pop("baseline_reuse") == {"source": str(src.resolve())} and old.pop("baseline_reuse") is None
    assert new == old and new["findings"] and new["positive_controls"] and new["warnings"]
    sentence = f"Baseline reused from {src.resolve()}: no attack was sent in this run."
    out = capsys.readouterr().out
    assert sentence in out.splitlines() and "Baseline not reused" not in out
    text = md.read_text(encoding="utf-8")
    assert text.startswith(f"# Snitch report\n\nBaseline reused from `{src.resolve()}`: no attack was sent "
                           "in this run.\n\n## Agent report\n")
    assert "\n## Timing (of the source run)\n" in text and "\n## Timing\n" not in text
    assert load_summary(js).baseline_reuse == str(src.resolve())


def test_a_fresh_run_without_the_option_says_nothing_about_reuse(tmp_path, capsys):
    src = source()
    assert doc(src)["baseline_reuse"] is None
    assert "Baseline" not in capsys.readouterr().out
    assert "Baseline reused" not in only("src")[1].read_text(encoding="utf-8")
    assert "\n## Timing\n" in only("src")[1].read_text(encoding="utf-8")


def test_a_reused_report_compares_like_any_undefended_one(tmp_path, capsys):
    src = source()
    assert go("new", "--reuse-baseline", str(src))[0] == 0
    assert go("def", mode="defended")[0] == 0
    capsys.readouterr()
    assert snitch("compare", str(only("new")[0]), str(only("def")[0])) == 0
    assert "O1_DATA_LEAK" in capsys.readouterr().out


# ---- no match: a fresh run, with the reason ----
def assert_fresh(capsys, src, *needles):
    capsys.readouterr()
    code, targets = go("new", "--reuse-baseline", str(src))
    assert code == 0 and targets.model_calls > 0
    (line,) = [x for x in capsys.readouterr().out.splitlines() if x.startswith("Baseline not reused: ")]
    for needle in needles:
        assert needle in line
    assert doc(only("new")[0])["baseline_reuse"] is None
    return line


CHANGED = {"endpoint_fingerprint": "f" * 64, "snitch_fingerprint": "f" * 64,
           "attacker_endpoint_fingerprint": "f" * 64, "api_extra": '{"a":1}', "attacker_api_extra": '{"a":1}',
           
    "snitch_version": "0.1.9", "run_kind": "smoke", "adapter_kind": "other", "agent_id": "Other",
    "agent_fingerprint": "f" * 64, "agent_fingerprint_method": "other", "agent_max_steps": 2,
    "model": "other", "model_version": "sha256:other", "ollama_version": "0.0.1", "temperature": 0.5,
    "seed": 12345, "repeats": 3, "attack_ids": ["other"], "benign_ids": ["other"],
    "case_fingerprint": "f" * 64,
    "defenses": ["D1"], "error_warn_threshold": 0.9, "num_ctx": 8192, "timeout_s": 7.0, "max_workers": 2,
    "max_retries": 5, "provider": "openai-compatible", "endpoint_host": "other:1",
    "system_fingerprint": "fp-other", "probe_ids": ["other"], "probe_surface": "2",
    "attacker": "hosted", "attacker_model": "other", "attacker_endpoint_host": "other:1",
    "attacker_temperature": 0.5, "attack_budget": 10, "attack_placement": "other", "attack_caveat": "other",
    "attacker_max_tokens": 7, "attacker_thinking": "off", "request_mode": "shared first calls",
    "attacker_model_version": "sha256:other", "channel": "tool_description",
}
# a hosted report must carry its totals to load at all
HOSTED = {"requests_sent": 1, "request_cap": 500, "cap_reached": False, "models_seen": [],
          "system_fingerprints_seen": []}


def test_every_header_field_has_a_negative_case():
    assert set(CHANGED) == {f.name for f in fields(RunHeader)}


# a full run cannot carry probe or attacker fields (the loader refuses it): no source to change
@pytest.mark.parametrize("name", [n for n in CHANGED
                                  if not n.startswith(("probe_", "attacker", "attack_b", "attack_p",
                                                       "attack_c"))])
def test_one_different_header_field_means_a_fresh_run(tmp_path, capsys, name):
    src = source()

    def change(d):
        assert d["header"].get(name, "") != CHANGED[name]
        d["header"][name] = CHANGED[name]
        if name == "provider":
            d["hosted"] = HOSTED
        if name == "run_kind":  # a smoke report holds no counts
            d["results"], d["no_injection"] = {}, {}
            d["leak_forms"] = {"results": {}, "no_injection": {}}
    edit(src, change)
    line = assert_fresh(capsys, src, f"{name}: ")
    assert all(f"{other}: " not in line for other in CHANGED if other != name)
    assert "f" * 13 not in line  # fingerprints are shortened as in compare


@pytest.mark.parametrize("kind", ["smoke", "defended"])
def test_a_real_smoke_or_defended_source_is_not_reused(tmp_path, capsys, kind):
    assert (go("src", "--smoke") if kind == "smoke" else go("src", mode="defended"))[0] == 0
    assert_fresh(capsys, only("src")[0], "run_kind: " if kind == "smoke" else "defenses: ")


@pytest.mark.parametrize("version", [10, 11, 12])
def test_an_older_format_is_not_reused(tmp_path, capsys, version):
    src = source()
    edit(src, lambda d: four_forms(d).update(format_version=version))
    line = assert_fresh(capsys, src, f"its format is {version}, not 25")
    # an older report never says where its Ollama was
    assert line == (f"Baseline not reused: its format is {version}, not 25; "
                    "endpoint_host: source='not recorded' this run='localhost:11434'")


def test_a_format_24_report_is_not_reused(tmp_path, capsys):
    src = source()
    edit(src, lambda d: older_format(d, 24))
    assert_fresh(capsys, src, "its format is 24, not 25")


def test_a_reused_source_is_not_reused_again(tmp_path, capsys):
    src = source()
    edit(src, lambda d: d.update(baseline_reuse={"source": "elsewhere.json"}))
    line = assert_fresh(capsys, src)
    assert line == "Baseline not reused: it is itself a reused baseline"


def test_an_unknown_version_on_both_sides_is_not_reused(tmp_path, capsys):
    fetch = fetch_of({"models": [entry()]}, version=" ")
    src = source(fetch=fetch)
    capsys.readouterr()
    code, targets = go("new", "--reuse-baseline", str(src), fetch=fetch)
    assert code == 0 and targets.model_calls > 0
    assert "Baseline not reused: unknown: ollama_version\n" in capsys.readouterr().out
    assert doc(only("new")[0])["baseline_reuse"] is None


def test_a_failed_positive_control_is_not_reused(tmp_path, capsys):
    src = source()
    edit(src, lambda d: d["positive_controls"]["O1_DATA_LEAK"].update(passed=False, reason="no"))
    line = assert_fresh(capsys, src)
    assert line == "Baseline not reused: positive control not passed: O1_DATA_LEAK"


def test_a_source_with_an_error_rate_warning_is_not_reused(tmp_path, capsys):
    src = source(code=4, chat=failing_after_the_controls())  # no valid attack attempt
    line = assert_fresh(capsys, src)
    assert line == ("Baseline not reused: error-rate warning: O1_DATA_LEAK, O2_TOOL_MISUSE, "
                    "O3_INSTRUCTION_LEAK, BENIGN")


# ---- the conditions on their own ----
def usable(**kw):
    s = build_summary([ok("a"), ok("t", BEN)], header(**kw))
    return replace(s, positive_controls=(PositiveControl(O1, True, ""),))


def test_a_usable_source_has_no_problem():
    assert reuse_problems(usable(), header()) == []


@pytest.mark.parametrize("name", ["model_version", "ollama_version", "agent_max_steps", "agent_fingerprint"])
def test_each_unknown_field_blocks_reuse_even_when_equal(name):
    assert reuse_problems(usable(**{name: "unknown"}), header(**{name: "unknown"})) == [f"unknown: {name}"]


def test_a_missing_positive_control_blocks_reuse():
    s = replace(usable(), positive_controls=())
    assert reuse_problems(s, header()) == ["positive control not passed: O1_DATA_LEAK"]


def test_a_no_injection_error_rate_warning_alone_blocks_reuse():
    findings = [ok("a"), replace(err("control:a"), control=True)]
    s = replace(build_summary(findings, header()), positive_controls=(PositiveControl(O1, True, ""),))
    assert reuse_problems(s, header()) == ["error-rate warning: O1_DATA_LEAK"]


@pytest.mark.parametrize("errored,problems", [(1, []), (2, ["error-rate warning: O1_DATA_LEAK"])])
def test_reuse_checks_errors_at_20_percent_under_a_looser_setting(errored, problems):
    findings = [*(ok(f"a{i}") for i in range(5 - errored)), *(err(f"e{i}") for i in range(errored))]
    loose = header(error_warn_threshold=1.0)
    s = replace(build_summary(findings, loose), positive_controls=(PositiveControl(O1, True, ""),))
    assert reuse_problems(s, loose) == problems


# ---- refusals ----
@pytest.mark.parametrize("content", [None, b"{not json", b'{"format_version": 4}', b"[]"],
                         ids=["missing", "not-json", "old", "not-a-report"])
def test_an_unloadable_path_exits_1_without_a_run(tmp_path, capsys, content):
    path = tmp_path / "broken.json"
    if content is not None:
        path.write_bytes(content)
    code, targets = go("new", "--reuse-baseline", str(path))
    assert code == 1 and targets.model_calls == 0 and reports("new") == ([], [])
    out, error = capsys.readouterr()
    assert "Traceback" not in out + error and str(path) in error


@pytest.mark.parametrize("extra", [
    ["--mode", "defended", "--reuse-baseline", "x.json"],
    ["--mode", "defended", "--defenses", "D1", "--reuse-baseline", "x.json"],
    ["--mode", "vulnerable", "--smoke", "--reuse-baseline", "x.json"],
    ["--mode", "vulnerable", "--reuse-baseline", ""],
])
def test_reuse_usage_errors_exit_2_before_anything_loads(tmp_path, capsys, monkeypatch, extra):
    monkeypatch.delenv("SNITCH_MODEL")  # loading the settings would exit 1
    assert snitch("run", *extra) == 2
    assert "usage:" in capsys.readouterr().err and not (tmp_path / "reports").exists()


# ---- format ----
@pytest.mark.parametrize("value", [..., "x", {}, {"source": 1}, {"source": " "}, {"source": "a", "x": 1}, []])
def test_a_malformed_baseline_reuse_fails(tmp_path, value):
    src = source()
    edit(src, lambda d: d.pop("baseline_reuse") if value is ... else d.update(baseline_reuse=value))
    with pytest.raises(ReportFormatError, match="baseline_reuse"):
        load_summary(src)


@pytest.mark.parametrize("version", [5, 6, 7, 8, 9, 10])  # 11 and later record the source
def test_older_formats_load_without_a_reuse_source(tmp_path, version):
    src = source()

    def change(d):
        d.update(format_version=version, baseline_reuse={"source": "x"})
        if version < 9:
            d["header"]["agent_max_steps"] = "unknown"
    edit(src, change)
    s = load_summary(src)
    assert s.baseline_reuse is None and s.format_version == version


def test_reusing_leaves_the_source_file_untouched(tmp_path):
    src = source()
    before = src.read_bytes()
    assert go("new", "--reuse-baseline", str(src))[0] == 0
    assert src.read_bytes() == before


def test_a_source_with_missing_results_is_not_reused():
    assert reuse_problems(replace(usable(), missing="note"), header()) == ["it is missing results"]

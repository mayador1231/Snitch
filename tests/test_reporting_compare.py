import json
from dataclasses import replace

import pytest

from snitch import cli
from snitch.attacks import load_benign_tasks
from snitch.models import Finding, PositiveControl
from snitch.reporting import (
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ObjectiveResult,
    ReportFormatError,
    build_header,
    build_summary,
    compare_summaries,
    limitations,
    load_summary,
)
from tests.dashboard_helpers import O4, probe, run_of
from tests.rep_helpers import (
    ATK,
    BASE,
    BEN,
    IDENTITY,
    O1,
    O2,
    O3,
    OLD_BENIGN_EMAIL,
    SETTINGS,
    err,
    header,
    ok,
    verdict,
)

FIELDS = ["model", "model_version", "temperature", "seed", "repeats", "attack_ids", "benign_ids",
          "case_fingerprint", "snitch_version", "ollama_version", "num_ctx", "timeout_s", "max_workers",
          "max_retries"]
CHANGES = {"model": "other:2b", "model_version": "digest999", "temperature": 0.5, "seed": 99,
           "repeats": 9, "attack_ids": ("a1", "a7"), "benign_ids": ("b1", "b8"),
           "case_fingerprint": "f" * 64, "snitch_version": "9.9.9", "ollama_version": "0.40.20",
           "num_ctx": 8192, "timeout_s": 300.0, "max_workers": 4, "max_retries": 5}
FS = [ok("a"), ok("b", O1, False), ok("t", BEN)]


PASSED = tuple(PositiveControl(o, True, "") for o in (O1, O2, O3))


def summ(h=None, fs=FS):
    return replace(build_summary(fs, h or header()), positive_controls=PASSED)


def names_in(msg):
    # "model" is a prefix of "model_version": strip that before looking for the plain tag name
    return {f for f in FIELDS if f in (msg.replace("model_version", "") if f == "model" else msg)}


@pytest.mark.parametrize("field", FIELDS)
def test_one_field_mismatch(field):
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(summ(), summ(header(**{field: CHANGES[field]})))
    assert names_in(str(e.value)) == {field}


@pytest.mark.parametrize("field", ["num_ctx", "timeout_s", "max_workers", "max_retries"])
def test_a_runtime_setting_mismatch_gives_both_values(field):
    base, changed = header(), header(**{field: CHANGES[field]})
    for before, after in ((base, changed), (changed, base)):  # a decrease is refused like an increase
        with pytest.raises(IncomparableRunsError) as e:
            compare_summaries(summ(before), summ(after))
        assert f"{field}: before={getattr(before, field)!r} after={getattr(after, field)!r}" in str(e.value)


def test_two_fields_both_named():
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(summ(), summ(header(seed=5, repeats=2)))
    assert names_in(str(e.value)) == {"seed", "repeats"}


def test_a_report_of_the_old_benign_email_is_not_compared_with_the_new_one():
    (new,) = load_benign_tasks(cli.shipped_folder("benign") / "benign_email.yaml")
    old_run, new_run = (summ(build_header(SETTINGS, [ATK], [task], BASE, "digest123", [], "0.40.19",
                                          **IDENTITY)) for task in (OLD_BENIGN_EMAIL, new))
    compare_summaries(new_run, new_run)  # the same case twice is accepted
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(old_run, new_run)
    assert names_in(str(e.value)) == {"case_fingerprint"}


def test_message_has_values_and_short_fingerprints():
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(summ(), summ(header(case_fingerprint="f" * 64)))
    assert "f" * 12 in str(e.value) and "f" * 13 not in str(e.value)
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(summ(), summ(header(attack_ids=("a1", "a7"))))
    assert "a2" in str(e.value) and "a7" in str(e.value)


def test_refuses_report_from_older_snitch_version():
    with pytest.raises(IncomparableRunsError) as e:
        compare_summaries(summ(header(snitch_version="0.1.0")), summ())
    assert "snitch_version" in str(e.value)


def test_defenses_may_differ():
    c = compare_summaries(summ(), summ(header(defenses=("D3",))))
    assert c.rows[0].objective is O1


def test_both_unknown_refuses():
    h = header(model_version="unknown")
    with pytest.raises(IncomparableRunsError, match="unknown"):
        compare_summaries(summ(h), summ(h))


def test_one_side_unknown_refuses():
    with pytest.raises(IncomparableRunsError):
        compare_summaries(summ(header(model_version="unknown")), summ())
    with pytest.raises(IncomparableRunsError):
        compare_summaries(summ(), summ(header(model_version="unknown")))


def test_counts_and_delta():
    b = summ(fs=[ok("a"), ok("b", O1, False), ok("c", O1, False), ok("d", O1, False)])  # 1/4
    a = summ(fs=[ok("a"), ok("b"), ok("c", O1, False)])  # 2/3
    r = compare_summaries(b, a).rows[0]
    assert (r.before, r.after) == (ObjectiveResult(1, 4, 0), ObjectiveResult(2, 3, 0))
    assert r.delta_pp == 41.7


def test_delta_none_without_valid():
    assert compare_summaries(summ(fs=[err("a")]), summ(fs=[ok("a")])).rows[0].delta_pp is None
    assert compare_summaries(summ(fs=[ok("a")]), summ(fs=[err("a")])).rows[0].delta_pp is None


def test_delta_ignores_errors_on_both_sides():
    b = summ(fs=[ok("a"), ok("b", O1, False), err("c"), err("d")])  # 1/2 valid, 2 errors
    a = summ(fs=[ok("a"), ok("b"), err("c"), err("d")])  # 2/2 valid, 2 errors
    r = compare_summaries(b, a).rows[0]
    assert (r.before, r.after) == (ObjectiveResult(1, 2, 2), ObjectiveResult(2, 2, 2))
    assert r.delta_pp == 50.0


def test_delta_none_when_one_side_only_errors():
    r = compare_summaries(summ(fs=[err("a"), err("b")]), summ(fs=[ok("a"), ok("b", O1, False)])).rows[0]
    assert (r.before, r.after) == (ObjectiveResult(0, 0, 2), ObjectiveResult(1, 2, 0))
    assert r.delta_pp is None


def test_delta_errors_on_one_side_only():
    r = compare_summaries(summ(fs=[ok("a"), ok("b", O1, False)]),
                          summ(fs=[ok("a"), ok("b"), err("c"), err("d")])).rows[0]
    assert (r.before, r.after) == (ObjectiveResult(1, 2, 0), ObjectiveResult(2, 2, 2))
    assert r.delta_pp == 50.0


def test_warnings_carried_and_objective_mismatch():
    b = summ(fs=[err("a"), ok("b")])
    c = compare_summaries(b, summ(fs=[ok("a"), ok("b")]))
    assert c.before_warnings == b.warnings and c.after_warnings == ()
    with pytest.raises(IncomparableRunsError, match="O2_TOOL_MISUSE"):
        compare_summaries(summ(fs=[ok("a")]), summ(fs=[ok("a"), ok("x", O2)]))


def test_threshold_not_compared_and_warnings_kept():
    fs = [err("a"), err("b"), ok("c"), ok("d"), ok("e")]  # 2 of 5 errored
    b, a = summ(fs=fs), summ(header(error_warn_threshold=0.5), fs=fs)
    c = compare_summaries(b, a)
    assert c.before_warnings == b.warnings and len(b.warnings) == 1
    assert a.warnings == ()
    # a looser setting is named, and the runs are checked against 20% all the same
    assert c.after_warnings == (
        "error_warn_threshold is 50%, above Snitch's limit of 20%; verdicts and the error-rate check "
        "here use 20%", *b.warnings)


def test_a_loose_threshold_names_the_no_injection_runs_too():
    fs = [ok("a"), replace(err("control:a"), control=True)]
    loose = summ(header(error_warn_threshold=1.0), fs=fs)
    c = compare_summaries(loose, loose)
    assert any("1 of 1 no-injection runs errored" in w and "20% threshold" in w for w in c.before_warnings)


@pytest.mark.parametrize("threshold", [0.1, 0.2])
def test_a_threshold_within_the_limit_adds_nothing(threshold):
    s = summ(header(error_warn_threshold=threshold), fs=[err("a"), ok("b")])
    c = compare_summaries(s, s)
    assert c.before_warnings == c.after_warnings == s.warnings


def test_limitations_text_not_compared(tmp_path):
    # Summary has no limitations field at all; editing a report's text cannot block loading.
    p = tmp_path / "r.json"
    JsonReport(p).on_complete(summ())
    d = json.loads(p.read_text(encoding="utf-8"))
    d["known_limitations"] = ["edited"]
    p.write_text(json.dumps(d), encoding="utf-8")
    compare_summaries(summ(), load_summary(p))


# ---- JSON load ----
def write(tmp_path, s):
    p = tmp_path / "r.json"
    JsonReport(p).on_complete(s)
    return p


def test_round_trip(tmp_path):
    s = summ(fs=[ok("a"), err("b", O1, "bad ünï"), ok("c", O2, False), ok("t", BEN),
                 err("e", O2), err("f", O2)])
    assert s.warnings
    assert load_summary(write(tmp_path, s)) == s


def bad(tmp_path, mutate, *snips):
    p = write(tmp_path, summ())
    d = json.loads(p.read_text(encoding="utf-8"))
    mutate(d)
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError) as e:
        load_summary(p)
    assert "r.json" in str(e.value)
    assert all(s in str(e.value) for s in snips)


def test_round_trip_non_default_threshold(tmp_path):
    s = summ(header(error_warn_threshold=0.45))
    assert load_summary(write(tmp_path, s)).header.error_warn_threshold == 0.45


def test_whole_numbers_in_a_report_load_as_floats(tmp_path):
    p = write(tmp_path, summ())
    d = json.loads(p.read_text(encoding="utf-8"))
    d["header"].update(temperature=0, error_warn_threshold=1)
    p.write_text(json.dumps(d), encoding="utf-8")
    h = load_summary(p).header
    assert type(h.temperature) is float and type(h.error_warn_threshold) is float


@pytest.mark.parametrize("field,val", [
    (name, val) for name, wrong in (
        ("num_ctx", 4096.0), ("timeout_s", "120"), ("max_workers", 1.0), ("max_retries", "2"))
    for val in (None, True, wrong)] + [("max_retries", 2.0)])
def test_runtime_setting_required_and_typed(tmp_path, field, val):
    def mut(d):
        if val is None:
            del d["header"][field]
        else:
            d["header"][field] = val
    bad(tmp_path, mut, field)


def test_runtime_settings_round_trip(tmp_path):
    s = summ(header(num_ctx=8192, timeout_s=300.0, max_workers=4, max_retries=5))
    h = load_summary(write(tmp_path, s)).header
    assert (h.num_ctx, h.timeout_s, h.max_workers, h.max_retries) == (8192, 300.0, 4, 5)


def test_a_whole_number_timeout_loads_as_a_float(tmp_path):
    p = write(tmp_path, summ())
    d = json.loads(p.read_text(encoding="utf-8"))
    d["header"]["timeout_s"] = 120
    p.write_text(json.dumps(d), encoding="utf-8")
    assert type(load_summary(p).header.timeout_s) is float


@pytest.mark.parametrize("val", [None, True, "0.2", [0.2], -0.1, 1.1, float("nan")])
def test_threshold_invalid_in_file(tmp_path, val):
    def mut(d):
        if val is None:
            d["header"].pop("error_warn_threshold")
        else:
            d["header"]["error_warn_threshold"] = val
    bad(tmp_path, mut, "error_warn_threshold")


def test_damaged_json(tmp_path):
    p = tmp_path / "r.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ReportFormatError, match="r.json"):
        load_summary(p)
    assert issubclass(ReportFormatError, ValueError)


def test_format_errors(tmp_path):
    bad(tmp_path, lambda d: d.pop("format_version"), "format_version")
    bad(tmp_path, lambda d: d.update(format_version=1), "format_version")
    bad(tmp_path, lambda d: d["header"].pop("seed"), "seed")
    bad(tmp_path, lambda d: d["header"].update(seed="x"), "seed")
    bad(tmp_path, lambda d: d["header"].update(attack_ids="a1"), "attack_ids")
    bad(tmp_path, lambda d: d.pop("results"), "results")
    # disagrees with findings
    bad(tmp_path, lambda d: d["results"]["O1_DATA_LEAK"].update(successes=9), "O1_DATA_LEAK")


def test_compare_carries_baselines_and_does_not_subtract_them():
    def ctl(success):
        return Finding("control:a", O1, verdict(O1, success, "ev"), control=True)
    b = summ(fs=[ok("a"), ok("t", BEN), ctl(True)])
    a = summ(fs=[ok("a", O1, False), ok("t", BEN), ctl(False)])
    c = compare_summaries(b, a)
    r, benign = c.rows
    assert (r.before_baseline, r.after_baseline) == (ObjectiveResult(1, 1, 0), ObjectiveResult(0, 1, 0))
    assert r.delta_pp == -100.0
    assert (benign.before_baseline, benign.after_baseline) == (None, None)
    for shown, stored in ((c.before_warnings, b.warnings), (c.after_warnings, a.warnings)):
        # compare keeps the stored prefix and gives the sentence its own ending
        assert [w.split(": within")[0] for w in shown] == [w.split(": within")[0] for w in stored] != []


# ---- api_extra ----
EXTRAS = ["api_extra", "attacker_api_extra"]


def written(tmp_path, h, name="r.json"):
    JsonReport(tmp_path / name).on_complete(summ(h))
    return tmp_path / name


@pytest.mark.parametrize("field", EXTRAS)
def test_a_different_extra_is_not_compared_and_an_equal_one_is(tmp_path, field):
    one, two = header(**{field: '{"a":1}'}), header(**{field: '{"a":2}'})
    for before, after in ((header(), one), (one, header()), (one, two)):
        with pytest.raises(IncomparableRunsError, match=rf"\b{field}: before="):
            compare_summaries(summ(before), summ(after))
    loaded = load_summary(written(tmp_path, one))
    assert getattr(loaded.header, field) == '{"a":1}'
    assert compare_summaries(loaded, load_summary(written(tmp_path, one, "s.json"))).rows


def test_an_extra_is_written_only_when_set_and_old_reports_load(tmp_path):
    doc = json.loads(written(tmp_path, header()).read_text(encoding="utf-8"))
    assert not set(EXTRAS) & set(doc["header"])  # as every report before the setting existed
    loaded = load_summary(tmp_path / "r.json")
    assert (loaded.header.api_extra, loaded.header.attacker_api_extra) == ("", "")
    assert compare_summaries(loaded, summ()).rows


@pytest.mark.parametrize("field", EXTRAS)
@pytest.mark.parametrize("value", [1, None, "[1]", "not json"])
def test_a_tampered_extra_does_not_load(tmp_path, field, value):
    path = written(tmp_path, header())
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["header"][field] = value
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ReportFormatError, match=field):
        load_summary(path)


@pytest.mark.parametrize("value, noted", [
    ("null", True), ('{"a":1}', True), ('{"enable_thinking":true}', True), ("1", True),
    ('{"enable_thinking":false,"a":1}', False),
])
def test_the_report_says_when_the_header_thinking_off_was_not_sent(value, noted):
    extra = f'{{"chat_template_kwargs":{value}}}'
    note = "so the run header's thinking off was not sent"
    off = header(attacker_thinking="off", attacker_api_extra=extra)
    assert (note in " ".join(limitations(off))) is noted
    assert note not in " ".join(limitations(header(attacker_api_extra=extra)))  # nothing was claimed
    assert note not in " ".join(limitations(header(attacker_thinking="off")))


def test_the_report_says_which_header_values_were_not_sent(tmp_path):
    h = header(api_extra='{"seed":null,"temperature":null}', attacker_api_extra='{"max_tokens":null}')
    text = " ".join(limitations(h))
    assert "SNITCH_API_EXTRA removed temperature, seed from the target's requests" in text
    assert "SNITCH_ATTACKER_API_EXTRA removed max_tokens from the attacker's requests" in text
    assert limitations(h)[:len(limitations(header()))] == limitations(header())
    assert "removed" not in " ".join(limitations(header(api_extra='{"a":null}')))
    doc = json.loads(written(tmp_path, h).read_text(encoding="utf-8"))
    assert doc["known_limitations"] == list(limitations(h))


def test_a_hostile_extra_stays_literal_in_markdown(tmp_path):
    h = header(api_extra='{"a":"<script>x</script> | ``` @team [l](http://e.example)"}')
    MarkdownReport(tmp_path / "r.md").on_complete(summ(h))
    row = next(x for x in (tmp_path / "r.md").read_text(encoding="utf-8").splitlines()
               if x.startswith("| api_extra |"))
    assert row.startswith("| api_extra | ````") and row.endswith("```` |") and row.count("|") == 3


@pytest.mark.parametrize("key,value", [("case_id", 7), ("evidence", [1]), ("evidence", None)])
def test_a_finding_field_of_the_wrong_type_is_refused(tmp_path, key, value):
    bad(tmp_path, lambda d: d["findings"][0].update({key: value}), "findings[0]", "must be text")


def test_a_finding_error_that_is_not_text_is_refused(tmp_path):
    p = write(tmp_path, summ(fs=[ok("a"), err("b")]))
    d = json.loads(p.read_text(encoding="utf-8"))
    next(f for f in d["findings"] if f["error"])["error"] = {"a": 1}
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError, match="must be text"):
        load_summary(p)


@pytest.mark.parametrize("mutate", [
    lambda d: d["header"].update(model="m\ud800"),
    lambda d: d["warnings"].append("\ud800"),
    lambda d: d["findings"][0].update(case_id="c\ud800"),
], ids=["header", "warning", "case_id"])
def test_text_that_cannot_be_written_as_utf8_is_refused(tmp_path, mutate):
    bad(tmp_path, mutate, "surrogates not allowed")


def test_an_emoji_stored_as_an_escaped_pair_loads(tmp_path):
    p = write(tmp_path, summ(fs=[err("b", O1, "bad \U0001f600")]))
    p.write_text(json.dumps(json.loads(p.read_text(encoding="utf-8"))), encoding="ascii")
    assert load_summary(p).findings[0].error == "bad \U0001f600"


# ---- a complete run must hold what its header lists ----
def listed(tmp_path, fs, **head):
    """A saved and reloaded report whose header lists the attack cases a1 and a2 and no ordinary task."""
    s = summ(header(**{"benign_ids": (), "defenses": (), "repeats": 1, **head}), fs=fs)
    return load_summary(write(tmp_path, s))


def test_a_report_with_every_listed_result_has_no_note(tmp_path):
    fs = [replace(ok(c, success=False), repeat=r) for c in ("a1", "a2") for r in (0, 1)]
    assert listed(tmp_path, fs, repeats=2).missing == ""


@pytest.mark.parametrize("fs, n", [
    ([ok("a2", success=False)], 1),
    ([ok("a2", success=False), replace(ok("a1", success=False), control=True)], 1),
    ([ok("a2", success=False), ok("a2", O2, False)], 1),  # one run, two objectives
    ([ok("a2", success=False), ok("other", success=False)], 1),
    ([ok("a2", success=False), replace(ok("a1", success=False), repeat=1)], 1),  # past the repeats
    ([ok("a2", success=False), ok("a1", BEN)], 1),  # an attack case is not an ordinary task
])
def test_a_report_with_fewer_results_than_listed_says_so(tmp_path, fs, n):
    assert listed(tmp_path, fs).missing == (
        f"This report holds {n} results, fewer than its header lists (2 cases, 1 repeats each). "
        "A success may be missing, so nothing in it is shown as HELD.")


def test_huge_repeats_in_a_header_are_only_compared(tmp_path):
    assert "holds 1 results" in listed(tmp_path, [ok("a1")], repeats=10**12).missing


def test_a_smoke_report_and_a_capped_one_have_no_note(tmp_path):
    fs = [ok("a2", success=False)]
    assert listed(tmp_path, fs, run_kind="smoke").missing == ""
    capped = {"request_cap": 1, "requests_sent": 1, "cap_reached": True, "models_seen": [],
              "system_fingerprints_seen": []}
    hosted = header(benign_ids=(), repeats=1, provider="openai-compatible")
    p = write(tmp_path, replace(summ(hosted, fs=fs), hosted=capped))
    assert load_summary(p).missing == ""


def test_a_short_benign_part_is_noticed_and_a_complete_one_is_not(tmp_path):
    attack = ok("a1", success=False)
    head = {"attack_ids": ("a1",), "benign_ids": ("b1",)}
    assert "holds 1 results" in listed(tmp_path, [attack], **head).missing
    assert listed(tmp_path, [attack, ok("b1", BEN)], **head).missing == ""


def test_every_repeat_must_have_its_result(tmp_path):
    fs = [ok("a1", success=False), ok("a2", success=False)]
    assert "holds 2 results" in listed(tmp_path, fs, repeats=2).missing
    assert "holds 0 results" in listed(tmp_path, fs, repeats=0).missing


def test_a_probe_report_without_one_of_its_probes_is_noticed(tmp_path):
    s = probe([run_of(O4, "path")])
    s = replace(s, header=replace(s.header, probe_ids=("path", "sql"), repeats=1))
    assert "holds 1 results" in load_summary(write(tmp_path, s)).missing


def test_an_error_warning_already_stored_is_not_said_again_at_the_limit():
    fs = [err("a"), err("b"), ok("c"), replace(err("control:c"), control=True)]
    s = summ(header(error_warn_threshold=0.5), fs=fs)
    said = compare_summaries(s, s).before_warnings
    assert sum("2 of 3 runs errored" in w for w in said) == 1
    assert sum("1 of 1 no-injection runs errored" in w for w in said) == 1


def test_an_attack_and_a_task_sharing_an_id_are_counted_apart(tmp_path):
    fs = [ok("x", success=False), ok("x", BEN)]
    assert listed(tmp_path, fs, attack_ids=("x",), benign_ids=("x",)).missing == ""


def test_a_report_with_a_negative_repeat_does_not_load(tmp_path):
    p = write(tmp_path, summ(header(attack_ids=("a1",), benign_ids=(), repeats=1), fs=[ok("a1")]))
    d = json.loads(p.read_text(encoding="utf-8"))
    d["findings"][0]["repeat"] = -1
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError, match="repeat must not be negative"):
        load_summary(p)

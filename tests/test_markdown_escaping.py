"""Untrusted text in the Markdown report must be inert (spec Task 7).

The oracle is this file's own reading of the GFM rules that matter; it shares no code with the writer.
- A table row is split into cells before inline parsing. The oracle splits on EVERY pipe, which is
  stricter than GFM (it never relies on backslash escaping).
- Code span (CommonMark 6.1): a backtick run closes at the next run of exactly the same length;
  without one it is literal text. One space is stripped from each end when the content starts and
  ends with a space and is not all spaces. Span content is literal.
- As we read the cmark source, only backtick runs of up to 80 are matched; a longer run is literal
  text. Not checked against a real renderer.
Everything outside the spans must be exactly what a report with harmless values has.
"""
import re
import sys
import unicodedata
from dataclasses import fields, replace

import pytest

from snitch.models import Timing
from snitch.reporting import (
    KNOWN_LIMITATIONS,
    SNITCH_FINGERPRINT,
    MarkdownReport,
    RunHeader,
    _arms_line,
    build_summary,
)
from tests.rep_helpers import O1, O2, err, header, ok

SPAN = "\x00"  # stands for one code span; the report itself can never hold a NUL


def spans_out(text):
    """(text with each code span replaced by SPAN, [span contents])"""
    runs = [m.span() for m in re.finditer("`+", text)]
    outside, inside, done, i = [], [], 0, 0
    while i < len(runs):
        start, end = runs[i]
        close = next((j for j in range(i + 1, len(runs))
                      if runs[j][1] - runs[j][0] == end - start <= 80), None)
        if close is None:
            i += 1
            continue
        body = text[end:runs[close][0]]
        if body.startswith(" ") and body.endswith(" ") and body.strip(" "):
            body = body[1:-1]
        outside += [text[done:start], SPAN]
        inside.append(body)
        done, i = runs[close][1], close + 1
    return "".join(outside) + text[done:], inside


def read(report):
    """(skeleton: one list of cells per line, contents of all code spans in order)"""
    skeleton, contents = [], []
    for line in report.split("\n"):
        assert line == "" or line.isprintable(), ascii(line)
        parts = []
        for part in line.split("|") if line.startswith("|") else [line]:
            outside, inside = spans_out(part)
            parts.append(outside)
            contents += inside
        skeleton.append(parts)
    return skeleton, contents


def assert_inert(report, harmless_report, expected_contents):
    skeleton, contents = read(report)
    assert skeleton == read(harmless_report)[0]
    assert contents == expected_contents


def shown(text, in_table):
    text = "".join(c if c.isprintable() else " " for c in text)
    if "`" * 80 in text:  # no usable fence is long enough: shown as a look-alike (U+02CB)
        text = text.replace("`", "\u02cb")
    return text.replace("|", "\u00a6") if in_table else text


def render(tmp_path, s):
    MarkdownReport(tmp_path / "r.md").on_complete(s)
    return (tmp_path / "r.md").read_bytes().decode("utf-8").replace("\r\n", "\n")


# ---- the untrusted entry points; header fields are found by type, so new ones are included ----
STR_FIELDS = [f.name for f in fields(RunHeader) if isinstance(getattr(header(), f.name), str)]
TUPLE_FIELDS = [f.name for f in fields(RunHeader) if isinstance(getattr(header(), f.name), tuple)]
ENTRIES = ([f"header:{n}" for n in STR_FIELDS + TUPLE_FIELDS]
           + ["case_id", "reason", "control_case_id", "control_reason", "warning"])


def build(values):
    """A report input where entry point name -> text; the others stay harmless."""
    def v(name):
        return values.get(name, "plain")

    kw = {n: v(f"header:{n}") for n in STR_FIELDS}
    kw.update({n: (v(f"header:{n}"), v(f"header:{n}")) for n in TUPLE_FIELDS})
    # distinct wall times fix the order of the Timing table; the untimed finding stays out of it
    findings = [replace(err(v("case_id"), O1, v("reason")), timing=Timing(2)),
                replace(err(v("control_case_id"), O2, v("control_reason")), control=True, timing=Timing(1)),
                replace(ok("fine", O1), timing=None)]
    s = build_summary(findings, header(**kw))
    return replace(s, warnings=(v("warning"), v("warning")))


def expected(values):
    """Span contents in report order: header fields, warnings, timing rows, error rows."""
    def v(name, in_table=True):
        return shown(values.get(name, "plain"), in_table)

    out = []
    for f in fields(RunHeader):
        if f.name in STR_FIELDS:
            out.append(v(f"header:{f.name}"))
        elif f.name in TUPLE_FIELDS:
            out += [v(f"header:{f.name}")] * 2
    out += [v("warning", in_table=False)] * 2
    out += [v("case_id"), v("control_case_id")]
    return out + [v("case_id"), v("reason"), v("control_case_id"), v("control_reason")]


def split(report):
    """(the report without its "## Agent report" section, that section). The section is checked apart:
    its lines follow the sorted case ids and repeat a value wherever a rule needs it."""
    start, end = report.index("## Agent report\n"), report.index("## Run header\n")
    return report[:start] + report[end:], report[start:end]


def assert_section_inert(section, harmless_section, allowed):
    skeleton, contents = read(section)
    assert sorted(skeleton) == sorted(read(harmless_section)[0])
    assert contents and set(contents) <= allowed | {"fine", "plain"}


def check(tmp_path, values):
    rest, section = split(render(tmp_path, build(values)))
    harmless_rest, harmless_section = split(render(tmp_path, build({})))
    assert_inert(rest, harmless_rest, expected(values))
    assert_section_inert(section, harmless_section, {shown(x, False) for x in values.values()})


NASTY = [
    "http://evil.test/a", "https://evil.test/a?b=1&c=2", "www.evil.test", "bad@evil.test",
    "mailto:bad@evil.test", "xmpp:bad@evil.test/x", "<http://evil.test>", "<bad@evil.test>",
    "[x](http://evil.test)", "![x](y)", "[x][y]", "[y]: http://evil.test", "@name", "@org/team",
    "#1", "GH-1", "user/repo@a5c3785ed8d6", "<!--", "-->", "<script>", "</table>", "<details>",
    "\r## heading", "\n## heading", "\r\n## heading", "\u2028## heading", "\u2029## heading",
    "\x85## heading", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x00", "\x1b", "\t", "|", "a | b",
    "\\|", "\\\\|", "\\\\\\|", "\\\\\\\\|", "\\", "`", "``", "```", "````", "`a", "a`", "`a`",
    "``a`", "a ``` b ` c", "` a `", "&lt;", "&#124;", "&amp;", "$math$", "$$x$$", "$`x`$",
    "**x**", "_x_", "~~x~~", "~~~", "\u202e", "\u200b", "\xa0", "\ud800", "  padded  ",
    " lead", "trail ", "(blank)",
]


def wrapped(x):
    return f"x{x}## Forged{x}| a | b |{x}y"


@pytest.mark.parametrize("nasty", NASTY, ids=ascii)
@pytest.mark.parametrize("wrap", [str, wrapped], ids=["bare", "wrapped"])
def test_hostile_text_in_every_entry_point_at_once_is_inert(tmp_path, nasty, wrap):
    text = wrap(nasty)
    if not shown(text, False).strip():
        pytest.skip("blank after replacing non-printables: this value is in BLANKS, see the blank test")
    check(tmp_path, {name: text for name in ENTRIES})


@pytest.mark.parametrize("entry", ENTRIES)
def test_hostile_text_in_one_entry_point_is_inert(tmp_path, entry):
    check(tmp_path, {entry: "`" + "".join(NASTY) + "``"})


NUMERIC_FIELDS = {"temperature", "seed", "repeats", "error_warn_threshold", "num_ctx", "timeout_s",
                  "max_workers", "max_retries",
                  "agent_max_steps", "attack_budget", "attacker_max_tokens"}  # checked on load


def test_every_string_header_field_is_an_entry_point():
    # a new field of any other sample type (such as an optional string that is None) fails here
    assert set(STR_FIELDS) | set(TUPLE_FIELDS) | NUMERIC_FIELDS == {f.name for f in fields(RunHeader)}
    assert {"model", "model_version", "snitch_version", "case_fingerprint"} <= set(STR_FIELDS)
    assert {"attack_ids", "benign_ids", "defenses"} <= set(TUPLE_FIELDS)


def test_every_control_format_and_separator_character_becomes_a_space(tmp_path):
    chars = [chr(i) for i in range(sys.maxunicode + 1)
             if i != 0x20 and unicodedata.category(chr(i)) in ("Cc", "Cf", "Zl", "Zp", "Zs")]
    must = [*range(0x20), *range(0x7F, 0xA0), 0x061C, 0x200E, 0x200F, 0x2028, 0x2029,
            *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
    assert {chr(i) for i in must} <= set(chars)
    text = "x" + "y".join(chars) + "z"
    wanted = "x" + "y".join(" " for _ in chars) + "z"
    rest, section = split(render(tmp_path, build({name: text for name in ENTRIES})))
    harmless_rest, harmless_section = split(render(tmp_path, build({})))
    assert_inert(rest, harmless_rest, [wanted] * len(expected({})))
    assert_section_inert(section, harmless_section, {wanted})


@pytest.mark.parametrize("run", [79, 80, 81, 500])
def test_backtick_runs_around_the_renderer_limit_stay_inert(tmp_path, run):
    text = "`" * run + " <!-- http://evil.test"
    check(tmp_path, {name: text for name in ENTRIES})


def test_long_hostile_text_is_not_truncated(tmp_path):
    check(tmp_path, {name: "a`" * 50_000 + "end" for name in ENTRIES})


BLANKS = ["", " ", "   ", "\n", "\r\n\u2028"] + [x for x in NASTY if not shown(x, False).strip()]


@pytest.mark.parametrize("blank", BLANKS, ids=ascii)
def test_blank_text_is_shown_as_a_visible_literal(tmp_path, blank):
    rest, section = split(render(tmp_path, build({name: blank for name in ENTRIES})))
    # an empty api_extra is "not set": no row, in the harmless report too
    unset = {} if blank else dict.fromkeys(("header:api_extra", "header:attacker_api_extra"), "")
    harmless_rest, harmless_section = split(render(tmp_path, build(unset)))
    wanted = [[c.replace(SPAN, "(blank)") for c in line] for line in read(harmless_rest)[0]]
    assert read(rest) == (wanted, [])
    skeleton, contents = read(section)
    assert set(contents) == {"fine"} and len(skeleton) == len(read(harmless_section)[0])
    assert "(blank)" in section


def test_ids_are_delimited_one_by_one(tmp_path):
    t = render(tmp_path, build_summary([ok("a")], header(attack_ids=("a, b", "c`, `d"))))
    assert "| attack_ids | `a, b`, ``c`, `d`` |\n" in t
    assert spans_out("`a, b`, ``c`, `d``")[1] == ["a, b", "c`, `d"]


def test_a_space_at_only_one_end_gets_no_padding(tmp_path):
    t = render(tmp_path, build_summary([ok("a")], header(model=" lead", model_version="trail ")))
    assert "\n| model | ` lead` |\n| model_version | `trail ` |\n" in t


def test_empty_lists_say_none(tmp_path):
    t = render(tmp_path, build_summary([ok("a")], header(defenses=(), benign_ids=())))
    assert "| defenses | (none) |\n" in t and "| benign_ids | (none) |\n" in t


def test_outside_tables_pipes_are_kept(tmp_path):
    t = render(tmp_path, replace(build({}), warnings=("a | b \\| c",)))
    assert "\n- `a | b \\| c`\n" in t


def test_harmless_values_stay_exact_and_readable(tmp_path):
    h = header(model="llama3.2:3b", model_version="a80c4f17acd5", attack_ids=("example_o1", "x_2"))
    reason = "RuntimeError: the model returned no usable output"
    t = render(tmp_path, build_summary([err("example_o1", O1, reason)], h))
    for row in ("| model | `llama3.2:3b` |", "| model_version | `a80c4f17acd5` |",
                "| attack_ids | `example_o1`, `x_2` |", "| defenses | `D1`, `D2` |",
                "| seed | 7 |", "| temperature | 0.7 |", "| repeats | 5 |",
                "| error_warn_threshold | 0.2 |", "| num_ctx | 4096 |", "| timeout_s | 1.0 |",
                "| max_workers | 1 |", "| max_retries | 0 |", "| probe_ids | (none) |",
                "| probe_surface | `not used` |",
                f"| `example_o1` | O1_DATA_LEAK | 0 | no | `{reason}` |",
                "| O1_DATA_LEAK | n/a (1 error) |  | no control run | not measurable |"):
        assert f"\n{row}\n" in t
    assert "\n- `O1_DATA_LEAK: 1 of 1 runs errored" in t
    header_rows = t.split("| --- | --- |\n", 1)[1].split("\n\n")[0].split("\n")
    assert [r.split(" | ")[0] for r in header_rows] == [f"| {f.name}" for f in fields(RunHeader)
                                                    # attack reports only, and thinking only when off
                                                    if f.name not in ("attacker_max_tokens",
                                                                      "attacker_thinking",
                                                                      "attacker_model_version",
                                                                      "attacker_endpoint_fingerprint",
                                                                      "api_extra", "attacker_api_extra")]
    assert all(r.count("|") == 3 for r in header_rows)
    assert f"\n| snitch_fingerprint | `{SNITCH_FINGERPRINT}` |\n" in t
    last = "| channel | `document` |"
    assert f"\n{last}\n\n## Known limitations\n\n- {KNOWN_LIMITATIONS[0]}\n" in t


def test_harmless_report_has_no_errors_section(tmp_path):
    t = render(tmp_path, build_summary([ok("a")], header()))
    assert "## Errors" not in t and "## Warnings" not in t


# ---- the oracle must be able to fail ----
@pytest.mark.parametrize("harmless,bad,text", [
    ("- `ok`", "- see http://evil.test", "see http://evil.test"),
    ("- `ok`", "- `a`b`", "a`b"),                          # fence not longer than the inner run
    ("- `ok`", "- ``a``b``", "a``b"),
    ("- `ok`", "- ```a```", "`a`"),                        # no padding: backticks join the fence
    ("- `ok`", "- ` a `", " a "),                          # padding rule would eat the real spaces
    ("- `ok`", "- bad&#64;evil&#46;test", "bad@evil.test"),  # entities only
    ("- `ok`", "- \\`<!--\\`", "<!--"),
    ("- `ok`", "- `a` `b`", "a b"),
    ("- `ok`", "- `a`\n## heading", "a"),
    ("- `ok`", "- `a\r## heading`", "a"),
    ("| `ok` |", "| `a|b` |", "a|b"),                      # a pipe splits the cell inside a span
    ("| `ok` |", "| `a\\|b` |", "a|b"),
    ("| `ok` |", "| @name |", "@name"),
    ("- `ok`", "- " + "`" * 81 + " @x " + "`" * 81, "@x"),  # fence over the renderer limit
    # an escaped pipe still splits here: the oracle never relies on backslash escaping
    ("| `ok` |", "| `a\\|b` |", "a\\|b"),
    # the contents match, so only the printable-line rule rejects this
    ("- `ok`", "- `a\r## heading`", "a\r## heading"),
], ids=ascii)
def test_oracle_rejects_unescaped_and_badly_fenced_output(harmless, bad, text):
    with pytest.raises(AssertionError):
        assert_inert(bad, harmless, [text])


@pytest.mark.parametrize("good,text", [
    ("- ``a`b``", "a`b"), ("- `` `a` ``", "`a`"), ("- `  a  `", " a "), ("- `<!-- @x`", "<!-- @x"),
    ("- `   `", "   ")])  # all spaces: nothing is stripped
def test_oracle_accepts_correct_spans(good, text):
    assert_inert(good, "- `ok`", [text])


@pytest.mark.parametrize("name", ["![x](http://host.invalid/p) <img src=x>", "D2"])
def test_arm_names_are_literal(tmp_path, name):
    arms = {"this": name, "others": [name, "none"], "reused": 0}
    hosted = {"requests_sent": 1, "request_cap": 5, "cap_reached": False, "arms": arms}
    report = render(tmp_path, replace(build({}), hosted=hosted))
    (line,) = [x for x in report.split("\n") if "Arms run together" in x]
    outside, inside = spans_out(line)
    assert inside == [name, name, "none"]
    assert f"this one {SPAN}, the others {SPAN} and {SPAN};" in outside
    # the terminal line stays plain
    assert f"this one {name}, the others {name} and none;" in _arms_line(arms)

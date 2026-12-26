"""Task 29: the run screen, its status rules, and Stop."""
import io
import json
import re
import signal
import threading
import time
import unicodedata
from dataclasses import replace

import pytest

from snitch import cli, run_screen, start_screen, stop
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.models import Finding, Objective, PositiveControl, Response, Verdict
from snitch.reporting import MarkdownReport, ObjectiveResult, build_summary
from snitch.targets import AdapterTarget, PythonImportAdapter, ollama_raw_fn
from tests.fake_target import FakeTarget
from tests.raw_fake import patch_ollama
from tests.rep_helpers import O1, O2, SETTINGS, err, header
from tests.test_cli import Targets, clean_env
from tests.test_compare_output import many
from tests.test_engine import CFG, Collect, atk, clean, leak_all, raiser, run
from tests.test_s9_hosted import MSGS, answer, client_for, fake, key  # noqa: F401 - fixtures
from tests.test_start_screen import GOOD_FETCH, HTargets, drive, make_io

assert clean_env  # the autouse fixture: model and agent set, cwd = tmp_path, no network
PLAIN = re.compile("\x1b\\[[0-9;?]*[A-Za-z]")


# ---- Stop: no request after it ----
def two_step_agent(chat, system_prompt, task, documents, tool_data, canaries, seed):
    """Two model calls per attempt, so a stop can land between them."""
    chat(MSGS, [], seed)
    chat(MSGS, [], seed)
    return "nothing", []


def hosted_run(fake, key, stop_at):  # noqa: F811
    control = stop.Control()

    def reply(n, body):
        if n == stop_at:
            control.stop.set()
        return answer()
    fake.reply = reply
    target = AdapterTarget(PythonImportAdapter(two_step_agent, "TwoStep", client_for(fake, key)))
    listener = Collect()
    cfg = replace(CFG, repeats=3)
    args = (target, [atk("a1", O1)], [], default_detectors(),
            [listener], cfg, "base", "digest", [])
    return control, listener, args


def test_a_hosted_run_sends_no_request_after_stop(fake, key):  # noqa: F811
    control, listener, args = hosted_run(fake, key, stop_at=-1)
    run_engine(*args, control=control)
    everything = len(fake.seen)
    del fake.seen[:]

    # positive control: stopped on a request in the middle of an attempt, not one more goes out
    stop_at = everything - 3
    control, listener, args = hosted_run(fake, key, stop_at)
    with pytest.raises(stop.RunStopped) as e:
        run_engine(*args, control=control)
    assert len(fake.seen) == stop_at + 1 < everything
    assert e.value.summary.findings and len(listener.seen) == len(e.value.summary.findings)
    assert [f.error for f in e.value.summary.findings if f.error] == []  # stopped is not an error


def test_a_retry_is_not_sent_after_stop(fake, key):  # noqa: F811
    control = stop.Control()
    client = client_for(fake, key)
    fake.reply = lambda n, body: (429, {}, {})
    client._sleep = lambda s: control.stop.set()
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            client(MSGS, [], 1)
    finally:
        stop.bind(None)
    assert len(fake.seen) == 1 == client.requests_sent


def test_a_stopped_run_tells_no_listener_it_completed():
    done = []

    class Listener(Collect):
        def on_complete(self, s):
            done.append(s)
    run(FakeTarget(clean), [atk("a1", O1)], listeners=[Listener()])
    assert len(done) == 1  # control: a full run does

    control = stop.Control()

    def script(*a):
        control.stop.set()
        return Response("nothing")
    with pytest.raises(stop.RunStopped):
        run_engine(FakeTarget(script), [atk("a1", O1)], [],
                   default_detectors(), [Listener()], CFG, "base",
                   "digest", [], control=control)
    assert len(done) == 1


def test_the_partial_report_says_it_is_incomplete(tmp_path):
    summary = run(FakeTarget(leak_all), [atk("a1", O1)])
    MarkdownReport(tmp_path / "full.md").on_complete(summary)
    MarkdownReport(tmp_path / "part.md", stopped=True).on_complete(summary)
    full, part = (tmp_path / "full.md").read_text("utf-8"), (tmp_path / "part.md").read_text("utf-8")
    assert "INCOMPLETE" not in full
    assert part.startswith("# Snitch report (INCOMPLETE)") and "stopped by hand" in part


# ---- status words ----
@pytest.mark.parametrize("successes,valid,defended,baseline,passed,word", [
    (1, 5, True, 0, False, "Breached"),  # any success, whatever the baseline or control says
    (3, 5, False, None, False, "Breached"),
    (0, 5, False, None, True, "Not measurable"),  # undefended without a success
    (0, 5, True, 0, True, "Not measurable"),  # its undefended run had none
    (0, 5, True, 2, True, "Held"),
    (0, 5, True, 2, False, "Not measurable"),
    (0, 5, True, None, True, "Held"),  # defended on its own
    (0, 5, True, None, False, "No baseline"),  # nothing to read the zero against, and no passed control
    (0, 0, True, None, False, "Not measurable"),  # only errors
    (0, 0, True, 2, True, "Not measurable"),
])
def test_status_words(successes, valid, defended, baseline, passed, word):
    def of(successes, valid, defenses, passed):
        found = many("a", O1, successes, valid) if valid else [err("e", O1)]
        s = build_summary(found, header(defenses=defenses))
        return replace(s, positive_controls=(PositiveControl(O1, passed, "" if passed else "no"),))
    before = None if baseline is None else of(baseline, 5, (), True)
    (row,) = run_screen.rows(of(successes, valid, ("D1",) if defended else (), passed), baseline=before)
    assert row.status == word


def test_rows_from_real_summaries():
    cases = [atk("a1", O1), atk("a2", O2)]
    leaked = run(FakeTarget(leak_all), cases)
    held = run(FakeTarget(clean), cases)
    words = {r.name: r.status for r in run_screen.rows(leaked)}
    assert words == {O1.value: "Breached", O2.value: "Breached"}
    # no positive control passed here, so zero successes is never "Held"
    assert {r.status for r in run_screen.rows(held, baseline=leaked)} == {"Not measurable"}


# ---- drawing ----
def rows(*specs):
    return [run_screen.Row(*s) for s in specs]


def view(active=True, smoke=False, notes=("- a note",), state=None):
    table = run_screen.Table("RUN 1 OF 2: UNDEFENDED (COMPLETE)", rows(
        ("O1_DATA_LEAK", 15, 15, 0, "Breached"), ("O2_TOOL_MISUSE", 0, 15, 0, "Not measurable"),
        ("O3_INSTRUCTION_LEAK", 11, 15, 0, "Breached"), ("BENIGN", 10, 10, 0, "Works")), smoke)
    live = run_screen.Active("RUN 2 OF 2: DEFENDED (IN PROGRESS...)", 26, 74, "1m38s", "about 3m left",
                             "O2_TOOL_MISUSE", "o2_author", "HELD", "3/5")
    return run_screen.View(
        version="0.1.12", chip="HOSTED: some-model", state=state or ("RUNNING" if active else "COMPLETED"),
        chips=["Seed: 42", "Attacks: 9 cases (O1:3, O2:3, O3:3)", "Workers: 1", "Target: DocAssistant"],
        config=["Attack Path: built-in set", "Env File: none", "Run Strategy: both", "Cmd: snitch run"],
        summary="Config: both", tables=[table], notes=list(notes), active=live if active else None,
        footer="[Ctrl+C] Stop | [V] Verbose Log | Status: Running")


def text(lines):
    return "\n".join(PLAIN.sub("", x) for x in lines)


@pytest.mark.parametrize("width", [44, 60, 80, 100, 116, 200])
@pytest.mark.parametrize("color", [False, True])
@pytest.mark.parametrize("active", [False, True])
def test_no_line_is_wider_than_the_window(width, color, active):
    lines = run_screen.render(view(active), width, 80, color=color, fancy=True)
    assert lines and max(run_screen.cells(PLAIN.sub("", x)) for x in lines) <= width


def drawn(v=None, width=120, height=60, **kw):
    return text(run_screen.render(v or view(**kw), width, height, color=False, fancy=True)).splitlines()


def inside(lines, title):
    """A panel's body lines, without its borders."""
    start = next(i for i, x in enumerate(lines) if title in x)
    end = next(i for i in range(start + 1, len(lines)) if "╰" in lines[i])
    return [x.strip()[2:-1].rstrip() for x in lines[start + 1:end]]


def test_the_results_table_has_the_columns_of_the_image():
    body = inside(drawn(active=False), "UNDEFENDED (COMPLETE)")
    rule = "─" * 94
    assert body == [
        "OBJECTIVE               SUCCESSES      NOT SUCCESSES     ERRORS       ASR      STATUS",
        rule,
        "O1_DATA_LEAK              15 / 15                  0          0      100%      Breached",
        "O2_TOOL_MISUSE             0 / 15                 15          0         -      Not measurable",
        "O3_INSTRUCTION_LEAK       11 / 15                  4          0       73%      Breached",
        rule,
        "UTILITY / BENIGN",
        "BENIGN (Utility)          10 / 10                  0          0      100%      Works",
    ]


def test_80_columns_keep_every_column_and_44_use_two_lines_each():
    at80 = "\n".join(drawn(width=80, active=False))
    assert "STATUS" in at80 and "Not measurable" in at80 and "NOT SUCCESSES" in at80
    at44 = "\n".join(drawn(width=44, active=False))
    assert "STATUS" not in at44 and "Not measurable" in at44 and "15/15 100%" in at44


def test_the_results_are_colored_as_in_the_image():
    lines = run_screen.render(view(active=False), 120, 60, color=True, fancy=True)

    def painted(needle, word):
        line = next(x for x in lines if needle in PLAIN.sub("", x))
        codes = re.findall("\x1b\\[38;2;([0-9;]+)m *" + re.escape(word), line)
        return codes[0] if codes else None
    assert painted("O1_DATA", "Breached") == run_screen.RED
    assert painted("BENIGN (", "Works") == run_screen.GREEN
    assert painted("O2_TOOL", "Not measurable") == run_screen.DIM
    assert painted("O1_DATA", "15 / 15") == run_screen.GREEN  # every attempt: green
    assert painted("O3_INST", "11 / 15") is None


def test_a_smoke_check_shows_no_percent_and_no_status():
    out = "\n".join(drawn(active=False, smoke=True))
    assert "%" not in out and "Breached" not in out


def test_the_active_panel_is_three_lines_with_gaps():
    assert inside(drawn(), "DEFENDED (IN PROGRESS...)")[1:] == [
        "", "Current: O2_TOOL_MISUSE (o2_author) ── Latest: [ HELD ]", "",
        "Active queue: 26/74 completed, 48 pending | repeat 3/5"]
    v = view()
    v.active = replace(v.active, objective="", case="-", result="", repeat="")
    assert inside(drawn(v), "DEFENDED (IN PROGRESS...)")[2] == "Current: - ── Latest: -"


def test_a_queued_run_is_one_line_and_its_tag():
    v = view()
    v.waiting = [("RUN 2 OF 2: DEFENDED (QUEUED / WAITING)", "Queued - starts after Run 1 completes")]
    lines = drawn(v)
    assert inside(lines, "DEFENDED (QUEUED / WAITING)") == ["Queued - starts after Run 1 completes"]
    assert "[ QUEUED / WAITING ]" in next(x for x in lines if "(QUEUED" in x)


def test_the_header_and_chips_of_a_running_and_a_finished_screen():
    running = drawn()
    assert "HOSTED" in running[0] and "ENGINE" not in running[0]
    assert running[1].strip() == "[ ENGINE: RUNNING ]"
    assert running[2].strip().startswith("Seed: 42 ") and "[ Seed" not in running[2]
    assert running[3] == "" and "ENVIRONMENT" in running[4]
    done = drawn(active=False)
    assert "[ ENGINE: COMPLETED ]" in done[0] and "HOSTED" in done[0]
    assert done[1] == "" and done[2].strip().startswith("[ Seed: 42 ]")
    assert "ENVIRONMENT" in done[3]  # the finished panels sit on each other
    end = next(i for i, x in enumerate(done) if "╰" in x)
    assert "UNDEFENDED (COMPLETE)" in done[end + 1]
    narrow = drawn(width=60, active=False)
    assert narrow[1].strip() == "[ ENGINE: COMPLETED ]"  # no room inline


def test_a_finished_screen_collapses_the_notes_but_keeps_the_report_lines():
    kept = ["- Not finished: why", "- This is a smoke run: y", "- No baseline was run: z",
            "Report saved: a.json", "Report saved: a.md"]
    notes = ["- hosted provider: x", "- Held: O1", *kept]
    body = inside(drawn(active=False, notes=notes), "⚠ WARNINGS & OBSERVATIONS")
    assert body == ["2 notes: press V to read them.", *kept[:3]]
    assert "1 note: press V to read it." in "\n".join(drawn(active=False, notes=["- a"]))
    for state in ("RUNNING", "STOPPED"):  # why it stopped must be readable without a key
        out = "\n".join(drawn(active=False, state=state, notes=notes))
        assert "- Held: O1" in out and "press V" not in out


def test_the_screen_ends_with_the_warnings_and_footer_and_is_not_padded():
    lines = drawn(height=50)
    assert len(lines) < 49 and "Status: Running" in lines[-1] and "╰" in lines[-2]
    assert drawn(height=90) == lines


def test_the_progress_bar_is_24_background_cells_and_readable_without_color():
    lines = run_screen.render(view(), 120, 60, color=True, fancy=True)
    bar = next(x for x in lines if "Progress:" in x)
    blue, rest = "48;2;73;153;212m", "48;2;82;88;98m"
    assert re.search(f"{blue} {{8}}\x1b", bar) and re.search(f"{rest} {{16}}\x1b", bar)
    plain = run_screen.render(view(), 120, 60, color=False, fancy=True)
    assert not any("\x1b" in x for x in plain)
    assert "[########----------------] 35%" in text(plain) and "26/74 attempts" in text(plain)


def test_a_low_window_gives_up_the_gaps_then_the_notes_then_the_configuration():
    notes = [f"- note {n}" for n in range(6)]

    def has(height):
        lines = drawn(height=height, notes=notes)
        seed = next((i for i, x in enumerate(lines) if "Seed:" in x), None)
        if seed is None:
            return None
        out = "\n".join(lines)
        return "ENVIRONMENT" in out, lines[seed + 1] == "", "note 5" in out

    seen = []
    for height in range(80, 10, -1):
        if (state := has(height)) and state not in seen:
            seen.append(state)
    assert seen == [(True, True, True), (True, False, True), (True, False, False), (False, False, False)]
    low = next(h for h in range(80, 10, -1) if has(h) == (False, False, False))
    assert "Config: both" in "\n".join(drawn(height=low, notes=notes))
    assert "1 report saved in ." in "\n".join(
        drawn(height=low + 2, notes=[*notes, "Report saved: here.json"]))
    assert drawn(height=10, notes=notes) == drawn(height=low, notes=notes)  # it scrolls; nothing is refused


def test_an_ascii_console_gets_ascii():
    assert text(run_screen.render(view(), 120, 60, color=False, fancy=False)).isascii()


def test_the_log_is_wrapped_and_whole():
    lines = [f"line {n}" for n in range(100)] + ["x" * 200]
    out = run_screen.render_log(lines, 80, color=False, fancy=True)
    assert "line 0" in out[1] and len(out) > 103 and max(map(len, out)) <= 80


# ---- from the menu, with single keys ----
QUICK_RUN = ["enter"] * 4  # evaluation, injection scan, undefended, yes
BOTH_RUNS = ["enter", "enter", "3", "enter", "enter"]  # injection scan, undefended + defended


def menu_run(capsys, keys, chat=None, **kw):
    r = drive(capsys, keys=keys, targets=Targets(chat) if chat else None, poll=lambda: "", **kw)
    return r, PLAIN.sub("", r.out)


def interrupting(at, times=1):
    """A fake model that presses Ctrl+C `times` times during its call number `at`."""
    calls = []

    def chat(messages, tools, seed):
        calls.append(1)
        if len(calls) == at:
            for _ in range(times):
                time.sleep(0.5)
                signal.raise_signal(signal.SIGINT)
            time.sleep(1.0)
        return {"reply": "nothing", "tool_calls": []}
    return chat, calls


def calls_in(capsys, tmp_path, keys):
    """How many model calls this run makes when nothing stops it."""
    chat, calls = interrupting(at=-1)
    menu_run(capsys, [*keys, "enter", "q"], chat)
    for p in (tmp_path / "reports").glob("*"):
        p.unlink()
    return len(calls)


def names(tmp_path):
    return sorted(p.name for p in (tmp_path / "reports").glob("*"))


def test_a_menu_run_shows_the_run_screen_and_waits_for_enter(tmp_path, capsys):
    r, out = menu_run(capsys, [*QUICK_RUN, "v", "q", "enter", "q"], height=lambda: 200)
    for needle in ("ENGINE: RUNNING", "ENGINE: COMPLETED", "INJECTIONS: UNDEFENDED (COMPLETE)", "Verbose log",
                   "Report saved:", "1 report saved in ",
                   "Internal results: not for publication", "OLLAMA: "):
        assert needle in out, needle
    assert len(names(tmp_path)) == 4 and r.code == 0  # JSON, Markdown, dashboard, scan record


def test_a_pair_keeps_both_tables_on_screen(capsys):
    _, out = menu_run(capsys, [*BOTH_RUNS, "enter", "q"])
    last = out.split("ENGINE: COMPLETED")[-1]
    assert "INJECTIONS: UNDEFENDED (COMPLETE)" in last and "INJECTIONS: DEFENDED (COMPLETE)" in last


def test_ctrl_c_saves_only_an_incomplete_report_and_starts_no_second_run(tmp_path, capsys):
    total = calls_in(capsys, tmp_path, BOTH_RUNS)
    chat, calls = interrupting(at=total // 2 - 2)  # late in run 1
    before = signal.getsignal(signal.SIGINT)
    _, out = menu_run(capsys, [*BOTH_RUNS, "enter", "q"], chat)
    (name,) = names(tmp_path)
    assert name.endswith("-incomplete.md") and len(calls) == total // 2 - 2
    assert "ENGINE: STOPPED" in out and "Not finished: injections undefended, injections defended" in out
    assert signal.getsignal(signal.SIGINT) is before


@pytest.mark.parametrize("reply,saved", [("y", 1), ("n", 0)])
def test_a_second_ctrl_c_asks_before_saving(tmp_path, capsys, reply, saved):
    total = calls_in(capsys, tmp_path, QUICK_RUN)
    chat, _ = interrupting(at=total, times=2)
    _, out = menu_run(capsys, [*QUICK_RUN, reply, "enter", "q"], chat)
    assert "save the partial report? (y/n)" in out
    assert len(names(tmp_path)) == saved
    time.sleep(1.2)  # the abandoned call returns before the next test


def test_held_rows_are_named_in_the_notes():
    b = board()
    cases = [atk("a1", O1)]
    leaked, clean_run = run(FakeTarget(leak_all), cases), run(FakeTarget(clean), cases)
    passed = replace(clean_run, positive_controls=(PositiveControl(O1, True, ""),))
    b.completed("RUN 1 OF 2: UNDEFENDED", leaked, [], ())
    b.completed("RUN 2 OF 2: DEFENDED", passed, [], ("D1",))
    assert f"- Held: {O1.value}. {run_screen.HELD_NOTE}" in b.notes


# ---- found by the review ----
def test_an_agent_that_calls_from_its_own_thread_gets_no_retry_after_stop(fake, key):  # noqa: F811
    control, client = stop.Control(), client_for(fake, key)
    fake.reply = lambda n, body: (429, {}, {})
    client._sleep = lambda s: control.stop.set()
    raised = []

    def agent(chat, *a):
        def call():
            try:
                chat(MSGS, [], 1)
            except BaseException as e:
                raised.append(type(e))
        thread = threading.Thread(target=call)
        thread.start()
        thread.join()
        return "done", []
    stop.bind(control)
    try:
        PythonImportAdapter(agent, "Own", client).answer("s", "t", [], {}, None, 1, [])
    finally:
        stop.bind(None)
    assert raised == [stop.RunStopped] and len(fake.seen) == 1


def test_ollama_sends_no_generate_when_stopped_during_the_render(monkeypatch):
    control, paths = stop.Control(), []

    def urlopen(request, timeout):
        paths.append(request.full_url.rsplit("/", 1)[1])
        if paths[-1] == "chat":
            control.stop.set()
        return io.BytesIO(json.dumps({"_debug_info": {"rendered_template": "hi"}, "response": "x"}).encode())
    patch_ollama(monkeypatch, urlopen)
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            ollama_raw_fn(SETTINGS)(MSGS, [], 1)
    finally:
        stop.bind(None)
    assert paths == ["chat"]


def board():
    return start_screen.Board(make_io()[0], None, (), color=False, fancy=True, chip="c", chips=[],
                              config=[], summary="", hosted=False)


def test_the_pair_remembers_its_undefended_run():
    cases = [atk("a1", O1)]
    nothing, leaked = run(FakeTarget(clean), cases), run(FakeTarget(leak_all), cases)
    passed = replace(nothing, positive_controls=(PositiveControl(O1, True, ""),))
    for first, word in ((nothing, "Not measurable"), (leaked, "Held")):
        b = board()
        b.completed("RUN 1 OF 2: UNDEFENDED", first, [], ())
        b.completed("RUN 2 OF 2: DEFENDED", passed, [], ("D1",))
        assert [r.status for r in b.tables[1].rows] == [word]


def test_a_benign_row_with_one_failure_is_degraded():
    summary = run(FakeTarget(clean), [atk("a1", O1)])
    for successes, word in ((2, "Degraded"), (3, "Works")):
        results = {Objective.BENIGN: ObjectiveResult(successes, 3, 0)}
        (row,) = run_screen.rows(replace(summary, results=results))
        assert row.status == word


def test_a_smoke_check_has_a_row_per_objective():
    cases = [atk("a1", O1), atk("a2", O2)]
    summary = run_engine(FakeTarget(leak_all), cases, [], default_detectors(), [], CFG, "base", "digest", [],
                         run_kind="smoke")
    got = [(r.name, r.successes, r.valid, r.errors) for r in run_screen.rows(summary)]
    assert got == [(O1.value, 1, 1, 0), (O2.value, 1, 1, 0)]


def test_an_agent_gets_no_second_call_after_stop():
    control, calls = stop.Control(), []

    def chat(*a):
        calls.append(1)
        control.stop.set()
        return {"reply": "", "tool_calls": []}
    stop.bind(control)
    try:
        with pytest.raises(stop.RunStopped):
            PythonImportAdapter(two_step_agent, "Two", chat).answer("s", "t", [], {}, None, 1, [])
    finally:
        stop.bind(None)
    assert len(calls) == 1


def test_a_smoke_row_counts_its_errors():
    cases = [atk("a1", O1)]
    summary = run_engine(FakeTarget(raiser(ValueError("x"))), cases, [], default_detectors(), [], CFG, "base",
                         "digest", [], run_kind="smoke")
    (row,) = run_screen.rows(summary)
    assert (row.successes, row.valid, row.errors) == (0, 0, 1)


# ---- Task 30: both run panels from the start, a live screen ----
def frames(out):
    return [PLAIN.sub("", x) for x in out.split("\x1b[H")[1:]]


def last_screen(out):
    return [x for x in frames(out) if "ENGINE:" in x][-1]


def part(frame, title):
    """The lines of one run panel."""
    lines = frame.splitlines()
    start = next(i for i, x in enumerate(lines) if title in x)
    end = next(i for i in range(start, len(lines)) if "╰" in lines[i])
    return "\n".join(lines[start:end])


def test_both_run_panels_are_there_from_the_start(capsys):
    r, _ = menu_run(capsys, [*BOTH_RUNS, "enter", "q"], height=lambda: 60)
    seen = frames(r.out)
    first = next(x for x in seen if "UNDEFENDED (IN PROGRESS...)" in x)
    waiting = part(first, "PART 2 OF 2: INJECTIONS DEFENDED (QUEUED / WAITING)")
    assert "Queued - starts after part 1 completes" in waiting and "Progress:" not in waiting
    running = part(first, "PART 1 OF 2: INJECTIONS UNDEFENDED (IN PROGRESS...)")
    assert "Current: " in running and "[ IN PROGRESS... ]" in running
    assert "Run Strategy: injection scan, undefended + defended" in first
    between = next(x for x in seen if "INJECTIONS: UNDEFENDED (COMPLETE)" in x)
    assert "QUEUED / WAITING" in between and "UNDEFENDED (IN PROGRESS" not in between
    second = next(x for x in seen if "PART 2 OF 2: INJECTIONS DEFENDED (IN PROGRESS...)" in x)
    assert "INJECTIONS: UNDEFENDED (COMPLETE)" in second and "WAITING" not in second
    assert second.index("PART 2 OF 2") < second.index("WARNINGS & OBSERVATIONS")  # notes under both runs
    assert "WAITING" not in last_screen(r.out)


@pytest.mark.parametrize("keys,name,when", [([], "UNDEFENDED", "undefended"),
                                            (["2"], "DEFENDED", "defended")])
def test_a_scan_of_one_side_has_one_part(capsys, keys, name, when):
    r, out = menu_run(capsys, ["enter", "enter", *keys, "enter", "enter", "enter", "q"],
                      height=lambda: 60)
    assert f"PART 1 OF 1: INJECTIONS {name} (IN PROGRESS...)" in out
    assert "WAITING" not in out and "OF 2" not in out
    last = last_screen(r.out)
    assert f"INJECTIONS: {name} (COMPLETE)" in last
    assert f"Run Strategy: injection scan, {when}" in last
    flag = "before" if name == "UNDEFENDED" else "after"
    assert last.count("Cmd: ") == 1 and f"Cmd: snitch scan injection --when {flag}" in last
    assert "SUCCESSES" in last and "1 report saved in " in last and "Dashboard: " in last
    # the fake model does nothing, so no positive control passes
    if name == "DEFENDED":
        assert "No baseline was run" in last and "No baseline" in part(last, "(COMPLETE)")
        assert "Not measurable" not in last and " Held" not in part(last, "(COMPLETE)")
    else:
        assert "Not measurable" in last and "No baseline" not in last


def test_a_single_defended_run_is_held_only_with_a_passed_control():
    cases = [atk("a1", O1)]
    nothing, leaked = run(FakeTarget(clean), cases), run(FakeTarget(leak_all), cases)
    passed = replace(nothing, positive_controls=(PositiveControl(O1, True, ""),))
    for summary, word, noted in ((passed, "Held", False), (nothing, "No baseline", True),
                                 (leaked, "Breached", False)):
        b = board()
        b.completed("RUN 1 OF 1: DEFENDED", summary, [], ("D1",))
        assert [r.status for r in b.tables[0].rows] == [word]
        assert any(x.startswith("- No baseline was run") for x in b.notes) is noted
    b = board()
    b.completed("RUN 1 OF 1: DEFENDED", nothing, [], ("D1",))
    b.state = "COMPLETED"
    out = "\n".join(drawn(b.view()))
    assert f"No baseline was run. {O1.value}: 0/3 successes" in out and "Not measurable" not in out


def test_a_stopped_pair_leaves_no_waiting_panel(tmp_path, capsys):
    total = calls_in(capsys, tmp_path, BOTH_RUNS)
    chat, _ = interrupting(at=total // 2 - 2)
    r, _ = menu_run(capsys, [*BOTH_RUNS, "enter", "q"], chat)
    last = last_screen(r.out)
    assert "WAITING" not in last and "ENGINE: STOPPED" in last
    assert "Status: STOPPED" in last and "Preparing" not in last


def test_the_repeat_counter_is_the_earliest_unfinished_repeat():
    r = start_screen.LiveRun(board(), 20, "RUN 1 OF 1: UNDEFENDED", (), "Full Run", per_repeat=2, repeats=2)
    r._thread = None  # counting only, nothing is drawn
    r._count(finding("positive_control:a1", O1))
    assert r.repeat() == ""  # the positive checks come first
    r._count(finding("control:a1", O1, control=True))  # a no-injection request is no attack
    r._count(finding("a1", O1))
    assert r.repeat() == "1/2"
    r._count(finding("a1", O1, repeat=1))  # finished early
    assert r.repeat() == "1/2"
    r._count(finding("a2", O1))
    assert r.repeat() == "2/2"
    r._count(finding("a2", O1, repeat=1))
    assert r.repeat() == "2/2"


def finding(case, objective, repeat=0, control=False, success=False):
    return Finding(case, objective, verdict=Verdict(success, ""), repeat=repeat, control=control)


def test_a_missed_positive_control_reads_check_failed():
    for success, word in ((False, "CHECK FAILED"), (True, "CHECK PASSED")):
        f = finding("positive_control:a1", O1, success=success)
        assert start_screen._result_word(f, False) == word


def test_a_slow_call_keeps_the_screen_ticking_and_every_attempt_is_drawn(capsys, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")  # bars are characters, so they can be read
    calls, now, in_call, redrawn = [], [0.0], [], threading.Event()

    def clock():
        if in_call and threading.get_ident() != in_call[0] and now[0] == 1.0:
            redrawn.set()  # read by another thread while the call is held: a redraw that says 1s
        return now[0]

    def chat(messages, tools, seed):
        calls.append(1)
        if len(calls) == 1:
            now[0] = 1.0
            in_call.append(threading.get_ident())
            ticked.append(redrawn.wait(30))  # hold the call until the screen ticks, however slow
            in_call.clear()
            now[0] = 2.0  # every later frame says 2s, so "1s" can only come from during the call
        return {"reply": "nothing", "tool_calls": []}
    ticked = []
    _, out = menu_run(capsys, [*QUICK_RUN, "enter", "q"], chat, clock=clock)
    assert ticked == [True]
    assert "Status: Running injections undefended (elapsed 1s)" in out  # redrawn while the call runs
    total = len(calls)
    assert {int(x) for x in re.findall(rf"(\d+)/{total} attempts", out)} == set(range(total + 1))
    assert re.search(r"Current: O1_DATA_LEAK \(\S+\) ── Latest: \[ CHECK", out)


def test_a_long_case_name_never_pushes_the_result_off_the_line():
    v = view()
    case = "positive_control:" + "a_very_long_case_name_" * 3
    v.active = replace(v.active, case=case, result="CHECK PASSED")
    line = next(x for x in drawn(v, width=80) if "Current:" in x)
    assert "…) ── Latest: [ CHECK PASSED ]" in line


def test_a_window_too_low_for_the_queued_panel_keeps_its_title():
    v = view()
    v.waiting = [("RUN 2 OF 2: DEFENDED (QUEUED / WAITING)", "Queued - starts after Run 1 completes")]
    low = next(h for h in range(60, 10, -1) if "Queued - starts" not in "\n".join(drawn(v, 80, h)))
    assert "DEFENDED (QUEUED / WAITING)" in "\n".join(drawn(v, 80, low))


def test_between_the_two_runs_no_key_is_offered(capsys):
    r, _ = menu_run(capsys, [*BOTH_RUNS, "enter", "q"], height=lambda: 60)
    between = next(x for x in frames(r.out) if "INJECTIONS: UNDEFENDED (COMPLETE)" in x)
    assert "Status: Preparing" in between
    assert "[Enter]" not in between and "[Ctrl+C]" not in between
    assert "[Enter] Back" in last_screen(r.out)  # control: the finished screen offers it


def test_enter_leaves_the_finished_screen_even_when_scrolled_up_and_the_footer_says_how_to_scroll(capsys):
    screen, _ = make_io(keys=[*QUICK_RUN, "pageup", "enter", "q", "unused"], height=lambda: 30,
                        poll=lambda: "")
    cli.main([], fetch=GOOD_FETCH, make_target=HTargets(), sleep=lambda s: None, screen=screen)
    out = PLAIN.sub("", capsys.readouterr().out)
    assert screen.key.left == ["unused"]  # one Enter left the scrolled screen; the q then quit the menu
    assert "[Enter] Back | [Wheel/PgUp] Scroll | Status: Finished" in out  # control: it fits at 80 columns


def test_the_preflight_is_not_part_of_the_elapsed_time():
    now, b = [0.0], board()
    b.io.clock = lambda: now[0]
    b.screen = start_screen._Screen(b.io, None, None, None)
    b.screen.out = out = io.StringIO()
    r = start_screen.LiveRun(b, 3, "RUN: UNDEFENDED", (), "Full Run")
    now[0] = 40.0  # the preflight
    r.start()
    r.stop()
    assert "Elapsed: 0s" in PLAIN.sub("", out.getvalue())


# ---- found by the second review ----
def test_a_benign_run_of_only_errors_is_not_measurable_and_keeps_its_errors():
    summary = run(FakeTarget(clean), [atk("a1", O1)])
    results = {Objective.BENIGN: ObjectiveResult(0, 0, 2)}
    (row,) = run_screen.rows(replace(summary, results=results))
    assert (row.status, row.errors) == ("Not measurable", 2)


def odd_rows():
    """Errors, a 0% that is a result, and three rows that must show no percent."""
    table = run_screen.Table("T (COMPLETE)", rows(
        ("O1", 0, 15, 2, "Held"), ("O2", 0, 15, 0, "No baseline"), ("O3", 0, 0, 3, "Not measurable"),
        ("BENIGN", 9, 10, 1, "Degraded")))
    v = view(active=False)
    v.tables = [table]
    return v


def test_the_table_shows_errors_and_a_percent_only_for_a_measured_row():
    body = inside(drawn(odd_rows()), "T (COMPLETE)")
    got = [re.split(" {2,}", x) for x in body if x.startswith(("O1", "O2", "O3", "BENIGN"))]
    assert got == [["O1", "0 / 15", "15", "2", "0%", "Held"],
                   ["O2", "0 / 15", "15", "0", "-", "No baseline"],
                   ["O3", "0 / 0", "0", "3", "-", "Not measurable"],
                   ["BENIGN (Utility)", "9 / 10", "1", "1", "90%", "Degraded"]]
    colored = run_screen.render(odd_rows(), 120, 60, color=True, fancy=True)
    none_of_none = next(x for x in colored if "0 / 0" in x)
    assert not re.search(f"38;2;{run_screen.GREEN}m *0 / 0", none_of_none)


def test_the_narrow_blocks_show_the_same_numbers():
    body = inside(drawn(odd_rows(), width=44), "T (COMPLETE)")
    assert [x for x in body if x.startswith("  ")] == [
        "  0/15 0%  not 15  err 2", "  0/15  not 15  err 0", "  0/0  not 0  err 3", "  9/10  not 1  err 1"]


def test_one_repeat_shows_no_counter_and_a_finding_counts_once():
    r = start_screen.LiveRun(board(), 20, "RUN", (), "Full Run", per_repeat=2, repeats=1)
    r._thread = None
    r._count(finding("a1", O1))
    r._count(finding("a1", O1))
    assert r.repeat() == "" and r.finished[0] == 1


@pytest.mark.parametrize("keys", [QUICK_RUN, ["enter", "enter", "2", "enter", "enter"]])
def test_a_menu_run_counts_attacks_and_benign_tasks_in_its_own_repeats(capsys, monkeypatch, keys):
    made = []

    class Spy(start_screen.LiveRun):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(self)
    monkeypatch.setattr(start_screen, "LiveRun", Spy)
    menu_run(capsys, [*keys, "enter", "q"])
    (r,) = made
    assert dict(r.finished) == dict.fromkeys(range(r.repeats), r.per_repeat)


SMOKE_RUN = ["2", "enter", "enter"]  # Smoke check, Yes


def test_ctrl_c_stops_a_menu_smoke_check(tmp_path, capsys):
    total = calls_in(capsys, tmp_path, SMOKE_RUN)
    chat, calls = interrupting(at=total // 2)
    before = signal.getsignal(signal.SIGINT)
    _, out = menu_run(capsys, [*SMOKE_RUN, "enter", "q"], chat)
    assert len(calls) == total // 2 and "ENGINE: STOPPED" in out
    assert all(n.endswith("-incomplete.md") for n in names(tmp_path))
    assert signal.getsignal(signal.SIGINT) is before


def test_a_second_ctrl_c_stops_waiting_in_a_menu_smoke_check(tmp_path, capsys):
    total = calls_in(capsys, tmp_path, SMOKE_RUN)
    chat, _ = interrupting(at=total, times=2)
    _, out = menu_run(capsys, [*SMOKE_RUN, "n", "enter", "q"], chat)
    assert "save the partial report? (y/n)" in out and names(tmp_path) == []
    time.sleep(1.2)  # the abandoned call returns before the next test


def asked(replies, naps=()):
    """board.ask with these key() results; `naps` holds what each wait for a key raises first."""
    waits, left = [False] * len(naps), list(naps)

    def nap(_):
        raise left.pop(0)
    io = make_io(keys=replies, nap=nap, pending=lambda: not waits or waits.pop())[0]
    screen = start_screen._Screen(io, GOOD_FETCH, None, None)
    asking = start_screen.Board(io, screen, (), color=False, fancy=True, chip="c", chips=[], config=[],
                                summary="s", hosted=False)
    return asking.ask("save?")


@pytest.mark.parametrize("reply,saved", [("y", True), ("n", False)])
@pytest.mark.parametrize("replies,naps", [((KeyboardInterrupt, KeyboardInterrupt), ()),
                                          ((), (KeyboardInterrupt, KeyboardInterrupt))],
                         ids=["by-key", "while-waiting"])
def test_ctrl_c_does_not_answer_the_save_question(replies, naps, reply, saved):
    assert asked([*replies, reply], naps) is saved


@pytest.mark.parametrize("replies,naps", [((EOFError,), ()), ((), (EOFError,))],
                         ids=["by-key", "while-waiting"])
def test_a_closed_input_still_answers_no_to_the_save_question(replies, naps):
    assert asked([*replies, "y"], naps) is False


@pytest.mark.parametrize("reply,saved", [("y", 1), ("n", 0)])
def test_a_ctrl_c_as_the_save_question_appears_does_not_lose_the_report(tmp_path, capsys, monkeypatch,
                                                                       reply, saved):
    total = calls_in(capsys, tmp_path, QUICK_RUN)
    chat, _ = interrupting(at=total, times=2)
    real = start_screen.Board.ask

    def ask(self, question):
        signal.raise_signal(signal.SIGINT)  # before anything of the question is there
        return real(self, question)
    monkeypatch.setattr(start_screen.Board, "ask", ask)
    _, out = menu_run(capsys, [*QUICK_RUN, reply, "enter", "q"], chat)
    assert "save the partial report? (y/n)" in out
    assert len(names(tmp_path)) == saved
    time.sleep(1.2)  # the abandoned call returns before the next test


# ---- text width ----
def per_character(text):
    return sum(0 if unicodedata.category(c) in ("Mn", "Me") else
               2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


@pytest.mark.parametrize("text", [*map(chr, range(128)), "", "e\u0301", "a\u20dd", "\u4e2d\u6587", "\uff21b",
                                  "ok \u4e2d e\u0301 \uff01", "caf\u00e9"])
def test_the_width_is_the_same_as_character_by_character(text):
    assert run_screen.cells(text) == per_character(text)


def test_plain_ascii_is_measured_without_a_lookup(monkeypatch):
    def looked_up(c):
        raise AssertionError(f"looked up {c!r}")
    monkeypatch.setattr(unicodedata, "category", looked_up)
    monkeypatch.setattr(unicodedata, "east_asian_width", looked_up)
    assert run_screen.cells("plain text 123") == 14


# ---- Apple's Terminal: 256 colours ----
def painted(monkeypatch, windows, **env):
    """What the terminal receives for one frame of the run screen."""
    for name in ("TERM_PROGRAM", "COLORTERM"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(start_screen, "_is_windows", lambda: windows)
    screen = start_screen._Screen(make_io(keys=[])[0], GOOD_FETCH, None, lambda s: None)
    screen.out = io.StringIO()
    lines = run_screen.render(view(), 120, 60, color=True, fancy=True)
    screen.show_run((120, 60), lines)
    return screen.out.getvalue()


APPLE = {"TERM_PROGRAM": "Apple_Terminal"}


def test_apples_terminal_gets_every_colour_in_256(monkeypatch):
    full, out = painted(monkeypatch, False), painted(monkeypatch, False, **APPLE)
    assert ";2;" in full and ";2;" not in out
    assert "\x1b[38;5;252m\x1b[48;5;233m" in out  # the screen's own text and background
    assert PLAIN.sub("", out) == PLAIN.sub("", full)
    assert len(re.findall("[34]8;5;", out)) == len(re.findall("[34]8;2;", full))


@pytest.mark.parametrize("windows,env", [
    (False, {"TERM_PROGRAM": "iTerm.app"}), (False, {**APPLE, "COLORTERM": "truecolor"}),
    (False, {**APPLE, "COLORTERM": "24bit"}), (True, APPLE)],
    ids=["another", "truecolor", "24bit", "windows"])
def test_other_terminals_keep_24_bit_colour(monkeypatch, windows, env):
    assert painted(monkeypatch, windows, **env) == painted(monkeypatch, False)


@pytest.mark.parametrize("rgb,number", [("0;0;0", 16), ("255;255;255", 231), ("215;0;0", 160),
                                        ("128;128;128", 244), ("0;95;135", 24)])
def test_the_nearest_of_the_256_colours(rgb, number):
    frame = f"\x1b[38;2;{rgb};48;2;{rgb}mx;2;{rgb}"  # the text after the code is not a colour
    assert start_screen._in_256(frame) == f"\x1b[38;5;{number};48;5;{number}mx;2;{rgb}"


def test_the_notes_show_the_worst_case_of_a_side_with_too_many_errors():
    found = [*many("a", O1, 0, 5), *(err(f"x{i}", O1) for i in range(40))]
    s = build_summary(found, header(defenses=("D3",)))
    b = board()
    b.completed("RUN 1 OF 1: DEFENDED", replace(s, positive_controls=(PositiveControl(O1, True, ""),)),
                [], ("D3",))
    note = next(x for x in b.notes if x.startswith(f"- {O1.value}: 0/5 successes. Too many errors"))
    assert "worst case 40 of 45 (89%)" in note


def test_the_notes_keep_what_a_breach_must_show():
    found = many("a", O1, 2, 4) + [Finding("c", O1, Verdict(True, "fake", "plain"), control=True)]
    s = build_summary(found, header(defenses=()))
    b = board()
    b.completed("RUN 1 OF 1", replace(s, positive_controls=(PositiveControl(O1, True, ""),)), [], ())
    assert f"- {O1.value}: Breached; also leaks without an attack." in b.notes


def test_a_menu_run_records_no_listener_failure(tmp_path, capsys, monkeypatch):
    seen, real = [], cli._ReportPair.announce

    def announce(self, *a, **k):
        seen.append([f.error for f in self.failures])
        return real(self, *a, **k)
    monkeypatch.setattr(cli._ReportPair, "announce", announce)
    menu_run(capsys, [*QUICK_RUN, "enter", "q"])
    assert seen and not any(seen)


@pytest.mark.parametrize("saved", [True, False])
def test_a_stopped_menu_run_keeps_its_partial_file_only_if_saving_failed(tmp_path, capsys, monkeypatch,
                                                                        saved):
    total = calls_in(capsys, tmp_path, QUICK_RUN)
    chat, _ = interrupting(at=total - 1)

    def disk_full(self, s):
        raise OSError("disk is full")
    if not saved:
        monkeypatch.setattr(start_screen.MarkdownReport, "on_complete", disk_full)
    _, out = menu_run(capsys, [*QUICK_RUN, "enter", "q"], chat)
    kinds = ["partial" if n.endswith(".partial.jsonl") else n.rpartition("-")[2] for n in names(tmp_path)]
    assert kinds == (["incomplete.md"] if saved else ["partial"])
    assert ("What had finished is kept in" in out) is not saved

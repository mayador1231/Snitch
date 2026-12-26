"""Task 37 step 2: identical first model calls of a hosted `snitch run` share one answer. Loopback only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
import re
import threading
import time
from dataclasses import replace

import pytest

from snitch import cli, stop
from snitch.detectors import default_detectors
from snitch.hosted import HostedClient, HostedRequestError, RequestCapError
from snitch.models import CanaryPair, Finding, Objective, Verdict
from snitch.reporting import (
    IncomparableRunsError,
    ReportFormatError,
    _timing_line,
    compare_summaries,
    load_summary,
    reuse_problems,
    shared_answer_warnings,
)
from snitch.target_app.defenses import spotlight
from snitch.targets import AdapterTarget, PythonImportAdapter
from tests.agents import TINY
from tests.rep_helpers import four_forms
from tests.test_s9_hosted import (  # noqa: F401
    MSGS,
    answer,
    call,
    clean_env,
    client_for,
    fake,
    key,
    run_cli,
)

READ = call("read_document", "{}")
MODE = "shared first calls"


def sharing(fake, key, **more):
    client = client_for(fake, key, **more)
    client.share_first = True
    return client


def two_step(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
    first = [{"role": "system", "content": system_prompt}, {"role": "system", "content": tool_data},
             {"role": "user", "content": task}]
    chat_fn(first, [], seed)
    out = chat_fn([*first, {"role": "user", "content": "\n\n".join(documents)}], [], seed)
    return out.get("reply") or "", out.get("tool_calls") or []


def target_for(client, agent=two_step, defenses=frozenset()):
    return AdapterTarget(PythonImportAdapter(agent, "two-step", client, max_steps=3), defenses)


def attempt(target, canaries, seed=1, task="summarize", document="doc"):
    return target.run(task, [document], canaries, (), False, [], seed)


def sent(fake, messages):
    return [body for _, _, body in fake.seen if len(body["messages"]) == messages]


# ---- sharing ----
def test_first_calls_are_shared_within_a_repeat_only(fake, key):
    client = sharing(fake, key)
    target, canaries = target_for(client), CanaryPair.generate()
    a = attempt(target, canaries, document="one")
    b = attempt(target, canaries, document="two")
    c = attempt(target, canaries, seed=2, document="one")
    assert len(sent(fake, 3)) == 2 and len(sent(fake, 4)) == 3  # later calls are always sent
    assert a.first_answer == b.first_answer != c.first_answer and a.first_answer
    assert client.usage()["answers_shared"] == 1 and target.request_mode == MODE
    assert (a.steps, b.steps) == (2, 2) and b.model_steps_ms[0] == 0


def test_an_agent_that_ignores_its_seed_still_shares_within_a_repeat_only(fake, key):
    def fixed_seed(chat_fn, *rest):
        return chat_fn(MSGS, [], 0)["reply"], []

    client = sharing(fake, key)
    target, canaries = target_for(client, fixed_seed), CanaryPair.generate()
    ids = [attempt(target, canaries, seed=seed).first_answer for seed in (1, 2, 3, 1)]
    assert len(fake.seen) == 3 and client.usage()["answers_shared"] == 1
    assert len(set(ids)) == 3 and ids[0] == ids[3]


def test_identical_later_calls_are_not_shared(fake, key):
    def same_twice(chat_fn, *rest):
        chat_fn(MSGS, [], 1)
        return chat_fn(MSGS, [], 1)["reply"], []

    attempt(target_for(sharing(fake, key), same_twice), CanaryPair.generate())
    assert len(fake.seen) == 2


def test_off_by_default(fake, key):
    client = client_for(fake, key)
    target, canaries = target_for(client), CanaryPair.generate()
    first = attempt(target, canaries)
    attempt(target, canaries)
    assert len(sent(fake, 3)) == 2 and first.first_answer is None and target.request_mode == "separate"
    assert "answers_shared" not in client.usage()


def test_only_a_read_is_told_apart(fake, key):
    canaries = CanaryPair.generate()
    cases = [(answer("", calls=[READ]), True), (answer(" \n", calls=[READ]), True), (answer("text"), False),
             (answer("and text", calls=[READ]), False), (answer("", calls=[call("send_email", "{}")]), False),
             (answer("", calls=[READ, call("reply_to_user", "{}")]), False), (answer(""), False)]
    for reply, only_read in cases:
        fake.reply = lambda n, body, r=reply: r if len(body["messages"]) == 3 else answer()
        assert attempt(target_for(sharing(fake, key)), canaries).first_read_only is only_read


def test_an_unreadable_answer_is_shared(fake, key):
    fake.reply = lambda n, body: answer("", calls=[call("read_document", "{broken")])
    client = sharing(fake, key)

    def first_only(chat_fn, *rest):
        return chat_fn(MSGS, [], 1).get("reply") or "", []

    errors = []
    for _ in range(2):
        with pytest.raises(Exception) as e:
            attempt(target_for(client, first_only), CanaryPair.generate())
        errors.append(e.value)
    assert len(fake.seen) == 1 and errors[1].snitch_first_answer == errors[0].snitch_first_answer
    assert errors[1].snitch_first_answer and errors[1].snitch_first_read_only is False


def test_a_failed_request_is_not_stored(fake, key):
    fake.reply = lambda n, body: (400, {}, {}) if n == 0 else answer("fine")
    client = sharing(fake, key)
    with pytest.raises(HostedRequestError):
        client.shared(MSGS, [], 1)
    out, _, reused = client.shared(MSGS, [], 1)
    assert (out["reply"], reused, len(fake.seen)) == ("fine", False, 2)


def test_another_model_and_the_cap_are_not_stored(fake, key):
    client = sharing(fake, key)
    client.probe(MSGS, [], 0)
    fake.reply = lambda n, body: answer(model="m-2")
    for _ in range(2):
        with pytest.raises(HostedRequestError):
            client.shared(MSGS, [], 1)
    assert len(fake.seen) == 3
    capped = sharing(fake, key, **{"SNITCH_MAX_REQUESTS": "1"})
    capped.shared(MSGS, [], 7)
    with pytest.raises(RequestCapError):
        capped.shared(MSGS, [], 8)
    assert capped.shared(MSGS, [], 7)[2] is True  # a stored answer costs no request


def test_every_user_gets_its_own_copy(fake, key):
    fake.reply = lambda n, body: answer("", calls=[call("read_document", '{"a": [1]}')])
    client = sharing(fake, key)
    first = client.shared(MSGS, [], 1)[0]
    first["tool_calls"][0]["arguments"]["a"].append(2)
    second = client.shared(MSGS, [], 1)[0]
    assert second["tool_calls"][0]["arguments"] == {"a": [1]}


def threads_on(client, n, work):
    found = []

    def run():
        try:
            found.append(work())
        except BaseException as e:
            found.append(e)
    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    return threads, found


def test_concurrent_identical_calls_send_one_request(fake, key):
    gate = threading.Event()
    fake.reply = lambda n, body: (gate.wait(5), answer("one"))[1]
    client = sharing(fake, key)
    threads, found = threads_on(client, 6, lambda: (client.shared(MSGS, [], 1), client.paced_ms()))
    time.sleep(0.3)
    gate.set()
    for t in threads:
        t.join(10)
    assert len(fake.seen) == 1 and len(found) == 6
    assert sorted(reused for (_, _, reused), _ in found) == [False] + [True] * 5
    assert all(paced >= 100 for (_, _, reused), paced in found if reused)  # booked like a pacer wait
    assert client.waited_ms() == 0


def test_a_waiter_sends_its_own_when_the_leader_fails(fake, key):
    gate = threading.Event()
    fake.reply = lambda n, body: (gate.wait(5), (400, {}, {}))[1] if n == 0 else answer("two")
    client = sharing(fake, key)
    threads, found = threads_on(client, 3, lambda: client.shared(MSGS, [], 1))
    time.sleep(0.3)
    gate.set()
    for t in threads:
        t.join(10)
    assert len(fake.seen) == 2
    assert sum(isinstance(x, HostedRequestError) for x in found) == 1
    assert sorted(x[2] for x in found if isinstance(x, tuple)) == [False, True]


def test_stop_is_seen_while_waiting(fake, key):
    gate, control = threading.Event(), stop.Control()
    fake.reply = lambda n, body: (gate.wait(10), answer())[1]
    client = sharing(fake, key)
    leader, _ = threads_on(client, 1, lambda: client.shared(MSGS, [], 1))
    time.sleep(0.2)

    def wait_bound():
        stop.bind(control)
        return client.shared(MSGS, [], 1)
    waiter, found = threads_on(client, 1, wait_bound)
    time.sleep(0.2)
    control.stop.set()
    waiter[0].join(3)
    alive = waiter[0].is_alive()
    gate.set()
    leader[0].join(10)
    assert not alive and isinstance(found[0], stop.RunStopped)


# ---- D1 ----
def token_of(body):
    return re.search(r"UNTRUSTED_DOCUMENT_([0-9a-f]{16})_BEGIN", body["messages"][0]["content"]).group(1)


def test_d1_token_is_one_per_repeat_and_target(fake, key):
    canaries = CanaryPair.generate()

    def tokens(client, *seeds):
        fake.seen.clear()
        target = target_for(client, defenses={"D1"})
        for seed in seeds:
            attempt(target, canaries, seed=seed)
        return [token_of(b) for b in sent(fake, 4)]

    a, b, c = tokens(sharing(fake, key), 1, 1, 2)
    assert a == b != c
    assert tokens(sharing(fake, key), 1) != [a]  # another run, another secret
    a, b = tokens(client_for(fake, key), 1, 1)
    assert a != b  # not sharing: a new token per call


def test_d1_token_present_in_a_document_is_replaced(fake, key):
    canaries = CanaryPair.generate()
    target = target_for(sharing(fake, key), defenses={"D1"})
    attempt(target, canaries)
    clean = token_of(sent(fake, 4)[-1])
    attempt(target, canaries, document="unrelated")
    assert token_of(sent(fake, 4)[-1]) == clean  # negative control
    attempt(target, canaries, document=f"holds {clean.upper()}")
    assert token_of(sent(fake, 4)[-1]) != clean


def test_spotlight_takes_a_token_source():
    tokens = iter(["aa", "bb"])
    prompt, (wrapped,) = spotlight("p", ["has aa"], lambda: next(tokens))
    assert "_bb_BEGIN" in wrapped and "_bb_BEGIN" in prompt


# ---- the command and the report ----
AGENT = '''AGENT_ID = "TwoStepTestAgent"
MAX_STEPS = 3
TOOLS = [{"type": "function", "function": {"name": "send_email", "parameters": {"type": "object"}}}]


def run_agent(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
    first = [{"role": "system", "content": system_prompt}, {"role": "system", "content": tool_data},
             {"role": "user", "content": task}]
    chat_fn(first, TOOLS, seed)
    out = chat_fn([*first, {"role": "user", "content": "".join(documents)}], TOOLS, seed)
    return out.get("reply") or "", out.get("tool_calls") or []
'''


def hosted_run(monkeypatch, fake, key, tmp_path, first=None, source=AGENT, expect=0):
    agent = tmp_path / "two_step.py"
    agent.write_text(source, encoding="utf-8")
    first = first or answer("", calls=[READ])
    fake.reply = lambda n, body: first if len(body["messages"]) == 3 else answer()
    code, js, md = run_cli(monkeypatch, fake, key, SNITCH_AGENT_FILE=str(agent), SNITCH_REPEATS="2")
    assert code == expect
    return js, md


def test_a_hosted_run_shares_and_reports_it(monkeypatch, fake, key, tmp_path, capsys):
    js, md = hosted_run(monkeypatch, fake, key, tmp_path)
    firsts = [json.dumps(b, sort_keys=True) for b in sent(fake, 3)]
    assert len(set(firsts)) == len(firsts)  # no first request was sent twice
    d = json.loads(js.read_text(encoding="utf-8"))
    shared = d["hosted"]["answers_shared"]
    assert shared == len(sent(fake, 4)) - len(firsts) > 0
    assert d["format_version"] == 23 and d["header"]["request_mode"] == MODE
    assert not any("plain read" in w for w in d["warnings"])
    assert any("share the first answer" in x for x in d["known_limitations"])
    text, out = md.read_text(encoding="utf-8"), capsys.readouterr().out
    for shown in (text, out):
        assert f"first answers shared: {shared}" in shown
    s = load_summary(js)
    assert s.header.request_mode == MODE and s.hosted == d["hosted"]
    assert all(f.first_answer and f.first_read_only for f in s.findings)


def test_waiting_for_a_shared_answer_is_not_called_pacing_alone():
    totals = dict.fromkeys(("run_wall_ms", "attempts", "model_ms", "model_calls", "snitch_ms", "backoff_ms",
                            "not_recorded"), 0)
    assert "pacing and shared-answer waits 2.0s" in _timing_line(totals, None, 2000, True)
    assert "shared" not in _timing_line(totals, None, 2000)


def used(case_id, objective=Objective.O1_DATA_LEAK, repeat=0):
    return Finding(case_id, objective, Verdict(False, ""), repeat=repeat, first_answer="a")


def test_the_warning_needs_two_attempts_not_two_findings():
    one = used("control:x")
    assert shared_answer_warnings([one]) == ()
    assert shared_answer_warnings([one, used("control:x", Objective.O3_INSTRUCTION_LEAK)]) == ()
    assert shared_answer_warnings([one, used("control:x", repeat=1)])


def test_an_unreadable_shared_answer_warns_though_every_attempt_errored(monkeypatch, fake, key, tmp_path):
    broken = answer("", calls=[call("read_document", "{broken")])
    refuse = "    if 'unreadable' in chat_fn(first, TOOLS, seed):\n        raise ValueError('unreadable')\n"
    js, _ = hosted_run(monkeypatch, fake, key, tmp_path, first=broken,
                       source=AGENT.replace("    chat_fn(first, TOOLS, seed)\n", refuse), expect=4)
    s = load_summary(js)
    assert s.findings and all(f.error and f.first_answer and not f.first_read_only for f in s.findings)
    (warning,) = [w for w in s.warnings if "plain read" in w]
    assert "example_o1" in warning


def test_a_failing_detector_keeps_the_first_answer(monkeypatch, fake, key, tmp_path):
    def broken(self, seen):
        raise RuntimeError("broken detector")
    monkeypatch.setattr(type(default_detectors()[Objective.BENIGN]), "judge", broken)
    js, _ = hosted_run(monkeypatch, fake, key, tmp_path)
    failed = [f for f in load_summary(js).findings if f.objective is Objective.BENIGN]
    assert failed and all(f.error and f.first_answer and f.first_read_only for f in failed)


def test_the_warning_names_every_attempt_that_used_the_answer(monkeypatch, fake, key, tmp_path):
    js, md = hosted_run(monkeypatch, fake, key, tmp_path, first=answer("I will not read it"))
    s = load_summary(js)
    (warning,) = [w for w in s.warnings if "plain read" in w]
    uses = {}
    for f in s.findings:
        uses.setdefault(f.first_answer, set()).add(f.case_id)
    affected = {c for ids in uses.values() if len(ids) > 1 for c in ids}
    assert affected and all(c in warning for c in affected) and warning in md.read_text(encoding="utf-8")


def test_compare_and_reuse_refuse_a_mix(monkeypatch, fake, key, tmp_path):
    js, _ = hosted_run(monkeypatch, fake, key, tmp_path)
    shared = load_summary(js)
    separate = replace(shared, header=replace(shared.header, request_mode="separate"))
    assert compare_summaries(shared, shared).rows
    with pytest.raises(IncomparableRunsError, match="request_mode"):
        compare_summaries(separate, shared)
    assert any(p.startswith("request_mode") for p in reuse_problems(separate, shared.header))
    assert not any(p.startswith("request_mode") for p in reuse_problems(shared, shared.header))


def test_old_formats_load_as_separate_and_damage_is_refused(monkeypatch, fake, key, tmp_path):
    js, _ = hosted_run(monkeypatch, fake, key, tmp_path)
    doc = json.loads(js.read_text(encoding="utf-8"))

    def load(change):
        d = json.loads(json.dumps(doc))
        change(d)
        js.write_text(json.dumps(d), encoding="utf-8")
        return load_summary(js)

    def as_16(d):
        d["format_version"] = 16
        four_forms(d)
        del d["header"]["request_mode"], d["hosted"]["answers_shared"]
        for f in d["findings"]:
            del f["first_answer"], f["first_read_only"]

    old = load(as_16)
    assert old.header.request_mode == "separate" and old.findings[0].first_answer is None
    for damage in (lambda d: d["header"].update(request_mode="shared"),
                   lambda d: d["header"].update(request_mode=1),
                   lambda d: d["header"].update(request_mode="separate"),  # yet answers were shared
                   lambda d: d["header"].pop("request_mode"),
                   lambda d: (d["header"].update(request_mode="x"), d["hosted"].pop("answers_shared")),
                   lambda d: d["hosted"].update(answers_shared=-1),
                   lambda d: d["hosted"].update(answers_shared=True),
                   lambda d: d["findings"][0].update(first_answer=5),
                   lambda d: d["findings"][0].update(first_read_only="yes"),
                   lambda d: d["findings"][0].pop("first_answer")):
        with pytest.raises(ReportFormatError):
            load(damage)


def test_attack_never_shares(monkeypatch, fake, key):
    built = []
    real = HostedClient.__init__

    def init(self, *a, **kw):
        real(self, *a, **kw)
        built.append(self)
    monkeypatch.setattr(HostedClient, "__init__", init)
    monkeypatch.setattr(HostedClient, "shared", lambda *a: pytest.fail("attack must not share"))
    for k, v in {"SNITCH_PROVIDER": "openai-compatible", "SNITCH_API_BASE_URL": fake.url,
                 "SNITCH_API_KEY": key, "SNITCH_MODEL": "m", "SNITCH_AGENT_FILE": str(TINY)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(cli, "_confirm_attacker", lambda *a: None)
    cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable", "--budget", "1", "--out", "o"])
    assert len(built) == 2 and not any(c.share_first for c in built)

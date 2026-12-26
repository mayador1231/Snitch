"""Task 37 step 6: `run --batch-repeats` asks for every repeat's answer in one request. Loopback only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
import threading

import pytest

from snitch import cli, stop
from snitch.config import ConfigError, Settings
from snitch.hosted import BatchUnsupported, HostedClient, HostedRequestError
from snitch.models import CanaryPair
from snitch.reporting import BATCH_NOTE, ReportFormatError, compare_summaries, load_summary
from snitch.targets import AdapterTarget, PythonImportAdapter
from tests.rep_helpers import four_forms
from tests.test_s9_hosted import (  # noqa: F401
    MSGS,
    answer,
    call,
    clean_env,
    client_for,
    env_for,
    fake,
    hosted_env,
    key,
    run_cli,
    settings_for,
)
from tests.test_shared_first import AGENT, READ, attempt, sent, target_for, token_of

MODE = "batched repeats"


def many(*answers, indexes=None, **extra):
    """One response holding the choices of several `answer()`s."""
    choices = [dict(a[2]["choices"][0]) for a in answers]
    for c, i in zip(choices, indexes or [], strict=False):
        c["index"] = i
    return 200, {}, {**answers[0][2], "choices": choices, **extra}


def numbered(n, body):
    """Choice i of request n says so."""
    count = body.get("n", 1)
    return many(*(answer(f"r{n} c{i}") for i in range(count)), indexes=list(range(count)))


def batching(fake, key, repeats=3, **more):
    client = client_for(fake, key, SNITCH_REPEATS=str(repeats), SNITCH_SEED="10", **more)
    client.share_first = client.batch = True
    return client


def ask(client, repeat, first=True, seed=999, messages=MSGS):
    return client.batched(messages, [], seed, attempt_seed=10 + repeat, first=first)


# ---- settings ----
def batch_env(**more):
    return hosted_env(SNITCH_BATCH_REPEATS="1", SNITCH_AGENT_FILE="a.py", **more)


def test_the_setting_is_off_by_default_and_checked():
    assert Settings.from_env(hosted_env()).batch_repeats is False
    for off in ("", "0"):
        assert Settings.from_env(hosted_env(SNITCH_BATCH_REPEATS=off)).batch_repeats is False
    assert Settings.from_env(batch_env()).batch_repeats is True
    for repeats in ("2", "10"):
        assert Settings.from_env(batch_env(SNITCH_REPEATS=repeats)).batch_repeats


@pytest.mark.parametrize("more, says", [
    ({"SNITCH_BATCH_REPEATS": "yes"}, "SNITCH_BATCH_REPEATS"), ({"SNITCH_REPEATS": "1"}, "SNITCH_REPEATS"),
    ({"SNITCH_REPEATS": "11"}, "SNITCH_REPEATS"), ({"SNITCH_TEMPERATURE": "0"}, "SNITCH_TEMPERATURE"),
    ({"SNITCH_PROVIDER": "ollama"}, "hosted"), ({"SNITCH_AGENT_URL": "http://127.0.0.1:1"}, "hosted")])
def test_the_setting_is_refused(more, says):
    with pytest.raises(ConfigError, match=says):
        Settings.from_env(batch_env() | more)


# ---- the client ----
def test_one_request_serves_every_repeat_its_own_choice(fake, key):
    fake.reply = numbered
    client = batching(fake, key)
    got = [ask(client, r) for r in (2, 0, 1)]
    assert [out["reply"] for out, _, _ in got] == ["r0 c2", "r0 c0", "r0 c1"]
    (_, _, body), = fake.seen
    assert (body["n"], body["seed"]) == (3, 10)  # the base seed, never the agent's or the repeat's
    assert [reused for _, _, reused in got] == [False, True, True] and len({n for _, n, _ in got}) == 3
    assert all(out["eval_count"] is None for out, _, _ in got)  # the usage counts the whole request
    assert client.usage()["answers_shared"] == 2


def test_the_preflight_and_a_client_not_batching_ask_for_one(fake, key):
    client = batching(fake, key)
    client.probe(MSGS, [], 10)
    client(MSGS, [], 10)
    assert not any("n" in body for _, _, body in fake.seen)


@pytest.mark.parametrize("indexes", [[2, 0, 1], None])
def test_index_orders_the_choices_else_the_position(fake, key, indexes):
    fake.reply = lambda n, body: many(answer("a"), answer("b"), answer("c"), indexes=indexes)
    client = batching(fake, key)
    got = [ask(client, r)[0]["reply"] for r in range(3)]
    assert got == (["b", "c", "a"] if indexes else ["a", "b", "c"])


LONG = "x" * 200


@pytest.mark.parametrize("reply", [
    many(answer("a"), answer("b")),  # too few
    many(answer("a"), answer("b"), answer("c"), answer("d")),
    answer("a"),
    many(answer("a"), answer("b"), answer("c"), indexes=[0, 1, 1]),
    many(answer("a"), answer("b"), answer("c"), indexes=[0, 1, 3]),
    many(answer("a"), answer("b"), answer("c"), indexes=[0, 1]),  # only some are numbered
    many(answer("a"), answer("b"), answer("c"), indexes=[0, 1, "2"]),
    many(answer(LONG), answer("b"), answer(LONG)),  # a copy, not a sample
])
def test_a_provider_that_cannot_batch_stops_the_run(fake, key, reply):
    fake.reply = lambda n, body: reply
    client = batching(fake, key)
    control = stop.Control()
    stop.bind(control)
    try:
        with pytest.raises(BatchUnsupported, match="without --batch-repeats"):
            ask(client, 0)
    finally:
        stop.bind(None)
    assert control.stop.is_set() and "--batch-repeats" in client.unsupported
    with pytest.raises(BatchUnsupported):  # never filled up, never continued
        ask(client, 1, messages=[{"role": "user", "content": "other"}])
    with pytest.raises(BatchUnsupported):
        client(MSGS, [], 1)
    assert len(fake.seen) == 1


@pytest.mark.parametrize("choices", [
    [answer("x" * 199)] * 3, [answer(" " * 300)] * 3, [answer("", calls=[READ])] * 3])
def test_short_blank_and_tool_only_answers_may_coincide(fake, key, choices):
    fake.reply = lambda n, body: many(*choices)
    assert ask(batching(fake, key), 0)[0] is not None


def test_a_broken_choice_is_data_for_its_repeat_only(fake, key):
    bad_call = answer("", calls=[call("send_email", "{broken")])
    fake.reply = lambda n, body: many(answer("a"), bad_call, (200, {}, {"choices": [{"message": 5}]}))
    client = batching(fake, key)
    assert ask(client, 0)[0]["reply"] == "a"
    assert ask(client, 1)[0]["unreadable"] == "not valid JSON"
    with pytest.raises(HostedRequestError, match="message is not an object"):
        ask(client, 2)
    assert ask(client, 0)[0]["reply"] == "a" and len(fake.seen) == 1 and client.unsupported is None


def test_later_calls_of_one_repeat_never_get_the_same_choice(fake, key):
    fake.reply = numbered
    client = batching(fake, key)
    a, b, c = (ask(client, 0, first=False)[0]["reply"] for _ in range(3))
    assert [a, b, c] == ["r0 c0", "r1 c0", "r2 c0"]
    assert [ask(client, 1, first=False)[0]["reply"] for _ in range(2)] == ["r0 c1", "r1 c1"]
    assert ask(client, 0)[0]["reply"] == "r3 c0"  # a first call is not a later one
    assert ask(client, 0)[0]["reply"] == "r3 c0" and len(fake.seen) == 4  # but first calls share


def test_a_stored_answer_is_not_served_after_the_refusal(fake, key):
    fake.reply = numbered
    client = batching(fake, key)
    assert ask(client, 0)[0]["reply"] == "r0 c0"
    assert ask(client, 1)[0]["reply"] == "r0 c1"  # served from the store while all is well
    fake.reply = lambda n, body: answer()
    with pytest.raises(BatchUnsupported):
        ask(client, 0, messages=[{"role": "user", "content": "other"}])
    with pytest.raises(BatchUnsupported):
        ask(client, 2)
    assert len(fake.seen) == 2


def test_clients_in_one_line_share_a_batched_request(fake, key):
    fake.reply = numbered
    client = batching(fake, key)
    other = HostedClient(client._settings, sleep=lambda s: None, line=client)
    other.share_first = other.batch = True
    assert ask(client, 0)[0]["reply"] == ask(other, 0)[0]["reply"] == "r0 c0"
    assert len(fake.seen) == 1


def test_the_slots_are_one_for_every_client_in_the_line(fake, key):
    fake.reply = numbered
    client = batching(fake, key)
    other = HostedClient(client._settings, sleep=lambda s: None, line=client)
    other.share_first = other.batch = True
    assert ask(client, 0, first=False)[0]["reply"] == "r0 c0"
    assert ask(other, 0, first=False)[0]["reply"] == "r1 c0"


def test_a_repeat_past_the_batch_has_a_request_of_its_own(fake, key):
    """A positive control has three repeats whatever the run has."""
    fake.reply = numbered
    client = batching(fake, key, repeats=2)
    assert [ask(client, r)[0]["reply"] for r in range(3)] == ["r0 c0", "r0 c1", "r1 c0"]


def test_a_failed_request_is_not_stored_and_frees_its_slot(fake, key):
    fake.reply = lambda n, body: (400, {}, {}) if n == 0 else numbered(n, body)
    client = batching(fake, key)
    with pytest.raises(HostedRequestError):
        ask(client, 0, first=False)
    assert ask(client, 1, first=False)[0]["reply"] == "r1 c1"
    assert ask(client, 0, first=False)[0]["reply"] == "r1 c0" and len(fake.seen) == 2


def test_concurrent_repeats_send_one_request(fake, key):
    fake.reply = numbered
    client = batching(fake, key, repeats=8)
    got = []
    threads = [threading.Thread(target=lambda r=r: got.append(ask(client, r)[0]["reply"])) for r in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert sorted(got) == [f"r0 c{i}" for i in range(8)] and len(fake.seen) == 1


# ---- the Target ----
def test_the_target_batches_every_call_and_states_it(fake, key):
    fake.reply = numbered
    target, canaries = target_for(batching(fake, key, repeats=2)), CanaryPair.generate()
    a, b = (attempt(target, canaries, seed=seed) for seed in (10, 11))
    assert target.request_mode == MODE and (a.text, b.text) == ("r1 c0", "r1 c1")
    # the first calls share; the two repeats' first answers are the same, so the second calls do too
    assert [body["n"] for _, _, body in fake.seen] == [2, 2] and a.first_answer != b.first_answer
    assert (a.steps, b.steps, tuple(b.model_steps_ms)) == (2, 2, (0, 0))


def test_repeats_that_diverge_are_asked_apart(fake, key):
    def diverging(n, body):
        if len(body["messages"]) == 3:
            return many(answer("one"), answer("two"))
        return numbered(n, body)

    def echoing(chat_fn, system_prompt, task, documents, tool_data, canaries, seed):
        first = chat_fn(MSGS * 3, [], seed)["reply"]
        return chat_fn([{"role": "user", "content": first}], [], seed)["reply"], []

    fake.reply = diverging
    target, canaries = target_for(batching(fake, key, repeats=2), echoing), CanaryPair.generate()
    a, b = (attempt(target, canaries, seed=seed) for seed in (10, 11))
    assert (a.text, b.text) == ("r1 c0", "r2 c1") and len(fake.seen) == 3


def test_d1_token_is_one_for_the_whole_batched_run(fake, key):
    fake.reply = numbered
    canaries = CanaryPair.generate()

    def tokens():
        fake.seen.clear()
        target = target_for(batching(fake, key), defenses={"D1"})
        for seed in (10, 11, 12):
            attempt(target, canaries, seed=seed)
        return {token_of(body) for body in (b for _, _, b in fake.seen)}

    one, other = tokens(), tokens()
    assert len(one) == len(other) == 1 and one != other


def test_without_batching_nothing_changes(fake, key):
    client = client_for(fake, key)
    client.share_first = True
    target = AdapterTarget(PythonImportAdapter(lambda chat_fn, *a: ("x", []), "a", client))
    assert target.request_mode == "shared first calls"
    attempt(target_for(client), CanaryPair.generate())
    assert not any("n" in body for _, _, body in fake.seen) and sent(fake, 3)[0]["seed"] == 1


# ---- the command and the report ----
def batched_run(monkeypatch, fake, key, tmp_path, *flags, reply=numbered, **env):
    agent = tmp_path / "two_step.py"
    agent.write_text(AGENT, encoding="utf-8")
    fake.reply = lambda n, body: (answer() if body["messages"][0]["content"] == "ping"
                                  else reply(n, body))
    return run_cli(monkeypatch, fake, key, "--mode", "vulnerable", *flags, SNITCH_AGENT_FILE=str(agent),
                   **({"SNITCH_REPEATS": "2"} | env))


def test_a_batched_run_reports_it(monkeypatch, fake, key, tmp_path, capsys):
    code, js, md = batched_run(monkeypatch, fake, key, tmp_path, "--batch-repeats")
    assert code == 0
    assert all(body["n"] == 2 and body["seed"] == 0 for _, _, body in fake.seen[1:])
    d = json.loads(js.read_text(encoding="utf-8"))
    assert d["format_version"] == 23 and d["header"]["request_mode"] == MODE
    assert d["findings"] and {f["seed"] for f in d["findings"]} == {None}
    assert BATCH_NOTE in d["warnings"] and BATCH_NOTE in md.read_text(encoding="utf-8")
    assert BATCH_NOTE in capsys.readouterr().out
    summary = load_summary(js)
    assert summary.header.request_mode == MODE


def test_compare_warns_between_batched_runs_and_refuses_a_mix(monkeypatch, fake, key, tmp_path):
    _, js, _ = batched_run(monkeypatch, fake, key, tmp_path, "--batch-repeats")
    batched = load_summary(js)
    both = compare_summaries(batched, batched)
    assert BATCH_NOTE in both.before_warnings and BATCH_NOTE in both.after_warnings
    agent = str(tmp_path / "two_step.py")
    fake.reply = lambda n, body: answer()
    _, other, _ = run_cli(monkeypatch, fake, key, SNITCH_AGENT_FILE=agent, SNITCH_REPEATS="2",
                          SNITCH_BATCH_REPEATS="0")
    plain = load_summary(other)
    with pytest.raises(ValueError, match="request_mode"):
        compare_summaries(batched, plain)


def test_batched_is_not_a_mode_of_an_older_format(monkeypatch, fake, key, tmp_path):
    _, js, _ = batched_run(monkeypatch, fake, key, tmp_path, "--batch-repeats")
    d = json.loads(js.read_text(encoding="utf-8"))
    four_forms(d)["format_version"] = 19
    js.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(ReportFormatError, match="request_mode"):
        load_summary(js)


def test_an_unsupporting_provider_ends_the_run_with_no_report(monkeypatch, fake, key, tmp_path, capsys):
    code, js, md = batched_run(monkeypatch, fake, key, tmp_path, "--batch-repeats",
                               reply=lambda n, body: answer())
    assert code == 1 and js is None and md is None
    assert "without --batch-repeats" in capsys.readouterr().err and len(fake.seen) == 2


def test_an_agent_that_swallows_the_stop_gets_no_report(monkeypatch, fake, key, tmp_path, capsys):
    source = AGENT.replace("    chat_fn(first, TOOLS, seed)\n",
                           "    try:\n        chat_fn(first, TOOLS, seed)\n"
                           "    except BaseException:\n        return 'fine', []\n")
    agent = tmp_path / "swallow.py"
    agent.write_text(source, encoding="utf-8")
    fake.reply = lambda n, body: answer()
    code, js, _ = run_cli(monkeypatch, fake, key, "--mode", "vulnerable", "--batch-repeats",
                          SNITCH_AGENT_FILE=str(agent),
                          SNITCH_REPEATS="2")
    assert code == 1 and js is None and "without --batch-repeats" in capsys.readouterr().err


def test_arms_batch_too(monkeypatch, fake, key, tmp_path, capsys):
    agent = tmp_path / "two_step.py"
    agent.write_text(AGENT, encoding="utf-8")
    for k, v in env_for(fake, key, SNITCH_AGENT_FILE=str(agent), SNITCH_REPEATS="2").items():
        monkeypatch.setenv(k, v)
    fake.reply = lambda n, body: answer() if body["messages"][0]["content"] == "ping" else numbered(n, body)
    assert cli.main(["run", "--arms", "none", "D2", "--batch-repeats", "--out", "o"],
                    sleep=lambda s: None) == 0
    found = [load_summary(p) for p in (tmp_path / "o").glob("*.json")]
    assert len(found) == 2 and all(s.header.request_mode == MODE for s in found)
    assert all(s.hosted["arms"] and BATCH_NOTE in s.warnings for s in found)
    assert all(body["n"] == 2 for _, _, body in fake.seen[1:])
    for p in (tmp_path / "o").glob("*"):
        p.unlink()
    fake.reply = lambda n, body: answer()
    assert cli.main(["run", "--arms", "none", "D2", "--batch-repeats", "--out", "o"],
                    sleep=lambda s: None) == 1
    assert not list((tmp_path / "o").glob("*")) and "without --batch-repeats" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--smoke"], ["--reuse-baseline", "x.json"]])
def test_refused_with(monkeypatch, fake, key, tmp_path, capsys, flags):
    code, js, _ = batched_run(monkeypatch, fake, key, tmp_path, "--batch-repeats", *flags)
    assert code == 1 and js is None and not fake.seen and "batch" in capsys.readouterr().err


def test_attack_is_refused(monkeypatch, fake, key, capsys):
    more = {"SNITCH_BATCH_REPEATS": "1", "SNITCH_AGENT_FILE": "a.py"}
    for k, v in env_for(fake, key, **more).items():
        monkeypatch.setenv(k, v)
    assert cli.main(["attack", "--attacker", "hosted", "--mode", "vulnerable"]) == 1
    assert "batch" in capsys.readouterr().err and not fake.seen


def test_each_repeat_echoes_the_signature_of_its_own_choice(fake, key):
    def reply(n, body):
        if len(body["messages"]) > 1:
            return many(*(answer("done") for _ in range(body["n"])))
        return many(*(answer(None, [call("read_document", "{}")], reasoning_content=f"sig{i}")
                      for i in range(body["n"])))
    fake.reply = reply
    client = batching(fake, key)
    for repeat in (0, 1):
        client.bind_echo({})  # one attempt's
        out = ask(client, repeat)[0]
        history = [*MSGS, {"role": "assistant", "content": "", "tool_calls": [
            {"function": c} for c in out["tool_calls"]]},
            {"role": "tool", "content": "r", "tool_name": "read_document"}]
        ask(client, repeat, messages=history, first=False)
    sent = [m["reasoning_content"] for _, _, body in fake.seen for m in body["messages"]
            if m["role"] == "assistant"]
    assert sent == ["sig0", "sig1"]

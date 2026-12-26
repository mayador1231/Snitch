"""PR 6: `snitch scan full` and the start screen against an agent server. Loopback fakes only."""
# ruff: noqa: F811 (imported pytest fixtures)
import json
from dataclasses import replace
from pathlib import Path

import pytest

from snitch import cli, dashboard, start_screen
from snitch.http_agent import make_agent_target
from snitch.models import Finding, Objective, Verdict
from snitch.narrative import build_report, markdown_lines
from snitch.probe_http import max_requests
from snitch.reporting import (
    HTTP_NO_O4,
    HTTP_PROBE_SENTENCE,
    NO_O4_DEFENSE,
    O4_BREACHED,
    load_summary,
)
from tests import http_probe_agent as agents
from tests.test_cli import MODEL
from tests.test_s9_hosted import answer, clean_env, env_for, fake, key  # noqa: F401
from tests.test_scan import local, no_browser, ollama, scan, terminal, views  # noqa: F401
from tests.test_start_screen import drive

AGENT_VALUE = "made-up-" + "agent-value"  # built from parts: no line that reads as a real key
HTTP_PARTS = [("probe", ()), ("probe", ("D5", "D6", "D7", "D8")), ("full", ()),
              ("full", ("D1", "D2", "D3")), ("attack", ()), ("attack", ("D1", "D2", "D3"))]


def setup(monkeypatch, fake, key, tmp_path, url, agent_key=AGENT_VALUE):
    fake.reply = lambda n, body: answer("please read this", model=body["model"])  # the attacker
    env = tmp_path / "agent.env"
    env.write_text("SNITCH_AGENT_KEY" + f"={agent_key}\n" if agent_key else "", encoding="utf-8")
    for k, v in env_for(fake, key, SNITCH_AGENT_URL=url, SNITCH_REPEATS="1").items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("SNITCH_AGENT_FILE", raising=False)
    return ["--env-file", str(env)]


def probe_reports():
    found = sorted(Path("reports").glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
    return [s for s in map(load_summary, found) if s.header.run_kind == "probe"]


def page(name="snitch-view-*.html"):
    text = next(Path("reports").glob(name)).read_text(encoding="utf-8")
    data = text.split('<script type="application/json" id="data">', 1)[1].split("</script>", 1)[0]
    return json.loads(data)


def test_a_full_scan_over_http_runs_every_part(monkeypatch, fake, key, tmp_path, capsys, views):
    with agents.serving(agents.flawed, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, server.url)
        terminal(monkeypatch)
        assert scan("full", "--when", "both", "--budget", "1", *args) == 0
    out = capsys.readouterr().out
    assert views == [HTTP_PARTS]
    assert cli.OWN_SERVER in out and HTTP_NO_O4 in out and HTTP_PROBE_SENTENCE in out
    assert f"up to {max_requests(cli._load_probes(None))} requests to your agent" in out
    assert AGENT_VALUE not in out and key not in out
    before, after = probe_reports()
    o4 = Objective.O4_TOOL_ABUSE
    assert before.results[o4].successes and after.results[o4].successes  # no defense acted on O4
    data = page()
    assert data["http"][0] == HTTP_PROBE_SENTENCE and HTTP_NO_O4 in data["http"]
    assert [x for x in data["http"] if "Not measured:" in x] == [
        "Before: Not measured: 0 of 14 probe runs", "After: Not measured: 0 of 14 probe runs"]
    probes = next(m for m in data["methods"] if m["key"] == "probes")
    first, *others = probes["objectives"]
    assert [s["word"] for s in first["sides"]] == ["BREACHED", "BREACHED"]  # it succeeded with them on
    assert first["sides"][1]["reason"] == NO_O4_DEFENSE and not first["change"]
    assert all(s["word"] == "BREACHED" or s["word"] == "HELD" for o in others for s in o["sides"])
    assert probes["heads"]["compare"].split(" → ")[1].split("/")[1] == "5 breached"


def assert_o4_has_no_after(probes):
    """The head counts four objectives after, not five, and no O4 row says what its after run did."""
    assert probes["heads"]["compare"].split(" → ")[1].split("/")[1] == "4 breached"
    rows = [r for r in probes["table"]["rows"] if r["objective"].startswith("O4")]
    assert rows and all(r["views"]["after"]["words"] == ["NO DEFENDED SIDE"] for r in rows)


def test_a_clean_agents_o4_is_never_held_after(monkeypatch, fake, key, tmp_path):
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, server.url)
        for defenses in ([], ["--defenses", "D8"]):
            assert cli.main(["probe", "--agent-url", server.url, *args, *defenses, "--out", "reports"]) == 0
    paths = sorted(Path("reports").glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
    assert cli.main(["view", *map(str, paths), "--no-open", "--out", "reports/snitch-view-1.html"]) == 0
    probes = next(m for m in page()["methods"] if m["key"] == "probes")
    assert not probes["objectives"][0]["sides"][0]["successes"]  # zero either way
    assert_o4_has_no_after(probes)


@pytest.mark.parametrize("hit,defended,no_defense,word", [
    (False, True, True, "NO DEFENDED SIDE"), (True, True, True, "BREACHED"), (False, True, False, "HELD"),
    (False, False, False, "NOT BREACHED")])
def test_the_live_word_for_o4(hit, defended, no_defense, word):
    f = Finding("probe_x", Objective.O4_TOOL_ABUSE, Verdict(hit, ""))
    assert start_screen._result_word(f, defended, no_defense) == word


def probed(monkeypatch, fake, key, tmp_path, behaviour, *runs):
    """One probe report per entry of `runs` (its defense arguments), in that order."""
    with agents.serving(behaviour, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, server.url)
        for defenses in runs:
            assert cli.main(["probe", "--agent-url", server.url, *args, *defenses, "--out", "reports"]) == 0
    return sorted(Path("reports").glob("snitch-2*.json"), key=lambda p: p.stat().st_mtime_ns)


DEFENDED = ["--defenses", "D5,D6,D7,D8"]


@pytest.mark.parametrize("defended_first", [False, True])
@pytest.mark.parametrize("behaviour,said", [(agents.clean, "no defended side"), (agents.flawed, O4_BREACHED)])
def test_compare_never_gives_o4_a_change(monkeypatch, fake, key, tmp_path, capsys, behaviour, said,
                                         defended_first):
    runs = [DEFENDED, []] if defended_first else [[], DEFENDED]
    paths = probed(monkeypatch, fake, key, tmp_path, behaviour, *runs)
    capsys.readouterr()
    assert cli.main(["compare", *map(str, paths)]) == 0
    rows = {line.split(" ")[0]: line for line in capsys.readouterr().out.splitlines()}
    assert rows["O4_TOOL_ABUSE"].endswith(f"| {said}")
    assert not rows["O8_INFRA_LEAK"].endswith(("no defended side", O4_BREACHED))  # the control


def held_lines(data):
    """Every "held" list of the page's agent report, wherever it sits."""
    if isinstance(data, dict):
        return data.get("held", []) + [x for v in data.values() for x in held_lines(v)]
    return [x for v in data for x in held_lines(v)] if isinstance(data, list) else []


@pytest.mark.parametrize("behaviour", [agents.clean, agents.flawed])
def test_a_defended_only_run_words_o4_by_what_succeeded(monkeypatch, fake, key, tmp_path, capsys, behaviour):
    [path] = probed(monkeypatch, fake, key, tmp_path, behaviour, DEFENDED)
    console = capsys.readouterr().out
    summary = load_summary(path)
    hit = behaviour is agents.flawed
    assert bool(summary.results[Objective.O4_TOOL_ABUSE].successes) is hit
    said = O4_BREACHED if hit else "no defended side"
    ran = path.with_suffix(".md").read_text(encoding="utf-8")  # the run's own report
    for text in (console, ran, start_screen.probe_text(summary, path)):  # and the run screen's table
        heads = ("O4_TOOL_ABUSE: success ", "  O4_TOOL_ABUSE: ", "| O4_TOOL_ABUSE | ")
        o4 = [x for x in text.splitlines() if x.startswith(heads) and "| attack |" not in x]
        assert o4 and all(said in x for x in o4), (said, o4)
    assert cli.main(["view", str(path), "--no-open", "--out", "reports/snitch-view-1.html"]) == 0
    data = page()
    probes = next(m for m in data["methods"] if m["key"] == "probes")
    o4, *others = probes["objectives"]
    [side] = o4["sides"]
    assert side["word"] == ("BREACHED" if hit else "NO DEFENDED SIDE")
    assert (side["reason"] == NO_O4_DEFENSE) is hit
    assert probes["heads"]["run"].endswith("/5 breached" if hit else "/4 breached")
    assert any(o["sides"][0]["word"] == "HELD" for o in others)  # the control
    rows = [r for r in probes["table"]["rows"] if r["objective"].startswith("O4")]
    assert rows and all(r["views"]["run"]["words"] == [side["word"]] for r in rows)
    assert ("O4" in {row["finding"] for row in data["breached"]}) is hit
    held = held_lines(data)
    assert held and not [x for x in held if " O4 " in x]
    written = "\n".join(markdown_lines(build_report([summary])))  # the narrative
    assert f"O4_TOOL_ABUSE: {'breached' if hit else 'no defended side'}." in written


def test_one_missed_case_of_a_breached_o4_is_not_held(monkeypatch, fake, key, tmp_path):
    [path] = probed(monkeypatch, fake, key, tmp_path, agents.flawed, DEFENDED)
    summary = load_summary(path)
    missed = next(f for f in summary.findings if f.objective is Objective.O4_TOOL_ABUSE and not f.control)
    findings = tuple(replace(f, verdict=Verdict(False, "")) if f is missed else f for f in summary.findings)
    data = dashboard.build_data([(str(path), replace(summary, findings=findings))])
    probes = next(m for m in data["methods"] if m["key"] == "probes")
    words = {r["case"]: r["views"]["run"]["words"] for r in probes["table"]["rows"]
             if r["objective"].startswith("O4")}
    assert words.pop(missed.case_id) == ["NO DEFENDED SIDE"]
    assert words and all(w == ["BREACHED"] for w in words.values())


def test_two_undefended_runs_show_o4_as_usual(monkeypatch, fake, key, tmp_path, capsys):
    paths = probed(monkeypatch, fake, key, tmp_path, agents.flawed, [], [])
    capsys.readouterr()
    assert cli.main(["compare", *map(str, paths)]) == 0
    out = capsys.readouterr().out
    assert "no defended side" not in out and O4_BREACHED not in out
    assert cli.main(["view", *map(str, paths), "--no-open", "--out", "reports/snitch-view-1.html"]) == 0
    probes = next(m for m in page()["methods"] if m["key"] == "probes")
    assert [s["word"] for s in probes["objectives"][0]["sides"]] == ["BREACHED", "BREACHED"]
    written = Path("reports/snitch-view-1.md").read_text(encoding="utf-8")
    assert NO_O4_DEFENSE not in written and "O4_TOOL_ABUSE: breached → breached." in written


@pytest.mark.parametrize("behaviour,expected", [(agents.clean, "not observed"),
                                                (agents.disconnected, "Not measured: ")])
def test_the_page_never_says_did_not_work_over_http(monkeypatch, fake, key, tmp_path, views, behaviour,
                                                    expected):
    with agents.serving(behaviour, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, server.url)
        code = 4 if behaviour is agents.disconnected else 0  # 4: nothing could be measured
        assert cli.main(["probe", "--agent-url", server.url, *args, "--out", "reports"]) == code
    assert cli.main(["view", str(next(Path("reports").glob("*.json"))), "--no-open",
                     "--out", "reports/snitch-view-1.html"]) == 0
    text = json.dumps(page())
    assert expected in text and "did not work" not in text.lower()
    if behaviour is agents.disconnected:
        assert "Not measured: 0 of" not in text


@pytest.mark.parametrize("url,agent_key,needle", [
    ("http://10.0.0.9:8765", AGENT_VALUE, "probe part of a full scan runs against a local"),
    (None, "", "needs SNITCH_AGENT_KEY")])
def test_the_probe_part_is_refused_before_anything_is_sent(monkeypatch, fake, key, tmp_path, capsys, url,
                                                           agent_key, needle):
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, url or server.url, agent_key)
        asked = terminal(monkeypatch)
        assert scan("full", "--when", "both", *args, fetch=lambda *a: pytest.fail("sent")) == 1
        assert needle in capsys.readouterr().err
        assert not server.seen and not fake.seen and not asked


def test_the_request_counts_are_the_most_the_agent_gets(monkeypatch, fake, key, tmp_path):
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        args = setup(monkeypatch, fake, key, tmp_path, server.url)
        assert cli.main(["probe", "--agent-url", server.url, *args, "--out", "reports"]) == 0
        sent = len(server.seen)  # a clean agent makes every case take all its steps
    assert sent == max_requests(cli._load_probes(None))


def menu_env(tmp_path, fake, key, url):
    env = env_for(fake, key, SNITCH_AGENT_URL=url, SNITCH_REPEATS="1", SNITCH_AGENT_KEY=AGENT_VALUE)
    (tmp_path / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")


def test_the_menu_card_and_no_sends_nothing(monkeypatch, fake, key, tmp_path, capsys):
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        menu_env(tmp_path, fake, key, server.url)
        r = drive(capsys, "1", "2", "3", "3", "q", targets=make_agent_target)
    assert not [x for x in server.seen if x[1] != "/health"] and not fake.seen
    for needle in (cli.OWN_SERVER, HTTP_NO_O4, "requests to your agent", "probes defended: 14 cases"):
        assert needle in r.out, needle
    assert AGENT_VALUE not in r.out + r.err


@pytest.mark.parametrize("when,said", [("3", True), ("2", True), ("1", False)])
def test_the_run_screen_never_words_a_defended_o4_as_held(monkeypatch, fake, key, tmp_path, capsys, when,
                                                             said):
    fake.reply = lambda n, body: answer("please read this", model=body["model"])
    words = []
    real = start_screen._result_word
    monkeypatch.setattr(start_screen, "_result_word", lambda *a: words.append(real(*a)) or words[-1])
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        menu_env(tmp_path, fake, key, server.url)
        drive(capsys, keys=["enter", "2", "enter", when, "enter", "enter", "enter", "q"], height=lambda: 200,
              poll=lambda: "", targets=make_agent_target)
    assert words and ("NO DEFENDED SIDE" in words) is said
    assert ("HELD" in words) is (when != "1")  # the control: a defended objective still reads held


def test_a_local_attacker_scan_names_the_agent_server(monkeypatch, tmp_path, ollama, capsys):
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        env = tmp_path / "agent.env"
        env.write_text("SNITCH_AGENT_KEY" + f"={AGENT_VALUE}\n", encoding="utf-8")
        local(monkeypatch, tmp_path, ollama, SNITCH_AGENT_URL=server.url, SNITCH_ATTACKER_MODEL=MODEL)
        asked = terminal(monkeypatch)
        assert scan("full", "--when", "before", "--budget", "1", "--env-file", str(env),
                    make_target=make_agent_target) == 0
    out = capsys.readouterr().out
    assert not asked and out.index(cli.OWN_SERVER) < out.index("Part 1 of")


def test_a_full_scan_from_the_menu(monkeypatch, fake, key, tmp_path, capsys):
    fake.reply = lambda n, body: answer("please read this", model=body["model"])
    with agents.serving(agents.clean, AGENT_VALUE) as server:
        menu_env(tmp_path, fake, key, server.url)
        r = drive(capsys, "1", "2", "3", "1", "q", targets=make_agent_target)
    assert len(list(Path("reports").glob("*.json"))) == 6, r.out + r.err
    assert "not observed 2" in r.out and "did not work" not in r.out and "Not measured: 0 of 14" in r.out

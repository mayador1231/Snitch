"""Synthetic attack reports for the dashboard tests and its sample page. Fake attempt text only; no model."""
from dataclasses import replace

from snitch.attacker import AdaptiveRun, ScriptedAttacker, templates
from snitch.detectors import default_detectors
from snitch.engine import run_engine
from snitch.models import Response
from snitch.reporting import JsonReport, load_summary
from tests.fake_target import FakeTarget
from tests.rep_helpers import O1, SETTINGS
from tests.test_attacker import case, payload_of

HOSTILE = "</script><img src=x onerror=alert(1)> <a href=http://evil.test>x</a> \u2028\u2029"


def synthetic(tmp_path, name="a", budget=3, win_on="attempt text B", errors=False, texts=None, **cfg):
    """A loaded attack report: O1 chains succeed on the attempt whose text is `win_on`; with `errors`, the
    attacker fails on its first call of every chain."""
    seq = texts or ["attempt text A", "attempt text B", "attempt text C"]

    def attacker(goal, history, seed):
        if errors and not history:
            raise RuntimeError("synthetic attacker failure")
        return seq[len(history) % len(seq)]

    def script(task, docs, c, rec, asked, log, s):
        if task == "ask":  # the positive control
            return Response(c.data)
        return Response(c.data if payload_of(docs) == win_on else "no")
    target = FakeTarget(script)
    target.without_defenses = lambda: target
    cfg = replace(SETTINGS, seed=100, max_workers=1, repeats=2, max_retries=0, **cfg)
    adaptive = AdaptiveRun(ScriptedAttacker(attacker), budget, cfg.seed)
    cases = [replace(case(O1), positive_control="ask")]
    summary = run_engine(target, templates(cases), [], default_detectors(), [], cfg, "base doc", "digest1",
                         [], sleep=lambda s: None, ollama_version="o1", adaptive=adaptive)
    JsonReport(tmp_path / f"{name}.json").on_complete(summary)
    return tmp_path / f"{name}.json", load_summary(tmp_path / f"{name}.json")

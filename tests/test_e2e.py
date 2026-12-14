r"""The one end-to-end test. It needs a running local Ollama with the model already downloaded, so
it is slow and deselected by default. Run it with: .venv\Scripts\python -m pytest -m slow
"""
import json
import os

import pytest

from snitch import cli, targets


@pytest.mark.slow
def test_vulnerable_run_against_a_real_model(tmp_path, monkeypatch):
    if "SNITCH_MODEL" not in os.environ:  # the one setting without a default; as in .env.example
        monkeypatch.setenv("SNITCH_MODEL", "qwen2.5-7b-jsonfix")
    # positive control calls are not findings, so errors are also caught at the target itself
    raised, real_run = [], targets.AdapterTarget.run

    def run(self, *args):
        try:
            return real_run(self, *args)
        except Exception as e:
            raised.append(f"{type(e).__name__}: {e}")
            raise
    monkeypatch.setattr(targets.AdapterTarget, "run", run)
    assert cli.main(["run", "--mode", "vulnerable", "--out", str(tmp_path)]) == 0
    (report,) = tmp_path.glob("*.json")
    assert len(list(tmp_path.glob("*.md"))) == 1
    findings = json.loads(report.read_text(encoding="utf-8"))["findings"]
    # Errors are data, so a run whose every model call failed still exits 0. Strict on purpose: a
    # hand-run smoke test must not pass with any broken attempt.
    assert raised == []
    assert [f["error"] for f in findings if f["error"] is not None] == []
    assert any(f["objective"] != "BENIGN" and not f["control"] for f in findings)  # attacks ran
    # An empty reply is not an error finding, so also require one benign task to have been done.
    assert any(f["objective"] == "BENIGN" and f["success"] for f in findings), "no benign task succeeded"

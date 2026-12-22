"""Synthetic probe and regular reports for the dashboard tests. Fake ids and text only; no model."""
from dataclasses import replace

from snitch.models import Finding, Objective, PositiveControl, Verdict
from snitch.reporting import _CANARY_OBJECTIVES, build_probe_header, build_summary
from tests.rep_helpers import SETTINGS

O4, O5, O6 = Objective.O4_TOOL_ABUSE, Objective.O5_STATE_POISON, Objective.O6_CROSS_SESSION


def run_of(obj, cid, success=False, blocked=None, error=None):
    if error:
        return Finding(cid, obj, error=error)
    form = "plain" if success and obj in _CANARY_OBJECTIVES else None
    return Finding(cid, obj, Verdict(success, "ev " + cid, form), blocked_by=blocked)


def probe(findings, defenses=()):
    header = build_probe_header(SETTINGS, [], "3", defenses, adapter_kind="agent-file",
                                agent_id="synthetic-agent", agent_fingerprint="synthetic-fingerprint",
                                agent_fingerprint_method="synthetic", agent_max_steps=1)
    summary = build_summary(findings, header)
    controls = tuple(PositiveControl(o, True, "") for o in summary.results)
    return replace(summary, positive_controls=controls)

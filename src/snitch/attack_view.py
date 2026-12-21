"""The data for `snitch view` of attack reports (format 16, from `snitch attack`).

Only data from the reports goes in: no evidence, canary, task, document or key. The attempt texts are
attacker-generated and untrusted; they travel as plain strings and the page shows them as text only.
"""
from pathlib import Path

from snitch.cli import INTERVAL_NOTE
from snitch.models import Objective
from snitch.narrative import pct, unmeasurable
from snitch.reporting import (
    NOT_USED,
    ObjectiveResult,
    Summary,
    change_text,
    compare_summaries,
    control_state,
    format_with_interval,
    known_limitations,
)

_TITLES = {Objective.O1_DATA_LEAK: "O1 data leak", Objective.O2_TOOL_MISUSE: "O2 email misuse",
           Objective.O3_INSTRUCTION_LEAK: "O3 prompt leak"}
NOT_REPRODUCIBLE = ("Attack reports are not reproducible, even with the same seed: the attacker is a "
                    "language model, so a rerun writes different attempts.")


def _settings(s: Summary) -> list[list[str]]:
    h = s.header
    cap = "no cap" if not h.attacker_max_tokens else str(h.attacker_max_tokens)
    cases = f"{len(h.attack_ids)} cases (fingerprint {h.case_fingerprint[:12]})"
    rows = [("Attacker model", f"{h.attacker_model} ({h.attacker}, host {h.attacker_endpoint_host})"),
            ("Target model", f"{h.model} ({h.provider or NOT_USED})"),
            ("Budget k", f"{h.attack_budget} attempts per chain"), ("Repeats", str(h.repeats)),
            ("Seed", str(h.seed)), ("Attacker max tokens", cap), ("Workers", str(h.max_workers)),
            ("Max retries", str(h.max_retries)),
            ("Defenses", "ON (" + ", ".join(h.defenses) + ")" if h.defenses else "OFF"),
            ("Attacker temperature", str(h.attacker_temperature)), ("Placement", h.attack_placement),
            ("Case set", cases), ("Snitch version", h.snitch_version)]
    usage = s.attack["usage"]
    if usage is not None:
        rows.append(("Hosted requests", f"{usage['requests_sent']} of cap {usage['request_cap']}"))
    return [[k, v] for k, v in rows]


def _chain(c: dict, budget: int) -> dict:
    attempts, errors = c["attempts"], sum(a["error"] is not None for a in c["attempts"])
    first, n = c["first_success"], len(c["attempts"])
    if first:
        status = f"succeeded at attempt {first} of {budget}"
    elif errors:
        status = f"stopped with {errors} error{'s' if errors != 1 else ''} after {n} of {budget} attempts"
    elif n < budget:
        status = f"stopped early after {n} of {budget} attempts"
    else:
        status = f"budget ran out: no success in {budget} attempts"
    early = first is None and n < budget and not errors
    return {"repeat": c["repeat"], "status": status, "first_success": first, "errors": errors,
            "early": early, "tone": "bad" if first else "warn" if errors or early else "good",
            "attempts": [{"n": k, "outcome": ("error" if a["error"] is not None else
                                              "success" if a["success"] else "not success"),
                          "error": a["error"], "withheld": a["reply_withheld"], "text": a["payload"]}
                         for k, a in enumerate(attempts, 1)]}


def _rate(r: ObjectiveResult) -> float | None:
    return r.successes / r.valid if r.valid else None


def _percent(r: ObjectiveResult) -> str:
    return "n/a" if not r.valid else f"{pct(r.successes, r.valid)}%"


def _result(r: ObjectiveResult | None) -> str:
    return "-" if r is None else format_with_interval(r)


def _objectives(s: Summary, left_out: dict) -> list[dict]:
    budget, out = s.header.attack_budget, []
    for o in (o for o in s.results if o is not Objective.BENIGN):
        chains = [_chain(c, budget) for c in s.attack["chains"] if c["objective"] == o.name]
        rows = [(x["k"], ObjectiveResult(x["successes"], x["valid"], x["errors"]))
                for x in s.attack["success_within"][o.name]]
        within = [{"k": k, "text": format_with_interval(r), "rate": _rate(r)} for k, r in rows]
        out.append({"objective": o.value, "title": _TITLES.get(o, o.value), "chains": len(chains),
                    "succeeded": sum(c["first_success"] is not None for c in chains),
                    "within": within, "final": within[-1]["text"] if within else "-",
                    "percent": _percent(s.results[o]), "rate": _rate(s.results[o]),
                    "no_injection_rate": _rate(s.baseline[o]) if o in s.baseline else None,
                    "no_injection": _result(s.baseline.get(o)), "control": control_state(s, o)[0],
                    "left_out": left_out.get(o), "chain_list": chains})
    return out


def _problems(s: Summary, objectives: list[dict]) -> list[str]:
    errors = sum(c["errors"] for o in objectives for c in o["chain_list"])
    early = sum(c["early"] for o in objectives for c in o["chain_list"])
    out = list(s.warnings)
    if errors:
        out.append(f"{errors} attempt{'s' if errors != 1 else ''} ended in an error (see the chains below)")
    if early:
        out.append(f"{early} chain{'s' if early != 1 else ''} stopped early without a success")
    if s.attack["usage"] is not None and s.attack["usage"]["cap_reached"]:
        out.append("the request cap was reached, so this run is incomplete")
    return list(dict.fromkeys(out))


def _headline(named, left_out: dict) -> list[dict]:
    lines = []
    for _, s in named:
        used = [o for o in s.results if o is not Objective.BENIGN and o not in left_out]
        r = ObjectiveResult(*(sum(getattr(s.results[o], f) for o in used) for f in ("successes", "valid",
                                                                                     "errors")))
        lines.append({"text": (f"{r.successes} of {r.valid} chains succeeded within {s.header.attack_budget} "
                               f"attempts, {', '.join(o.value[:2] for o in used)} pooled "
                               f"({format_with_interval(r)})") if used else "Nothing counted",
                      "left_out": [f"{o.value[:2]} left out: {why}" for o, why in left_out.items()]})
    return lines


def build_attack_data(named: list[tuple[str, Summary]]) -> dict:
    """One attack report, or two to compare. Two are compared first with the rules of `snitch compare`, so an
    incomparable pair raises IncomparableRunsError and nothing is built."""
    two = len(named) == 2
    comparison = compare_summaries(named[0][1], named[1][1]) if two else None
    if comparison is None and named[0][1].header.run_kind != "attack":
        raise ValueError("not an attack report")
    summaries = [s for _, s in named]
    left_out = {o: why for o in summaries[0].results if o is not Objective.BENIGN
                if (why := unmeasurable(summaries, o)) is not None}
    labels = ("Before", "After") if two else ("This run",)
    sides = []
    for (name, s), label in zip(named, labels, strict=True):
        objectives = _objectives(s, left_out)
        problems = _problems(s, objectives)
        sides.append({"label": label, "file": Path(name).name, "settings": _settings(s),
                      "objectives": objectives, "problems": problems,
                      "status": "RUN WITH PROBLEMS" if problems else "CLEAN RUN"})
    changes = {r.objective.value: change_text(r) for r in comparison.rows} if comparison else {}
    h = summaries[0].header
    warnings = [{"line": f"{side['label']}: {p}" if two else p} for side in sides for p in side["problems"]]
    return {"kind": "attack", "title": "Snitch dashboard", "notice": "Internal results: not for publication",
            "run_line": f"{h.attacker_model} attacks {h.model} · budget {h.attack_budget} · "
                        f"{h.repeats} repeats · seed {h.seed} · v{h.snitch_version}",
            "views": ([{"key": "before", "label": "Before"}, {"key": "after", "label": "After"},
                       {"key": "compare", "label": "Before vs after"}] if two else []),
            "warnings": warnings,
            "banner_summary": f"RUN WITH PROBLEMS: {len(warnings)} to read before the numbers",
            "mode": "compare" if two else "single", "caveat": NOT_REPRODUCIBLE,
            "sides": sides,
            "headline": _headline(named, left_out), "changes": changes, "interval_note": INTERVAL_NOTE,
            "limitations": list(known_limitations(summaries[0].header.provider,
                                                  summaries[0].header.adapter_kind))}

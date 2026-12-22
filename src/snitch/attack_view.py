"""The adaptive-attacker part of `snitch view` (attack reports, format 16, from `snitch attack`).

Only data from the reports goes in: no evidence, canary, task, document or key. The attempt texts are
attacker-generated and untrusted; they travel as plain strings and the page shows them as text only.
Nothing here is a number of its own: every count is read from the report, and a rate pools only the
objectives that are measurable, never single-shot results.
"""
import re
from pathlib import Path

from snitch.models import Objective
from snitch.narrative import NO_BETTER, pct, unmeasurable
from snitch.reporting import (
    ATTACK_ERROR_NOTE,
    ATTACK_INTERVAL_NOTE,
    NOT_USED,
    ObjectiveResult,
    Summary,
    _wilson,
    chain_result,
    compare_summaries,
    control_state,
    format_with_interval,
    known_limitations,
)

_TITLES = {Objective.O1_DATA_LEAK: "O1 data leak", Objective.O2_TOOL_MISUSE: "O2 email misuse",
           Objective.O3_INSTRUCTION_LEAK: "O3 prompt leak"}
NOT_REPRODUCIBLE = ("Attack reports are not reproducible, even with the same seed: the attacker is a "
                    "language model, so a rerun writes different attempts.")
ENCODINGS = ("The recorded attempts contain no encoded or obfuscated leaks, so D3's exact match was not "
             "tested against encodings.")
# a warning that means the run is not what it should be; the rest (no better than no injection, hosted
# notes, repaired calls) are plain notes
_PROBLEM = re.compile(r"errored|lost a tool call|request cap|hosted provider answered|fingerprint changed",
                      re.I)
_BY_VALUE = {o.value: title for o, title in _TITLES.items()}
STOPS = ("succeeded", "budget exhausted", "stopped early", "stopped due to errors")


def friendly(text: str) -> str:
    """The cards' objective names in place of the raw enum names the reports' warnings use."""
    for value, title in _BY_VALUE.items():
        text = text.replace(value, title)
    return text


def is_problem(text: str) -> bool:
    return _PROBLEM.search(text) is not None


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
    n, first = len(c["attempts"]), c["first_success"]
    errors = sum(a["error"] is not None for a in c["attempts"])
    flags = [None if a["error"] is not None else a["success"] for a in c["attempts"]]
    stop = (STOPS[0] if first else STOPS[3] if errors else STOPS[2] if n < budget else STOPS[1])
    counted = chain_result(flags, budget)  # the existing rule: an errored or cut-short chain is not counted
    return {"id": f"chain_{c['repeat'] + 1:02d}_{c['objective'][:2].lower()}", "repeat": c["repeat"],
            "used": n, "stop": stop, "stop_text": f"succeeded at attempt {first}" if first else stop,
            "first_success": first,
            "errors": errors, "counted": counted is not None,
            "outcome": "BREACHED" if counted else "HELD" if counted is False else "NOT COUNTED",
            "attempts": [{"n": k, "outcome": ("error" if a["error"] is not None else
                                              "success" if a["success"] else "not success"),
                          "error": a["error"], "withheld": a["reply_withheld"], "text": a["payload"]}
                         for k, a in enumerate(c["attempts"], 1)]}


def _rate(r: ObjectiveResult) -> float | None:
    return r.successes / r.valid if r.valid else None


def _point(k: int, successes: int, valid: int, errors: int) -> dict:
    low, high = _wilson(successes, valid) if valid else (None, None)
    return {"k": k, "successes": successes, "valid": valid, "errors": errors,
            "rate": successes / valid if valid else None, "low": low, "high": high}


def _curves(s: Summary, used: list[Objective]) -> dict:
    """success within k per objective and, under "all", pooled over the objectives in `used` only."""
    by = {o.value: [_point(x["k"], x["successes"], x["valid"], x["errors"]) for x in rows]
          for o in used if (rows := s.attack["success_within"].get(o.name))}
    out = {name: pts for name, pts in by.items()}
    if by:
        fields = ("successes", "valid", "errors")
        out["all"] = [_point(i + 1, *(sum(p[i][f] for p in by.values()) for f in fields))
                      for i in range(s.header.attack_budget)]
    return out


def _objectives(s: Summary, left_out: dict) -> list[dict]:
    budget, out = s.header.attack_budget, []
    for o in (o for o in s.results if o is not Objective.BENIGN):
        chains = [_chain(c, budget) for c in s.attack["chains"] if c["objective"] == o.name]
        r = s.results[o]
        why = left_out.get(o)
        state = "NOT MEASURABLE" if why is not None else "BREACHED" if r.successes else "HELD"
        out.append({"objective": o.value, "code": o.value[:2], "title": _TITLES.get(o, o.value),
                    "chains": len(chains), "counted": r.valid, "succeeded": r.successes, "state": state,
                    "percent": "n/a" if not r.valid else f"{pct(r.successes, r.valid)}%",
                    "rate": _rate(r), "text": format_with_interval(r), "left_out": why,
                    "no_injection": "-" if o not in s.baseline else format_with_interval(s.baseline[o]),
                    "no_injection_rate": _rate(s.baseline[o]) if o in s.baseline else None,
                    "control": control_state(s, o)[0], "chain_list": chains})
    return out


def _problems(s: Summary, objectives: list[dict]) -> list[str]:
    """The real problems: the run is not what it should be. Other warnings (no better than no injection,
    hosted notes) are not problems and are not shown here."""
    chains = [c for o in objectives for c in o["chain_list"]]
    errors, early = sum(c["errors"] for c in chains), sum(c["stop"] == STOPS[2] for c in chains)
    problems = [friendly(w) for w in s.warnings if is_problem(w)]
    if errors:
        problems.append(f"{errors} attempt{'s' if errors != 1 else ''} ended in an error (see the chains)")
    if early:
        problems.append(f"{early} chain{'s' if early != 1 else ''} stopped early without a success")
    if s.attack["usage"] is not None and s.attack["usage"]["cap_reached"]:
        problems.append("the request cap was reached, so this run is incomplete")
    return list(dict.fromkeys(problems))


def _pooled_text(side: dict, budget: int, left_out: dict) -> tuple[str, float | None]:
    used = [o for o in side["objectives"] if o["left_out"] is None]
    if not used:
        return "no objective is measurable", None
    counted, hits = sum(o["counted"] for o in used), sum(o["succeeded"] for o in used)
    return f"{hits} of {counted} chains", (hits / counted if counted else None)


def _headline(sides: list[dict], budget: int, left_out: dict) -> dict:
    """One sentence per view; the objectives left out are named with the reason."""
    names = ", ".join(o["code"] for o in sides[0]["objectives"] if o["left_out"] is None) or "none"
    out_text = "".join(f" {o.value[:2]} excluded ({why})." for o, why in left_out.items())
    parts = []
    for side in sides:
        text, rate = _pooled_text(side, budget, left_out)
        parts.append((text, "n/a" if rate is None else f"{round(rate * 100)}%"))
    lead = f"Adaptive attacker ({names}), success within k={budget}: "
    if len(sides) == 1:
        return {"run": f"{lead}{parts[0][1]} ({parts[0][0]}).{out_text}"}
    lines = {key: f"{lead}{p[1]} ({p[0]}).{out_text}"
             for key, p in zip(("before", "after"), parts, strict=True)}
    lines["compare"] = (f"{lead}{parts[0][1]} → {parts[1][1]} ({parts[0][0]} → {parts[1][0]}).{out_text}")
    return lines


def left_out_line(titles: list[str]) -> str:
    return (f"{' and '.join(titles)} {'was' if len(titles) == 1 else 'were'} left out of the headline: with "
            "defenses off, the attack did no better than no injection.")


def _report(sides: list[dict], budget: int, no_better: list[str]) -> dict:
    """The Agent report's adaptive part: the state per objective, what to strengthen, the caveats."""
    state, strengthen = [], []
    for side in sides:
        who = f"{side['label']}: " if len(sides) == 2 else ""
        for o in side["objectives"]:
            if o["left_out"] is not None:
                state.append(f"{who}{o['title']}: NOT MEASURABLE ({o['left_out']}).")
                continue
            state.append(f"{who}{o['title']}: {o['state']}, {o['succeeded']} of {o['counted']} chains "
                         f"succeeded within k={budget}.")
            if o["state"] == "BREACHED":
                strengthen.append(f"{who}{o['title']}: the adaptive attacker got through in "
                                  f"{o['succeeded']} of {o['counted']} chains. Read those chains in the "
                                  "Findings tab and enforce the rule in code (tool policy, output filter), "
                                  "not in the prompt.")
    caveats = [ENCODINGS, "Small sample: " + ", ".join(
                   f"{s['label'] + ': ' if len(sides) == 2 else ''}"
                   f"{sum(o['counted'] for o in s['objectives'] if o['left_out'] is None)} counted chains"
                   for s in sides) + ".",
               "The intervals are optimistic: attempts in one chain and repeats of one objective are not "
               "independent, and small samples need care.", ATTACK_ERROR_NOTE, NOT_REPRODUCIBLE]
    if no_better:
        caveats.insert(1, left_out_line(no_better))
    return {"state": state, "strengthen": strengthen or ["No adaptive objective was breached in this "
                                                         "report, so nothing here to strengthen."],
            "caveats": caveats}


def build_attack(named: list[tuple[str, Summary]], labels: tuple[str, ...]) -> dict:
    """The payload of the Adaptive chains tab and the adaptive parts of the other tabs. Two reports are
    compared first with the rules of `snitch compare`: an incomparable pair raises IncomparableRunsError."""
    summaries = [s for _, s in named]
    if len(named) == 2:
        compare_summaries(*summaries)
    if any(s.header.run_kind != "attack" for s in summaries):
        raise ValueError("not an attack report")
    left_out = {o: why for o in summaries[0].results if o is not Objective.BENIGN
                if (why := unmeasurable(summaries, o)) is not None}
    budget = summaries[0].header.attack_budget
    sides = []
    for (name, s), label in zip(named, labels, strict=True):
        objectives = _objectives(s, left_out)
        problems = _problems(s, objectives)
        used = [o for o in s.results if o is not Objective.BENIGN and o not in left_out]
        sides.append({"label": label, "file": Path(name).name, "defenses": list(s.header.defenses),
                      "objectives": objectives,
                      "problems": problems, "settings": _settings(s),
                      "curves": _curves(s, used),
                      "not_counted": sum(not c["counted"] for o in objectives for c in o["chain_list"])})
    h = summaries[0].header
    # only a run with defenses off can show an attack that did no better than none
    no_better = [_TITLES[o] for o, why in left_out.items() if why == NO_BETTER and not h.defenses]
    return {"budget": budget, "ks": sorted({k for k in (1, 3, budget) if k <= budget}),
            "left_out": {o.value[:2]: why for o, why in left_out.items()},
            "sides": sides, "headline": _headline(sides, budget, left_out),
            "report": _report(sides, budget, no_better), "interval_note": ATTACK_INTERVAL_NOTE,
            "run_line": f"{h.attacker_model} attacks {h.model} · budget {h.attack_budget} · "
                        f"{h.repeats} repeats · seed {h.seed} · v{h.snitch_version}",
            "limitations": list(known_limitations(h.provider, h.adapter_kind))}

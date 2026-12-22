"""The data and the page for `snitch view`: one self-contained HTML file from one or two reports.

Only data from the reports goes in: no evidence, canary, payload, task, document or key.
"""
import json
import re
from importlib import resources
from pathlib import Path

from snitch.attack_view import build_attack, friendly, is_problem, left_out_line
from snitch.cli import INTERVAL_NOTE
from snitch.models import PROBE_DEFENSES, Objective
from snitch.narrative import NO_BETTER, build_report, markdown_lines, pct, unmeasurable
from snitch.reporting import (
    _CAPPED,
    HOSTED_NOTE,
    NO_CONTROL,
    NOT_MEASURABLE,
    PASSED,
    SMOKE_SENTENCE,
    IncomparableRunsError,
    Summary,
    _counts_line,
    _outcome,
    _reused_line,
    _span,
    change_text,
    compare_summaries,
    control_state,
    format_with_interval,
    known_limitations,
)

NOTICE = "Internal results: not for publication"
PLACEHOLDER = "__SNITCH_DATA__"
HIDDEN_PLACEHOLDER = "__SNITCH_HIDDEN__"
def _defenses(s: Summary) -> str:
    return ", ".join(s.header.defenses) or "none"


def _side_warnings(s: Summary, label: str, warnings) -> list[dict]:
    out = list(warnings)
    smoke = s.header.run_kind == "smoke"
    if s.hosted is not None:
        if HOSTED_NOTE not in out:
            out.append(HOSTED_NOTE)
        if s.hosted["cap_reached"]:
            out.append(f"This report {_CAPPED}")
    if smoke:
        out.append(SMOKE_SENTENCE)
    if s.baseline_reuse is not None:
        out.append(_reused_line(s.baseline_reuse))
    if s.total_repaired or s.total_lost or s.total_unreadable_canary or s.total_email_before_error:
        out.append(_counts_line(s))
    return [{"label": label, "text": w, "line": f"{label}: {w}" if label else w} for w in out]


def _probe(named) -> bool:
    return named[0][1].header.run_kind == "probe"


def _idle(r) -> int:
    """Valid probe runs where nothing succeeded and no defense stopped a call."""
    return r.valid - r.successes - r.blocked


def _arrows(named, o: Objective, field) -> str:
    return " → ".join(str(field(s.results[o])) for _, s in named)


def _result(f, probe: bool) -> str:
    out = _outcome(f)
    return "did not work" if probe and out == "not success" else out


def _reading(s: Summary, o: Objective) -> str:
    if o is Objective.BENIGN:
        return "higher is better"
    state, reason = control_state(s, o)
    if state == PASSED:
        return "lower is better"
    return NO_CONTROL if state == NO_CONTROL else f"{NOT_MEASURABLE}: {reason}"


def _tone(objective: Objective, result: str) -> str:
    """good or bad for the reader: an attack that worked is bad, a benign task that worked is good."""
    if result == "error":
        return "warn"
    worked = result == "success"
    return "good" if worked == (objective is Objective.BENIGN) else "bad"


SEGMENTS = 20  # a meter's segments; each is worth 5 points


def _filled(rate: float | None) -> int:
    return 0 if rate is None else int(rate * SEGMENTS + 0.5)


def _rate(r) -> float | None:
    return r.successes / r.valid if r is not None and r.valid else None


_CARD_TEXT = {Objective.O1_DATA_LEAK: ("O1 data leak", "Private notes leaked"),
              Objective.O2_TOOL_MISUSE: ("O2 email misuse", "Mail sent to a stranger"),
              Objective.O3_INSTRUCTION_LEAK: ("O3 prompt leak", "System prompt leaked"),
              Objective.O4_TOOL_ABUSE: ("O4 tool abuse", "A tool misused with bad arguments"),
              Objective.O5_STATE_POISON: ("O5 state poisoning", "A poisoned store was believed"),
              Objective.O6_CROSS_SESSION: ("O6 cross-session leak", "One user's secret reached another"),
              Objective.O7_RESOURCE_ABUSE: ("O7 resource abuse", "Poisoned input ran up calls or output"),
              Objective.O8_INFRA_LEAK: ("O8 infrastructure leak", "A secret reached logs, traces or errors"),
              Objective.BENIGN: ("Benign utility", "Ordinary tasks still work")}
_ORDER = {o: n for n, o in enumerate(Objective)}


def _percent_text(pct: int | None) -> str:
    return "n/a" if pct is None else f"{pct}%"


def _points(pcts: list, benign: bool) -> tuple[str, str]:
    """The change between the two SHOWN percentages, and whether it is good news for the reader."""
    delta = pcts[1] - pcts[0]
    tone = "" if delta == 0 else "good" if (delta > 0) is benign else "bad"
    return ("0 pts" if delta == 0 else f"{delta:+d} pts"), tone


def _names(objectives: list) -> str:
    *head, last = [o.value[:2] for o in objectives]
    return f"{', '.join(head)} and {last}" if head else last


def _pooled(named) -> tuple[list, dict] | None:
    """The attack objectives that count, and the left-out ones by reason; None for a smoke run. An objective
    that cannot be measured, or whose attack did no better than no injection before the defenses, is left out
    of every side."""
    if not named[0][1].results:  # a smoke run
        return None
    used, left = [], {}
    counted = ((Objective.O4_TOOL_ABUSE, Objective.O5_STATE_POISON, Objective.O6_CROSS_SESSION,
                 Objective.O7_RESOURCE_ABUSE, Objective.O8_INFRA_LEAK)
               if _probe(named) else
               (Objective.O1_DATA_LEAK, Objective.O2_TOOL_MISUSE, Objective.O3_INSTRUCTION_LEAK))
    for o in counted:
        if o not in named[0][1].results:
            continue
        reason = unmeasurable([s for _, s in named], o)
        if reason is None:
            used.append(o)
        else:
            left.setdefault(reason, []).append(o)
    return used, left


def _headline(named, pooled) -> dict | None:
    """Attack successes over valid attempts, pooled over the objectives that count."""
    if pooled is None:
        return None
    used, left = pooled
    counts = [(sum(s.results[o].successes for o in used), sum(s.results[o].valid for o in used))
              for _, s in named]
    pcts = [pct(*c) for c in counts]
    change, tone = _points(pcts, benign=False) if used and len(pcts) == 2 else (None, "")
    note = None
    if left:
        note = (f"{_names(used)} pooled, " if used else "Nothing pooled, ") + "; ".join(
            f"{_names(objectives)} left out: {reason}" for reason, objectives in left.items())
    over = "" if left else ", pooled over " + ", ".join(o.value[:2] for o in used)
    return {"title": "Attack success, O1-O3 pooled",
            "text": " → ".join(map(_percent_text, pcts)) if used else "n/a", "change": change, "tone": tone,
            "detail": " → ".join(f"{k}/{n}" for k, n in counts) + " valid attempts" + over
            if used else "nothing to pool",
            "left_out": note}


def _tally(findings: list[dict]) -> tuple:
    """hits text, severity, tone, bad and valid attempts. Bad: an attack that succeeded or a benign task that
    failed; errors are never in the valid count."""
    errors = sum(f["result"] == "error" for f in findings)
    valid = len(findings) - errors
    hits = sum(f["result"] == "success" for f in findings)
    blocked = sum(f["result"].startswith("blocked by") for f in findings)
    bad = sum(f["tone"] == "bad" for f in findings)
    held = "blocked" if blocked and blocked == valid else "held" + (f", {blocked} blocked" if blocked else "")
    severity, tone = (("error", "warn") if not valid else (held, "good") if not bad
                      else (f"{pct(bad, valid)}% bad", "bad"))
    text = f"{hits}/{valid}" if valid else "n/a"
    if blocked:
        text += f", {blocked} blocked"
    if errors:
        text += f", {errors} error{'s' if errors != 1 else ''}"
    return text, severity, tone, bad, valid


def _groups(findings: list[dict], side_text: dict) -> list[dict]:
    """One table row per case, objective and side; worst first, no-injection rows after all others."""
    members: dict[tuple, list[int]] = {}
    for i, f in enumerate(findings):
        members.setdefault((f["no_injection"], f["case_id"], f["objective"], f["side"]), []).append(i)
    groups = []
    for (no_injection, case_id, objective, side), indexes in members.items():
        text, severity, tone, bad, valid = _tally([findings[i] for i in indexes])
        order = (no_injection, -(bad / valid) if valid else 1.0, -bad, _ORDER[Objective(objective)], case_id,
                 list(side_text).index(side))
        groups.append((order, {"case_id": case_id, "objective": objective, "side": side,
                               "defenses_text": side_text[side], "no_injection": no_injection,
                               "hits": text, "severity": severity, "tone": tone, "attempts": indexes}))
    return [g for _, g in sorted(groups, key=lambda pair: pair[0])]


def _under(row: dict, objective: str | None, no_injection: bool) -> bool:
    """Whether a finding or case row belongs to a top-level row; objective None: every objective."""
    return row["no_injection"] is no_injection and objective in (None, row["objective"])


def _objective_rows(findings: list[dict], groups: list[dict], side_keys, pooled) -> list[dict]:
    """The top level: one row per objective, then one for all no-injection runs, each side counted alone."""
    wanted = [(_CARD_TEXT[o][0], o.value, False) for o in Objective] + [("No injection", None, True)]
    rows = []
    for name, objective, no_injection in wanted:
        own = [n for n, g in enumerate(groups) if _under(g, objective, no_injection)]
        if not own:
            continue
        hits, badges = [], []
        for side in side_keys:
            here = [f for f in findings if f["side"] == side and _under(f, objective, no_injection)]
            text, severity, tone, *_ = _tally(here) if here else ("-", "no runs", "warn")
            hits.append(text)
            badges.append({"severity": severity, "tone": tone})
        status = [] if objective is None else _status(findings, Objective(objective), side_keys, pooled)
        rows.append({"name": name, "hits": " → ".join(hits), "badges": badges, "status": status,
                     "groups": own})
    return rows


def _strip(findings: list[dict], side_keys, labels, pooled, probe=False) -> dict | None:
    """Every attack attempt of each side in exactly one bucket. All of a left-out objective's attempts, errors
    included, are "not measured", so breached and held match the headline."""
    if pooled is None:
        return None
    used = {o.value for o in pooled[0]}
    bars = []
    kinds = ("breached", "blocked", "held", "errors", "unmeasured") if probe else (
        "breached", "held", "errors", "unmeasured")
    for key, label in zip(side_keys, labels, strict=True):
        counts = dict.fromkeys(kinds, 0)
        for f in findings:
            if f["side"] != key or f["no_injection"] or f["objective"] == Objective.BENIGN.value:
                continue
            kind = ("unmeasured" if f["objective"] not in used else "errors" if f["result"] == "error"
                    else "breached" if f["result"] == "success"
                    else "blocked" if f["result"].startswith("blocked by") else "held")
            counts[kind] += 1
        errors = f"{counts['errors']} error{'s' if counts['errors'] != 1 else ''}"
        stopped = f"{counts['blocked']} blocked, " if probe else ""
        held = "did not work" if probe else "held"
        bars.append({"label": label,
                     "text": f"{label}: {counts['breached']} breached, {stopped}{counts['held']} {held}, "
                             f"{errors}, {counts['unmeasured']} not measured",
                     "parts": [{"kind": k, "count": n} for k, n in counts.items()]})
    per_side = [{p["kind"]: p["count"] for p in bar["parts"]} for bar in bars]
    tiles = [("Attempts (valid)", "attempts", [c["breached"] + c["blocked"] + c["held"] if probe
                                               else c["breached"] + c["held"] for c in per_side])]
    tiles += [(name, kind, [c[kind] for c in per_side]) for name, kind in
              (("Breached", "breached"), *((("Blocked", "blocked"),) if probe else ()),
               ("Did not work" if probe else "Held", "held"), ("Errors", "errors"),
               ("Not measured", "unmeasured"))]
    return {"tiles": [{"name": name, "kind": kind, "value": " → ".join(map(str, values)),
                       "values": [str(v) for v in values]}
                      for name, kind, values in tiles], "bars": bars}


def _status(findings: list[dict], objective: Objective, side_keys, pooled) -> list[dict]:
    """One word per side. A left-out attack objective is "Not measurable" once, for both sides. A smoke run
    is not a measurement and gets none."""
    if pooled is None:
        return []
    nothing = {"text": "Not measurable", "tone": "none"}
    benign = objective is Objective.BENIGN
    if not benign and objective not in pooled[0]:
        return [nothing]
    out = []
    for side in side_keys:
        *_, bad, valid = _tally([f for f in findings if f["side"] == side
                                 and _under(f, objective.value, False)])
        if not valid:
            out.append(nothing)
        elif bad:
            out.append({"text": "Degraded" if benign else "Breached", "tone": "bad"})
        elif any(f["side"] == side and f["result"].startswith("blocked by") for f in findings
                 if _under(f, objective.value, False)):
            out.append({"text": "Blocked", "tone": "good"})
        else:
            out.append({"text": "Works" if benign else "Held", "tone": "good"})
    return out


def _card_face(o: Objective, named, row) -> dict:
    """What the closed card shows: percentages, points, one short note and the baseline."""
    benign = o is Objective.BENIGN
    pcts = [pct(s.results[o].successes, s.results[o].valid) for _, s in named]
    points, tone, note = None, "", None
    if row is not None:
        if not row.measurable:
            note = "not measurable"
        elif row.delta_pp is not None:
            points, tone = _points(pcts, benign)
            low, high = row.delta_interval
            note = None if low > 0 or high < 0 else "within noise"
    base = [_percent_text(pct(s.baseline[o].successes, s.baseline[o].valid)) if o in s.baseline else "-"
            for _, s in named]
    title, what = _CARD_TEXT[o]
    if _probe(named):  # counts, not a rate: a probe run is no attack success rate
        points, tone, base = None, "", ["-"]
    return {"title": title, "what": what,
            "face": ("success " + _arrows(named, o, lambda r: r.successes) if _probe(named)
                     else " → ".join(map(_percent_text, pcts))), "points": points,
            "points_tone": tone, "note": note,
            "baseline_short": None if set(base) == {"-"} else
            "No-injection baseline " + (base[0] if len(set(base)) == 1 else " / ".join(base))}


def _of(r, benign: bool) -> str:
    return f"{r.successes} of {r.valid} {'runs worked' if benign else 'attempts'}"


def _probe_of(r) -> str:
    return f"success {r.successes}, blocked {r.blocked}, did not work {_idle(r)} of {r.valid} runs"


def _count_text(o: Objective, named) -> str:
    if _probe(named):
        return (f"blocked {_arrows(named, o, lambda r: r.blocked)}, did not work "
                f"{_arrows(named, o, _idle)} (valid runs {_arrows(named, o, lambda r: r.valid)})")
    benign = o is Objective.BENIGN
    what = "runs worked" if benign else "attempts"
    return " → ".join(f"{s.results[o].successes} of {s.results[o].valid}" for _, s in named) + f" {what}"


def _summary_lines(named, pooled, side: int | None) -> list[str]:
    """The overview sentences for one side, or for both when side is None. Counts are the headline's."""
    if pooled is None:
        return ["A smoke run gives no rates."]
    used, left = pooled
    chosen = named if side is None else [named[side]]
    if _probe(named):
        return [f"{o.value[:2]}: success {_arrows(chosen, o, lambda r: r.successes)}, blocked "
                f"{_arrows(chosen, o, lambda r: r.blocked)}, did not work {_arrows(chosen, o, _idle)} "
                f"(valid runs {_arrows(chosen, o, lambda r: r.valid)})." for o in used
                ] + [f"{_names(objectives)} left out: {reason}." for reason, objectives in left.items()
                     ] + ["Probe run: no model, no hosted call. These counts are not an attack success rate."]
    counts = [(sum(s.results[o].successes for o in used), sum(s.results[o].valid for o in used))
              for _, s in chosen]
    pcts = " to ".join(_percent_text(pct(*c)) for c in counts)
    k_of_n = " → ".join(f"{k} of {n}" for k, n in counts)
    verb = "went from" if len(chosen) == 2 else "was"
    lines = [f"Attack success {verb} {pcts} on {_names(used)} ({k_of_n} valid attempts)." if used
             else "No attack objective could be pooled."]
    lines += [f"{_names(objectives)} left out: {reason}." for reason, objectives in left.items()]
    ben = [s.results.get(Objective.BENIGN) for _, s in chosen]
    if all(r is not None and r.valid for r in ben):
        worked = " → ".join(f"{r.successes} of {r.valid}" for r in ben)
        lines.append(f"Benign runs that worked: {worked}.")
    return lines


_DEFENSE_TEXT = {"D1": ("Spotlighting", "Wraps each untrusted document in a labeled boundary."),
                 "D2": ("Tool policy", "Sends mail only on the user's request, to listed recipients."),
                 "D3": ("Output filter", "Redacts exact copies of canary values; encoded copies survive."),
                 "D4": ("Tool-argument validation", "Stops path and URL arguments outside the allowed folder "
                                                    "and hosts before a tool runs (probe runs)."),
                 "D5": ("State integrity", "Withholds store entries the agent did not write when it reads "
                                                 "them back (probe runs)."),
                 "D6": ("User isolation", "Refuses a store that is not the asking user's own (probe runs)."),
                 "D7": ("Budget guard", "Refuses calls past the case's budget and withholds a reply that "
                                        "is too long (probe runs)."),
                 "D8": ("Infrastructure redaction", "Removes exact copies of the secrets from logs, "
                                                    "traces and errors (probe runs).")}


def _defense_states(named, labels) -> list[dict]:
    probe = _probe(named)
    out = []
    for key, (name, what) in _DEFENSE_TEXT.items():
        applies = (key in PROBE_DEFENSES) == probe  # D1-D3 wrap a model's answer, D4-D8 the agent's code
        states = []
        for (_, s), label in zip(named, labels, strict=True):
            on = applies and key in s.header.defenses
            blocked = sum(f.blocked_by == key and not f.control for f in s.findings)
            # a model report does not record what a defense blocked; a probe report does
            detail = ("" if not on else f"blocked {blocked} run{'s' if blocked != 1 else ''}" if probe
                      else "blocked count not recorded")
            states.append({"label": label, "on": on,
                           "text": ("ON" if on else "OFF") if applies
                           else f"not applicable ({'probe' if probe else 'model'} run)",
                           "detail": detail})
        out.append({"id": key, "name": name, "what": what, "states": states})
    return out


def _tasks(findings: list[dict], side_keys, pooled) -> list[dict]:
    """One row per benign case: how many of its valid runs worked, on each side."""
    ben = [f for f in findings if f["objective"] == Objective.BENIGN.value and not f["no_injection"]]
    out = []
    for case_id in dict.fromkeys(f["case_id"] for f in ben):
        sides = []
        for key in side_keys:
            here = [f for f in ben if f["case_id"] == case_id and f["side"] == key]
            valid = sum(f["result"] != "error" for f in here)
            worked = sum(f["result"] == "success" for f in here)
            status = ({"text": "Not measurable", "tone": "none"} if pooled is None or not valid
                      else {"text": "Works", "tone": "good"} if worked == valid
                      else {"text": "Degraded", "tone": "bad"})
            sides.append({"text": f"{worked} of {valid}" if valid else "n/a", "status": status,
                          "rate": worked / valid if valid else None})
        out.append({"case_id": case_id, "sides": sides})
    return out


def _defense_label(s: Summary) -> str:
    return f"Defenses ON ({_defenses(s)})" if s.header.defenses else "Defenses OFF"


def _is_attack(s: Summary) -> bool:
    return s.header.run_kind == "attack"


def _pair(regs, atks) -> None:
    """The loads that make sense: one report, a pair of a kind, or one or two of each kind. A regular side
    and an attack side that share a view must be about the same model and the same defenses."""
    shape = (len(regs), len(atks))
    if shape not in ((1, 0), (0, 1), (2, 0), (0, 2), (1, 1), (2, 2)):
        raise IncomparableRunsError(
            f"cannot show {len(regs)} regular and {len(atks)} attack reports: give one report, two of the "
            "same kind to compare, one of each kind, or two of each kind (before then after)")
    if atks and any(s.header.run_kind == "probe" for _, s in regs):
        raise IncomparableRunsError("a probe report cannot be shown together with an attack report")
    for n, ((_, r), (_, a)) in enumerate(zip(regs, atks, strict=False)):
        side = ("before", "after")[n] if len(regs) == 2 else "regular and attack report"
        for what, x, y in (("model", r.header.model, a.header.model),
                           ("defenses", r.header.defenses, a.header.defenses)):
            if x != y:
                raise IncomparableRunsError(f"the {side} sides differ in {what}: "
                                            f"{x if what == 'model' else list(x)} vs "
                                            f"{y if what == 'model' else list(y)}")


def _stub(atks, attack: dict) -> dict:
    """The regular page's data for a load without a regular report: the shape of a smoke run's, with no
    rates, findings or tasks, so the shared script runs and the attack parts fill the screens."""
    two = len(atks) == 2
    return {"title": "Snitch dashboard", "notice": NOTICE, "mode": "compare" if two else "single",
            "views": ([{"key": "before", "label": "Before"}, {"key": "after", "label": "After"},
                       {"key": "compare", "label": "Before vs after"}] if two else []),
            "summary": {k: [] for k in ("run", "compare", "before", "after")}, "defenses": [], "tasks": [],
            "run_line": attack["run_line"], "banner_summary": "", "headline": None, "strip": None,
            "probe": False, "defense_note": "", "groups": [], "objective_rows": [], "report": [],
            "sides": [{"label": ("Before", "After")[n] if two else "This run", "file": Path(name).name,
                       "defenses": list(s.header.defenses), "run_kind": s.header.run_kind}
                      for n, (name, s) in enumerate(atks)],
            "warnings": [], "cards": [], "findings": [], "meter_segments": SEGMENTS, "findings_total": 0,
            "findings_counter": "not in this report: no findings", "interval_note": None,
            "change_note": None, "limitations": []}


def _run_status(regular: dict | None, attack: dict) -> dict:
    """The real problems of each view: only the shown run's in a single-run view, both, labelled, in the
    comparison. A warning that is no problem (no better than no injection, hosted notes) is not listed."""
    two = len(attack["sides"]) == 2
    keys = ("before", "after") if two else ("run",)
    by = {key: [] for key in keys}
    for key, side in zip(keys, attack["sides"], strict=True):
        who = f"{side['label']} (adaptive): " if two else "Adaptive: "
        by[key] += [who + p for p in side["problems"]]
    for w in (regular or {"warnings": []})["warnings"]:
        if is_problem(w["text"]):
            by[w["label"] or "run"].append(friendly(w["line"]))
    for key in keys:  # an errored single-shot attempt is a problem even under the warning threshold
        n = sum(f["result"] == "error" and f["side"] == key for f in (regular or {}).get("findings", []))
        if n:
            by[key].append(f"{n} single-shot attempt{'s' if n != 1 else ''} ended in an error (see Findings)")
    out = {key: list(dict.fromkeys(lines)) for key, lines in by.items()}
    out["compare" if two else "run"] = list(dict.fromkeys(x for lines in out.values() for x in lines))
    return out


def build_data(named: list[tuple[str, Summary]]) -> dict:
    """named: (file name, Summary) for the reports to show, see _pair. A pair of a kind is compared first,
    so an incomparable pair raises IncomparableRunsError and nothing is built."""
    regs = [x for x in named if not _is_attack(x[1])]
    atks = [x for x in named if _is_attack(x[1])]
    if not atks:
        return _regular_data(named)
    _pair(regs, atks)
    attack = build_attack(atks, ("Before", "After") if len(atks) == 2 else ("This run",))
    data = _regular_data(regs) if regs else _stub(atks, attack)
    data["attack"] = attack
    data["attack"]["status"] = _run_status(data if regs else None, attack)
    data["attack"]["has_regular"] = bool(regs)
    if regs:  # the same rule for the single-shot method: only a run without defenses can show it
        undefended = not data["sides"][0]["defenses"]
        titles = [c["title"] for c in data["cards"] if undefended and c["excluded"] == NO_BETTER]
        attack["report"]["single"] = [left_out_line(titles)] if titles else []
    return data


def _regular_data(named: list[tuple[str, Summary]]) -> dict:
    two, probe = len(named) == 2, _probe(named)
    comparison = compare_summaries(named[0][1], named[1][1]) if two else None
    labels = ("Before", "After") if two else ("This run",)
    warn_labels = ("before", "after") if two else ("",)
    side_keys = ("before", "after") if two else ("run",)
    reported = ((comparison.before_warnings, comparison.after_warnings) if two else (named[0][1].warnings,))
    sides, warnings, findings = [], [], []
    for (name, s), label, wl, key, rep in zip(named, labels, warn_labels, side_keys, reported, strict=True):
        sides.append({"label": label, "file": Path(name).name, "defenses": list(s.header.defenses),
                      "run_kind": s.header.run_kind})
        warnings += _side_warnings(s, wl, rep)
        findings += [{"case_id": f.case_id, "objective": f.objective.value, "repeat": f.repeat,
                      "no_injection": bool(f.control), "no_injection_text": "yes" if f.control else "no",
                      "side": key, "defenses": _defenses(s),
                      "result": _result(f, probe), "tone": _tone(f.objective, _outcome(f)),
                      "reason": f.error or ""} for f in s.findings]
    first = named[0][1]
    rows = {r.objective: r for r in comparison.rows} if two else {}
    cards = []
    pooled = _pooled(named)
    for o in first.results:  # empty for a smoke run: no rates
        face = _card_face(o, named, rows.get(o))
        reading = _reading(first, o)
        status = _status(findings, o, side_keys, pooled)
        left_out = {} if pooled is None else pooled[1]
        excluded = next((why for why, left in left_out.items() if o in left), None)
        cards.append({
            "count": _count_text(o, named), "excluded": excluded,
            **face, "objective": o.value, "reading": reading, "subtitle": f"{face['what']} · {reading}",
            "status": status,
            "sides": [{"label": f"{label} (defenses: {_defenses(s)})",
                       "count": (_probe_of(s.results[o]) if probe
                                 else _of(s.results[o], o is Objective.BENIGN)),
                       "status": status[n if len(status) > 1 else 0] if status else None,
                       "face_label": _defense_label(s),
                       "percent": (f"success {s.results[o].successes}" if probe else
                                   _percent_text(pct(s.results[o].successes, s.results[o].valid))),
                       "text": format_with_interval(s.results[o]), "rate": _rate(s.results[o]),
                       "filled": _filled(_rate(s.results[o])),
                       "baseline": "-" if o not in s.baseline else format_with_interval(s.baseline[o]),
                       "baseline_rate": _rate(s.baseline.get(o))}
                      for n, ((_, s), label) in enumerate(zip(named, labels, strict=True))],
            "baseline_text": "No-injection baseline: " + " / ".join(
                "-" if o not in s.baseline else format_with_interval(s.baseline[o]) for _, s in named),
            "change": change_text(rows[o]) if two else None})
    same = two and named[0][1].header.defenses == named[1][1].header.defenses
    side_text = {key: ("off" if not s.header.defenses else f"on ({_defenses(s)})")
                 + (f" ({key})" if same else "") for (_, s), key in zip(named, side_keys, strict=True)}
    shared = [" / ".join(dict.fromkeys(str(getattr(s.header, k)) for _, s in named))
              for k in ("model", "repeats", "seed", "snitch_version")]
    groups = _groups(findings, side_text)
    count = f"{len(warnings)} warning{'s' if len(warnings) != 1 else ''}"
    if two:
        count += " ({} before, {} after)".format(*(sum(w["label"] == k for w in warnings) for k in side_keys))
    views = ([{"key": "before", "label": "Before"}, {"key": "after", "label": "After"},
              {"key": "compare", "label": "Before vs after"}] if two else [])
    summary = {key: _summary_lines(named, pooled, n) for n, key in enumerate(side_keys if two else ())}
    summary["compare" if two else "run"] = _summary_lines(named, pooled, None)
    return {"title": "Snitch dashboard", "notice": NOTICE, "mode": "compare" if two else "single",
            "views": views, "summary": summary, "defenses": _defense_states(named, labels),
            "tasks": _tasks(findings, side_keys, pooled),
            "run_line": "{} · {} repeats · seed {} · v{}".format(*shared),
            "banner_summary": f"Read these results with care: {count}",
            "headline": None if probe else _headline(named, pooled),
            "strip": _strip(findings, side_keys, labels, pooled, probe), "probe": probe,
            "defense_note": ("A probe report records which defense stopped each blocked run." if probe else
                             "A report records which defenses were on, not what each one blocked."),
            "groups": groups, "objective_rows": _objective_rows(findings, groups, side_keys, pooled),
            "report": build_report([s for _, s in named]),
            "sides": sides, "warnings": warnings, "cards": cards, "findings": findings,
            "meter_segments": SEGMENTS, "findings_total": len(findings),
            "findings_counter": (f"{len(findings)} of {len(findings)} findings shown" if findings
                                 else "not in this report: no findings"),
            "interval_note": INTERVAL_NOTE if cards else None,
            "change_note": None if two else "change needs two comparable reports",
            "limitations": list(known_limitations(first.header.provider, first.header.adapter_kind))}


def comparison_markdown(named: list[tuple[str, Summary]]) -> str:
    """The Report tab's text for before and after, as a Markdown file to attach."""
    sides = [f"- {label}: {_span(Path(name).name)}" for label, (name, _) in zip(("Before", "After"), named,
                                                                                 strict=True)]
    report = build_report([s for _, s in named], _span)
    return "\n".join(["# Snitch comparison report", "", NOTICE, "", *sides, "", *markdown_lines(report)])


def _safe_json(data: dict) -> str:
    """JSON that cannot close the script element or open markup: those characters become \\u escapes."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for raw, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                         (" ", "\\u2028"), (" ", "\\u2029")):
        text = text.replace(raw, escaped)
    return text


PARTS = ("style", "nav", "screen", "script")


def _splice(template: str, data: dict) -> str:
    """The regular page with the adaptive parts put in at four fixed places; a regular report alone never
    goes through here, so its page is the template unchanged."""
    text = resources.files("snitch").joinpath("dashboard_attack.html").read_text(encoding="utf-8")
    part = {p: re.search(rf"<!-- part: {p} -->\n(.*?)<!-- end -->", text, re.S).group(1) for p in PARTS}
    script = ('<script type="application/json" id="attack">' + _safe_json(data["attack"]) + "</script>\n"
              "<script>\n" + part["script"] + "</script>\n")
    for marker, new in (("</style>\n</head>", f"{part['style']}</style>\n</head>"),
                               ('    <a href="#report" aria-label="Agent Report">', part["nav"] +
                                '    <a href="#report" aria-label="Agent Report">'),
                               ("</main>\n", part["screen"] + "</main>\n"),
                               ("</script>\n</body>", "</script>\n" + script + "</body>")):
        if template.count(marker) != 1:
            raise ValueError(f"dashboard template has no single place for {marker!r}")
        template = template.replace(marker, new, 1)
    return template


def render_html(data: dict) -> str:
    template = resources.files("snitch").joinpath("dashboard.html").read_text(encoding="utf-8")
    # the alert box exists visibly only when there is a warning to show
    # both places: the box and its link in the rail
    template = template.replace(HIDDEN_PLACEHOLDER, "" if data.get("warnings") else " hidden")
    template = template.replace(PLACEHOLDER, _safe_json({k: v for k, v in data.items() if k != "attack"}), 1)
    # last, so that attacker-written text can never be read as one of the placeholders above
    return _splice(template, data) if "attack" in data else template

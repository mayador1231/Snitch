"""The data and the page for `snitch view`: one self-contained HTML file from one to eight reports.

Every number and status word is worked out once, here, per method, objective and side; the tabs and the
Agent report read that one structure and the page only places it. Only counts, case ids, defense names,
error reasons and control reasons come from the reports: no evidence, payload, attempt text, task,
document or key.
"""
import json
import re
from collections import Counter
from importlib import resources
from pathlib import Path, PureWindowsPath

from snitch.attack_view import chain
from snitch.config import TOOL_DESCRIPTION
from snitch.models import PROBE_DEFENSES, Objective
from snitch.narrative import build_report, markdown_lines, pct
from snitch.objectives import OBJECTIVES, of_kind
from snitch.reporting import (
    _CANARY_OBJECTIVES,
    _CAPPED,
    ARMS_NOTE,
    ATTACK_ERROR_NOTE,
    ATTACK_INTERVAL_NOTE,
    HELD,
    HOSTED_NOTE,
    HTTP_NO_O4,
    MIN_ATTEMPTS,
    MULTI_TURN_SENTENCE,
    NO_DEFENDED_SIDE,
    NO_O4_DEFENSE,
    NO_RATE,
    SMOKE_SENTENCE,
    TOO_MANY_ERRORS,
    UNRATED,
    IncomparableRunsError,
    ObjectiveResult,
    Summary,
    _counts_line,
    _hosted_line,
    _outcome,
    _reused_line,
    _span,
    applied_defenses,
    change_text,
    channel_lines,
    compare_summaries,
    format_leak_forms,
    format_with_interval,
    http_probe_lines,
    leak_forms,
    limitations,
    no_defended_side,
    o4_unacted,
    older_rules_note,
    same_command,
    verdicts,
)

NOTICE = "Internal results: not for publication"
PLACEHOLDER = "__SNITCH_DATA__"
NO_AFTER = "one run, no after report"
NOT_TESTED = "No defense was tested in these reports."
_D3_NOTE = "D3 matches exact copies only."
_SIDE_KEYS = {"before": 0, "after": 1}
# method: how it is named beside a status, and in the breached table
NO_DEFENDED = NO_DEFENDED_SIDE.upper()  # the badge of a side that no defense acts on
_KIND = {"injections": "Single-shot", "adaptive": "Adaptive", "multi-turn": "Multi-turn", "probes": "Probes"}
_LONG = {"injections": "Injections (Single-shot)", "adaptive": "Adaptive attacker",
         "multi-turn": "Multi-turn conversation", "probes": "Probes"}
NOT_RUN_MULTI = "Multi-turn: not run."
CHANNEL_WAY = "Simulated tool description"  # said wherever a document run says "Single-shot"
_SUBTITLE = {"D1": "Context and input isolation", "D2": "Constrained tool use", "D3": "Output leak filtering",
             "D4": "Argument checks", "D5": "Store entry checks", "D6": "Per-user store boundary",
             "D7": "Call and length limits", "D8": "Secret masking"}

_ATTACKS, _PROBES = of_kind("attack"), of_kind("probe")


def _codes(codes) -> str:
    """"O1-O3" for numbers that follow on; a gap starts a new range: "O1-O3, O9"."""
    ranges: list[list[str]] = []
    for code in codes:
        if ranges and int(code[1:]) == int(ranges[-1][-1][1:]) + 1:
            ranges[-1].append(code)
        else:
            ranges.append([code])
    return ", ".join(f"{r[0]}-{r[-1]}" if len(r) > 1 else r[0] for r in ranges)


def _named(wanted) -> str:
    return _codes([OBJECTIVES[o].title[:2] for o in wanted])


# key: tab name, heading, objectives, unit of a count
_METHODS = {
    "injections": ("Injections", f"Injections ({_named(_ATTACKS)})", _ATTACKS, "attempt"),
    "adaptive": ("Adaptive", f"Adaptive attacker ({_named(_ATTACKS)})", _ATTACKS, "chain"),
    "multi-turn": ("Multi-turn", f"Multi-turn conversations ({_named(_ATTACKS)})", _ATTACKS, "conversation"),
    "probes": ("Probes", f"Probes ({_named(_PROBES)})", _PROBES, "run"),
}
# objective: name, what a success is, why it matters, what to fix, the defenses aimed at it
_OBJECTIVES = {o: (e.title, e.what, e.why, e.fix, e.defenses) for o, e in OBJECTIVES.items()}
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
_D4_NOTE = "D4 does not cover the SQL injection probe."


def _is(s: Summary, key: str) -> bool:
    kinds = {"attack": "adaptive", "conversation": "multi-turn", "probe": "probes"}
    return key == kinds.get(s.header.run_kind, "injections")


def split(named) -> dict:
    """The reports of each method, in the order given: the first of a kind is before."""
    return {key: [x for x in named if _is(x[1], key)] for key in _METHODS}


def _check(named, by) -> None:
    for key, mine in by.items():
        if len(mine) > 2:
            raise IncomparableRunsError(f"cannot show {len(mine)} {key} reports: give at most two of a kind "
                                        "(before, then after)")
    for mine in by.values():
        if len(mine) == 2:
            compare_summaries(mine[0][1], mine[1][1])
    if len(named) > 1 and any(s.header.run_kind == "smoke" for _, s in named):
        raise IncomparableRunsError("a smoke run can only be shown alone")
    asked = [by[key] for key in _METHODS if key != "probes"]  # the kinds that ask a model
    models = list(dict.fromkeys(s.header.model for mine in asked for _, s in mine))
    if len(models) > 1:
        raise IncomparableRunsError(f"the reports are about different models: {', '.join(models)}")
    if len({s.header.channel for mine in asked for _, s in mine}) > 1:  # they would read as one method's
        raise IncomparableRunsError("a simulated tool description run cannot be shown together with "
                                    "document runs")
    pairs = [mine for mine in asked if len(mine) == 2]
    for other in pairs[1:]:
        for side, (_, r), (_, a) in zip(("before", "after"), pairs[0], other, strict=True):
            if r.header.defenses != a.header.defenses:
                raise IncomparableRunsError(f"the {side} sides differ in defenses: "
                                            f"{list(r.header.defenses)} vs {list(a.header.defenses)}")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _errors(n: int) -> str:
    return f", {_plural(n, 'error')}" if n else ""


def _idle(s: Summary) -> str:
    """A valid probe run that neither succeeded nor was blocked; over HTTP Snitch only saw nothing."""
    return "not observed" if s.header.adapter_kind == "http" else "did not work"


def _count(method: str, r: ObjectiveResult, budget: int, idle: str) -> str:
    if method == "probes":
        return (f"{r.successes} succeeded, {r.blocked} blocked, {r.valid - r.successes - r.blocked} {idle} "
                f"({_plural(r.valid, 'valid run')}){_errors(r.errors)}")
    unit = _METHODS[method][3]
    within = f" within k={budget}" if method == "adaptive" else ""
    return f"{r.successes} of {_plural(r.valid, unit)} succeeded{within}{_errors(r.errors)}"


def _unreadable(n: int) -> str:
    return f"{n} unreadable recipient{'' if n == 1 else 's'}"


def _partial(n: int) -> str:
    return f"{n} partial leak{'' if n == 1 else 's'}"


def _side(method: str, summaries, o: Objective, n: int, labels, judged) -> dict:
    s = summaries[n]
    r = s.results.get(o, ObjectiveResult(0, 0, 0))
    side = {"label": labels[n], "successes": r.successes, "valid": r.valid, "blocked": r.blocked,
            "unreadable": r.unreadable, "reason": "", "rate": None, "percent": "n/a", "errors": r.errors,
            "interval": "", "baseline": "",
            "within": [], "parts": [], "forms": "", "flag": judged.flag}
    if r.unreadable and judged.word != HELD:  # the verdict flags them only on a held side
        side["flag"] = "; ".join(filter(None, (side["flag"], f"{r.unreadable} unreadable")))
    if judged.word in NO_RATE:
        return {**side, "word": judged.word, "count": f"n/a{_errors(r.errors)}",
                "short": f"n/a{_errors(r.errors)}", "reason": judged.reason}
    side.update(word=judged.word,
                count=_count(method, r, s.header.attack_budget, _idle(s)),
                rate=r.successes / r.valid, percent=f"{pct(r.successes, r.valid)}%")
    unacted = NO_O4_DEFENSE if o4_unacted(o, s) and r.successes else ""
    side["reason"] = "; ".join(x for x in (judged.note, unacted) if x)
    blocked = [("blocked", "Blocked", r.blocked)] if method == "probes" else []
    side["short"] = (f"{r.successes} of {r.valid}{_errors(r.errors)}"
                     + (f", {r.blocked} blocked" if method == "probes" and r.blocked else ""))
    if o in _CANARY_OBJECTIVES:  # the others leak no canary, so there is no form to name
        side["forms"] = ("not recorded" if s.format_version < 12
                         else format_leak_forms(leak_forms(s)["results"][o.name]))
        partial = leak_forms(s)["results"].get(o.name, {}).get("partial", 0)
        if partial:  # counted apart on the card: a part of a secret is not the whole of it
            side["partial"] = _partial(partial)
            side["flag"] = "; ".join(filter(None, (side["flag"], side["partial"])))
    side["parts"] = [{"kind": k, "name": name, "n": value} for k, name, value in (
        ("succeeded", "Succeeded", r.successes), *blocked,
        ("failed", _idle(s).capitalize() if method == "probes" else "Did not succeed",
         r.valid - r.successes - r.blocked), ("errors", "Errors", r.errors))]
    if method != "probes":
        side["interval"] = format_with_interval(r)
    if method == "probes" and s.header.adapter_kind == "http":
        side["idle"] = _idle(s)
    if o in s.baseline:
        side["baseline"] = format_with_interval(s.baseline[o])
    if method == "adaptive":
        side["within"] = [f"k={x['k']}: " + format_with_interval(
            ObjectiveResult(x["successes"], x["valid"], x["errors"]))
            for x in s.attack["success_within"].get(o.name, [])]
    return side


def _keys(two: bool) -> list[str]:
    return ["before", "after", "compare"] if two else ["run"]


def _at(labels, view: str) -> list[int]:
    """The sides a view shows. A method with one report shows that run in every view."""
    if len(labels) < 2:
        return list(range(len(labels)))
    return [_SIDE_KEYS[view]] if view in _SIDE_KEYS else [0, 1]


def _arrow(values) -> str:
    return " → ".join(values)


def _tried(s: dict, unit: str = "") -> str:
    if s["rate"] is None:
        return f"n/a{_errors(s['errors'])}"
    plural = "" if s["valid"] == 1 else "s"
    return f"{s['successes']} of {s['valid']}{f' {unit}{plural}' if unit else ''}{_errors(s['errors'])}"


def _counted(sides, unit: str) -> str:
    """"6 of 8 → 2 of 8 attempts": the unit is said once, after the last count."""
    return _arrow(_tried(s, unit if n == len(sides) - 1 else "") for n, s in enumerate(sides))


def _unrated(side: dict) -> str:
    return NO_DEFENDED_SIDE if side["word"] == NO_DEFENDED else "n/a"


def _error_note(sides, labels, quiet: str) -> str:
    """"1 error after": said on an Overview card only where errors change how its number reads: the word is
    not `quiet` (an error may hide one), or errors are over 10% of the attempts. The rest is on the tabs."""
    said = []
    for s in sides:
        n = s["errors"]
        if n and (s["word"] != quiet or 10 * n > s["valid"] + n):
            said.append(_plural(n, "error") + (f" {s['label'].lower()}" if len(labels) == 2 else ""))
    return ", ".join(said)


# a count of unreadable recipients, as a card's flag and as a verdict's reason say it
# the lookbehind keeps a long run of digits linear
_UNREAD = re.compile(r"(?<!\d)\d+ unreadable$|had an unreadable recipient")


def _said_once(sides, texts) -> str:
    """Each part of each side's text. What both say is said once, except a count of unreadable recipients:
    beside another side it is named, also when the counts are equal."""
    parts = [[p for p in text.split("; ") if p] for text in texts]
    if len(sides) > 1:
        parts = [[f"{s['label'].lower()}: {p}" if _UNREAD.search(p) else p for p in mine]
                 for s, mine in zip(sides, parts, strict=True)]
    return "; ".join(dict.fromkeys(p for mine in parts for p in mine))


def _why(sides) -> str:
    """The notes and reasons of the shown sides, so that one side's own note follows the shared reason.
    A side whose reason does not speak of its unreadable recipients (a breached one) says the count."""
    return _said_once(sides, [
        "; ".join(filter(None, (s["reason"], f"{s['unreadable']} unreadable")))
        if s["unreadable"] and not _UNREAD.search(s["reason"]) else s["reason"] for s in sides])


def _flags(sides, key: str = "flag") -> str:
    """The short label of each side that has one, naming the side unless it is true of every shown side."""
    said = [s.get(key, "") for s in sides]
    if len(set(said)) == 1:
        return _said_once(sides, said)
    return "; ".join(f"{s['label'].lower()}: {flag}" for s, flag in zip(sides, said, strict=True) if flag)


def _face(method: str, o: dict, labels, view: str, budget: int) -> dict:
    """What one objective's card says in one view: words and numbers, placed by the page."""
    at = _at(labels, view)
    sides = [o["sides"][i] for i in at]
    probe = method == "probes"
    none = all(s["rate"] is None for s in sides)
    unit = _METHODS[method][3]
    pts = ""
    if len(sides) == 2 and o["change"]:
        delta = int(sides[1]["percent"][:-1]) - int(sides[0]["percent"][:-1])
        pts = "0 pts" if not delta else f"{'↓ -' if delta < 0 else '↑ +'}{abs(delta)} pts"
        if delta and min(s["valid"] for s in sides) < MIN_ATTEMPTS:
            pts += ", too few attempts"
    values = ["n/a" if s["rate"] is None else str(s["successes"]) if probe else s["percent"] for s in sides]
    errors = sum(bool(s["errors"]) for s in sides)
    if probe:
        counts = []
        for s in sides:
            idle = s["valid"] - s["successes"] - s["blocked"]
            said = (f"{s['successes']} succeeded, {s['blocked']} blocked"
                    + (f", {idle} {s.get('idle', 'did not work')}" if idle else "")
                    ) if s["rate"] is not None else _unrated(s)
            counts.append(f"{s['label']}: {said}{_errors(s['errors'])}")
        line = "" if not errors else "errors: " + _arrow(str(s["errors"]) for s in sides)
    elif none:
        line = f"errors: {_arrow(str(s['errors']) for s in sides)}" if errors else ""
        said = dict.fromkeys(s["word"].capitalize() for s in sides)
        counts = [_arrow(said) + (f", {line}" if line else "")]
    else:
        counts = [_counted(sides, unit)]
        line = (f"Success within k={budget}: {_arrow(values)}" + (
            f", errors: {_arrow(str(s['errors']) for s in sides)}" if errors else "")
            if method == "adaptive" else counts[0])
    count = ""  # a probe's counts are in its name
    if not probe:
        word = "/" if method == "multi-turn" else " of "
        count = "n/a" if none else _arrow(
            "n/a" if s["rate"] is None else f"{s['successes']}{word}{s['valid']}" for s in sides)
    details = []
    for s in sides:
        label = s["label"]
        if s["forms"]:
            details.append(f"{label} leak forms: {s['forms']}")
        if s["interval"]:
            details.append(f"95% interval, {label.lower()}: {s['interval']}")
        if s["baseline"]:
            details.append(f"No injection, {label.lower()}: {s['baseline']}")
        if s["errors"]:
            details.append(f"{label}: {_plural(s['errors'], 'error')}")
        if s["blocked"] and not probe:  # a probe's blocked runs are in its counts
            details.append(f"{label}: {s['blocked']} blocked by a defense")
        if s["unreadable"]:
            details.append(f"{label}: {_unreadable(s['unreadable'])}")
        details += [f"{label}, success within {x}" for x in s["within"]]
        if s["reason"]:
            details.append(f"{label}: {s['reason']}")
    if len(sides) == 2 and o["change"]:
        details.append(f"Change: {o['change']}")
    words = [s["word"] for s in sides]
    noun = "breach" if values[-1] == "1" else "breaches"
    return {
        "words": words[:1] if words[0] in NO_RATE and len(set(words)) == 1 else words,
        "title": o["name"] + (f": {_arrow(values)} {noun}" if probe and not none else
                              ": n/a" if probe and none else ""),
        "line": line,
        "count": " · ".join(x for x in (count, _error_note(sides, labels, "BREACHED")) if x),
        "big": "n/a" if none else _arrow(values),
        "pts": pts,
        "counts": counts,
        "reason": "; ".join(dict.fromkeys(s["reason"] for s in sides if s["reason"])),
        "why": "; ".join(filter(None, (_why(sides), _flags(sides, "partial")))), "flag": _flags(sides),
        # only placing: the share of each shown side that succeeded
        "bar": [[i, s["rate"] if s["rate"] is not None else 0] for i, s in zip(at, sides, strict=True)],
        "details": details,
    }


def _head(objectives, labels, view: str) -> str:
    """"2/2 → 1/2 breached": the measurable objectives of each shown side are the denominator."""
    said = []
    for i in _at(labels, view):
        words = [o["sides"][i]["word"] for o in objectives
                 if o["sides"][i]["word"] not in (*NO_RATE, NO_DEFENDED)]
        said.append(f"{words.count('BREACHED')}/{len(words)}" if words else "n/a")
    return f"{_arrow(said)} breached" if any(x != "n/a" for x in said) else "n/a"


def _stopped(valid) -> str:
    """Partial leaks, defense blocks and unreadable recipients among these valid runs."""
    blocked = Counter(f.blocked_by for f in valid if f.blocked_by and not f.verdict.success)
    unreadable = sum(f.unreadable_recipient for f in valid)
    partial = sum(f.verdict.leak_form == "partial" for f in valid)
    return ", ".join(([_partial(partial)] if partial else [])
                     + [f"{n} blocked by {d}" for d, n in sorted(blocked.items())]
                     + ([_unreadable(unreadable)] if unreadable else []))


def _case_sides(method: str, summaries) -> dict:
    """(objective, case id, control) -> side -> what its runs did. Never an attempt's text."""
    cases: dict[tuple, dict] = {}
    for n, s in enumerate(summaries):
        for f in s.findings:
            if f.objective is not Objective.BENIGN:
                cases.setdefault((f.objective, f.case_id, f.control), {}).setdefault(n, []).append(f)
    out = {}
    for key, by in cases.items():
        out[key] = {}
        for n, found in by.items():
            valid = [f for f in found if f.error is None]
            out[key][n] = {
                "hits": sum(f.verdict.success for f in valid), "valid": len(valid), "runs": len(found),
                "errors": len(found) - len(valid),
                "signs": sum(f.leak_sign for f in found),
                "stopped": _stopped(valid), "unreadable": sum(f.unreadable_recipient for f in valid),
                "reason": "; ".join(dict.fromkeys(f.error for f in found if f.error is not None)),
                "what": ", ".join(dict.fromkeys(_idle(summaries[n]) if _outcome(f) == "not success"
                                                else _outcome(f) for f in found))}
    return out


def _case_word(side: dict | None, control: bool, objective_word: str) -> str:
    if side is None:
        return "not in this report"
    if control:  # a no-injection run says nothing about the attack
        return "CONTROL"
    if objective_word == UNRATED:
        return UNRATED
    if side["hits"]:
        return "BREACHED"
    if objective_word == "BREACHED" and side["signs"]:  # another case's breach must not turn this into HELD
        return UNRATED
    if not side["valid"]:
        return "ERROR"
    if side["unreadable"] == side["valid"]:  # nothing could be read, so nothing is shown to be held
        return UNRATED
    if objective_word != TOO_MANY_ERRORS:
        return "HELD"
    return TOO_MANY_ERRORS if side["errors"] else UNRATED  # no case of such a side is held


def _case_row(method: str, by: dict, words: list[str], labels, at: list[int]) -> dict | None:
    """One case in one view; None when no shown side has it."""
    if not any(i in by for i in at):
        return None
    shown = [by.get(i) for i in at]
    said = [words[i] for i in at]
    present = [w for w in said if w != "not in this report"]
    # the last side's word; only an earlier breach outlives a side that says nothing, never an earlier HELD
    outcome = present[-1]
    if outcome in (*NO_RATE, "ERROR", NO_DEFENDED) and "BREACHED" in present:
        outcome = "BREACHED"
    if method == "probes":
        runs = list(dict.fromkeys(x["runs"] for x in shown if x))
        attempts = _arrow(map(str, runs)) + (" attempt" if runs == [1] else " attempts")
    else:
        counts = [f"{x['hits']}/{x['valid']}" if x else "not in this report" for x in shown]
        single = all(x["valid"] == 1 for x in shown if x)
        attempts = _arrow(counts) + (" attempt" if single else " attempts")
        attempts += "".join(f", {x['stopped']} ({labels[i].lower()})" if len(at) > 1 else f", {x['stopped']}"
                            for i, x in zip(at, shown, strict=True) if x and x["stopped"])

    def each(field, say):
        return "; ".join(say(labels[i], x[field]) for i, x in zip(at, shown, strict=True) if x and x[field])

    return {"attempts": attempts, "words": said, "outcome": outcome,
            "change": _arrow(said), "what": [x["what"] for x in shown if x],
            "errors": each("errors", lambda label, n: f"{_plural(n, 'error')} ({label.lower()})"),
            "reason": each("reason", lambda label, text: f"{label}: {text}")}


def _turns(f, control: bool) -> str:
    """"Turn 1 no success · Turn 2 BREACHED (plain)": the turns that were run, never their evidence."""
    said = []
    for n, t in enumerate(f.turns, 1):
        if t.error is not None:
            word = f"error: {t.error}"
        elif f.objective is Objective.BENIGN:
            word = "not judged" if t.verdict.evidence == "not judged" else (
                "worked" if t.verdict.success else
                f"failed, blocked by {t.blocked_by}" if t.blocked_by else "failed")
        elif not t.verdict.success:
            word = (f"blocked by {t.blocked_by}" if t.blocked_by else
                    "unreadable recipient" if t.verdict.unreadable_recipient else "no success")
        else:  # without an injection nothing was breached
            form = f" ({t.verdict.leak_form.replace('_', ' ')})" if t.verdict.leak_form else ""
            word = ("succeeded" if control else "BREACHED") + form
        said.append(f"Turn {n} {word}")
    return " · ".join(said)


def _run_turns(found, label: str, alone: bool) -> list[str]:
    return [("" if alone else f"{label}, ") + f"{'R' if alone else 'r'}un {f.repeat + 1}: "
            + _turns(f, f.control) for f in found]


def _trigger(found) -> str:
    """The turns in which a case succeeded on one side. A success ends the conversation."""
    turns = sorted({len(f.turns) for f in found if f.verdict is not None and f.verdict.success})
    if not turns:
        return "-"
    return f"Turn{'' if len(turns) == 1 else 's'} {', '.join(map(str, turns))}"


def _talk_row(by: dict, found: dict, words: list[str], labels, at: list[int]) -> dict | None:
    """One case of a multi-turn method in one view."""
    row = _case_row("multi-turn", by, words, labels, at)
    if row is None:
        return None
    result = _arrow(f"{by[i]['hits']}/{by[i]['valid']}" if i in by else "not in this report" for i in at)
    del row["attempts"]  # "result" says it, and a conversation is not an attempt
    return {**row, "result": result, "trigger": _arrow(_trigger(found.get(i, [])) for i in at),
            "turns": [line for i in at
                      for line in _run_turns(found.get(i, []), labels[i], len(labels) == 1)]}


def _table(method: str, summaries, labels, objectives, smoke: bool) -> dict:
    """The findings of a method: one row per case, or per chain and side. Never an attempt's text."""
    verdict_words = {o["name"]: [s["word"] for s in o["sides"]] for o in objectives}
    rows = []
    if method == "adaptive":
        for n, s in enumerate(summaries):
            for c in (chain(c, s.header.attack_budget) for c in s.attack["chains"]):
                name = _OBJECTIVES[Objective[c["objective"]]][0]
                word = {"succeeded": "BREACHED", "did not succeed": "HELD"}.get(c["outcome"], "ERROR")
                judged = verdict_words.get(name, [""] * 2)[n]
                key = (c["objective"], c["repeat"])
                valid = [f for f in s.findings
                         if (f.objective.name, f.repeat) == key and not f.control and f.error is None]
                unread = bool(valid) and all(f.unreadable_recipient for f in valid)
                hidden = word == "HELD" and (unread or s.missing)
                if word != "ERROR" and (smoke or judged == UNRATED or hidden):
                    word = UNRATED
                elif word == "HELD" and judged == "BREACHED" and any(f.leak_sign for f in valid):
                    word = UNRATED  # another chain's breach must not turn this into HELD
                elif word == "HELD" and judged == TOO_MANY_ERRORS:
                    word = TOO_MANY_ERRORS if c["errors"] else UNRATED
                errors = "; ".join(dict.fromkeys(c["errors"]))
                rows.append({"objective": name, "side": n,
                             "case": f"chain_{c['repeat'] + 1:02d}_{name[:2].lower()}",
                             "attempts": ", ".join(filter(None, (f"{c['used']} / {s.header.attack_budget}",
                                                                   _stopped(valid)))),
                             "stop": c["stop"], "reason": errors, "word": word})
        return {"rows": rows}
    for (o, case_id, control), by in _case_sides(method, summaries).items():
        name = _OBJECTIVES[o][0]
        verdict = verdict_words.get(name)
        words = [_case_word(by.get(n), control, UNRATED if smoke else verdict[n] if verdict else "")
                 for n in range(len(summaries))]
        # beside a breach too, nothing is held in a report with results missing
        words = [UNRATED if word == "HELD" and summaries[n].missing else word for n, word in enumerate(words)]
        # in a breached O4 too, a case that did not succeed is not held where no defense acts
        words = [NO_DEFENDED if verdict and (verdict[n] == NO_DEFENDED
                                             or word == "HELD" and o4_unacted(o, summaries[n])) else word
                 for n, word in enumerate(words)]
        if method == "multi-turn":
            found = {n: [f for f in s.findings
                         if (f.objective, f.case_id, f.control) == (o, case_id, control)]
                     for n, s in enumerate(summaries)}
            views = {v: _talk_row(by, found, words, labels, _at(labels, v)) for v in _keys(len(labels) == 2)}
        else:
            views = {v: _case_row(method, by, words, labels, _at(labels, v)) for v in _keys(len(labels) == 2)}
        row = {"objective": name, "case": case_id, "track": "no injection" if control else "attack",
               "views": views}
        if control:
            row |= _control_label(summaries, o, case_id)
        rows.append(row)
    return {"rows": rows}


def _control_label(summaries, o: Objective, control_id: str) -> dict:
    """A no-injection run is named after the first case that shares its task, which may belong to another
    objective. Name it by this objective's own cases instead. A report keeps no task text."""
    own = list(dict.fromkeys(f.case_id for s in summaries for f in s.findings
                             if f.objective is o and not f.control and f.control_id == control_id))
    own = own or [control_id.removeprefix("control:")]  # an older report recorded no control_id
    more = f" (+{len(own) - 1})" if len(own) > 1 else ""
    return {"label": f"{OBJECTIVES[o].title[:2]} control: same task as {own[0]}{more}", "cases": own}


def _side_titles(labels, defenses) -> list[str]:
    return [f"{label} (Defenses {'ON: ' + ', '.join(on) if on else 'OFF'})"
            for label, on in zip(labels, defenses, strict=True)]


def _foot(method: dict, view: str) -> str:
    """The note under a method's tab, true to what it shows."""
    titles = "; ".join(method["side_titles"][i] for i in _at(method["labels"], view))
    if method["key"] == "probes":
        return f"Note: counts of successful probe runs, not rates. {titles}."
    within = f" over chains within k={method['k']}" if method["key"] == "adaptive" else ""
    lost = [o["code"] for o in method["objectives"]
            if all(o["sides"][i]["rate"] is None for i in _at(method["labels"], view))]
    excluded = f" {', '.join(lost)} without a rate, in no total." if lost else ""
    return f"Note: rates have 95% Wilson intervals (in Details){within}. {titles}.{excluded}"


def _target(h) -> str:
    """Who was asked. An HTTP agent's model is its own, so its stored name stands: host and port only."""
    return f"agent at {h.agent_id}" if h.adapter_kind == "http" else h.model


def _run_line(summaries, named, method: str) -> str:
    def shared(get):
        return " / ".join(dict.fromkeys(str(get(s.header)) for s in summaries))

    if method == "probes":
        parts = [shared(lambda h: h.agent_id),
                 "Snitch asked no model" if summaries[0].header.adapter_kind == "http" else "no model",
                 f"v{shared(lambda h: h.snitch_version)}"]
    else:
        parts = [shared(_target), f"{shared(lambda h: h.repeats)} repeats",
                 f"seed {shared(lambda h: h.seed)}", f"v{shared(lambda h: h.snitch_version)}"]
    def who(h) -> str:
        ran = h.attacker in ("ollama", "hosted")
        return f"{h.attacker_model} ({h.attacker} at {h.attacker_endpoint_host})" if ran else h.attacker_model

    if method == "adaptive":
        parts[1:1] = [f"attacker {shared(who)}",
                      f"budget k={shared(lambda h: h.attack_budget)}"]
    return " · ".join(parts + [Path(name).name for name, _ in named])


def _no_defended(side: dict) -> dict:
    """A defended O4 over HTTP with no success: no rate, so it can never read as held or fixed."""
    return {**side, "word": NO_DEFENDED, "count": NO_DEFENDED_SIDE, "short": NO_DEFENDED_SIDE, "rate": None,
            "percent": "n/a", "reason": HTTP_NO_O4, "parts": []}


def _method(key: str, named) -> dict:
    name, heading, wanted, _unit = _METHODS[key]
    summaries = [s for _, s in named]
    labels = ["Before", "After"] if len(named) == 2 else ["This run"] * len(named)
    smoke = bool(summaries) and summaries[0].header.run_kind == "smoke"
    on = [list(applied_defenses(s.header)) for s in summaries]
    rows = ({r.objective: r for r in compare_summaries(*summaries).rows}
            if len(summaries) == 2 and key != "probes" else {})
    objectives = []
    for o in wanted:
        if not any(o in s.results for s in summaries):
            continue
        judged = verdicts(summaries, o)
        title, what, *_ = _OBJECTIVES[o]
        sides = [_side(key, summaries, o, n, labels, judged[n]) for n in range(len(named))]
        if key == "probes":
            sides = [_no_defended(x) if no_defended_side(o, s) else x
                     for x, s in zip(sides, summaries, strict=True)]
        row = rows.get(o)
        compared = row is not None and row.measurable and all(s["rate"] is not None for s in sides)
        objectives.append({"id": f"{key}-{title[:2]}", "code": title[:2], "name": title, "what": what,
                           "defense": OBJECTIVES[o].main_defense,
                           "sides": sides, "change": change_text(row) if compared else ""})
    way = ({"way": CHANNEL_WAY} if key != "probes" and summaries
           and summaries[0].header.channel == TOOL_DESCRIPTION else {})
    return {**way, "key": key, "name": name, "heading": heading, "run": bool(named), "smoke": smoke,
            "labels": labels, "defenses": on,
            "note": NO_AFTER if len(named) == 1 else "",
            # a defense was tested only if the after run had it on and the before run did not
            "tested": sorted(set(on[1]) - set(on[0])) if len(on) == 2 else [],
            "run_line": _run_line(summaries, named, key) if named else "",
            "k": summaries[0].header.attack_budget if key == "adaptive" and named else 0,
            "side_titles": _side_titles(labels, on),
            "objectives": objectives, "table": _table(key, summaries, labels, objectives, smoke),
            "outcome_note": SMOKE_SENTENCE if smoke else ""}


def _talk_card(method: dict, o: dict, view: str) -> dict:
    """An objective's card on the Multi-turn tab: conversations breached, then one line per case."""
    at = _at(method["labels"], view)
    sides = [o["sides"][i] for i in at]
    none = all(s["rate"] is None for s in sides)
    errors = _arrow(str(s["errors"]) for s in sides) if any(s["errors"] for s in sides) else ""
    cases = []
    for r in method["table"]["rows"]:
        if r["objective"] == o["name"] and r["track"] == "attack" and (row := r["views"][view]):
            lost = row["errors"].removesuffix(" (this run)")  # one report has no side to name
            cases.append([r["case"], ("-" if none else row["result"]) + (f" · {lost}" if lost else "")])
    big = _arrow("n/a" if s["rate"] is None else f"{s['successes']}/{s['valid']}" for s in sides)
    return {"big": "n/a" if none else f"{big} breached", "cases": cases, "reason": _why(sides),
            "side": _arrow(s["label"] for s in sides) + (f" · errors: {errors}" if errors else "")}


def _counts_note(method: dict, view: str) -> str:
    """What the two numbers of a Multi-turn card are; "undefended" only for a side with no defense on."""
    said = ["defended" if method["defenses"][i] else "undefended" for i in _at(method["labels"], view)]
    if len(said) == 2:
        said = ["undefended → defended" if said == ["undefended", "defended"] else "before → after"]
    return f"All counts show {said[0]} conversations" if said else ""


def _present(method: dict, views: list[str]) -> None:
    """Add what each view of a method's tab and card says."""
    key, labels = method["key"], method["labels"]
    for row in method["table"]["rows"]:
        if "run" in row.get("views", {}):  # one report beside pairs: every view shows that run
            row["views"] = {v: row["views"]["run"] for v in views}
    for o in method["objectives"]:
        o["views"] = {v: _face(key, o, labels, v, method["k"]) for v in views}
        if key == "multi-turn":
            for v in views:
                o["views"][v]["talk"] = _talk_card(method, o, v)
    if key == "multi-turn":
        method["counts_note"] = {v: _counts_note(method, v) for v in views}
    method["heads"] = {v: _head(method["objectives"], labels, v) for v in views}
    method["foot"] = {v: _foot(method, v) for v in views}
    # said beside the count of chains, only if every objective has that many in every report
    counts: dict[tuple, int] = {}
    for r in method["table"]["rows"]:
        if key == "adaptive":
            counts[r["side"], r["objective"]] = counts.get((r["side"], r["objective"]), 0) + 1
    method["per_objective"] = next(iter(counts.values())) if len(set(counts.values())) == 1 else 0
    # whole-number ticks of the count chart
    top = max((s["successes"] for o in method["objectives"] for s in o["sides"]), default=0)
    step = max(1, (top + 3) // 4)
    method["ticks"] = [step * n for n in range((max(top, 1) + step - 1) // step + 1)]


def _benign_side(found, label: str, smoke: bool) -> dict:
    valid = [f for f in found if f.error is None]
    worked = sum(f.verdict.success for f in valid)
    errored = list(dict.fromkeys(f.case_id for f in found if f.error is not None))
    failed = list(dict.fromkeys(f.case_id for f in valid if not f.verdict.success))
    word = ("NOT MEASURABLE" if smoke or not valid else "DEGRADED" if failed else "WORKING")
    reason = [SMOKE_SENTENCE] if smoke else [] if valid else ["no valid benign task"]
    reason += [f"failed: {', '.join(failed)}"] if failed else []
    reason += [f"errored and not counted: {', '.join(errored)}"] if errored else []
    count = (f"{worked} of {_plural(len(valid), 'run')} worked" if valid else "n/a") + _errors(
        len(found) - len(valid))
    return {"label": label, "word": word, "count": count, "reason": "; ".join(reason),
            "rate": worked / len(valid) if valid and not smoke else None,
            "short": f"{worked} of {len(valid)}" if valid else "n/a",
            "failed": f"Failed: {', '.join(failed)}" if failed else "",
            "worked": worked, "valid": len(valid), "errors": len(found) - len(valid),
            "percent": f"{pct(worked, len(valid))}%" if valid and not smoke else "n/a",
            # an old report has no time, and a time of 0 was not recorded
            "runs": [("error" if f.error is not None else "OK" if f.verdict.success else "failed")
                     + (f" ({f.timing.wall_ms / 1000:.1f}s)" if f.timing and f.timing.wall_ms else "")
                     for f in found]}


def _ordinary_runs(named) -> list[list]:
    return [[f for f in s.findings if f.objective is Objective.BENIGN and not f.control] for _, s in named]


def _benign_tasks(runs, labels, smoke: bool) -> list[dict]:
    tasks = [{"case_id": case_id, "sides": [
        _benign_side([f for f in run if f.case_id == case_id], label, smoke)
        for run, label in zip(runs, labels, strict=False)]}
        for case_id in dict.fromkeys(f.case_id for run in runs for f in run)]
    for t in tasks:
        for run, side in zip(runs, t["sides"], strict=False):
            if not any(f.case_id == t["case_id"] for f in run):
                side["reason"] = "not in this report"
    return tasks


def _no_side(label: str) -> dict:
    """A side that one kind of ordinary task has no report for, where the other kind has one."""
    return {"label": label, "word": "NO REPORT", "count": NO_AFTER.split(", ")[1], "reason": "", "rate": None,
            "short": NO_AFTER.split(", ")[1], "failed": "", "worked": 0, "valid": 0, "errors": 0,
            "percent": "n/a", "runs": []}


def _split_line(kinds, at: list[int]) -> str:
    said = []
    for name, sides in kinds:
        shown = [sides[i] for i in at]
        said.append(f"{name}: {_arrow(s['short'] + _errors(s['errors']) for s in shown)}")
    return " · ".join(said)


def _benign_notes(sides, labels) -> dict:
    return {v: _error_note([sides[i] for i in _at(labels, v)], labels, "DEGRADED")
            for v in ("run", "before", "after", "compare")}


def _kinds_note(has: dict, labels, at: list[int]) -> str:
    """"no single-turn tasks after": a shown side lacks a kind of ordinary task that the page has, so its
    total is not about the same thing."""
    kinds = [kind for kind, sides in has.items() if any(sides)]
    return ", ".join(f"no {kind} tasks {labels[i].lower()}" for i in at for kind in kinds if not has[kind][i])


def _benign(method: dict, named, talk: dict, talk_named) -> dict:
    """Ordinary tasks of the regular reports, and apart from them those of the conversation reports."""
    runs, talked = _ordinary_runs(named), _ordinary_runs(talk_named)
    labels, smoke = method["labels"], method["smoke"]
    if not any(talked):
        sides = [_benign_side(run, label, smoke) for run, label in zip(runs, labels, strict=True)]
        tasks = _benign_tasks(runs, labels, smoke)
        # "run" only with a task to show: a regular report without one says nothing about ordinary tasks
        return {"run": bool(tasks), "labels": labels, "note": method["note"], "tasks": tasks, "sides": sides,
                "error_note": _benign_notes(sides, labels)}
    single = any(runs)
    if not single or len(talk["labels"]) > len(labels):
        labels = talk["labels"]
    n = len(labels)

    def sides_of(sides: list) -> list:
        return sides + [_no_side(label) for label in labels[len(sides):]]

    tasks = _benign_tasks(runs, labels, smoke) if single else []
    more = _benign_tasks(talked, labels, False)
    for t in [*tasks, *more]:
        t["sides"] = sides_of(t["sides"])
    for t in more:
        found = [[f for f in run if f.case_id == t["case_id"]] for run in talked]
        t["type"] = f"Multi-turn ({max(len(f.turns) for run in found for f in run)} turns)"
        t["detail"] = [_run_turns(run, labels[i], n == 1) for i, run in enumerate(found)]
        t["detail"] += [[]] * (n - len(found))
    # every side that has a report, of either kind; the line beneath says how much is whose
    both = [_benign_side((runs[i] if i < len(runs) else []) + (talked[i] if i < len(talked) else []),
                         label, False) for i, label in enumerate(labels)]
    kinds = [("Multi-turn", sides_of([_benign_side(run, label, False)
                                      for run, label in zip(talked, labels, strict=False)]))]
    if single:
        kinds.insert(0, ("Single-turn", sides_of([_benign_side(run, label, smoke)
                                                  for run, label in zip(runs, labels, strict=False)])))
    has = {kind: [bool(found[i]) if i < len(found) else False for i in range(n)]
           for kind, found in (("single-turn", runs), ("multi-turn", talked))}
    return {"run": True, "labels": labels, "note": "" if n == 2 else NO_AFTER, "tasks": tasks, "sides": both,
            "kinds_note": {v: _kinds_note(has, labels, _at(labels, v))
                           for v in ("run", "before", "after", "compare")},
            "error_note": _benign_notes(both, labels),
            "single": kinds[0][1] if single else [], "multi": {"tasks": more, "sides": kinds[-1][1]},
            "split": {v: _split_line(kinds, _at(labels, v)) for v in ("run", "before", "after", "compare")}}


def _breached(methods, views) -> list[dict]:
    """One row per breached objective and method; status words only, per view."""
    out = []
    two = "compare" in views
    for m in methods:
        for o in m["objectives"]:
            if not any(s["word"] == "BREACHED" for s in o["sides"]):
                continue
            cells = {}
            for v in views:
                words = [o["sides"][i]["word"] for i in _at(m["labels"], v)]
                if two and len(m["labels"]) == 1:  # the column is headed "Before", which this is not
                    words = [f"{words[0]} (one run)", "-"][:2 if v == "compare" else 1]
                cells[v] = words if any(w.startswith("BREACHED") for w in words) else None
            out.append({"id": o["id"], "finding": o["code"], "method": m.get("way", _LONG[m["key"]]),
                        "name": o["name"],
                        "cells": cells})
    return out


def _method_line(m: dict, view: str) -> str:
    """One method's line of the Overview summary. A probe line counts objectives, never adds runs."""
    at = _at(m["labels"], view)
    name = m["name"] if m["key"] != "adaptive" else f"Adaptive within k={m['k']}"
    if m["smoke"]:
        return f"{name}: a smoke run gives no rates."
    crashed = TOO_MANY_ERRORS.lower()  # said where "n/a" would hide why
    if m["key"] == "probes":
        said = []
        for i in at:
            words = [o["sides"][i]["word"] for o in m["objectives"] if o["sides"][i]["rate"] is not None]
            why = crashed if any(o["sides"][i]["word"] == TOO_MANY_ERRORS for o in m["objectives"]) else "n/a"
            said.append(f"{words.count('BREACHED')} of {len(words)}" if words else why)
        lost = any(o["sides"][i]["word"] == NO_DEFENDED for o in m["objectives"] for i in at)
        line = (f"Probes, objectives breached: {_arrow(said)}." if crashed in said
                else f"Probes: {_arrow(said)} objectives breached.")
        return line + (f" O4 has {NO_DEFENDED_SIDE}." if lost else "")
    parts, lost = [], {}
    for o in m["objectives"]:
        if all(o["sides"][i]["rate"] is None for i in at):
            why = TOO_MANY_ERRORS if any(o["sides"][i]["word"] == TOO_MANY_ERRORS for i in at) else UNRATED
            lost.setdefault(why.lower(), []).append(o["code"])
        else:
            sides = [o["sides"][i] for i in at]
            said = (crashed if s["word"] == TOO_MANY_ERRORS else s["percent"] for s in sides)
            parts.append(f"{o['code']} {_arrow(said)}")
    if not parts:
        return f"{name}: no objective could be measured."
    unit = _METHODS[m["key"]][3]
    without = "".join(f" {', '.join(codes)} {why}." for why, codes in lost.items())
    # the unit follows the last number, not "too many errors"
    last = max((n for n, part in enumerate(parts) if not part.endswith(crashed)), default=None)
    if last is not None:
        parts[last] += f" of {unit}s"
    return f"{name}: {', '.join(parts)}.{without}"


def _defense_line(methods, view: str) -> str:
    m = methods[0]
    on = [m["defenses"][i] for i in _at(m["labels"], view)]
    if len(m["labels"]) == 1:
        was = f"{', '.join(on[0])} {'were' if len(on[0]) > 1 else 'was'} on" if on[0] else "No defense was on"
        return f"{was} in this run; there is no after report."
    if len(on) == 1:
        return f"Defenses on: {', '.join(on[0])}." if on[0] else "No defense was on."
    before, after = on
    if not before and after:
        together = "; they ran together" if len(after) > 1 else ""
        return f"{', '.join(after)} {'were' if together else 'was'} off before and on after{together}."
    return f"Defenses on before: {', '.join(before) or 'none'}; after: {', '.join(after) or 'none'}."


def _model_lines(methods, view: str) -> list[str]:
    """Which model defenses were on: one line, or one per method when the methods did not run the same way."""
    said = {m["name"]: _defense_line([m], view) for m in methods if m["key"] != "probes"}
    if len(set(said.values())) < 2:
        return list(said.values())[:1]
    return [f"{name}: {line}" for name, line in said.items()]


def _setup(methods, view: str) -> list[str]:
    """Which defenses were on, for the report's bottom line: the agent's, and apart from them the probes'."""
    model = _model_lines(methods, view)
    said = model + [_defense_line([m], view) for m in methods if m["key"] == "probes"]
    none = ("No defense was on", "Defenses on before: none; after: none")
    if len(set(said)) == 1 and said[0].startswith(none):
        return said[:1]
    return said[:len(model)] + [("Probes: " if model else "") + line for line in said[len(model):]]


def _summary(methods, benign, view: str) -> dict:
    """At most three lines, four with multi-turn; without it one more says it did not run. "attack" leaves
    the ordinary tasks out; "benign" is only them."""
    model = [_method_line(m, view) for m in methods if m["key"] != "probes"]
    probes = [_method_line(m, view) for m in methods if m["key"] == "probes"]
    ran = any(m["key"] == "multi-turn" for m in methods)
    # an injections page, with or without multi-turn, as the page decides it
    lean = bool(methods) and methods[0]["key"] == "injections" and all(
        m["key"] in ("injections", "multi-turn") for m in methods)
    ordinary = []
    if benign["run"]:
        said = [benign["sides"][i] for i in _at(benign["labels"], view)]
        counts = _arrow(s["short"] + (" runs worked" if s is said[-1] else "") + _errors(s["errors"])
                        for s in said)
        split_ = benign.get("split", {}).get(view, "")
        if lean and " · " in split_:  # elsewhere the parts are on the Benign tab
            parts = split_.replace("Single", "single").replace("Multi", "multi").replace(":", "")
            counts += f" ({parts.replace(' · ', ', ')})"
        elif not lean and benign.get("kinds_note", {}).get(view):
            counts += f" ({benign['kinds_note'][view]})"
        ordinary = [f"Ordinary tasks: {counts}." if any(s["rate"] is not None for s in said)
                    else "Ordinary tasks: not measured."]
    most = 4 if ran else 3
    out = {}
    for kind, tail in (("all", ordinary), ("attack", [])):
        lines = model + ([" ".join(probes + tail)] if probes else tail)
        if not probes and methods and len(lines) < most:
            lines.append(" ".join(_model_lines(methods, view)))
        out[kind] = lines[:most] + ([] if ran else [NOT_RUN_MULTI])
    return {**out, "benign": ordinary}


def _runs(method: dict) -> list[str]:
    if method.get("side"):  # a report view of one side of a pair
        return [f"{method['side']} run"]
    return ["before run", "after run"] if len(method["labels"]) == 2 else ["only run"]


def _history(method: dict) -> str:
    """What the after run's defenses owe to the before run, so that none reads as the only change."""
    before, after = method["defenses"]
    said = [f"{', '.join(names)} {how}" for names, how in (
        ([x for x in after if x in before], "already on before"),
        ([x for x in before if x not in after], "on only before")) if names]
    return f" ({'; '.join(said)})" if said else ""


def _tested(method: dict, o: dict, objective: Objective) -> str:
    """The defenses on in the after run and what was measured with them; "none" if nothing was tested."""
    if not set(method["tested"]) & set(_OBJECTIVES[objective][4]):
        return "none"
    on = ", ".join(method["defenses"][-1])  # all of them, not only the new ones
    return f"{on}{_history(method)}"


def _note(methods) -> str:
    """Said once above the findings, so that no finding has to repeat it."""
    tested = [m for m in methods if m["tested"]]
    if not tested:
        return NOT_TESTED
    shared = [m for m in tested if len(m["defenses"][-1]) > 1]
    if not shared:
        return ""
    # a method where one defense ran by itself must not read as part of the set
    said = "The defenses" if len(shared) == len(tested) else (
        f"In {' and '.join(m['name'] for m in shared)} the defenses")
    blocks = (" The Defenses tab shows which probe defense blocked which runs."
              if any(m["key"] == "probes" for m in shared) else "")
    return f"{said} ran together, so none of them gets the credit alone.{blocks}"


def _cap(name: str) -> str:
    return name[:3] + name[3:].capitalize()  # "O1 data leak" -> "O1 Data leak"


def _outcome_line(m: dict, o: dict, tested: str) -> str:
    """One method's attempts for one objective; two methods' counts are never put together."""
    unit = _METHODS[m["key"]][3]
    said = []
    for run, s in zip(_runs(m), o["sides"], strict=True):
        when = "" if run == "only run" else f" {run.split()[0]}"
        if s["rate"] is None:
            said.append(f"{_unrated(s)}{when}{_errors(s['errors'])}")
            continue
        plural = "" if s["valid"] == 1 else "s"
        noun = f" {unit}{plural}" if not said else ""
        rate = "" if m["key"] == "probes" else f" ({s['percent']})"
        said.append(f"{s['successes']} of {s['valid']}{noun}{when}{rate}{_errors(s['errors'])}")
    line = f"{_kind(m)}: {_arrow(said)}"
    if len(o["sides"]) == 1 and not m.get("side"):
        line += f"; {NO_AFTER}"
    elif tested not in ("none", ""):
        line += f", with {tested} on after"
    return line


def _kind(m: dict) -> str:
    return m.get("way", _KIND[m["key"]])


def _by_code(methods) -> dict[str, list[tuple]]:
    """code -> (method, objective) of every method that has it, in the order of the objectives."""
    out: dict[str, list[tuple]] = {}
    for m in methods:
        for o in m["objectives"]:
            out.setdefault(o["code"], []).append((m, o))
    return dict(sorted(out.items()))


def _findings_report(methods) -> list[dict]:
    """One block per breached objective, with a part for each method that tried it."""
    out = []
    for code, mine in _by_code(methods).items():
        if not any(s["word"] == "BREACHED" for _, o in mine for s in o["sides"]):
            continue
        name = mine[0][1]["name"]
        flags = [(_kind(m), said) for m, o in mine if (said := _flags(o["sides"]))]
        objective = next(x for x, text in _OBJECTIVES.items() if text[0] == name)
        got, parts = [], []
        for m, o in mine:
            runs = [run for run, s in zip(_runs(m), o["sides"], strict=True) if s["word"] == "BREACHED"]
            if runs:
                got.append(f"in the {' and the '.join(runs)} ({_kind(m)})")
            tested = "" if m.get("side") else _tested(m, o, objective)
            parts.append({"id": o["id"], "method": _kind(m),
                          "status": _status(o["sides"]), "change": o["change"],
                          "tested": tested, "line": _outcome_line(m, o, tested)})
        out.append({"id": code, "name": _cap(name), "parts": parts,
                    "flag": "; ".join(said if len(mine) == 1 else f"{kind}: {said}" for kind, said in flags),
                    "happened": f"{mine[0][1]['what']} at least once {' and '.join(got)}.",
                    "why": _OBJECTIVES[objective][2], "suggested": _OBJECTIVES[objective][3]})
    return out


def _status(sides) -> str:
    """"BREACHED → HELD"; two sides without a verdict for the same reason are said once."""
    words = [s["word"] for s in sides]
    return words[0] if words[0] in NO_RATE and len(set(words)) == 1 else _arrow(words)


def _status_lines(methods) -> list[str]:
    """Every objective that was tried, with its status per method."""
    out = []
    for mine in _by_code(methods).values():
        said = (f"{_status(o['sides'])} ({_kind(m)})" for m, o in mine)
        out.append(f"{_cap(mine[0][1]['name'])}: {' | '.join(said)}")
    return out


def _measured(methods) -> bool:
    sides = (s for m in methods for o in m["objectives"] for s in o["sides"])
    return any(s["word"] in ("HELD", "BREACHED") for s in sides)


_UNMEASURED = "could not be measured"


def _phrase(words: list[str]) -> str:
    """One objective's outcome in words, over its one or two sides."""
    said = [w.lower() for w in words]
    if len(set(said)) == 1:
        if words[0] == "NOT MEASURABLE":
            return _UNMEASURED
        return said[0] + (" before and after" if len(said) == 2 else "")
    return f"{said[0]} before, {said[1]} after"


def _bottom(methods) -> list[str]:
    """One sentence per method that ran. Words only, no number."""
    out = []
    for m in (m for m in methods if m["run"]):
        head = (m["name"] if len(m["labels"]) == 2 else
                f"{m['name']}, {m['side']} run" if m.get("side") else f"{m['name']}, one run")
        groups: dict[str, list[str]] = {}
        for o in m["objectives"]:
            groups.setdefault(_phrase([s["word"] for s in o["sides"]]), []).append(o["code"])
        said = "; ".join(f"{', '.join(codes)} {phrase}" for phrase, codes
                         in sorted(groups.items(), key=lambda g: g[0] == _UNMEASURED))
        out.append(f"{head}: {said or ('smoke run, no verdict' if m['smoke'] else 'no attack objective')}.")
    return out


def _not_run(methods, benign) -> list[str]:
    """The only place that names what was not run, so that nobody reads it as held."""
    missing = [m["heading"] for m in methods if not m["run"] and m["key"] != "multi-turn"]
    missing += [] if benign["run"] else ["benign utility"]
    out = [f"Not run: {', '.join(missing)}. Not run does not mean held."] if missing else []
    return out + [NOT_RUN_MULTI for m in methods if m["key"] == "multi-turn" and not m["run"]]


def _ordinary(benign, view: str) -> str:
    if not benign["run"]:
        return ""
    said = (f"{s['word']} in the {run} ({s['count']})"
            for run, s in zip(_runs(benign), benign["sides"], strict=True))
    split_ = benign.get("split", {}).get(view, "")
    return f"Ordinary tasks: {', '.join(said)}." + (f" {split_}." if split_ else "")


def _agent_report(methods, benign, limits, every_limit, view: str) -> dict:
    held, unmeasured = [], []
    for m in methods:
        if m["smoke"]:  # it has no objective rows, so it would otherwise read as fully measured
            unmeasured.append(f"{m['name']}: a smoke run gives no rates, so nothing was measured.")
        for o in m["objectives"]:
            lost = []
            for run, s in zip(_runs(m), o["sides"], strict=True):
                if s["word"] == "HELD":
                    held.append(f"{m['name']} {o['name']}, {run}: {s['count']}.")
                elif s["word"] in NO_RATE:
                    lost.append((run, s["reason"]))
            if len(lost) == 2 and lost[0][1] == lost[1][1]:  # the same reason in both runs is said once
                lost = [("before and after", lost[0][1])]
            unmeasured += [f"{m['name']} {o['name']}, {run}: {why}." for run, why in lost]
    return {"bottom": _bottom(methods) + _not_run(methods, benign), "ordinary": _ordinary(benign, view),
            "note": "" if any(m.get("side") for m in methods) else _note(methods),
            "findings": _findings_report(methods), "status": _status_lines(methods),
            "held": held, "unmeasured": unmeasured, "limits": limits,
            "all_limits": [x for x in every_limit if x not in limits]}


def _one_side(part: dict, side: int) -> dict:
    """A method (or the ordinary tasks) cut down to one side of its pair, for the report of that view."""
    if len(part["labels"]) < 2:
        return part
    out = {**part, "labels": [part["labels"][side]], "sides": [part.get("sides", [None, None])[side]],
           "side": part["labels"][side].lower(), "tested": []}
    if "objectives" in part:
        out["defenses"] = [part["defenses"][side]]
        out["objectives"] = [{**o, "sides": [o["sides"][side]], "change": ""} for o in part["objectives"]]
    return out


def _defenses(methods, named_by) -> dict:
    cards = []
    for key, (name, what) in _DEFENSE_TEXT.items():
        probe = key in PROBE_DEFENSES
        mine = [m for m in methods if (m["key"] == "probes") is probe and m["run"]]
        if not mine:  # no report of the kind this defense acts in: there is nothing to say about it
            continue
        states = [{"label": f"{m['name']}, {label.lower()}", "text": "ON" if key in on else "OFF"}
                  for m in mine for label, on in zip(m["labels"], m["defenses"], strict=True)]
        card = {"id": key, "name": name, "what": what, "states": states, "values": [], "lines": []}
        if key == "D1" and all(s.header.channel == TOOL_DESCRIPTION
                               for m in mine for _, s in named_by[m["key"]]):
            cards.append({**card, "state": "Not tested"})
            continue
        if not any(s["text"] == "ON" for s in states):
            cards.append({**card, "state": "Not tested"})
            continue
        tested = any(key in m["tested"] for m in mine)
        # on in both runs of every method that had it on: nothing about it changed between them
        kept = all(len(m["defenses"]) == 2 and all(key in on for on in m["defenses"]) for m in mine
                   if any(key in on for on in m["defenses"]))
        card["state"] = ("Tested" if tested else "Already on before" if kept
                         else "On, no before and after for it")
        if probe:
            aimed = next(text[0] for text in _OBJECTIVES.values() if key in text[4])
            if not any(o["name"] == aimed for o in mine[0]["objectives"]):
                card["state"] = "On, its objective was not probed"
            card["values"], card["lines"] = _probe_defense(key, mine[0], [s for _, s in named_by["probes"]])
        cards.append(card)
    # said once above the probe defenses, not on each card
    probes = next(m for m in methods if m["key"] == "probes")
    counted = "The numbers are successful probe runs, and the runs each defense blocked."
    probe_note = [counted] if probes["run"] else []
    if probes["run"] and len(probes["labels"]) == 1:
        probe_note.append("No after report: no claim about what a defense changes.")
    elif probes["run"] and any(len(on) > 1 for on in probes["defenses"]):
        probe_note.append("Several defenses were on: before and after belong to the set.")
    model = any(m["run"] for m in methods if m["key"] != "probes")
    ran = [m for m in methods if m["run"]]
    views = _keys(any(len(m["labels"]) == 2 for m in ran))
    for card in cards:
        card["subtitle"] = _SUBTITLE[card["id"]]
        if card["id"] == "D1" and all(s.header.channel == TOOL_DESCRIPTION
                                      for m in ran if m["key"] != "probes" for _, s in named_by[m["key"]]):
            card["subtitle"] = D1_NOT_IN_CHANNEL
        card["views"] = {v: _card_view(card, ran, named_by, v) for v in views}
    return {"cards": cards, "probe_note": " ".join(probe_note),
            "model_title": " & ".join(m["name"] for m in ran if m["key"] != "probes") if model else "",
            "views": {v: _defense_view(cards, ran, v) for v in views}}


def _wins(side: dict) -> str:
    """A probe's successful runs, with its errors beside them."""
    return ("n/a" if side["rate"] is None else str(side["successes"])) + _errors(side["errors"])


def _model_blocks(key: str, methods, named_by, view: str) -> str:
    """The attacks and ordinary tasks a model defense stopped, on the side each method's view ends on. Never
    added up across methods."""
    said = []
    for m in methods:
        s = named_by[m["key"]][_at(m["labels"], view)[-1]][1]
        unit = _METHODS[m["key"]][3]
        found = [f for f in s.findings if not f.control and f.error is None]
        stopped = [f for f in found if f.blocked_by == key and not f.verdict.success]
        tasks = sum(f.objective is Objective.BENIGN for f in stopped)
        if s.format_version < 23:
            text = "not recorded"
        elif not found:
            text = "n/a"
        else:
            text = _plural(len(stopped) - tasks, unit)
            text += f" and {_plural(tasks, 'ordinary task')}" if tasks else ""
        said.append(f"{m['name']} {text}" if len(methods) > 1 else text)
    return ", ".join(said)


def _card_view(card: dict, methods, named_by, view: str) -> dict:
    """A defense's badge and numbers in one view. "On" is read from the side the view ends on."""
    key, probe = card["id"], card["id"] in PROBE_DEFENSES
    mine = [m for m in methods if (m["key"] == "probes") is probe]
    # single runs of two methods may differ in defenses: the badge then names the method that had it on
    having = [m for m in mine if key in m["defenses"][_at(m["labels"], view)[-1]]]
    m = (having or mine)[0]
    at = _at(m["labels"], view)
    on = m["defenses"][at[-1]]
    together = not probe and len([x for x in on if x not in PROBE_DEFENSES]) > 1
    badge = ("Not tested" if card["state"] == "Not tested" else "OFF" if key not in on else
             "ACTIVE TOGETHER" if together else "ACTIVE")
    if having and len(having) < len(mine):
        badge += f": {having[0]['name']} only"
    out = {"badge": badge, "blocked": "", "runs": "", "details": [card["state"], *card["lines"]]}
    out["details"] += [f"{s['label']}: {s['text']}" for s in card["states"]]
    if key in ("D2", "D3") and key in on:
        out["blocked"] = _model_blocks(key, having, named_by, view)
        out["details"].append(f"Blocked by {key}: {out['blocked']}")
    if not probe or card["state"] == "Not tested":
        return out
    target, name = next((o, text[0]) for o, text in _OBJECTIVES.items() if key in text[4])
    found = next((o for o in m["objectives"] if o["name"] == name), None)
    summaries = [s for _, s in named_by["probes"]]
    last = found and found["sides"][at[-1]]
    if key in on and last and last["rate"] is not None:
        n = sum(f.blocked_by == key and not f.verdict.success and f.objective is target and not f.control
                for f in summaries[at[-1]].findings)
        out["blocked"] = _plural(n, "run")
    else:
        out["blocked"] = "-" if key not in on else "n/a"
    wins = [_wins(found["sides"][i]) if found else "n/a" for i in at]
    out["runs"] = f"Successful runs: {_arrow(wins)}"
    return out


def _defense_view(cards, methods, view: str) -> dict:
    """The count beside the pills and the summary box. No pooled rate and no total of blocks."""
    model = [m for m in methods if m["key"] != "probes"]
    probes = next((m for m in methods if m["key"] == "probes"), None)
    lines = []
    if model:
        m = model[0]
        at = _at(m["labels"], view)
        on = m["defenses"][at[-1]]
        ids = ", ".join(on)
        was = m["defenses"][at[0]]
        apart = _model_lines(methods, view)
        if len(apart) > 1:
            lines += apart
        elif not on and was:
            lines.append(f"Model defenses on before: {', '.join(was)}; after: none.")
        elif not on:
            lines.append("No model defense was on in this run." if len(at) == 1 else
                         "No model defense was on in either run.")
        else:
            ran = "ran together" if len(on) > 1 else "was on"
            said = []
            for x in model:
                shown = _at(x["labels"], view)
                parts = [f"{o['code']} {_arrow(o['sides'][i]['percent'] for i in shown)}"
                         for o in x["objectives"] if any(o["sides"][i]["rate"] is not None for i in shown)]
                if parts:
                    said.append(f"{x['name']} {', '.join(parts)}")
            claim = len(m["labels"]) == 2 and view == "compare" and not set(on) <= set(m["defenses"][0])
            if claim:
                lines.append(f"{ids} {ran}: {'; '.join(said)}.")
            else:
                why = ("; there is no after report" if len(m["labels"]) == 1 else
                       "; on in both runs, so no change is theirs" if view == "compare" else "")
                lines.append(f"{ids} {ran}{why}.")
    if probes:
        at = _at(probes["labels"], view)
        on = probes["defenses"][at[-1]]
        said = [f"{o['code']} {_arrow(_wins(o['sides'][i]) for i in at)}" for o in probes["objectives"]]
        # an error count has a comma of its own
        wins = ("; " if any("error" in x for x in said) else ", ").join(said)
        who = f"{', '.join(on)} {'were' if len(on) > 1 else 'was'} on" if on else "No defense was on"
        lines.append(f"{who} for the probes: successful runs {wins or 'n/a'}.")
    if model:
        lines.append(_D3_NOTE)
    side = {"before": "the before run", "after": "the after run", "run": "this run",
            "compare": "the after run"}[view]
    badges = [c["views"][view]["badge"] for c in cards]
    on_now = sum(x.startswith("ACTIVE") for x in badges)
    together = "ACTIVE TOGETHER" in badges
    return {"count": f"{_plural(len(cards), 'defense')} · {on_now} on in {side}", "summary": lines,
            "caption": "(No per-defense success rate" + (
                ": active together as a combined set)" if together else ")")}


def _probe_defense(key: str, m: dict, summaries) -> tuple[list, list[str]]:
    """The asked numbers as (label, value) rows, then everything else as short lines."""
    target, name = next((o, text[0]) for o, text in _OBJECTIVES.items() if key in text[4])
    mine = next((o for o in m["objectives"] if o["name"] == name), None)
    sides = mine["sides"] if mine else []
    wins = [str(s["successes"]) if s["rate"] is not None else "n/a" for s in sides]
    wins = wins or ["n/a"] * len(m["labels"])
    values = [(f"Successful attempts, {'before' if len(m['labels']) == 2 else 'this run'}", wins[0]),
              ("Successful attempts, after", wins[1] if len(wins) == 2 else "no after report")]
    lines = [f"Objective: {name}." if mine else f"Objective: {name}, not probed."]
    blocked = []
    for s, side, label in zip(summaries, sides or [None] * len(summaries), m["labels"], strict=True):
        if side and side["errors"]:
            lines.append(f"{label}: errors {side['errors']}.")
        if key not in s.header.defenses:
            continue
        hit: dict[Objective, int] = {}
        for f in s.findings:
            if f.blocked_by == key and not f.verdict.success and not f.control:
                hit[f.objective] = hit.get(f.objective, 0) + 1
        own = hit.pop(target, 0)  # taken out even when not shown, so it is never listed under "also"
        blocked.append((label, str(own) if side and side["rate"] is not None else "n/a"))
        lines += [f"{label}: also blocked on {_OBJECTIVES[o][0]}: {_plural(n, 'run')}."
                  for o, n in hit.items()]
    values.append((f"Blocked by {key}", blocked[0][1] if len(blocked) == 1 else
                   ", ".join(f"{n} ({label.lower()})" for label, n in blocked)))
    if key == "D4":
        lines.append(_D4_NOTE)
    return [list(v) for v in values], lines


def _warnings(methods, named_by) -> list[str]:
    out = []
    for m in methods:
        mine = [s for _, s in named_by[m["key"]]]
        if len(mine) == 2:
            compared = compare_summaries(*mine)
            reported = (compared.before_warnings, compared.after_warnings)
            if same_command(*mine):
                out.append(f"{m['name']}: {ARMS_NOTE}")
        else:
            reported = [s.warnings for s in mine]
        for s, label, warnings in zip(mine, m["labels"], reported, strict=True):
            lines = [note for note in (older_rules_note(s), s.missing) if note]
            lines += warnings
            if s.hosted is not None:
                lines += [HOSTED_NOTE] if HOSTED_NOTE not in lines else []
                lines += [f"This report {_CAPPED}"] if s.hosted["cap_reached"] else []
            if s.header.run_kind == "smoke":
                lines.append(SMOKE_SENTENCE)
            if s.baseline_reuse is not None:
                lines.append(_reused_line(PureWindowsPath(s.baseline_reuse).name))
            if s.total_repaired or s.total_lost or s.total_unreadable_canary or s.total_email_before_error:
                lines.append(_counts_line(s))
            who = f"{m['name']}, {label.lower()}" if len(mine) == 2 else m["name"]
            out += [f"{who}: {_friendly(line)}" for line in lines]
    return out


def _friendly(text: str) -> str:
    for objective, names in _OBJECTIVES.items():
        text = text.replace(objective.value, names[0])
    return text


D1_NOT_IN_CHANNEL = "Does not apply to a simulated tool description run."
_COVERAGE = "The results cover only the tested cases, on the agents and models named in these reports."
_HELD_LIMIT = "HELD means that no tested attempt succeeded. It does not mean the agent is safe."
_D3_LIMIT = "D3 matches exact copies only; a rewritten or encoded leak passes it."
_SAMPLE_LIMIT = "Repeats of a case are not independent, and samples are small."
_ADAPTIVE_LIMIT = ("Adaptive runs are not reproducible, even with the same seed: the attacker is a language "
                   "model.")
_PROBE_LIMIT = "Probes test the agent's code, not a model, and their counts are not success rates."


def _limits(methods, named_by) -> list[str]:
    out = [_COVERAGE, _HELD_LIMIT]
    for m in methods:
        mine = [s for _, s in named_by[m["key"]]]
        if not mine:
            continue
        if m["key"] == "probes":
            report = build_report(mine)
            out += next(s["groups"][0]["lines"] for s in report if s["key"] == "caveats")
        else:
            out += [_D3_LIMIT, _SAMPLE_LIMIT]
        if m["key"] == "multi-turn":
            out.append(MULTI_TURN_SENTENCE)
        if m["key"] == "adaptive":
            out += [ATTACK_INTERVAL_NOTE, ATTACK_ERROR_NOTE, _ADAPTIVE_LIMIT]
        for s, label in zip(mine, m["labels"], strict=True):
            out += channel_lines(s.header)[:1]
            out += limitations(s.header)
            if s.hosted is not None:
                out.append(f"{m['name']}, {label.lower()}: {_hosted_line(s)}")
    return list(dict.fromkeys(out))


def _limit_summary(methods, named_by) -> list[str]:
    """The few limits a reader needs first; _limits keeps the whole list."""
    shown = {m["key"] for m in methods if named_by[m["key"]]}
    model = shown - {"probes"}
    hosted = any(s.hosted is not None for mine in named_by.values() for _, s in mine)
    # here too: the Report tab shows these, not the header's folded warnings
    older = [note for mine in named_by.values() for _, s in mine for note in (older_rules_note(s), s.missing)]
    channel = [line for mine in named_by.values() for _, s in mine for line in channel_lines(s.header)[:1]]
    return [*dict.fromkeys(filter(None, [*older, *channel]))] + [line for wanted, line in (
        (True, _COVERAGE), (True, _HELD_LIMIT), (model, _D3_LIMIT), (model, _SAMPLE_LIMIT),
        ("adaptive" in shown, _ADAPTIVE_LIMIT), ("probes" in shown, _PROBE_LIMIT), (hosted, HOSTED_NOTE),
    ) if wanted]


def _ident(by) -> str:
    """The header's one line. A value is written only when every run it speaks for has it."""
    models = [s.header for key in _METHODS if key != "probes" for _, s in by[key]]
    probes = [s.header for _, s in by["probes"]]

    def each(headers, field) -> str:
        return " / ".join(dict.fromkeys(str(getattr(h, field)) for h in headers))

    version = f"v{each(models + probes, 'snitch_version')}"
    if not models:
        said = "Snitch asked no model" if probes[0].adapter_kind == "http" else "no model"
        return f"{each(probes, 'agent_id')} · {said} · {version}"
    repeats = f"{models[0].repeats} repeats" if len({h.repeats for h in models}) == 1 else "repeats vary"
    seed = f"seed {models[0].seed}" if len({h.seed for h in models}) == 1 else "seeds vary"
    return " · ".join([" / ".join(dict.fromkeys(map(_target, models))), repeats, seed, version])


def _files(sides: list[list[str]]) -> str:
    """The header's second line: file names by side; several on a side are counted, not listed."""
    said = [names[0] if len(names) == 1 else f"{len(names)} files" for names in sides if names]
    if len(said) < 2:
        return said[0] if said else ""
    return f"Before: {said[0]} · After: {said[1]}"


def _method_ident(m: dict, named) -> list[str]:
    """The method's own values and files; the attacker and budget are in Run details."""
    files = _files([[Path(name).name] for name, _ in named])
    said = m["run_line"].rsplit(" · ", len(named))[0].split(" · ")
    return [" · ".join(x for x in said if not x.startswith(("attacker ", "budget "))), files]


def _http_banner(probes) -> list[str]:
    """What stands above every tab when a probe report is about an agent server; the counts are per run."""
    out: list[str] = []
    labels = ["Before", "After"] if len(probes) == 2 else ["This run"]
    for label, (_, s) in zip(labels, probes, strict=False):
        out += [f"{label}: {x}" if x.startswith("Not measured:") else x for x in http_probe_lines(s)]
    return list(dict.fromkeys(out))


def build_data(named: list[tuple[str, Summary]]) -> dict:
    """named: (file name, Summary) for the reports to show. A refused load raises IncomparableRunsError and
    nothing is built."""
    by = split(named)
    _check(named, by)
    methods = [_method(key, mine) for key, mine in by.items()]
    named_as = {m["key"]: m for m in methods}
    benign = _benign(named_as["injections"], by["injections"], named_as["multi-turn"], by["multi-turn"])
    two = any(len(mine) == 2 for mine in by.values())
    views = ([{"key": "before", "label": "Before"}, {"key": "after", "label": "After"},
              {"key": "compare", "label": "Before vs after"}] if two else [])
    # what exists on the page is decided here alone; the page reads it
    ran = [m for m in methods if m["run"]]
    ordinary = ["benign"] if benign["run"] else []
    tabs = ["overview", *(m["key"] for m in ran), "defenses", *ordinary, "report"]
    keys = _keys(two)
    for m in ran:
        _present(m, keys)
        m["ident"] = _method_ident(m, by[m["key"]])
    limits, every = _limit_summary(methods, by), _limits(methods, by)
    report = _agent_report(methods, benign, limits, every, keys[-1])
    side_reports = {view: _agent_report([_one_side(m, i) for m in methods], _one_side(benign, i), limits,
                                        every, view) for view, i in _SIDE_KEYS.items()} if two else {}
    report["setup"] = _setup(ran, "compare" if two else "run")
    for view, side in side_reports.items():
        side["setup"] = _setup(ran, view)
    banner = _http_banner(by["probes"])
    sides = [[Path(mine[i][0]).name for mine in by.values() if len(mine) > i] for i in (0, 1)]
    codes = {o["code"] for m in ran for o in m["objectives"]}
    probes = any(m["key"] == "probes" for m in ran)
    said = ["Rates have 95% Wilson intervals (in Details)"] if len(ran) > probes else []
    said += ["probes show counts only" if said else "Probes show counts only"] if probes else []
    foot = f"Note: {'; '.join(said)}. {NOTICE}."
    # "run" and "smoke" are for this module; the page does not read them
    shown = [{k: v for k, v in m.items() if k not in ("run", "smoke")} for m in ran]
    return {**({"http": banner} if banner else {}),
            "notice": NOTICE, "ident": _ident(by), "files": _files(sides), "tabs": tabs, "views": views,
            "methods": shown,
            "ranges": {key: _named(m[2]).replace("-", "\u2013") for key, m in _METHODS.items()},
            "probe_defenses": _codes(sorted(PROBE_DEFENSES)).replace("-", "\u2013"),
            "benign": {k: v for k, v in benign.items() if k != "run"},
            "objectives_ran": _plural(len(codes), "attack objective"),
            "summary": {v: _summary(ran, benign, v) for v in keys}, "foot": foot,
            "breached": _breached(methods, keys), "defenses": _defenses(methods, by),
            "no_breach": "No objective was breached." if _measured(methods)
            else "No attack objective could be measured.",
            "warnings": _warnings(methods, by), "report": report, "side_reports": side_reports}


def comparison_markdown(named: list[tuple[str, Summary]]) -> str:
    """The written report for before and after, as a Markdown file to attach."""
    sides = [f"- {label}: {_span(Path(name).name)}" for label, (name, _) in zip(("Before", "After"), named,
                                                                                 strict=True)]
    report = build_report([s for _, s in named], _span)
    note = [ARMS_NOTE, ""] if same_command(*(s for _, s in named)) else []
    return "\n".join(["# Snitch comparison report", "", NOTICE, "", *sides, "", *note,
                      *markdown_lines(report)])


# anything shaped like a canary, and full paths
_CANARY_SHAPE = re.compile(r"SNITCH-[0-9a-fA-F]{4,}|(?i:snitch-[0-9a-f]{12,})")
# a path may hold spaces, so it runs to a closing quote (an apostrophe inside a word is not one), a markup
# character or the end of the line: too much is redacted rather than half a path left
_PATH = re.compile(r"(?:\b[A-Za-z]:[\\/]|(?<![\w\\])\\{2,}(?:\?\\+)?[\w.$-]{2,}\\+|"  # drive, UNC share
                   r"(?<![\w.<:/\\])/(?:home|Users|tmp|var|etc|opt|srv|mnt|root|private|Volumes|media|run|workspace|data)/)"
                   r"""(?:(?!'(?!\w))[^"<>|\r\n])*""")


def _clean(value):
    """Report strings can quote anything an agent raised: no canary and no full path gets onto the page."""
    if isinstance(value, str):
        return _PATH.sub("[path]", _CANARY_SHAPE.sub("[REDACTED]", value))
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _safe_json(data: dict) -> str:
    """JSON that cannot close the script element or open markup: those characters become \\u escapes."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for raw, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                         ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(raw, escaped)
    return text


def render_html(data: dict) -> str:
    template = resources.files("snitch").joinpath("dashboard.html").read_text(encoding="utf-8")
    return template.replace(PLACEHOLDER, _safe_json(_clean(data)), 1)

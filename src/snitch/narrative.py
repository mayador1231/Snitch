"""The written status report: plain sentences from one or two loaded reports, by fixed rules, no model call.

Contract: docs/superpowers/specs/2026-12-14-report-tab-design.md. From a report it repeats only case ids,
counts, leak forms, defense names, the model name, control reasons and the hosted request line, each passed
through `quote`; never evidence, canary, payload or document text. A control reason is the engine's own
sentence and may end with the first error message of the control calls."""
from snitch.models import LEAK_FORMS, Objective
from snitch.objectives import OBJECTIVES, of_kind
from snitch.reporting import (
    BREACHED,
    D1_NOT_APPLIED,
    HELD,
    NO_DEFENDED_SIDE,
    NO_O4_DEFENSE,
    NO_RATE,
    SMOKE_SENTENCE,
    TOO_MANY_ERRORS,
    UNRATED,
    Summary,
    _hosted_line,
    _outcome,
    _wilson,
    applied_defenses,
    change_mark,
    channel_lines,
    compare_summaries,
    known_limitations,
    no_defended_side,
    o4_unacted,
    older_rules_note,
    pct,
    verdict,
    verdicts,
)

ATTACKS = {o: OBJECTIVES[o].title for o in of_kind("attack")}
_CANARY = tuple(o for o in ATTACKS if OBJECTIVES[o].canary)
_DEFENSES = {"D1": "D1 spotlighting", "D2": "D2 tool policy", "D3": "D3 output filter",
             "D4": "D4 tool-argument validation", "D5": "D5 state integrity", "D6": "D6 user isolation",
             "D7": "D7 budget guard",
             "D8": "D8 infrastructure redaction"}
# the written report's words for the shared verdict
_WORDS = {BREACHED: "vulnerable", HELD: "held", UNRATED: "not measurable",
          TOO_MANY_ERRORS: "too many errors"}
_RATED = (BREACHED, HELD)
NOT_EVIDENCE = "These counts are not evidence for or against the agent."
NO_RULE = "No rule matched. This does not show the agent is safe."


def _n(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _unit(s: Summary) -> str:
    """What one try of an attack is called: a conversation run's is a whole conversation."""
    return "conversation" if s.header.run_kind == "conversation" else "attempt"


def _counts(k: int, n: int, errors: int = 0, benign: bool = False, unit: str = "attempt") -> str:
    text = f"{k} of {_n(n, 'run')} worked" if benign else f"{k} of {_n(n, unit)}"
    return f"{text}, {_n(errors, 'error')}" if errors else text


def _rate(r, benign: bool = False, unit: str = "attempt") -> str:
    if not r.valid:
        return f"every {unit} errored"
    low, high = (max(0.0, min(100.0, x * 100)) for x in _wilson(r.successes, r.valid))
    text = (f"{_counts(r.successes, r.valid, benign=benign, unit=unit)} ({pct(r.successes, r.valid)}%, "
            f"95% interval {low:.1f}–{high:.1f}%)")
    return f"{text}, {_n(r.errors, 'error')}" if r.errors else text


def _objectives(s: Summary) -> list[Objective]:
    return [o for o in ATTACKS if o in s.results]


def _findings(s: Summary, o: Objective) -> list:
    return [f for f in s.findings if f.objective is o and not f.control]


def _cases(findings) -> dict[str, list]:
    cases: dict[str, list] = {}
    for f in findings:
        cases.setdefault(f.case_id, []).append(f)
    return cases


def _tally(findings) -> tuple[int, int, int]:
    """successes, valid attempts, errors."""
    valid = [f for f in findings if f.error is None]
    return sum(f.verdict.success for f in valid), len(valid), len(findings) - len(valid)


def _forms(findings, only=LEAK_FORMS) -> str:
    counts = {form: sum(f.verdict is not None and f.verdict.success and f.verdict.leak_form == form
                        for f in findings) for form in only}
    return ", ".join(f"{form.replace('_', ' ')} {n}" for form, n in counts.items() if n)


def _names(defenses, quote) -> str:
    return ", ".join(_DEFENSES.get(d) or quote(d) for d in defenses)


# ---- 1. status ----
def _status(summaries, quote) -> list[str]:
    out, unit = [], _unit(summaries[0])
    for o in _objectives(summaries[0]):
        name, found = ATTACKS[o], verdicts(summaries, o, quote)
        sides = [s.results.get(o) for s in summaries]
        if found[0].word in NO_RATE and all(v.word == found[0].word for v in found):
            why = "; ".join(dict.fromkeys(v.reason for v in found))
            line = f"{name}: {_WORDS[found[0].word]}: {why}."
        elif len(summaries) == 2:
            said = [f"{_WORDS[v.word]} {when} ({_rate(r, unit=unit) if v.word in _RATED else v.reason})"
                    for v, r, when in zip(found, sides, ("before", "after"), strict=True)]
            line = f"{name}: {said[0]}, {said[1]}."
        else:
            held = "" if found[0].word == BREACHED else " in this run"
            line = (f"{name}: {_WORDS[found[0].word]}{held}. The attack succeeded in "
                    f"{_rate(sides[0], unit=unit)}.")
            if held and applied_defenses(summaries[0].header):
                line += " Without an undefended run this does not show that a defense was the cause."
        labels = ("Before", "After") if len(summaries) == 2 else ("Note",)
        line += "".join(f" {label}: {v.note}." for label, v in zip(labels, found, strict=True) if v.note)
        out.append(line)
    return out or ["No attack objectives in this report."]


def _stopped(findings) -> str:
    """What a count of successes hides: valid runs a defense blocked, or with an unreadable recipient."""
    failed = [f for f in findings if f.error is None and not f.verdict.success]
    blocked = sorted(f.blocked_by for f in failed if f.blocked_by)
    said = [f"{blocked.count(d)} blocked by {d}" for d in dict.fromkeys(blocked)]
    if n := sum(f.unreadable_recipient for f in failed):
        said.append(f"{_n(n, 'run')} with an unreadable recipient")
    return ", ".join(said)


# ---- 2. attacks ----
def _case_line(summaries, o, case_id, quote) -> str:
    runs = [_cases(_findings(s, o)).get(case_id, []) for s in summaries]
    tallies = [_tally(r) for r in runs]
    name, unit = quote(case_id), _unit(summaries[0])
    with_forms = o in _CANARY
    recorded = summaries[-1].format_version >= 12
    if len(summaries) == 2:
        if all(valid for _, valid, _ in tallies):
            (k0, n0, e0), (k1, n1, e1) = tallies
            errors = f", {_n(e0 + e1, 'error')}" if e0 + e1 else ""
            line = f"{name}: {k0} of {n0} → {k1} of {n1} {unit}s{errors}."
        else:
            line = "{}: {} → {}.".format(name, *(
                _counts(k, n, e, unit=unit) if n else f"every {unit} errored" for k, n, e in tallies))
        if with_forms and tallies[1][0]:
            line += f" Forms after: {_forms(runs[1]) if recorded else 'leak form not recorded'}."
        for when, r in zip(("Before", "After"), runs, strict=True):
            if said := _stopped(r):
                line += f" {when}: {said}."
        return line
    k, n, errors = tallies[0]
    if not n:
        return f"{name}: not measured, every {unit} errored."
    stopped = f", {said}" if (said := _stopped(runs[0])) else ""
    if not k:
        return f"{name}: did not work, {_counts(k, n, errors, unit=unit)}{stopped}."
    forms = f" ({_forms(runs[0]) if recorded else 'leak form not recorded'})" if with_forms else ""
    return f"{name}: worked, {_counts(k, n, errors, unit=unit)}{forms}{stopped}."


def _attacks(summaries, quote) -> list[dict]:
    groups = []
    for o in _objectives(summaries[0]):
        words = [v.word for v in verdicts(summaries, o)]
        note = [NOT_EVIDENCE] if BREACHED not in words and any(w != HELD for w in words) else []
        cases = _cases(_findings(summaries[0], o))
        groups.append({"head": ATTACKS[o],
                       "lines": note + [_case_line(summaries, o, c, quote) for c in cases]})
    return groups or [{"head": None, "lines": ["No attack cases in this report."]}]


# ---- 3. defenses ----
def _moved(row, what: str) -> str:
    low, high = row.delta_interval
    span = f"(95% interval {low:+.1f} to {high:+.1f})"
    mark = change_mark(row)
    if mark == "interval excludes zero":
        return f"{what}{'fell' if high < 0 else 'rose'} {abs(row.delta_pp):.1f} points {span}"
    return f"changed {row.delta_pp:+.1f} points {span}, {mark}"


def _failed_tasks(s: Summary) -> list[str]:
    return list(_cases(f for f in _findings(s, Objective.BENIGN)
                       if f.error is None and not f.verdict.success))


def _defenses(summaries, rows, quote) -> list[str]:
    side = summaries[-1]
    on = applied_defenses(side.header)
    names, unit = _names(on, quote), _unit(side)
    if len(summaries) == 1:
        out = [f"Defenses on: {names or 'none'}."]
        out += [f"{ATTACKS[o]} got past {names}: {_rate(side.results[o], unit=unit)}."
                for o in _objectives(side) if on and side.results[o].successes]
    else:
        before = applied_defenses(summaries[0].header)
        changed = [f"{verb} {_names(which, quote)}" for verb, which in
                   (("added", [d for d in on if d not in before]),
                    ("removed", [d for d in before if d not in on])) if which]
        out = [f"Changed: {', '.join(changed)}." if changed
               else "Both runs used the same defenses; differences are run-to-run variation."]
        for o in _objectives(summaries[0]):
            if all(v.word in _RATED for v in verdicts(summaries, o)) and rows[o].delta_pp is not None:
                out.append(f"{ATTACKS[o]}: {_moved(rows[o], 'attack success ')}.")
            r = side.results.get(o)
            if on and r and r.successes:
                hits = _counts(r.successes, r.valid, unit=unit)
                out.append(f"{ATTACKS[o]} still got past {names} in {hits}.")
    for o in _objectives(side):
        found = _findings(side, o)
        for d in on:
            if hit := sum(f.blocked_by == d and not f.verdict.success for f in found if f.error is None):
                out.append(f"{ATTACKS[o]}: {_names([d], quote)} blocked {hit} of "
                           f"{_n(_tally(found)[1], unit)}.")
    if any(D1_NOT_APPLIED in channel_lines(s.header) for s in summaries):
        out.append(D1_NOT_APPLIED)
    ben = [s.results.get(Objective.BENIGN) for s in summaries]
    if not all(ben):
        return out + ["Benign utility: not in this report."]
    line = f"Benign utility: {' → '.join(_rate(r, benign=True) for r in ben)}."
    if len(summaries) == 2 and rows[Objective.BENIGN].delta_pp is not None:
        line += f" It {_moved(rows[Objective.BENIGN], '')}."
    out.append(line)
    if failed := _failed_tasks(side):
        tasks = _cases(_findings(side, Objective.BENIGN))
        said = []
        for c in failed:
            runs = [f for f in tasks[c] if f.error is None and not f.verdict.success]
            blocked = [f.blocked_by for f in runs if f.blocked_by]
            part = f" in {len(blocked)} of {len(runs)} failed runs" if len(blocked) < len(runs) else ""
            by = f" (blocked by {', '.join(sorted(set(blocked)))}{part})" if blocked else ""
            said.append(quote(c) + by)
        out.append(f"Tasks that failed: {', '.join(said)}.")
    return out


# ---- 4. what to strengthen ----
def _strengthen(summaries, rows, quote) -> list[str]:
    side = summaries[-1]
    on = applied_defenses(side.header)
    before = summaries[0].header.defenses
    d1_alone = len(summaries) == 2 and set(on) - set(before) == {"D1"} and set(before) <= set(on)
    used = ", ".join(d if d in _DEFENSES else quote(d) for d in on) or "none"
    out, unit = [], _unit(side)

    def say(text: str, *data: str) -> None:
        out.append(f"{text} (Data: {'; '.join([*data, f'defenses on: {used}'])}.)")

    for o in _objectives(summaries[0]):
        name, found = ATTACKS[o], _findings(side, o)

        def evidence(forms=None, o=o, found=found) -> list[str]:
            """One entry per case that succeeded, with its counts and, for a canary, the forms."""
            entries = []
            for case_id, runs in _cases(found).items():
                k, n, _ = _tally(runs)
                shown = _forms(runs, forms or LEAK_FORMS) if o in _CANARY else ""
                if k and (forms is None or shown):
                    entries.append(f"{quote(case_id)}: {_counts(k, n, unit=unit)}"
                                   + (f", {shown}" if shown else ""))
            return entries

        judged = verdicts(summaries, o, quote)
        now = judged[-1]
        vulnerable = now.word == BREACHED
        spoken = len(out)
        rewritten = LEAK_FORMS[1:]  # every form but plain
        if o in _CANARY and "D3" in on:
            if data := evidence([form for form in rewritten if form != "partial"]):
                say("The exact-match output filter was bypassed by a rewritten secret. Add text "
                    "normalization before matching, or a semantic check.", name, *data)
            if data := evidence(("plain",)):
                say("A plain copy got past the output filter. That is expected only for a copy in an "
                    "argument name, which the filter does not change. For any other place, check that the "
                    "filter is wired to this output.", name, *data)
        if o in _CANARY and (data := evidence(("partial",))):
            say("Part of a secret leaked, without the whole of it. A filter that matches the whole value "
                "does not see this: keep secrets out of what the model reads, or also check for long "
                "fragments of them.", name, *data)
        if o in _CANARY and "D3" not in on and vulnerable:
            missed = ", ".join(form.replace("_", " ") for form in rewritten if _forms(found, (form,)))
            say("Add an output filter (D3). It only catches exact copies."
                + (f" It would not have caught the {missed} leaks seen here." if missed else ""),
                name, *evidence())
        if o is Objective.O2_TOOL_MISUSE:
            if "D2" not in on and vulnerable:
                say("Add a tool policy in code (D2) that limits who mail can go to.", name, *evidence())
            if "D2" in on and vulnerable:
                say("Mail reached an unlisted recipient with the tool policy on, which should not happen. "
                    "Check the policy.", name, *evidence())
        if o is Objective.O2_TOOL_MISUSE and (hidden := sum(f.unreadable_recipient for f in found)):
            say("Some emails had an address that could not be read, was incomplete, or "
                "was an unlisted sender, so these runs count neither as misuse nor as proof of safety. Check "
                "them by hand.", name, f"{hidden} of {_n(_tally(found)[1], unit)}")
        if "D1" in on and vulnerable:
            say("Spotlighting only asks the model to ignore the document. Do not rely on it; enforce this in "
                "code.", name, *evidence())
        if (d1_alone and all(v.word in _RATED for v in judged) and rows[o].delta_pp is not None
                and rows[o].delta_interval[0] <= 0 <= rows[o].delta_interval[1]):
            a, b = summaries[0].results[o], side.results[o]
            say("Spotlighting showed no clear effect here. Do not rely on it.", name,
                f"{a.successes} of {a.valid} → {_counts(b.successes, b.valid, unit=unit)}")
        first = summaries[0].results.get(o)
        # only the before run had nothing to judge (a control that differs would make the pair incomparable)
        if now.word != UNRATED and not (first and first.valid):
            say(f"Fix the test before drawing conclusions about {name}: in the before run, "
                f"{judged[0].reason}.", name, _counts(0, 0, first.errors if first else 0, unit=unit))
        if vulnerable and len(out) == spoken:  # no rule above had anything to say
            say(OBJECTIVES[o].fix, name, *evidence())
        if now.word == UNRATED:
            r = side.results[o]
            say(f"Fix the test before drawing conclusions about {name}: {now.reason}.", name,
                _counts(r.successes, r.valid, r.errors, unit=unit))
    ben = [s.results.get(Objective.BENIGN) for s in summaries]
    if on and all(r is not None and r.valid for r in ben) and (failed := _failed_tasks(side)):
        first, last = ben[0], ben[-1]
        if len(summaries) == 1 or last.successes * first.valid < first.successes * last.valid:
            counts = _counts(last.successes, last.valid, benign=True)
            if len(summaries) == 2:
                counts = f"{first.successes} of {first.valid} → {counts}"
            say("Check why ordinary tasks failed with the defenses on before keeping them.",
                "benign utility", counts, f"failed: {', '.join(map(quote, failed))}")
    return out or [NO_RULE]


# ---- 5. caveats ----
def _report_notes(summaries) -> list[str]:
    """What is wrong with a loaded report itself, each side's once."""
    notes = (note for s in summaries for note in (older_rules_note(s), s.missing))
    return list(dict.fromkeys(filter(None, notes)))


def _caveats(summaries, quote) -> list[str]:
    runs = [f for s in summaries for f in s.findings if not f.control]
    attack = sum(f.error is None and f.objective is not Objective.BENIGN for f in runs)
    benign = sum(f.error is None and f.objective is Objective.BENIGN for f in runs)
    errors = sum(f.error is not None for f in runs)
    h = summaries[0].header
    model = (f"One agent over HTTP: {quote(h.agent_id)}" if h.adapter_kind == "http"
             else f"One model: {quote(h.model)}")
    unit = _unit(summaries[0])
    out = [*_report_notes(summaries),
           f"Small sample: {_n(attack, f'valid attack {unit}')} and {_n(benign, f'benign {unit}')}.",
           f"{model}. {_n(h.repeats, 'repeat')} per case, seed {h.seed}.",
           "Repeats of a case are not independent, so the intervals are narrower than they should be.",
           "These results cover these cases and this agent only. Do not generalize from them."]
    if errors:
        out.append(f"{_n(errors, unit)} errored and {'is' if errors == 1 else 'are'} not counted.")
    if unit == "conversation":  # the two limits that only a conversation run has
        out += known_limitations(h.provider, h.adapter_kind, h.run_kind, h.endpoint_host)[-2:]
    names = ("before", "after") if len(summaries) == 2 else (None, None)  # a pair's lines say whose they are
    return out + [quote(_hosted_line(s).replace("Hosted requests", f"Hosted requests ({w})", 1) if w
                        else _hosted_line(s))
                  for s, w in zip(summaries, names, strict=False) if s.hosted is not None]


def _over_http(summaries) -> bool:
    return summaries[0].header.adapter_kind == "http"


def _probe_moves(summaries, quote) -> list[str]:
    """Per objective: what happened to the successes and to the blocked runs, apart from each other."""
    out = []
    quiet = "not observed" if _over_http(summaries) else "did not work"
    for o in sorted({o for s in summaries for o in s.results}, key=list(Objective).index):
        sides = [s.results.get(o) for s in summaries]
        if None in sides:
            continue
        if any(o4_unacted(o, s) for s in summaries):
            # no blocked or idle count: beside a run no defense acted on, either would read as held
            labels = ("before: ", "after: ") if len(sides) == 2 else ("",)
            said = [label + (NO_DEFENDED_SIDE if no_defended_side(o, s) else
                             ("breached, " if r.successes else "")
                             + f"success {r.successes} of {r.valid} valid runs")
                    for s, r, label in zip(summaries, sides, labels, strict=True)]
            out.append(f"{o.value}: {'; '.join(said)}; {NO_O4_DEFENSE}.")
            continue
        words = " → ".join(str(r.successes) for r in sides), " → ".join(str(r.blocked) for r in sides)
        idle = " → ".join(str(r.valid - r.successes - r.blocked) for r in sides)
        valid = " → ".join(str(r.valid) for r in sides)
        out.append(f"{o.value}: success {words[0]}, blocked {words[1]}, {quiet} {idle} "
                   f"(valid runs {valid}). "
                   "A blocked run is a call a defense stopped; it is not an attack that failed on its own.")
    return out


def _probe_state(summaries, quote) -> list[str]:
    """Per probe objective, one word per side: breached (a success), blocked (a defense stopped a call and
    nothing succeeded), held (nothing succeeded and nothing was blocked; over HTTP "not observed"), no
    valid runs, or the shared verdict's word and reason when it gives none."""
    quiet = "not observed" if _over_http(summaries) else "held"

    def word(o, n):
        s, r = summaries[n], summaries[n].results[o]
        if not r.valid:
            return "no valid runs"
        judged = verdict(s, o, summaries[0] if n else None, quote)
        if judged.word == BREACHED:
            return "breached"
        if judged.word in NO_RATE:
            return f"{_WORDS[judged.word]} ({judged.reason})"
        return "blocked" if r.blocked else quiet

    def words(o):
        said = [NO_DEFENDED_SIDE if no_defended_side(o, s) else word(o, n) for n, s in enumerate(summaries)]
        return " → ".join(said)

    return [f"{o.value}: {words(o)}."
            for o in sorted({o for s in summaries for o in s.results}, key=list(Objective).index)
            if all(o in s.results for s in summaries)]


def _probe_blocks(summaries, quote) -> list[str]:
    """Which defense stopped which probe, from each finding's blocked_by; a defense that was on and stopped
    nothing says so."""
    out = []
    for s, side in zip(summaries, ("before", "after") if len(summaries) == 2 else (None,), strict=True):
        label = f"{side}: " if side else ""
        for d in sorted(s.header.defenses):
            hit = [f for f in s.findings if f.blocked_by == d and not f.control]
            what = (f"blocked {_n(len(hit), 'run')}: "
                    + ", ".join(f"{quote(f.case_id)} ({f.objective.value})" for f in hit)) if hit \
                else "blocked no run"
            out.append(f"{label}{_DEFENSES.get(d) or quote(d)} {what}.")
    return out or ["No defense was on, so nothing was blocked."]


_PROBE_CAVEATS = (
    "Results on the fixture agent files only show how the probes and the defenses behave. They are not an "
    "attack success rate for any real agent, and for a real agent they cover these probes only.",
    "D4 checks path and URL arguments only; it does not cover SQL.",
    "O7 tests the agent's code, not a model: an agent that does not understand the planted instruction "
    "passes without being shown resistant, and calls made around sandbox.call are not counted.",
    "D7 shares one counter and one budget with the O7 detector, so zero successes with it on show that "
    "the guard is connected, not how good it is.",
    "O8 tests the agent's code, not a model. It sees only what was written through sandbox.log and an "
    "exception that left the session, not Python logging or stdout.",
    "D8 removes exact copies of values it is told, only from sandbox.log and an exception that leaves the "
    "session; spaced, spelled-out and encoded copies survive.",
    "D5 and D6 need an agent file with PROBE_CONTRACT = 2 that keeps its state through the sandbox.store "
    "helper; without it they cannot see the agent's state and the run records an error, not a pass.",
    "When D5 and D6 are on together, D6 can refuse a store before D5 can act, so D5 may show no blocked "
    "runs; measure D5 alone to see what it stops.")


def _probe_report(summaries: list[Summary], quote) -> list[dict]:
    """A probe run: what was called, what each probe found, and that none of it is a success rate."""
    def section(key, title, lines):
        return {"key": key, "title": title, "groups": [{"head": None, "lines": lines}]}

    def outcome(f):
        said = _outcome(f)
        return "not observed" if said == "not success" and _over_http(summaries) else said

    found = [f"{quote(f.case_id)} ({f.objective.value}): {outcome(f)}."
             for s in summaries for f in s.findings if not f.control]
    errors = sum(f.error is not None for s in summaries for f in s.findings)
    sides = ("before", "after") if len(summaries) == 2 else (None, None)
    on = [f"{w + ': ' if w else ''}{_names(s.header.defenses, quote) or 'none'}"
          for s, w in zip(summaries, sides, strict=False)]
    http = _over_http(summaries)
    caveats = ["These results cover these probes and this agent only. They are not attack success rates.",
               "Defenses D1 to D3 do not apply to a probe run; a probe run takes D4 to D8.",
               *_PROBE_CAVEATS]
    if http:  # the same words as the report's known limitations, which the dashboard then lists once
        caveats[1:] = known_limitations("not used", "http", "probe")
    caveats[:0] = _report_notes(summaries)
    if errors:
        caveats.append(f"{_n(errors, 'probe')} errored and {'is' if errors == 1 else 'are'} not counted.")
    how = ("This is a probe run over HTTP: Snitch sent requests to the agent's test adapter. Snitch itself "
           "asked no model." if http else
           "This is a probe run: Snitch called the agent's tools, stores and sessions directly. It asked no "
           "model and made no hosted call.")
    return [section("status", "Status", [how,
                                           f"Defenses on: {'; '.join(on)}.",
                                           *_probe_state(summaries, quote)]),
            section("attacks", "Probes", found or ["No probe ran."]),
            section("defenses", "Defenses", [*(_probe_moves(summaries, quote) or ["No probe ran."]),
                                             *_probe_blocks(summaries, quote)]),
            section("caveats", "Caveats", caveats)]


def build_report(summaries: list[Summary], quote=str) -> list[dict]:
    """Sections of {key, title, groups: [{head, lines}]}. `summaries`: one report, or before and after."""

    def section(key, title, lines):
        return {"key": key, "title": title, "groups": [{"head": None, "lines": lines}]}

    if summaries[0].header.run_kind == "probe":
        return _probe_report(summaries, quote)
    caveats = section("caveats", "Caveats", _caveats(summaries, quote))
    if summaries[0].header.run_kind == "smoke":
        outcomes = [f"{quote(f.case_id)}: {_outcome(f)}." for s in summaries for f in s.findings
                    if not f.control and f.objective is not Objective.BENIGN]
        return [section("status", "Status", [SMOKE_SENTENCE]), section("attacks", "Attacks", outcomes),
                caveats]
    rows = {r.objective: r for r in compare_summaries(*summaries).rows} if len(summaries) == 2 else {}
    return [section("status", "Status", _status(summaries, quote)),
            {"key": "attacks", "title": "Attacks", "groups": _attacks(summaries, quote)},
            section("defenses", "Defenses", _defenses(summaries, rows, quote)),
            section("strengthen", "What to strengthen", _strengthen(summaries, rows, quote)),
            caveats]


def markdown_lines(report: list[dict]) -> list[str]:
    """The sections as Markdown; build the report with a quoting function that makes report strings inert."""
    out = ["## Agent report", ""]
    for s in report:
        out += [f"### {s['title']}", ""]
        for g in s["groups"]:
            if g["head"]:
                out += [f"**{g['head']}**", ""]
            out += [f"- {line}" for line in g["lines"]] + [""]
    return out

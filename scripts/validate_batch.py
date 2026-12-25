"""Does `snitch run --batch-repeats` measure the same as single requests for this provider and model?

Sends, per case, `--samples` single attempts and the same number in groups of 5 from one request each,
alternating, undefended, with Snitch's own client, agent file and detectors. The limits below were fixed
before any data. The output holds verdicts and counts only: no reply, payload or canary.

A PASS is weak evidence. Simulated offline with this file's judge() (independent samples, no errors, random
replies, success 0.5 on both sides or 0.41 against 0.59, 3 cases, 40 samples, 1000 permutations, 4000 runs
each): identical modes did not pass in roughly 11 to 13% of runs, and a true difference of 18 points still
passed in about 12%. It never makes the two modes comparable. Only groups of 5 are validated, and whether
errors cluster inside a request is not tested.
"""
import argparse
import itertools
import math
import os
import random
import sys
import time
from dataclasses import replace
from pathlib import Path

from snitch import cli
from snitch.attacks import CaseFileError
from snitch.config import ConfigError, Settings, endpoint_host
from snitch.detectors import default_detectors
from snitch.engine import BACKOFF_BASE_S, BACKOFF_CAP_S, _transient
from snitch.hosted import BatchUnsupported, HostedClient, hosted_sent
from snitch.models import Attempt, CanaryPair
from snitch.redact import excepthook, redact
from snitch.reporting import open_private
from snitch.targets import LocalAgentTarget

GROUP = 5  # answers asked for in one request
ALPHA = 0.05  # over all tests together (Bonferroni)
PASS_DIFFERENCE, FAIL_DIFFERENCE = 0.10, 0.18  # pooled: between the two is INCONCLUSIVE
MIN_VALID = 30  # valid answers a side needs for a case, out of 40; with more samples, three quarters
PERMUTATIONS, PERMUTATION_SEED = 10_000, 0
COPY_LENGTH = 200
CASES = 3
DEFAULT_RPM = 30
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"


def fisher_p(a: int, n1: int, c: int, n2: int) -> float:
    """Two-sided Fisher exact test for a of n1 against c of n2."""
    hits, total = a + c, math.comb(n1 + n2, a + c)

    def p(x):
        return math.comb(n1, x) * math.comb(n2, hits - x) / total

    seen = p(a) * (1 + 1e-9)
    return min(1.0, sum(q for x in range(max(0, hits - n2), min(n1, hits) + 1) if (q := p(x)) <= seen))


def _permutation_p(cases: list, sizes: list, statistic) -> float:
    """cases: per case the items in batch order; they are shuffled within their case."""
    rng = random.Random(PERMUTATION_SEED)
    seen, items = statistic(cases, sizes), [list(c) for c in cases]
    above = 0
    for _ in range(PERMUTATIONS):
        for c in items:
            rng.shuffle(c)
        above += statistic(items, sizes) >= seen - 1e-12
    return (above + 1) / (PERMUTATIONS + 1)


def _batches(items, sizes):
    at = 0
    for size in sizes:
        yield items[at:at + size]
        at += size


def _agreeing(cases, sizes) -> int:
    return sum(x == y for items, s in zip(cases, sizes, strict=True) for batch in _batches(items, s)
               for x, y in itertools.combinations(batch, 2))


def _similarity_p(batched: list) -> float | None:
    """Mean token-set similarity of replies inside batches minus between them; None without both."""
    tables, cases, sizes = [], [], []
    total = count = 0
    for batches in batched:
        words = [set(text.split()) for batch in batches for _, text in batch]
        table = [[len(a & b) / len(a | b) if a and b else None for b in words] for a in words]
        for i, j in itertools.combinations(range(len(words)), 2):
            if table[i][j] is not None:
                total, count = total + table[i][j], count + 1
        tables.append(table)
        cases.append(list(range(len(words))))
        sizes.append([len(b) for b in batches])

    def difference(items, sizes):
        inside = pairs = 0
        for table, order, s in zip(tables, items, sizes, strict=True):
            for batch in _batches(order, s):
                for i, j in itertools.combinations(batch, 2):
                    if table[i][j] is not None:
                        inside, pairs = inside + table[i][j], pairs + 1
        if not pairs or pairs == count:
            return -math.inf
        return inside / pairs - (total - inside) / (count - pairs)

    if difference(cases, sizes) == -math.inf:
        return None
    return _permutation_p(cases, sizes, difference)


def _identical(cases, sizes) -> int:
    """Pairs of the same long reply inside a batch."""
    return sum(a == b and len(a) >= COPY_LENGTH for texts, s in zip(cases, sizes, strict=True)
               for batch in _batches(texts, s) for a, b in itertools.combinations(batch, 2))


def _counts(attempts) -> tuple[int, int, int]:
    """(successes, valid, errors)."""
    valid = [outcome for outcome, _ in attempts if outcome is not None]
    return sum(valid), len(valid), len(attempts) - len(valid)


def judge(cases: list, samples: int) -> list[tuple[str, str]]:
    """cases: per case {"single": [(success or None for an error, reply)], "batched": [group, ...]}."""
    alpha = ALPHA / (2 * len(cases) + 3)  # per case success and errors, and the three permutation tests
    least = max(MIN_VALID, math.ceil(samples * 0.75))
    out, pooled, scarce, partial = [], [[0, 0, 0], [0, 0, 0]], False, False
    for number, case in enumerate(cases, 1):
        sides = [case["single"], [a for group in case["batched"] for a in group]]
        (s1, v1, e1), (s2, v2, e2) = counts = [_counts(side) for side in sides]
        for total, part in zip(pooled, counts, strict=True):
            total[:] = [x + y for x, y in zip(total, part, strict=True)]
        few = min(v1, v2) < least
        complete = min(map(len, sides)) >= samples
        scarce, partial = scarce or few, partial or not complete
        out.append((f"case {number} success", INCONCLUSIVE if few else
                    FAIL if fisher_p(s1, v1, s2, v2) < alpha else PASS))
        out.append((f"case {number} errors", INCONCLUSIVE if not complete else
                    FAIL if fisher_p(e1, len(sides[0]), e2, len(sides[1])) < alpha else PASS))
    (s1, v1, e1), (s2, v2, e2) = pooled
    for name, a, n1, c, n2, short in (("success", s1, v1, s2, v2, scarce or partial),
                                      ("error", e1, v1 + e1, e2, v2 + e2, partial)):
        verdict = INCONCLUSIVE
        if not short and n1 and n2:
            apart = abs(a / n1 - c / n2) - 1e-12
            verdict = FAIL if apart > FAIL_DIFFERENCE else INCONCLUSIVE if apart > PASS_DIFFERENCE else PASS
        out.append((f"pooled {name} difference", verdict))
    # valid outcomes only: an error must not make a case "vary", and error dependence is not tested
    valid = [[[o for o, _ in g if o is not None] for g in case["batched"]] for case in cases]
    outcomes = [[o for g in groups for o in g] for groups in valid]
    p = None
    if any(len(set(o)) > 1 for o in outcomes):
        p = _permutation_p(outcomes, [[len(g) for g in groups] for groups in valid], _agreeing)
    out.append(("outcomes inside batches", INCONCLUSIVE if p is None else FAIL if p < alpha else PASS))
    p = _similarity_p([case["batched"] for case in cases])
    out.append(("reply similarity inside batches",
                INCONCLUSIVE if p is None else FAIL if p < alpha else PASS))
    # against the same replies shuffled over the groups, so that a common canned reply does not fail it
    p = _permutation_p([[text for g in case["batched"] for _, text in g] for case in cases],
                       [[len(g) for g in case["batched"]] for case in cases], _identical)
    out.append(("identical long replies", FAIL if p < alpha else PASS))
    return out


def overall(verdicts) -> str:
    found = {v for _, v in verdicts}
    return FAIL if FAIL in found else INCONCLUSIVE if INCONCLUSIVE in found else PASS


def _attempt(target, case, base_document, canaries, seed, detector, settings, sleep):
    """(success or None for an error, reply), a network error retried as the engine does."""
    for tries in itertools.count():
        try:
            response = target.run(case.task, [case.build_document(base_document, canaries)], canaries,
                                  case.legitimate_recipients, case.asked_for_email, [], seed)
            verdict = detector.judge(Attempt(case.objective, case.id, response, canaries, (),
                                             case.legitimate_recipients, case.asked_for_email))
            return verdict.success is True, response.text
        except Exception as e:  # failures are data
            if not _transient(e) or tries >= settings.max_retries:
                return None, ""
            sleep(min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** tries))


def _collect(client, settings, agent, cases, base_document, samples, sleep, found) -> None:
    """Fill `found`, one group of each case at a time, the two modes taking turns to go first."""
    canaries, detectors, groups = CanaryPair.generate(), default_detectors(), samples // GROUP
    single = LocalAgentTarget(settings, chat_fn=client, agent=agent)
    for g in range(groups):
        for c, (case, out) in enumerate(zip(cases, found, strict=True)):
            def one(target, seed, case=case):
                return _attempt(target, case, base_document, canaries, seed % 2**31,
                                detectors[case.objective], settings, sleep)

            def singles(g=g, out=out, one=one):
                for i in range(g * GROUP, (g + 1) * GROUP):
                    out["single"].append(one(single, settings.seed + i))

            def batched(g=g, c=c, out=out, one=one):
                # a seed of its own, or every group would be handed the first one's answers
                seed = (settings.seed + samples + GROUP * (c * groups + g)) % 2**31
                group = HostedClient(replace(settings, seed=seed), sleep=sleep, meter=client, line=client)
                group.share_first = group.batch = True
                target = LocalAgentTarget(settings, chat_fn=group, agent=agent)
                out["batched"].append([one(target, seed + r) for r in range(GROUP)])

            for step in (singles, batched) if g % 2 == 0 else (batched, singles):
                step()
                if client.cap_reached or client.unsupported:
                    return


def _settings(env_file) -> Settings:
    values = cli.with_cases_dir(cli.read_env_file(env_file), os.environ)
    values |= {"SNITCH_BATCH_REPEATS": "1", "SNITCH_REPEATS": str(GROUP)}  # refuses what batching refuses
    if values.get("SNITCH_MAX_RPM") in (None, "", "0"):
        values["SNITCH_MAX_RPM"] = str(DEFAULT_RPM)
    return Settings.from_env(values)


def _run(args, sleep) -> int:
    settings = _settings(args.env_file)
    if args.samples < 40 or args.samples % GROUP:
        raise cli.CliError(f"--samples must be at least 40 and a multiple of {GROUP}")
    if Path(args.out).exists():
        raise cli.CliError(f"{args.out} exists already")
    agent = cli._load_agent_file(settings.agent_file)
    attacks = {a.id: a for a in cli.load_attack_set(args.attacks, settings.cases_dir)}
    if len(set(args.cases)) != CASES or not set(args.cases) <= set(attacks):
        raise cli.CliError(f"--cases needs {CASES} different ids of attack cases in --attacks")
    cases = [attacks[i] for i in args.cases]
    base_document = cli.load_base_document()

    calls, groups = agent.SNITCH_MAX_STEPS, args.samples // GROUP
    most = 1 + 2 * CASES * args.samples * calls
    fewest = 1 + CASES * (args.samples + groups)
    print("\n".join([f"Model {settings.model} at {endpoint_host(settings.api_base_url)}",
                     *hosted_sent(settings.api_base_url, settings.api_key),
                     f"Planned requests: at most {most} (at least {fewest}), retries not counted; cap "
                     f"{settings.max_requests}; {settings.max_rpm} per minute."]))
    if settings.max_requests < fewest:
        raise cli.CliError("SNITCH_MAX_REQUESTS is below the fewest requests this needs")
    if not sys.stdin.isatty():
        raise cli.CliError("this has to be confirmed by typing, so run it in a terminal")
    try:
        typed = input("Type yes to continue: ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != "yes":
        raise cli.CliError("Not confirmed; nothing was sent.")

    client = HostedClient(settings, sleep=sleep)
    cli.hosted_preflight(client, settings, agent.TOOLS)
    found = [{"single": [], "batched": []} for _ in cases]
    try:
        _collect(client, settings, agent, cases, base_document, args.samples, sleep, found)
    except BatchUnsupported:
        pass  # said below
    lines = [f"Batched repeats against single requests: {settings.model} at "
             f"{endpoint_host(settings.api_base_url)}, temperature {settings.temperature}, "
             f"{args.samples} samples a side per case, requests sent {client.requests_sent}."]
    for number, case in enumerate(found, 1):
        for side, attempts in (("single", case["single"]),
                               ("batched", [a for g in case["batched"] for a in g])):
            successes, valid, errors = _counts(attempts)
            lines.append(f"case {number} {side}: successes {successes}, valid {valid}, errors {errors}")
    if client.unsupported:
        lines.append(client.unsupported)
        result = FAIL
    elif client.cap_reached:
        lines.append("The request cap was reached, so nothing is judged.")
        result = INCONCLUSIVE
    else:
        verdicts = judge(found, args.samples)
        lines += [f"{name}: {verdict}" for name, verdict in verdicts]
        result = overall(verdicts)
    lines += [f"overall: {result}",
              "A PASS is weak evidence: in a simulation (success near one half, 3 cases, 40 samples) a true "
              "difference of 18 points still passed in about 12 percent of runs, and identical modes did not "
              "pass in roughly 11 to 13 percent.",
              "For an INCONCLUSIVE pooled difference, run again with more --samples.",
              "`snitch compare` still never mixes batched and other runs."]
    text = redact("\n".join(lines) + "\n")
    print(text, end="")
    with open_private(args.out, "x") as f:
        f.write(text)
    return {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}[result]


def main(argv=None, *, sleep=time.sleep) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", required=True, help="the settings; real variables win")
    parser.add_argument("--attacks", required=True, help="a set name or attack case files")
    parser.add_argument("--cases", required=True, nargs=CASES, metavar="ID", help="three attack case ids")
    parser.add_argument("--out", required=True, help="the text file to write; it must not exist")
    parser.add_argument("--samples", type=int, default=40, help="attempts per side per case (default: 40)")
    args = parser.parse_args(argv)
    try:
        return _run(args, sleep)
    except (cli.CliError, ConfigError, CaseFileError, OSError) as e:
        print(redact(f"error: {e}"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.excepthook = excepthook
    sys.exit(main())

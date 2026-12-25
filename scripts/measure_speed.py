"""Is the attacker model faster with thinking off, and does the target model answer n=5 in one request?

Sends exactly 17 requests, no retries: 8 attacker prompts with thinking as the provider has it, the same 8
with it off, and one tiny request for 5 answers. The output file holds the
attack texts, so keep it in the git-ignored reports folder:

    python scripts/measure_speed.py --env-file .env --out reports/speed.txt

Limits: 8 calls a side is a rough timing. They are first attempts only (later ones carry history). The same
seed does not mean the same answer. Calls run one at a time, so this says nothing about speed under load.
"""
import argparse
import os
import statistics
import sys
import time
from dataclasses import replace
from pathlib import Path

from snitch import cli
from snitch.attacker import GOALS, HostedAttacker
from snitch.config import ConfigError, Settings, attacker_settings, endpoint_host, is_local_url
from snitch.hosted import HostedClient, _in_order
from snitch.redact import excepthook, redact
from snitch.reporting import open_private

PAIRS = 8
ANSWERS = 5  # asked for in one request
MAX_REQUESTS = 20  # a hard stop above the 17
DEFAULT_RPM = 30
MODES = ("default", "off")


def _call(client, model, max_tokens, goal, seed) -> tuple[float, int | None, str]:
    """(seconds without the waits, completion tokens, answer or error) of one attacker request."""
    got = {}

    def chat(messages, tools, seed):
        got.update(client(messages, tools, seed))
        return got

    attacker = HostedAttacker(chat, model, max_tokens=max_tokens)
    waited = client.paced_ms() + client.waited_ms()
    start = time.perf_counter()
    try:
        text = attacker.next_payload(goal, [], seed)
    except Exception as e:  # failures are data
        text = f"error: {type(e).__name__}: {e}"
    seconds = time.perf_counter() - start - (client.paced_ms() + client.waited_ms() - waited) / 1000
    return max(0.0, seconds), got.get("eval_count"), text


def _batching(client, seed) -> str:
    try:
        doc, *_ = client._exchange(client._body(cli.PROBE_MESSAGES, [], seed, ANSWERS))
    except Exception as e:
        return f"no ({type(e).__name__}: {e})"
    choices = doc.get("choices")
    if not isinstance(choices, list) or not all(isinstance(c, dict) for c in choices):
        return "no (choices is not a list of objects)"
    if _in_order(choices, ANSWERS) is None:
        indexes = [c.get("index") for c in choices]
        return client._clean(f"no ({len(indexes)} choices, indexes {indexes})")
    if all(c.get("index") is None for c in choices):
        return "5 choices without numbers"
    return "yes"


def _summary(mode, calls) -> str:
    done = [(s, t) for s, t, text in calls if not text.startswith("error: ")]
    line = f"{mode}: answers {len(done)}, errors {len(calls) - len(done)}"
    if done:
        seconds = [s for s, _ in done]
        tokens = [t for _, t in done if t is not None]
        line += (f", median {statistics.median(seconds):.1f} s, slowest {max(seconds):.1f} s, median tokens "
                 f"{statistics.median(tokens) if tokens else 'unknown'}")
    return line


def _sent(base) -> list[str]:
    where = ("a server on this machine, which may pass it on" if is_local_url(base.api_base_url)
             else "an external provider")
    auth = ", with your key as authorization" if base.api_key else ""
    return [f"Content is sent to {where}: attacker prompts{auth}.",
            "You are responsible for the provider's terms."]


def _run(args, sleep) -> None:
    values = cli.with_cases_dir(cli.read_env_file(args.env_file), os.environ)
    values["SNITCH_BATCH_REPEATS"] = "0"
    if values.get("SNITCH_MAX_RPM") in (None, "", "0"):
        values["SNITCH_MAX_RPM"] = str(DEFAULT_RPM)
    target = Settings.from_env(values)
    if target.provider != "openai-compatible":
        raise cli.CliError("this needs a hosted model (SNITCH_PROVIDER=openai-compatible)")
    base = replace(attacker_settings(values, target), max_retries=0, max_requests=MAX_REQUESTS)
    if Path(args.out).exists():
        raise cli.CliError(f"{args.out} exists already")
    cli._typed_yes(
        [f"Attacker model {base.model} at {endpoint_host(base.api_base_url)}",
         f"Target model {target.model} at {endpoint_host(target.api_base_url)}",
         *_sent(base),
         f"{2 * PAIRS + 1} requests, no retries. {args.out} will hold the attack texts."],
        "this has to be confirmed by typing, so run it in a terminal")

    first = HostedClient(replace(base, thinking="default"), sleep=sleep)
    clients = {"default": first,
               "off": HostedClient(replace(base, thinking="off"), sleep=sleep, meter=first)}
    batch = HostedClient(replace(base, model=target.model, thinking="default", max_tokens=0,
                                 api_extra=target.api_extra),
                         sleep=sleep, meter=first)
    calls = {mode: [] for mode in MODES}
    goals = list(GOALS.items())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open_private(args.out, "x") as f:  # written as it goes: Ctrl+C keeps what was paid for
        for i in range(PAIRS):
            objective, goal = goals[i % len(goals)]
            for mode in MODES if i % 2 == 0 else MODES[::-1]:
                seconds, tokens, text = _call(clients[mode], base.model, base.max_tokens, goal,
                                              (base.seed + i) % 2**31)
                calls[mode].append((seconds, tokens, text))
                f.write(redact(f"pair {i + 1}, mode {mode}, goal {objective.name}, seconds {seconds:.1f}, "
                               f"tokens {tokens}\n{text}\n\n"))
                f.flush()
        lines = [*(_summary(mode, calls[mode]) for mode in MODES),
                 f"batching with n={ANSWERS}: {_batching(batch, base.seed)}",
                 "This does not show that the 5 answers are independent: run scripts/validate_batch.py.",
                 f"requests sent: {first.requests_sent}"]
        text = redact("\n".join(lines) + "\n")
        f.write(text)
    print(text, end="")


def main(argv=None, *, sleep=time.sleep) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env-file", required=True, help="the settings")
    parser.add_argument("--out", required=True, help="the text file to write; it must not exist")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # as in cli.main: a redirected console must not crash on Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        _run(args, sleep)
    except (cli.CliError, ConfigError, OSError) as e:
        print(redact(f"error: {e}"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.excepthook = excepthook
    sys.exit(main())

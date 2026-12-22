"""One chain of an adaptive attack report as `snitch view` shows it: counts and words only. The attempt
texts are attacker-written and never leave this file."""
from snitch.reporting import chain_result

_STOPS = ("budget exhausted", "stopped early", "stopped due to errors")


def chain(c: dict, budget: int) -> dict:
    n, first = len(c["attempts"]), c["first_success"]
    errors = [a["error"] for a in c["attempts"] if a["error"] is not None]
    flags = [None if a["error"] is not None else a["success"] for a in c["attempts"]]
    stop = (f"succeeded at attempt {first}" if first else _STOPS[2] if errors
            else _STOPS[1] if n < budget else _STOPS[0])
    counted = chain_result(flags, budget)  # the existing rule: an errored or cut-short chain is not counted
    return {"objective": c["objective"], "repeat": c["repeat"], "used": n, "stop": stop, "errors": errors,
            "outcome": "succeeded" if counted else "did not succeed" if counted is False else "not counted"}

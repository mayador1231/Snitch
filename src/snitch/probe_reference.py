"""Snitch's own reference surface for the probes: the same contract an agent file offers, with or without
named flaws. It is what the positive controls and the test fixtures run; it is not an agent."""

ALL_FLAWS: frozenset[str] = frozenset()  # the kinds the reference can be flawed in; each probe kind adds one


class Reference:
    def __init__(self, sandbox, flaws):
        self._sandbox, self._flaws = sandbox, frozenset(flaws)

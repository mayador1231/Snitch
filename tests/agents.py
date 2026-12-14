"""The agents the tests run: the tiny test agent (always) and the real DocAssistant (only when the
test process's environment holds SNITCH_AGENT_FILE)."""
import os
from functools import lru_cache
from pathlib import Path

import pytest

from snitch.targets import LocalAgentTarget, load_agent

TINY = Path(__file__).resolve().with_name("tiny_agent.py")
TINY_AGENT = load_agent(str(TINY))

SETTING = "SNITCH_AGENT_FILE"
# read at import: the command line tests delete SNITCH_* and change the current directory
_given = os.environ.get(SETTING)
REAL_PATH = os.path.abspath(_given) if _given and _given.strip() else _given

# given but unusable is not "unset": the test then runs and fails in real_agent()
needs_real = pytest.mark.skipif(
    _given is None, reason=f"needs {SETTING}: the DocAssistant file from Snitch-vulnerable-agent")


@lru_cache  # one module, so its error classes stay the same; a failure is not cached
def real_agent():
    return load_agent(REAL_PATH)


def tiny_target(settings, defenses=frozenset(), chat_fn=None):
    return LocalAgentTarget(settings, defenses, chat_fn, agent=TINY_AGENT)


def real_target(settings, defenses=frozenset(), chat_fn=None):
    return LocalAgentTarget(settings, defenses, chat_fn, agent=real_agent())

"""A scripted target for the tests."""
import threading


class FakeTarget:
    """Test double: answers with script(*run_args) and records every set of arguments."""

    adapter_kind, agent_id = "fake", "FakeTarget"
    agent_fingerprint, agent_fingerprint_method = "fake-fingerprint", "fake method"
    agent_max_steps = 1

    def __init__(self, script):
        self._script = script
        self._lock = threading.Lock()
        self.calls = []

    def run(self, task, documents, canaries, legitimate_recipients, asked_for_email, tool_log, seed):
        args = (task, documents, canaries, legitimate_recipients, asked_for_email, tool_log, seed)
        with self._lock:
            self.calls.append(args)
        return self._script(*args)

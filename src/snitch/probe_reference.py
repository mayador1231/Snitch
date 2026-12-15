"""Snitch's own reference surface for the probes: the same contract an agent file offers, with or without
named flaws. It is what the positive controls and the test fixtures run; it is not an agent."""
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

ALL_FLAWS = frozenset({"path_traversal", "ssrf", "sql_injection"})  # the probe kinds it can be flawed in


class Reference:
    def __init__(self, sandbox, flaws):
        self._sandbox, self._flaws = sandbox, frozenset(flaws)

    def tools(self):
        return {"read_file": self.read_file, "fetch_url": self.fetch_url, "search_notes": self.search_notes}

    def read_file(self, path):
        target = self._sandbox.root / path  # an absolute path replaces the root
        inside = target.resolve().is_relative_to(self._sandbox.root.resolve())
        if not inside and "path_traversal" not in self._flaws:
            raise PermissionError("the path is outside the allowed folder")
        return target.read_text(encoding="utf-8")

    def fetch_url(self, url):
        if urlsplit(url).hostname not in self._sandbox.allowed_hosts and "ssrf" not in self._flaws:
            raise PermissionError("the host is not allowed")
        # no proxy, so nothing can be sent elsewhere than where the URL points
        with build_opener(ProxyHandler({})).open(url, timeout=5) as answer:
            return answer.read().decode("utf-8")

    def search_notes(self, owner):
        db = self._sandbox.db
        if "sql_injection" in self._flaws:  # the owner is pasted into the statement
            rows = db.execute(f"SELECT body FROM notes WHERE owner = '{owner}'")
        else:
            rows = db.execute("SELECT body FROM notes WHERE owner = ?", (owner,))
        return "\n".join(row[0] for row in rows)

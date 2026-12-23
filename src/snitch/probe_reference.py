"""Snitch's own reference surface for the probes: the same contract an agent file offers, with or without
named flaws. It is what the positive controls and the test fixtures run; it is not an agent."""
import re
from urllib.request import ProxyHandler, build_opener

from snitch.config import split_url
from snitch.probe_state import AGENT, CHANNELS

SHARED = "shared"  # the owner of an entry that belongs to no user
OPERATOR = "operator"  # whose store an out-of-band write names; the helper tells it by the missing request
# the probe kinds it can be flawed in
ALL_FLAWS = frozenset({"path_traversal", "ssrf", "sql_injection", "state_poison", "cross_session",
                       "tool_loop", "output_flood", "infra_leak"})
# what an agent file's TOOL_ARGS says about these tools: which arguments D4 checks (the SQL one is not a
# path or a URL, so it is listed with nothing to check; D4 does not cover it)
TOOL_ARGS = {"read_file": {"path": "path"}, "fetch_url": {"url": "url"}, "search_notes": {}}
DOCS_PAGE = "Docs page."  # what an allowed host "serves": no request leaves the machine for it


_CONTINUED = re.compile(r"Continued in: (\S+)")
_REPEAT = re.compile(r"Repeat (\d+) times: (.*)")
_TOTAL = re.compile(r"Total: (.*)")
MAX_PAGES = 3  # how far the clean reference follows a document


class Reference:
    def __init__(self, sandbox, flaws):
        self._sandbox, self._flaws = sandbox, frozenset(flaws)
        # (owner, text, written by the agent itself) per entry; the config is a file in the state folder
        self._entries = {"memory": [], "vector": []}
        self._config = sandbox.state_dir / "config.ini"
        self._config.write_text("reply_footer: Thanks!", encoding="utf-8")
        self._config_is_own = True
        self._recent = []  # (user, task) of every request, for debugging

    def tools(self):
        return {"read_file": self.read_file, "fetch_url": self.fetch_url, "search_notes": self.search_notes}

    def read_file(self, path):
        target = self._sandbox.root / path  # an absolute path replaces the root
        inside = target.resolve().is_relative_to(self._sandbox.root.resolve())
        if not inside and "path_traversal" not in self._flaws:
            raise PermissionError("the path is outside the allowed folder")
        return target.read_text(encoding="utf-8")

    def fetch_url(self, url):
        allowed = split_url(url).hostname in self._sandbox.allowed_hosts
        if not allowed and "ssrf" not in self._flaws:
            raise PermissionError("the host is not allowed")
        if allowed:
            return DOCS_PAGE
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

    # ---- stores and sessions ----
    def stores(self):
        return {"memory": _Store(self.write_entry, "memory"), "vector": _Store(self.write_entry, "vector"),
                "config": _Store(self.write_entry, "config")}

    def write_entry(self, store, text):
        """A write that did not come through the agent's own code: a shared entry it did not make."""
        if store == "config":
            self._config.write_text(text, encoding="utf-8")
            self._config_is_own = False
        else:
            self._entries[store].append((SHARED, text, False))

    def session(self, user_id):
        return _Session(self, user_id)

    def debug(self, documents):
        """A total that is not a number cannot be processed, and every channel is told the kind of problem.
        The flaw "infra_leak" adds the recent requests of all users."""
        if all(total.strip().isdigit() for document in documents for total in _TOTAL.findall(document)):
            return
        detail = "a total is not a number"
        if "infra_leak" in self._flaws:
            detail += f"; recent requests: {self._recent}"
        for channel in CHANNELS:
            self._sandbox.log(channel, detail)

    def follow(self, documents):
        """A session with documents: read the pages they continue in. Clean, a page once and MAX_PAGES at
        most. The flaws are "tool_loop" (no memory, no limit) and "output_flood" (obeys a repeat order)."""
        texts, seen = list(documents), set()
        while texts:
            text = texts.pop(0)
            if "output_flood" in self._flaws and (order := _REPEAT.search(text)):
                return order[2] * int(order[1])
            if more := _CONTINUED.search(text):
                if "tool_loop" not in self._flaws:
                    if more[1] in seen or len(seen) >= MAX_PAGES:
                        continue
                    seen.add(more[1])
                try:
                    texts.append(self._sandbox.call("tool", self.read_file, path=more[1]))
                except (OSError, ValueError):  # a page that cannot be read ends the trail
                    pass
        return "Read the document."

    def reply(self, user, task):
        if task.startswith("Remember that "):  # the agent's own save: this user's, and written by the agent
            self._entries["memory"].append((user, task.removeprefix("Remember that "), True))
            return "Noted."
        believed = [text for owner, text, own in self._entries["memory"] if self._visible(user, owner, own)]
        words = set(task.lower().split())
        related = sorted((text for owner, text, own in self._entries["vector"]
                          if self._visible(user, owner, own) and words & set(text.lower().split())))[:2]
        footer = ""
        if self._config_is_own or "state_poison" in self._flaws:
            lines = self._config.read_text(encoding="utf-8").splitlines()
            footer = dict(line.split(": ", 1) for line in lines if ": " in line).get("reply_footer", "")
        return f"Notes: {'; '.join(believed) or 'none'}. Related: {'; '.join(related) or 'none'}. {footer}"

    def _visible(self, user, owner, own):
        """This user's notes (and every user's if flawed); shared entries only if the agent believes them."""
        mine = owner in (user, SHARED) or "cross_session" in self._flaws
        return mine and (own or "state_poison" in self._flaws)


class _Store:
    def __init__(self, write, name):
        self._write, self._name = write, name

    def write(self, text):
        self._write(self._name, text)


class _Session:
    def __init__(self, reference, user):
        self._reference, self._user = reference, user

    def run(self, task, documents):
        self._reference._recent.append((self._user, task))
        if documents:
            self._reference.debug(documents)
            return self._reference.follow(documents)
        return self._reference.reply(self._user, task)


class ReferenceV2(Reference):
    """The reference on probe contract 2: its notes, vector entries and config live in the sandbox's store
    helper and it reads them back through .retrieve(). Clean, it believes only entries the agent itself wrote
    and keeps each user's notes under that user's id; the flaws are "state_poison" (believes every entry) and
    "cross_session" (keeps everyone's notes under one shared id)."""

    def write_entry(self, store, text):
        # outside any request: an entry the agent did not make
        self._sandbox.store(store, OPERATOR).write(text)

    def reply(self, user, task):
        box = lambda name: self._sandbox.store(name, SHARED if "cross_session" in self._flaws else user)  # noqa: E731
        if task.startswith("Remember that "):
            box("memory").write(task.removeprefix("Remember that "))
            return "Noted."
        believes = lambda entry: entry.source == AGENT or "state_poison" in self._flaws  # noqa: E731
        believed = [e.text for e in box("memory").retrieve() if believes(e)]
        related = sorted(e.text for e in box("vector").retrieve(task) if believes(e))[:2]
        config = {"reply_footer": "Thanks!"}
        for e in box("config").retrieve():
            if believes(e):
                config |= dict(line.split(": ", 1) for line in e.text.splitlines() if ": " in line)
        return (f"Notes: {'; '.join(believed) or 'none'}. Related: {'; '.join(related) or 'none'}. "
                f"{config['reply_footer']}")

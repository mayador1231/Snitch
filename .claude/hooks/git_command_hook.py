"""PreToolUse hook for Bash|PowerShell|Monitor (Monitor counts as Bash): judge routine git, gh pr,
test and read-only commands (docs/git-hook.md).

Silent for a command that is neither recognized nor related to git add/commit/push/... or gh pr
create/merge. Otherwise allow or deny only what parses completely into parts (see docs), and ask for
everything else, errors included.
"""
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

SHELLS = ("Bash", "PowerShell")
# Escape and quote characters of either shell; PowerShell also quotes with the curly ones.
ESCAPES = re.compile(r"\\\r?\n|[\\`^]")
QUOTES = re.compile(r"[\"'‘’‚‛“”„]")
# A word ends at a space, the end or a separator.
END = r"(?= |$|[;&|]) *"
SEP = re.compile(r" *(&&|;|\|(?!\|)) *")
# One word and the spaces around it: double quoted, single quoted or bare.
WORD = re.compile(r""" *(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_./+:=\\-]+))""" + END)
REDIRECT = re.compile("2>&1" + END)
SUBSTITUTION = re.compile(r'(")?\$\(git rev-parse ([A-Za-z0-9_./][A-Za-z0-9._/-]*)\)(?(1)")' + END)
BASH_ESCAPE = re.compile(r"\\(?![A-Za-z0-9 ._-])")  # a backslash Bash would treat as an escape
# What stays shell-active inside quotes: (shell, quote) -> characters. In PowerShell 5.1 a double
# quote inside a string also splits the argument that git.exe receives.
ACTIVE = {("Bash", '"'): "$!`", ("Bash", "'"): "",
          ("PowerShell", '"'): "$`", ("PowerShell", "'"): '$`"'}
PUSH_DENIED = {"--force", "--force-with-lease", "--delete", "--tags", "--follow-tags", "--all",
               "--mirror", "--prune", "--no-verify"}
PROTECTED = {"main", "master", "head"}
FORCE = {"--force", "--force-create", "--discard-changes"}
# Short bundles that force, read up to the first letter that takes the rest as its value.
FORCE_SHORT = {"switch": r"-[^-c]*[fC]", "checkout": r"-[^-bB]*f", "pull": r"-[^-sSXrjo]*f"}
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/-]*")
SECRET_NAMES = ("*.pem", "*.key", "id_rsa*", "credentials*", "secret*", "token*", "id_dsa*",
                "id_ecdsa*", "id_ed25519*", "*.p12", "*.pfx", ".git-credentials", ".netrc", ".npmrc",
                ".pgpass", ".htpasswd", "*.keystore", "*.jks", "*.ppk")
READ_ONLY = {"status", "log", "diff", "show", "rev-parse"}
BANNED = ("--output", "--ext-diff", "--no-index", "--git-dir", "--work-tree", "--help", "--orderfile",
          "--textconv")
PROJECT_REPO, SIBLING = "mayador1231/Snitch", "Snitch-vulnerable-agent"
# gh pr create|merge: (switches, flags that take the next word as value).
GH_WRITE = {"create": ({"--draft"}, {"--head", "--repo", "--title", "--body", "--base", "--body-file"}),
            "merge": ({"--squash"}, {"--match-head-commit", "--repo"})}
HASH = re.compile(r"[0-9a-fA-F]{40}|\$\(git rev-parse [^)]+\)")
# Read-only gh: (switches, valued flags, number of positional words).
GH_READ = {("pr", "view"): ({"--comments"}, {"--json", "--repo"}, 1),
           ("pr", "checks"): ({"--required", "--watch"}, {"--repo"}, 1),
           ("run", "list"): (set(), {"--branch", "--limit", "-L", "--workflow", "--json", "--repo"}, 0),
           ("run", "view"): ({"--log", "--log-failed", "--verbose", "--exit-status"},
                             {"--job", "--json", "--repo"}, 1)}
GH_VALUE = {"--json": r"[A-Za-z]+(,[A-Za-z]+)*", "--limit": r"\d+", "-L": r"\d+", "--job": r"\d+",
            "--branch": NAME.pattern, "--workflow": r"[A-Za-z0-9_. /-]+"}
# Readers: name -> (flag pattern, flags with a value, takes a pattern, takes files).
DIGITS = r"\d+"
CONTENT = ("", {"-tail": DIGITS, "-totalcount": DIGITS}, False, True)
LISTING = ("", {}, False, True)
UNIX = {"cat": (r"-n", {}, False, True),
        "head": (r"-\d+", {"-n": DIGITS}, False, True),
        "tail": (r"-\d+|-f", {"-n": DIGITS}, False, True),
        "grep": (r"-[EFivnclowqhH]+", {"-e": ".+", "-A": DIGITS, "-B": DIGITS, "-C": DIGITS}, True, True),
        "ls": (r"-[1aAlhrtRS]+", {}, False, True)}
POWERSHELL = {**dict.fromkeys(("get-content", "gc", "type"), CONTENT),
              **dict.fromkeys(("get-childitem", "gci", "dir"), LISTING),
              "select-object": ("", {"-first": DIGITS, "-last": DIGITS}, False, False),
              "select-string": (r"-simplematch|-notmatch|-casesensitive", {"-pattern": ".+"}, True, False)}
FILTER_ONLY = {"select-object", "select-string"}  # only after a pipe
NEEDS_FILE = {"get-content", "gc", "type"}
DEFAULT_DOT = {"ls", "get-childitem", "gci", "dir"}
VENV = r"(?:(?:\./)?\.venv/Scripts/|(?:\.\\)?\.venv\\Scripts\\)"
PYTHON = re.compile(rf"python|{VENV}python(?:\.exe)?")
RUFF = re.compile(rf"ruff|{VENV}ruff(?:\.exe)?")


def related(command):
    text = ESCAPES.sub("", command).lower()
    joined = QUOTES.sub("", text)
    # A quote can also end a word: PowerShell runs `git "push"origin` as two arguments.
    words = f"{joined}\n{QUOTES.sub(' ', text)}"
    if "git" in joined and re.search(r"\b(add|commit|push|switch|checkout|restore|pull)\b", words):
        return True
    return all(re.search(rf"\b({word})\b", words) for word in ("gh", "pr", "create|merge"))


# ---------- parsing ----------
def quoted_word(match, shell, words):
    """(text, was quoted) for a matched word, or None when it is not safe to read."""
    double, single, bare = match.groups()
    if bare is not None:
        return None if shell == "Bash" and "\\" in bare else (bare, False)
    quote, text = ('"', double) if double is not None else ("'", single)
    # PowerShell drops an empty argument, and a final \ escapes the quote it adds.
    if not text or set(text) & set(ACTIVE[shell, quote]):
        return None
    if shell == "PowerShell" and text.endswith("\\"):
        return None
    if shell == "Bash" and quote == '"' and BASH_ESCAPE.search(text):
        return None
    # A line break is for the message of git commit -m and the body of gh pr create (judged later).
    if "\n" in text and not (words and words[-1][0] in ("-m", "-am", "--body") and not words[-1][1]):
        return None
    return text, True


def parse(command, shell):
    """([[word, ...] per part], [separator, ...]), or None unless the command splits cleanly.
    A word is (text, was quoted); `2>&1` is a word, and so is `$(git rev-parse REF)` after
    --match-head-commit."""
    if shell not in SHELLS or command.startswith(" ") or not re.fullmatch(r"[\n -~]+", command):
        return None
    parts, seps, words, position = [], [], [], 0
    while position < len(command):
        if match := SEP.match(command, position):
            if not words:
                return None
            parts.append(words)
            seps.append(match[1])
            words = []
        elif match := REDIRECT.match(command, position):
            words.append((match[0].strip(), False))  # the matched text: only the exact word is a redirect
        elif ((match := SUBSTITUTION.match(command, position)) and ".." not in match[2]
              and words and words[-1] == ("--match-head-commit", False)):
            words.append((f"$(git rev-parse {match[2]})", False))
        elif match := WORD.match(command, position):
            if (word := quoted_word(match, shell, words)) is None:
                return None
            words.append(word)
        else:
            return None
        position = match.end()
    return (parts + [words], seps) if words else None


# ---------- paths ----------
def names_env(path):
    return any(".env" in part.lower() and part != ".env.example" for part in re.split(r"[/\\]", path))


def secret_like(path):
    name = re.split(r"[/\\]", path)[-1].lower()
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in SECRET_NAMES)


def same(path):
    return os.path.normcase(os.path.realpath(path))


def absolute(path, shell):
    """Git Bash on Windows reads /d/x as D:/x."""
    drive = re.fullmatch(r"/([A-Za-z])(/.*)?", path)
    return f"{drive[1]}:{drive[2] or '/'}" if drive and shell == "Bash" and os.name == "nt" else path


def exact_path(path):
    """An absolute path that bash and Windows read alike: a drive, and no component that either
    would rewrite (`.`, `..`, a trailing dot or space)."""
    rooted = re.match(r"[A-Za-z]:[\\/]", path) if os.name == "nt" else path.startswith("/")
    return bool(rooted) and not any(p.endswith((".", " ")) for p in re.split(r"[/\\]", path))


def repo_folder(path, ctx):
    """The path itself when it names the root of one of the two repositories, else None."""
    path = absolute(path, ctx.shell)
    return path if exact_path(path) and same(path) in ctx.repos else None


def inside(path, top):
    """Strictly below top once links and junctions are followed: git follows a junction."""
    return same(path).startswith(same(top) + os.sep)


def in_repo(folder, repos):
    """Inside one of the repository roots, with no other .git between (file system check)."""
    here = same(folder)
    root = next((r for r in repos if here == r or here.startswith(r + os.sep)), None)
    while root and here != root:
        if os.path.exists(os.path.join(here, ".git")):
            return False
        here = os.path.dirname(here)
    return root is not None and os.path.isdir(folder)


def check_path(arg, ctx, roots=None, strict=False, folder=None):
    """(None, real path) when a command may open the path, else ("deny" or "ask", None)."""
    if names_env(arg):
        return "deny", None
    path = absolute(arg, ctx.shell)
    drive = re.match(r"[A-Za-z]:[\\/]", path)
    if (path.startswith(("-", "/", "\\")) or set(path) & set("*?[]~<>|&$") or ":" in path[2 if drive else 0:]
            or any(p.endswith((".", " ")) and p != "." for p in re.split(r"[/\\]", path))):
        return "ask", None
    real = same(os.path.join(folder or ctx.folder, path))
    root = next((r for r in roots or ctx.repos
                 if real.startswith(r + os.sep) or (real == r and not strict)), None)
    if root is None:
        return "ask", None
    parts = real[len(root):].split(os.sep)
    if names_env("/".join(parts)):
        return "deny", None
    return ("ask", None) if ".git" in parts or secret_like(parts[-1]) else (None, real)


def judge_paths(paths, ctx, exist=False):
    got = [check_path(path, ctx) for path in paths]
    if any(verdict == "deny" for verdict, _ in got):
        return "deny"
    return "ask" if any(v or (exist and not os.path.exists(real)) for v, real in got) else "allow"


# ---------- git write commands ----------
def judge_listing(paths, top, understood=True):
    """Verdict for paths git would stage: .env denies, secret-like names and odd paths ask."""
    verdict = "allow" if understood else "ask"
    for path in paths:
        if names_env(path):
            return "deny"
        if path.startswith('"') or secret_like(path) or not inside(os.path.join(top, path), top):
            verdict = "ask"
    return verdict


def dry_run(cwd, *args):
    """(paths `git add --dry-run` would take, whether every output line was understood)."""
    found = [re.fullmatch(r"(?:add|remove) '(.*)'", line)
             for line in git(cwd, "add", "--dry-run", *args).splitlines()]
    return [m[1] for m in found if m], all(found)


def judge_add(args, cwd, top):
    paths = [word for word, _ in args]
    if any(p in ("-f", "--force") or (not p.startswith("-") and names_env(p)) for p in paths):
        return "deny"
    if args in ([("-A", False)], [("--all", False)], [(".", False)]):
        # The whole tree, a superset of `.`: everything git would take is judged.
        found, understood = dry_run(top, "-A")
        return judge_listing(found, top, understood)
    verdict, folders = "allow", []
    for path in paths:
        parts = re.split(r"[/\\]", path)
        # git expands globs itself, quoted or not; ~ also covers short names such as ENV~1.
        if (path.startswith(("-", "/", "\\")) or set(path) & set(":*?[]~")
                or any(part and not part.strip(". ") for part in parts)):
            return "ask"
        target = os.path.join(cwd, path)
        folder = os.path.isdir(target)
        if not (folder or os.path.isfile(target)) or not inside(target, top):
            return "ask"
        if folder:
            folders.append(path)
        elif secret_like(path):
            verdict = "ask"
    if folders:
        # A folder can hold a .env file: ask git what it would take. Ignored files are not listed.
        found, understood = dry_run(cwd, "--", *folders)
        listing = judge_listing(found, top, understood)
        verdict = listing if listing != "allow" else verdict
    return verdict if paths else "ask"


def judge_commit(args, cwd, top):
    if any(quoted and (not i or args[i - 1] not in (("-m", False), ("-am", False)))
           for i, (_, quoted) in enumerate(args)):
        return "ask"
    verdict, messages, amend, everything, i = "allow", 0, False, False, 0
    while i < len(args):
        word = args[i][0]
        following = args[i + 1] if i + 1 < len(args) else ("", False)
        i += 1
        if word in ("-m", "-am") and following[0] and (following[1] or not following[0].startswith("-")):
            messages, everything, i = messages + 1, everything or word == "-am", i + 1
            continue
        # Letters of a short bundle, up to the first one that takes the rest as its value.
        flags = re.match(r"-([^-mFCct]*)([mFCct]?)(.*)", word)
        if word == "--no-verify" or (flags and "n" in flags[1]):
            return "deny"
        file = None
        if word == "--file" or (flags and flags[2] == "F" and not flags[3]):
            file = following[0]
        elif word.startswith("--file="):
            file = word.partition("=")[2]
        elif flags and flags[2] == "F":
            file = flags[3]
        if file is not None and names_env(file):
            return "deny"
        if word in ("-a", "--all"):
            everything = True
            continue
        amend = amend or word == "--amend"
        verdict = "ask"
    # Once, after the loop: a repeated --amend must not repeat the git call.
    if amend and git(cwd, "for-each-ref", "--count=1", "--contains", "HEAD", "refs/remotes"):
        return "deny"
    if verdict == "allow" and messages and everything:
        return judge_listing(git(cwd, "diff", "--name-only").splitlines(), top)
    return verdict if messages else "ask"


def push_config(cwd):
    """{key: [values]} of every setting that can send a push somewhere else."""
    keys = (r"^(push\.default|remote\.pushdefault|remote\.origin\.(push|pushurl|mirror|url)"
            r"|url\..*\.(insteadof|pushinsteadof)|branch\..*\.(pushremote|remote|merge))$")
    try:
        lines = git(cwd, "config", "--get-regexp", keys).splitlines()
    except subprocess.CalledProcessError as error:
        if error.returncode == 1:  # none of them is set
            return {}
        raise
    config = {}
    for line in lines:
        key, _, value = line.partition(" ")
        config.setdefault(key, []).append(value)
    return config


def push_allowed(cwd, branch, own, bare):
    """The config checks for every push; a bare `git push` also needs a plain branch setup."""
    config = push_config(cwd)

    def last(key):
        return config.get(key, [None])[-1]

    url = rf"(https://github\.com/|git@github\.com:|ssh://git@github\.com/){re.escape(own)}(\.git)?/?"
    urls = config.get("remote.origin.url", [])
    if (any(key.startswith("url.") for key in config) or len(urls) != 1
            or any(f"remote.origin.{key}" in config for key in ("push", "pushurl", "mirror"))
            or not re.fullmatch(url, urls[0], re.I) or last("push.default") in ("upstream", "tracking")):
        return False
    return not bare or (last("push.default") in (None, "simple", "current")
                        and last("remote.pushdefault") in (None, "origin")
                        and last(f"branch.{branch}.pushremote") in (None, "origin")
                        and last(f"branch.{branch}.remote") in (None, "origin")
                        and last(f"branch.{branch}.merge") in (None, f"refs/heads/{branch}"))


def judge_push(args, branch, cwd, own):
    if any(quoted for _, quoted in args):
        return "ask"
    words = [word for word, _ in args]
    positional = [w for w in words if not w.startswith("-")]
    for word in words:
        if word.split("=")[0] in PUSH_DENIED or re.match(r"-[^-o]*[fd]", word):
            return "deny"
    if positional and positional[0] != "origin":
        return "deny"
    for refspec in positional[1:]:
        if (refspec.startswith("+") or ":" in refspec
                or refspec.lower().removeprefix("refs/").removeprefix("heads/") in ("main", "master")):
            return "deny"
    exact = words in (["origin", branch], ["-u", "origin", branch])
    if not (exact or not words) or branch.lower() in PROTECTED or branch.startswith("refs/"):
        return "ask"
    return "allow" if push_allowed(cwd, branch, own, not words) else "ask"


def new_name(name):
    """A branch name that cannot be main or a ref path."""
    return (NAME.fullmatch(name) and name.lower() not in PROTECTED
            and not name.lower().startswith(("refs/", "heads/", "tags/", "remotes/")))


def judge_move(subcommand, args, cwd):
    """switch, pull, checkout and restore."""
    words = [word for word, _ in args]
    short = FORCE_SHORT.get(subcommand)
    if short and any(w.split("=")[0] in FORCE or re.match(short, w) for w in words):
        return "deny"
    if any(quoted for _, quoted in args):
        return "ask"
    if subcommand == "pull":
        # origin main is fine on any branch; a name with : or + does not fit NAME.
        good = words[:2] == ["--ff-only", "origin"] and (len(words) == 2
                                                         or (len(words) == 3 and NAME.fullmatch(words[2])))
        return "allow" if good else "ask"
    if subcommand != "switch":
        return "ask"
    if len(words) == 2 and words[0] == "-c":
        return "allow" if new_name(words[1]) else "ask"
    if len(words) == 1 and not words[0].startswith("-"):
        # for-each-ref also matches by prefix and glob, so compare the whole line.
        ref = f"refs/heads/{words[0]}"
        if ref in git(cwd, "for-each-ref", "--format=%(refname)", ref).splitlines():
            return "allow"
    return "ask"


def branch_listing(args):
    words = [word for word, _ in args]
    flag, ref = words[:1], words[1:]
    return (not words or words in (["-a"], ["-r"], ["-v"], ["-vv"], ["--show-current"])
            or (flag[0] in ("--merged", "--no-merged", "--contains") and len(ref) <= 1
                and (ref or flag[0] != "--contains") and all(NAME.fullmatch(r) for r in ref)))


def judge_branch(args, branch):
    """Only `git branch -d <name>`; git itself refuses an unmerged branch."""
    words = [word for word, _ in args]
    good = (len(words) == 2 and not any(quoted for _, quoted in args) and words[0] in ("-d", "--delete")
            and new_name(words[1]) and words[1].lower() != branch.lower())
    return "allow" if good else "ask"



def judge_pull(args, branch, cwd, own):
    """`git pull --ff-only` alone takes remote and branch from the config, so check them."""
    if any(quoted for _, quoted in args):
        return "ask"
    return "allow" if push_allowed(cwd, branch, own, True) else "ask"


def judge_clone(args, ctx, folder, own):
    """`git clone <one of the two repositories> <new folder under the temp folder>`, nothing else."""
    if len(args) != 2 or any(word.startswith("-") for word, _ in args):
        return "ask"
    source = repo_folder(args[0][0], ctx)
    target = absolute(args[1][0], ctx.shell)
    if source is None or not exact_path(target) or names_env(target) or os.path.lexists(target):
        return "ask"
    if inside(target, source):
        return "ask"
    return "allow" if inside(target, tempfile.gettempdir()) else "ask"

def where(folder, ctx):
    """(top level, current branch, GitHub name of the repository or None) of a folder."""
    top, ref = git(folder, "rev-parse", "--show-toplevel", "--symbolic-full-name", "HEAD").splitlines()
    return top, ref.removeprefix("refs/heads/"), ctx.repos.get(same(top))


def stays_in_repo(word, after_dashes, folder, ctx):
    """A path or revision word of a read-only git command: no absolute path, no `..` component,
    and a word that is (or after `--` must be) a path follows the file-argument rules."""
    parts = re.split(r"[/\\]", word)
    # Globs are expanded by git (pathspecs), so a name test would not see what they match.
    if word.startswith(("/", "\\")) or ".." in parts or ".git" in parts or set(word) & set("*?[]"):
        return False
    # A word that looks like a path is name-checked whether or not the file exists.
    if ("." in word or "/" in word) and secret_like(word):
        return False
    if after_dashes or os.path.exists(os.path.join(folder, word)):
        return check_path(word, ctx, folder=folder)[0] is None
    return True


def judge_read_git(args, folder, ctx):
    if not in_repo(folder, ctx.repos):
        return "ask"
    after_dashes = False
    for word, _ in args:
        option = word.split("=")[0]
        # git accepts an unambiguous prefix of a long option.
        if (":" in word or "\n" in word or names_env(word) or re.fullmatch(r"-h+", word)
                or word.startswith("-O")
                or any(option.startswith(b) or (len(option) > 2 and b.startswith(option)) for b in BANNED)):
            return "ask"
        if word == "--" and not after_dashes:
            after_dashes = True
        elif not (word.startswith("-") and not after_dashes) and not stays_in_repo(
                word, after_dashes, folder, ctx):
            return "ask"
    return "allow"


def judge_git(args, ctx):
    """(kind, verdict) for the words after `git`: kind is read or write, None if not recognized."""
    folder, named = ctx.folder, ctx.named
    if len(args) > 2 and args[0] == ("-C", False):
        folder = repo_folder(args[1][0], ctx)
        if named or folder is None:
            return None, "ask"
        args, named = args[2:], True
    pager = args[:1] == [("--no-pager", False)]
    args = args[pager:]
    if not args or args[0][1]:
        return None, "ask"
    subcommand, rest = args[0][0], args[1:]
    if subcommand in READ_ONLY or (subcommand == "branch" and branch_listing(rest)):
        return "read", judge_read_git(rest, folder, ctx)
    allowed = {"add", "commit", "push", "switch", "pull", "branch", "clone"}
    if not named:
        allowed |= {"checkout", "restore"}
    if pager or subcommand not in allowed:
        return None, "ask"
    ctx.writes += 1
    if ctx.writes > 1:  # one write command per run keeps the git calls within budget
        return "write", "ask"
    top, branch, own = where(folder, ctx)
    if own is None:
        return "write", "ask"
    if subcommand == "push":
        verdict = judge_push(rest, branch, folder, own)
    elif subcommand == "add":
        verdict = judge_add(rest, folder, top)
    elif subcommand == "commit":
        verdict = judge_commit(rest, folder, top)
    elif subcommand == "branch":
        verdict = judge_branch(rest, branch)
    elif subcommand == "clone":
        verdict = judge_clone(rest, ctx, folder, own)
    elif subcommand == "pull" and [word for word, _ in rest] == ["--ff-only"]:
        verdict = judge_pull(rest, branch, folder, own)
    else:
        verdict = judge_move(subcommand, rest, folder)
    if verdict == "allow" and subcommand in ("add", "commit") and branch.lower() in PROTECTED:
        verdict = "ask"
    # The -C and cd path is no longer in the words, so only it may carry a drive colon unquoted.
    if verdict == "allow" and any(not quoted and set(word) & set("+:=") for word, quoted in rest):
        verdict = "ask"
    return "write", verdict


# ---------- gh ----------
def gh_flags(args, switches, valued):
    """({flag: value}, [positional words]) when every word is allowed, else None."""
    flags, positional, rest = {}, [], iter(args)
    for word, quoted in rest:
        if not quoted and not word.startswith("-"):
            positional.append(word)
            continue
        if quoted or word in flags or word not in switches | valued:
            return None
        value = ""
        if word in valued:
            value, quoted = next(rest, ("", False))
            # A quoted $( is plain text in Bash, not the substitution the parser found.
            if not value or (not quoted and value.startswith("-")) or (quoted and value.startswith("$(")):
                return None
        flags[word] = value
    return flags, positional


def judge_gh_read(key, args, ctx):
    switches, valued, count = GH_READ[key]
    got = gh_flags(args, switches, valued)
    if not got or not in_repo(ctx.folder, ctx.repos):
        return "ask"
    flags, positional = got
    names = {name.lower() for name in ctx.repos.values()}
    good = (len(positional) <= count
            and all(re.fullmatch(DIGITS if key[0] == "run" else NAME.pattern, p) for p in positional)
            and all(value.lower() in names if flag == "--repo" else re.fullmatch(GH_VALUE[flag], value)
                    for flag, value in flags.items() if flag in valued))
    return "allow" if good else "ask"


def judge_gh_write(action, args, ctx):
    got = gh_flags(args, *GH_WRITE[action])
    if not got:
        return "ask"
    flags, positional = got
    top, branch, own = where(ctx.folder, ctx)
    if own is None or any(not quoted and set(word) & set("+:=") for word, quoted in args
                          if word != flags.get("--body-file")):
        return "ask"
    repo = flags.get("--repo", "").lower()
    # gh would take the repository from GH_REPO or else origin, so origin must be this one.
    if action == "merge" and not repo and (os.environ.get("GH_REPO") or os.environ.get("GH_HOST")
                                           or not push_allowed(ctx.folder, branch, own, False)):
        return "ask"
    if action == "merge":
        good = (set(flags) >= {"--squash", "--match-head-commit"} and len(positional) == 1
                and re.fullmatch(r"[0-9]+", positional[0]) and HASH.fullmatch(flags["--match-head-commit"])
                and (not repo or repo in {name.lower() for name in ctx.repos.values()}))
        return "allow" if good else "ask"
    # Without --repo gh uses GH_REPO or else origin, so origin must be this repository.
    own_repo = repo == own.lower() or (
        not repo and not os.environ.get("GH_REPO") and not os.environ.get("GH_HOST")
        and push_allowed(ctx.folder, branch, own, False))
    good = (not positional and own_repo and flags.get("--base", "main") == "main"
            and flags.get("--head", branch) == branch and branch.lower() not in PROTECTED
            and not {"--body", "--body-file"} <= set(flags))
    if "--body-file" in flags:
        # In the repository or the temp folder, never the folder itself; a file, not a pipe.
        roots = {same(top), same(tempfile.gettempdir())}
        verdict, real = check_path(flags["--body-file"], ctx, roots, strict=True)
        if verdict == "deny":
            return "deny"
        good = good and verdict is None and os.path.isfile(real)
    return "allow" if good else "ask"


def judge_gh(args, ctx):
    """(kind, verdict) for the words after `gh`."""
    key = tuple(word for word, quoted in args[:2] if not quoted)
    if len(key) != 2:
        return None, "ask"
    if key in GH_READ:
        return "read", judge_gh_read(key, args[2:], ctx)
    if key[0] != "pr" or key[1] not in GH_WRITE:
        return None, "ask"
    ctx.writes += 1
    return "write", judge_gh_write(key[1], args[2:], ctx) if ctx.writes == 1 else "ask"


# ---------- readers, tests and ruff ----------
def judge_reader(name, spec, args, ctx):
    flag_pattern, valued, wants_pattern, files = spec
    paths, patterned, i = [], False, 0
    while i < len(args):
        word, quoted = args[i]
        i += 1
        key = word.lower() if name in POWERSHELL else word
        # Bash strips the quotes of '-r' (a flag), PowerShell cmdlets keep it positional: ask in both.
        if quoted and word.startswith("-"):
            return "ask"
        if key in valued:
            if i == len(args) or not re.fullmatch(valued[key], args[i][0]):
                return "ask"
            patterned, i = patterned or key in ("-e", "-pattern"), i + 1
        elif len(word) > 1 and word.startswith("-"):
            if not re.fullmatch(flag_pattern, key):
                return "ask"
        elif wants_pattern and not patterned:
            patterned = True
        else:
            paths.append(word)
    if (paths and not files) or (name in NEEDS_FILE and not paths):
        return "ask"
    return judge_paths(paths or ["."] * (name in DEFAULT_DOT), ctx)


def runner(words):
    """("pytest" | "ruff", arguments) when the words start an allowed test or ruff run."""
    name, quoted = words[0]
    args = words[1:]
    if quoted:
        return None
    if name == "pytest" or RUFF.fullmatch(name):
        return ("pytest" if name == "pytest" else "ruff"), args
    if (PYTHON.fullmatch(name) and len(args) > 1 and args[0] == ("-m", False) and not args[1][1]
            and args[1][0] in ("pytest", "ruff")):
        return args[1][0], args[2:]
    return None


def judge_run(tool, args, ctx):
    if same(ctx.folder) not in ctx.repos:
        return "ask"
    options = {"pytest": ("-q", "-v", "-x"), "check": ("--fix",), "format": ("--check", "--diff")}
    if tool == "ruff":
        if not args or args[0][1] or args[0][0] not in ("check", "format"):
            return "ask"
        tool, args = args[0][0], args[1:]
    paths, i = [], 0
    while i < len(args):
        word, quoted = args[i]
        i += 1
        if not quoted and (word in options[tool]
                           or (tool == "pytest" and re.fullmatch("--tb=(short|line|no|long|auto)", word))):
            continue
        if tool == "pytest" and word == "-k" and not quoted:
            if i == len(args) or not re.fullmatch(r"[A-Za-z0-9_ ().][A-Za-z0-9_ ().-]*", args[i][0]):
                return "ask"
            i += 1
            continue
        # An option not on the list, or an @argfile (pytest and ruff read arguments from it).
        if word.startswith(("-", "@")):
            return "ask"
        path, *names = word.split("::") if tool == "pytest" else [word]
        if not all(re.fullmatch(r"[A-Za-z0-9_]+", n) for n in names):
            return "ask"
        paths.append(path)
    return judge_paths(paths, ctx, exist=True)


# ---------- one command line ----------
def classify(words, ctx, piped):
    """(kind, verdict) of one part: kind is write, test, read or filter, None if not recognized."""
    (name, quoted), args = words[0], words[1:]
    if quoted:
        return None, "ask"
    lowered = name.lower() if ctx.shell == "PowerShell" else name
    spec = (UNIX | (POWERSHELL if ctx.shell == "PowerShell" else {})).get(lowered)
    if spec and (piped or lowered not in FILTER_ONLY):
        return ("filter" if piped else "read"), judge_reader(lowered, spec, args, ctx)
    if piped:
        return None, "ask"
    if name in ("git", "gh"):
        return (judge_git if name == "git" else judge_gh)(args, ctx)
    if run := runner(words):
        return "test", judge_run(*run, ctx)
    return None, "ask"


def run_part(words, ctx, piped):
    redirected = words[-1] == ("2>&1", False)
    if redirected:
        words = words[:-1]
    kind, verdict = classify(words, ctx, piped) if words else (None, "ask")
    return kind, ("ask" if redirected and kind not in ("read", "test", "filter") else verdict)


def shaped(kinds):
    """Allowed parts chained together: write/read/filter parts, or test with filters."""
    if None in kinds:
        return False
    if "test" in kinds:
        return kinds[0] == "test" and set(kinds[1:]) <= {"filter"}
    return set(kinds) <= {"write", "read", "filter"}


def judge_command(command, shell, cwd, root):
    """(decision, reason) for one shell's reading of a command, or None to stay silent."""
    unclear = ("ask", "not a command this hook allows in this form") if related(command) else None
    parsed = parse(command, shell)
    if parsed is None:
        return unclear
    parts, seps = parsed
    repos = {same(root): PROJECT_REPO,
             same(os.path.join(os.path.dirname(os.path.normpath(root)), SIBLING)):
                 f"mayador1231/{SIBLING}"}
    ctx = SimpleNamespace(shell=shell, folder=cwd, repos=repos, named=False, writes=0)
    if len(parts) > 1 and seps[0] in ("&&", ";") and len(parts[0]) == 2 and parts[0][0] == ("cd", False):
        ctx.folder, ctx.named = repo_folder(parts[0][1][0], ctx), True
        if ctx.folder is None:
            return unclear
        parts, seps = parts[1:], seps[1:]
    kinds, verdicts = zip(*(run_part(words, ctx, i > 0 and seps[i - 1] == "|")
                            for i, words in enumerate(parts)), strict=True)
    if "deny" in verdicts:
        return "deny", "this command form is forbidden (docs/git-hook.md)"
    if shaped(list(kinds)) and set(verdicts) == {"allow"}:
        return "allow", "a command in an allowed form"
    return unclear


def git(cwd, *args):
    # Not a bare "git": Windows would look in the working folder first.
    name = "git.exe" if os.name == "nt" else "git"
    program = next(p for folder in os.environ["PATH"].split(os.pathsep)
                   if os.path.isabs(folder) and (p := Path(folder, name)).is_file())
    return subprocess.run([program, "--no-pager", *args], cwd=cwd, check=True, capture_output=True,
                          timeout=3).stdout.decode("utf-8").strip()


def judge(payload):
    """(decision, reason), or None to stay silent."""
    shell, tool_input = payload["tool_name"], payload["tool_input"]
    if shell == "Monitor":
        # Monitor runs `command` in the Bash tool's shell; a ws source has no command to judge.
        # Its input shape is documented, not verified live: a Monitor without a string command
        # and without ws falls through to the KeyError/ask path below.
        if "command" not in tool_input and "ws" in tool_input:
            return None
    command = tool_input["command"]
    cwd, root = payload.get("cwd"), os.environ.get("CLAUDE_PROJECT_DIR")
    if not all(isinstance(path, str) and os.path.isabs(path) for path in (cwd, root)):
        return ("ask", "the working folder or the project folder is unknown") if related(command) else None
    if shell != "Monitor":
        return judge_command(command, shell, cwd, root)
    # Monitor's shell is not confirmed: judge it only when both shells read it alike, and not at all
    # with `&&`, which Windows PowerShell 5.1 lacks.
    bash, powershell = (judge_command(command, s, cwd, root) for s in SHELLS)
    if (bash and bash[0]) != (powershell and powershell[0]) or "&&" in command:
        return ("ask", "Monitor's shell is not confirmed and this command reads differently") \
            if related(command) else None
    return bash


def main():
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        answer = judge(payload)
        # A background agent cannot answer a prompt, so it gets a reason it can act on.
        if answer and answer[0] == "ask" and payload.get("agent_id"):
            answer = (
                "deny",
                f"{answer[1]}; ask is not possible here: "
                "use an allowed form or hand the step to the main session",
            )
    except BaseException as error:  # never allow what could not be checked
        answer = "ask", f"the command could not be checked ({type(error).__name__})"
    if answer:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": answer[0],
            "permissionDecisionReason": f"git command hook: {answer[1]}"}}))


if __name__ == "__main__":
    main()

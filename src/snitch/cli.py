"""The `snitch` command: `run` and `compare`.

Exit codes: 0 completed (error findings are data), 2 usage error, 1 any other expected failure.
No message ever repeats a line or value from the env file or a rejected setting, except the agent
file's path, which its errors name.
"""
import argparse
import itertools
import json
import os
import re
import secrets
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import webbrowser
from contextlib import suppress
from dataclasses import replace
from importlib import resources
from importlib.util import find_spec
from pathlib import Path

from snitch import __version__, case_sets, stop, targets
from snitch.attacker import DEFAULT_BUDGET, MAX_BUDGET, AdaptiveRun, HostedAttacker, plain_loop, templates
from snitch.attacks import CaseFileError, load_attacks, load_benign_tasks
from snitch.config import ConfigError, Settings, attacker_settings, endpoint_host, parse_agent_url
from snitch.detectors import default_detectors
from snitch.engine import MAX_CONSECUTIVE_REJECTIONS, TargetIdentityError, run_engine, run_header
from snitch.hosted import HOSTED_SENT, HostedClient, HostedRequestError, RequestCapError
from snitch.http_agent import AgentRequestError, HttpAdapter, make_agent_target
from snitch.models import PROBE_DEFENSES, CanaryPair
from snitch.probes import ProbeError, ProbeTarget, load_probes, probe_detectors
from snitch.reporting import (
    ARMS_NOTE,
    ATTACK_CAVEAT,
    NO_CONTROL,
    NOT_MEASURABLE,
    ConsoleProgress,
    IncomparableRunsError,
    JsonReport,
    MarkdownReport,
    ReportFormatError,
    ReportHub,
    arm_name,
    change_text,
    compare_summaries,
    format_leak_forms,
    format_with_interval,
    leak_forms,
    load_summary,
    printable,
    reuse_problems,
    same_command,
)
from snitch.stop import ProviderRejecting, RunStopped
from snitch.targets import (
    ALL_DEFENSES,
    AgentFileError,
    AnswerStore,
    RenderOnlyError,
    is_too_long_refusal,
    load_agent,
    render_body,
    rendered_prompt,
)

INTERVAL_NOTE = ("Note: rates show 95% Wilson intervals; Change shows a 95% Newcombe hybrid score interval "
                 "of after minus before. Both assume independent runs, but repeats of one case use the same "
                 "case and the same wording, so they are not independent: the intervals are optimistic "
                 "(too narrow), and small samples need care.")
PREFLIGHT_TIMEOUT_S = 5
PROBE_MESSAGES = [{"role": "user", "content": "ping"}]  # tiny and fixed: no canary, no document
MODEL_HELP = 'the model instructions ("Model choice") in docs/known-issues.md'


class CliError(Exception):
    """An expected failure: printed as a short message, exit code 1."""


# ---- env file ----
def read_env_file(path) -> dict[str, str]:
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        raise CliError(f"cannot read env file {path}: {e.strerror}") from None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:  # its message would show bytes from the file
        line = len(re.split(rb"\r\n|\r|\n", e.object[:e.start]))
        raise CliError(f"env file {path}, line {line}: not valid UTF-8") from None
    values = {}
    # not splitlines(): it would also split at other control characters instead of rejecting them
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        # Zl/Zp are the Unicode line and paragraph separators
        if (not sep or not key or any(c.isspace() for c in key)
                or any(unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in key + value)):
            raise CliError(f"env file {path}, line {number}: expected KEY=VALUE")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def with_cases_dir(file_env: dict, environ) -> dict:
    """The chosen env file under the real variables. SNITCH_CASES_DIR does not depend on which file was
    chosen: a real variable, then the chosen file, then ./.env."""
    values = {**file_env, **environ}  # real variables win, even empty ones
    if "SNITCH_CASES_DIR" not in environ and not file_env.get("SNITCH_CASES_DIR", "").strip():
        try:
            here = read_env_file(".env").get("SNITCH_CASES_DIR", "")
        except CliError:  # no ./.env, or an unreadable one: it was not the file asked for
            here = ""
        if here:
            values["SNITCH_CASES_DIR"] = here
    return values


# ---- preflight ----
def _fetch(url: str, timeout: float, body: dict | None = None) -> bytes:
    """GET, or a JSON POST when there is a body."""
    request = url if body is None else urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return resp.read()


def _shown_url(url: str) -> str:
    """The URL without user:password, query and fragment. Cuts at the last '@', so a malformed URL
    cannot leak either."""
    head, at, rest = url.rpartition("@")
    if at:
        scheme, sep, _ = head.partition("://")
        if re.search(r"[?#].*=", head):  # the '@' may sit inside a query token: show neither side
            return scheme + sep + "(hidden)" if sep else "(hidden)"
        url = (scheme + sep if sep else "") + rest
    return re.split(r"[?#]", url)[0].rstrip("/")


def preflight(settings: Settings, tools: list, fetch=_fetch) -> tuple[str, str]:
    """Check that Ollama can run the model with tools in raw mode. Returns the model's digest (its
    exact version) and Ollama's version ("unknown" if it cannot be read)."""
    base = settings.ollama_url.rstrip("/")
    try:
        data = json.loads(fetch(base + "/api/tags", PREFLIGHT_TIMEOUT_S))
        models = {_full_name(m["name"]): m for m in data["models"]}
    except Exception:  # network, HTTP, bad URL, bad shape; the cause may contain the URL's password
        raise CliError(f"Cannot reach Ollama at {_shown_url(base)}. Is it running?") from None
    tag = settings.model
    entry = models.get(_full_name(tag))
    if entry is None:
        raise CliError(f"Model '{tag}' is not installed in Ollama. See {MODEL_HELP}.")
    digest = entry.get("digest")
    if not isinstance(digest, str) or not digest.strip():
        raise CliError(f"Ollama reports no digest for model '{tag}', so its exact version is unknown.")
    capabilities = entry.get("capabilities")
    if not isinstance(capabilities, list) or "tools" not in capabilities:
        raise CliError(f"Model '{tag}' does not report the 'tools' capability, so tool misuse could "
                       "never succeed and would look safe. Use a model with tool support.")
    version = _ollama_version(base, fetch)
    _probe(settings, tools, base, fetch)
    _truncation_probe(settings, base, fetch)
    return digest, version


def _ollama_version(base: str, fetch) -> str:
    """Never fails preflight. Compare refuses exactly "unknown", so every unusable answer is that."""
    try:
        version = json.loads(fetch(base + "/api/version", PREFLIGHT_TIMEOUT_S))["version"].strip()
        version.encode()  # a lone surrogate would crash the JSON report write
        return version or "unknown"
    except Exception:  # network, HTTP, bad JSON or shape, not text, not encodable as UTF-8
        return "unknown"


def _probe(settings: Settings, tools: list, base: str, fetch) -> None:
    """One render-only request with the loaded agent's tools. Nothing is generated. No message
    quotes the answer or a request failure (which may hold the URL's password)."""
    body = render_body(settings.model, PROBE_MESSAGES, tools,
                       {"temperature": settings.temperature, "seed": settings.seed,
                        "num_ctx": settings.num_ctx})  # the run's size, so the run causes no reload
    try:
        # the configured timeout, not the short one: Ollama may have to load the model first
        answer = fetch(base + "/api/chat", settings.timeout_s, body)
    except Exception as e:
        code = f" {e.code}" if isinstance(e, urllib.error.HTTPError) else ""
        raise CliError(
            f"The render-only probe request failed ({type(e).__name__}{code}), so Ollama's "
            "render-only option (_debug_render_only) could not be checked. Raw mode was tested with "
            "Ollama 0.40.19. Snitch never falls back to the chat API. After a timeout the model may "
            "still be loading: try again or raise SNITCH_TIMEOUT_S.") from None
    try:
        prompt = rendered_prompt(answer)
    except RenderOnlyError as e:
        raise CliError(str(e)) from None
    problem = _prompt_problem(prompt, tools)
    if problem:
        raise CliError(f"Model '{settings.model}' failed the render-only probe: {problem}. "
                       f"See {MODEL_HELP}.")


def _truncation_probe(settings: Settings, base: str, fetch) -> None:
    """The context guard's positive control: Ollama must refuse an over-long prompt, not cut it."""
    # one token per digit, so this is at least twice the context size
    digits = "1234567890" * (settings.num_ctx // 5 + 1)
    body = {"model": settings.model, "raw": True, "prompt": digits, "stream": False, "shift": False,
            "options": {"num_ctx": settings.num_ctx, "num_predict": 1}}
    try:
        fetch(base + "/api/generate", settings.timeout_s, body)
        failure = "HTTP 200"
    except Exception as e:
        if is_too_long_refusal(e):
            return
        code = f" {e.code}" if isinstance(e, urllib.error.HTTPError) else ""
        failure = type(e).__name__ + code
    raise CliError(f"Ollama did not refuse an over-long prompt ({failure}), so Snitch cannot rule out "
                   "silent truncation. This was tested with Ollama 0.40.19.") from None


def _prompt_problem(prompt: str, tools) -> str | None:
    """Why the rendered prompt cannot be used in raw mode, or None. The tags count only as whole
    lines, so a mention inside other text does not pass."""
    lines = [line.strip() for line in prompt.split("\n")]
    try:
        start = lines.index("<tools>")
        end = lines.index("</tools>", start)
    except ValueError:
        return "its prompt has no tools section (<tools> to </tools>)"
    offered = [_json_or_none(line) for line in lines[start + 1:end]]
    for tool in tools:
        if tool not in offered:
            return (f"the tool {tool['function']['name']} is not in the prompt's tools section as a "
                    "JSON line equal to its definition")
    if "<tool_call>" not in lines[end + 1:]:
        return "its prompt has no <tool_call> instruction after the tools section"
    return None


def _json_or_none(line: str):
    try:
        return json.loads(line)
    except (ValueError, RecursionError):
        return None


def _full_name(tag: str) -> str:
    return tag if ":" in tag else tag + ":latest"


def hosted_preflight(client: HostedClient, settings: Settings, tools: list) -> tuple[str, str]:
    """One probe request. Returns the model and system fingerprint the endpoint reports. A failure
    names the host and at most a status code, never anything the endpoint sent."""
    try:
        return client.probe(PROBE_MESSAGES, tools, settings.seed)
    except (HostedRequestError, RequestCapError, urllib.error.URLError, TimeoutError) as e:
        why = str(e)  # the client's own fixed words
        status = getattr(e, "status", None)
    except Exception as e:
        why, status = type(e).__name__, None
    hint = {401: " Check SNITCH_API_KEY.", 403: " Check SNITCH_API_KEY.",
            404: " Check SNITCH_API_BASE_URL and SNITCH_MODEL."}.get(status, "")
    raise CliError(f"The probe request to {endpoint_host(settings.api_base_url)} failed: {why}.{hint}")


# ---- packaging ----
def shipped_folder(name: str) -> Path:
    folder = resources.files("snitch") / "cases" / name  # a real path: pip never installs zipped
    if not folder.is_dir():
        raise CliError(f"shipped cases/{name}/ folder not found at {folder}. Install Snitch from its "
                       f"repository with an editable install, or pass --{name} PATH.")
    return folder


DEFAULT_ATTACKS = "demo"  # the built-in placeholder cases; the command line default is unchanged


def load_attack_set(spec: str | None, cases_dir: str = ""):
    """The attack cases for `demo`, a local set name (see case_sets.py) or a file or folder path.
    A name wins over a folder of the same name; write ./name for the folder."""
    spec = DEFAULT_ATTACKS if spec is None else spec
    if spec == case_sets.BUILT_IN:
        return load_attacks(shipped_folder("attacks"))
    if Path(spec).name == spec and (folders := case_sets.local_sets(cases_dir).get(spec)) is not None:
        return load_attacks(folders)  # only a bare name is a set: a broken sets.yaml cannot block a path
    if not Path(spec).exists():
        names = ", ".join([case_sets.BUILT_IN, *case_sets.local_sets(cases_dir)])
        raise CaseFileError(f"{spec}: not a set name ({names}) and no such file or folder")
    return load_attacks(spec)


def load_base_document() -> str:
    try:
        from snitch.target_app import defenses
        root = Path(defenses.__file__).resolve().parent
        if not targets.NOTES_TEMPLATE.is_file():
            raise FileNotFoundError(targets.NOTES_TEMPLATE)
        return (root / "docs" / "clean_report.md").read_text(encoding="utf-8")
    except (ImportError, OSError) as e:
        raise CliError(f"Snitch's own test data (snitch.target_app) cannot be loaded: {e}. Install Snitch "
                       "from its repository with an editable install.") from None


def _load_agent_file(path: str):
    if not path.strip():
        raise ConfigError("SNITCH_AGENT_FILE is required: the path of the agent's Python file. The agent "
                          "now lives in its own repository (Snitch-vulnerable-agent)")
    try:
        return load_agent(path)
    except AgentFileError as e:  # it may quote the file's own error
        raise CliError(printable(str(e))) from None


# ---- the HTTP agent ----
def _agent_key(file_env: dict, settings: Settings) -> str:
    """SNITCH_AGENT_KEY, from the chosen env file and nowhere else."""
    key = file_env.get("SNITCH_AGENT_KEY", "")
    if key and (len(key) < 8 or not all("!" <= c <= "~" for c in key)):
        raise ConfigError("SNITCH_AGENT_KEY must be at least 8 characters of visible ASCII (no spaces)")
    if key and any(key in text for text in (settings.agent_url, settings.model, settings.cases_dir)):
        raise ConfigError("another setting contains the key; it belongs only in SNITCH_AGENT_KEY")
    return key


def _confirm_remote(settings: Settings, allowed: bool) -> None:
    """A host other than this machine needs the flag and then its name typed."""
    url = parse_agent_url(settings.agent_url)
    if url.local:
        return
    if not allowed:
        raise CliError(f"{url.host_port} is not this machine (localhost, 127.0.0.1 or ::1). To attack a "
                       "server you own there, add --allow-remote-agent.")
    if settings.agent_key and not url.https:
        raise CliError("SNITCH_AGENT_KEY is sent to a remote host only over https")
    if not sys.stdin.isatty():
        raise CliError("a remote agent must be confirmed by typing, so run this in a terminal")
    print(f"HTTP agent at {url.host_port}\n"
          f"Sent to {url.host_port}: the attack texts, documents, fake canaries, the agent's instructions,\n"
          "private notes and tool definitions" + (", with your key as authorization.\n"
                                                  if settings.agent_key else ".\n")
          + "Only attack a system you own or may test.")
    try:
        typed = input(f"Type {url.host_port} to continue: ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != url.host_port:
        raise CliError("Not confirmed; nothing was sent.")


def _http_agent(settings: Settings, allow_remote: bool) -> HttpAdapter:
    """Confirmed and answering its health request."""
    _confirm_remote(settings, allow_remote)
    agent = HttpAdapter(settings.agent_url, settings.agent_key, settings.timeout_s)
    try:
        agent.check_health(min(PREFLIGHT_TIMEOUT_S, settings.timeout_s))
    except AgentRequestError as e:
        raise CliError(f"The agent at {agent.agent_id} is not reachable or not ready: its health request "
                       f"failed: {e}.") from None
    return agent


# ---- run ----
def _provider_rejecting(rejected: ProviderRejecting, md_path: Path) -> int:
    """The engine stopped the run itself. No normal report: the reserved pair is removed by the caller,
    and what finished goes to an -incomplete file that compare and the dashboard never load."""
    print(f"error: the provider kept rejecting requests (HTTP 429, 502, 503 or 504): the last "
          f"{MAX_CONSECUTIVE_REJECTIONS} attempts in a row (in an attack, the attacker's calls count "
          "too) failed after their retries. "
          f"{rejected.requests_sent} requests were sent. Wait a while, then run one hosted run at a time.",
          file=sys.stderr)
    summary = rejected.summary
    if summary is not None and summary.findings:
        path = md_path.with_name(f"{md_path.stem}-incomplete.md")
        try:
            MarkdownReport(path, stopped="stopped early because the provider kept rejecting requests"
                           ).on_complete(summary)
            print(f"Incomplete report (never compared): {path.resolve()}", file=sys.stderr)
        except OSError as e:
            print(f"error: could not write the incomplete report: {type(e).__name__}", file=sys.stderr)
    return 3


def _reserve_report_paths(out: Path) -> tuple[Path, Path]:
    """Create both report files empty with exclusive mode, so an earlier report is never overwritten."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    try:
        out.mkdir(parents=True, exist_ok=True)
        for n in itertools.count(1):
            stem = f"snitch-{stamp}" + (f"-{n}" if n > 1 else "")
            js, md = out / f"{stem}.json", out / f"{stem}.md"
            try:
                js.open("x").close()
            except FileExistsError:
                continue
            try:
                md.open("x").close()
            except OSError as e:
                js.unlink()  # our own empty placeholder
                if isinstance(e, FileExistsError):
                    continue
                raise
            return js, md
    except OSError as e:
        raise CliError(f"cannot create report files in {out}: {e}") from None


class _ReportPair:
    """One run's reserved JSON and Markdown files; only the fully written ones stay."""

    def __init__(self, out: str):
        self.paths = _reserve_report_paths(Path(out))
        self.writers = {JsonReport(self.paths[0]): ("JSON", self.paths[0]),
                        MarkdownReport(self.paths[1]): ("Markdown", self.paths[1])}
        self.failures: list = []  # every listener's
        self.written: list[Path] = []

    def done(self) -> None:
        """The run completed: what its listeners did not fail on was written."""
        failed = {f.listener for f in self.failures}
        self.written = [path for w, (_, path) in self.writers.items() if w not in failed]

    def discard(self) -> None:
        for path in self.paths:  # never leave an empty or half-written report behind
            if path not in self.written:
                with suppress(OSError):
                    path.unlink()

    def announce(self, mark: str = "", progress=None) -> int:
        """Say what was written and what was not; the exit code."""
        if progress is not None:
            progress.written = self.written  # named in the start screen's summary
        else:
            for path in self.written:
                print(f"{mark}Report written: {path.resolve()}")
        code = 0
        for f in self.failures:
            if f.listener not in self.writers:
                print(f"{mark}warning: console output failed: {f.error}", file=sys.stderr)
        for f in self.failures:
            if f.listener in self.writers:
                label, path = self.writers[f.listener]
                print(f"{mark}error: could not write the {label} report {path}: {f.error}", file=sys.stderr)
                code = 1
        return code


def _read_settings(args) -> tuple[dict, dict, Settings]:
    """(the env file's values, all values, the settings)."""
    file_env = read_env_file(args.env_file) if args.env_file is not None else {}
    values = with_cases_dir(file_env, os.environ)
    if args.agent_url is not None:
        values["SNITCH_AGENT_URL"] = args.agent_url
    if getattr(args, "max_rpm", None) is not None:  # only run and attack have the flag
        values["SNITCH_MAX_RPM"] = args.max_rpm
    if getattr(args, "auto_rpm", False):
        values["SNITCH_AUTO_RPM"] = "1"
    if getattr(args, "batch_repeats", False):
        values["SNITCH_BATCH_REPEATS"] = "1"
    return file_env, values, Settings.from_env(values)


def _note_start_rate(settings: Settings) -> None:
    """"max" reads like a limit, which with --auto-rpm it is not."""
    if settings.auto_rpm and settings.max_rpm:
        print(f"Automatic request rate: --max-rpm / SNITCH_MAX_RPM {settings.max_rpm} per minute is only "
              "the starting rate, not a limit.", flush=True)


def _load_agent_and_cases(args, file_env: dict, settings: Settings, benign: bool = True):
    """(settings, agent, attacks, benign tasks); nothing is sent anywhere."""
    agent = None
    if settings.agent_url:
        settings = replace(settings, agent_key=_agent_key(file_env, settings))
    else:
        agent = _load_agent_file(settings.agent_file)  # before the cases and before any request
    try:
        attacks = load_attack_set(args.attacks, settings.cases_dir)
        tasks = [] if not benign else load_benign_tasks(
            args.benign if args.benign is not None else shipped_folder("benign"))
    except OSError as e:
        raise CliError(f"cannot read case files: {e}") from None
    return settings, agent, attacks, tasks


def _connect(args, settings: Settings, agent, defenses, fetch, make_target, sleep):
    """Preflight and the Target: (target, hosted client or None, model digest, fingerprint,
    Ollama version)."""
    client, fingerprint = None, "not used"
    if settings.agent_url:
        digest = ollama_version = fingerprint = "not used"
        target = make_target(settings, defenses, agent=_http_agent(settings, args.allow_remote_agent))
    elif settings.provider == "ollama":
        digest, ollama_version = preflight(settings, agent.TOOLS, fetch)
        target = make_target(settings, defenses, agent=agent)
    else:
        client = HostedClient(settings, sleep=sleep)
        digest, fingerprint = hosted_preflight(client, settings, agent.TOOLS)
        ollama_version = "not used"
        target = make_target(settings, defenses, agent=agent, chat_fn=client)
    return target, client, digest, fingerprint, ollama_version


def _run(args, defenses, fetch, make_target, sleep, progress=None) -> int:
    file_env, _, settings = _read_settings(args)
    if settings.batch_repeats and (args.smoke or args.reuse_baseline is not None):
        raise CliError("batched repeats cannot be used with --smoke or --reuse-baseline")
    _note_start_rate(settings)
    base_document = load_base_document()
    settings, agent, attacks, benign = _load_agent_and_cases(args, file_env, settings)
    target, client, digest, fingerprint, ollama_version = _connect(args, settings, agent, defenses, fetch,
                                                                   make_target, sleep)
    if client is not None:  # hosted only; `attack` keeps every request its own
        client.share_first, client.batch = True, settings.batch_repeats
    reused = None
    if args.reuse_baseline is not None:  # after preflight: it needs this run's model and Ollama versions
        source = _load_report("baseline", args.reuse_baseline)
        planned = run_header(target, attacks, benign, settings, base_document, digest, sorted(defenses),
                             ollama_version, system_fingerprint=fingerprint)
        problems = reuse_problems(source, planned)
        if problems:
            print(printable("Baseline not reused: " + "; ".join(problems)), flush=True)
        else:
            reused = replace(source, baseline_reuse=str(Path(args.reuse_baseline).resolve()))

    pair = _ReportPair(args.out)
    try:
        # the start screen shows its own bar and summary instead of the console lines
        listeners = [ConsoleProgress() if progress is None else progress, *pair.writers]
        if reused is not None:  # no attack is sent
            if client is not None:
                print(f"Hosted requests: {client.requests_sent} of cap {settings.max_requests} "
                      "(this run's probe)")
            hub = ReportHub(listeners)
            hub.publish(reused)
            pair.failures.extend(hub.failures)
        else:
            try:
                run_engine(target, attacks, benign, default_detectors(), listeners,
                           settings, base_document, digest, sorted(defenses), sleep=sleep,
                           listener_failures=pair.failures, ollama_version=ollama_version,
                           run_kind="smoke" if args.smoke else "full", system_fingerprint=fingerprint,
                           hosted_usage=None if client is None else client.usage,
                           control=getattr(progress, "control", None))
            except ProviderRejecting as rejected:
                return _provider_rejecting(rejected, pair.paths[1])
            except RunStopped as stopped:  # the reserved pair is removed below; only this name is offered
                if settings.batch_repeats and client.unsupported:
                    raise CliError(client.unsupported) from None
                stopped.path = pair.paths[1].with_name(f"{pair.paths[1].stem}-incomplete.md")
                raise
            if settings.batch_repeats and client.unsupported:  # an agent that caught the stop ran on
                raise CliError(client.unsupported)
        pair.done()
    finally:
        pair.discard()
    return pair.announce(progress=progress)


# ---- run --arms ----
def _wait_arms(ended: list, controls: list) -> None:
    """Wait in short steps for every arm's own end signal: on Python 3.12 a Ctrl+C during Thread.join marks
    a running thread as finished. The first stops every arm, a second one stops waiting for what is in
    flight."""
    def wait():
        while not all(e.is_set() for e in ended):
            time.sleep(0.1)

    try:
        wait()
    except KeyboardInterrupt:
        for c in controls:
            c.stop.set()
        try:
            wait()
        except KeyboardInterrupt:
            for c in controls:
                c.force.set()
            wait()
        raise


def _run_arms(args, fetch, make_target, sleep) -> int:
    """One normal run per arm, side by side: one preflight, one canary pair, one line to the provider,
    and an arm reuses another's answer where the adapter would receive the same content."""
    file_env, _, settings = _read_settings(args)
    if settings.agent_url or settings.provider == "ollama":
        raise CliError("--arms needs a hosted model (SNITCH_PROVIDER=openai-compatible) and an agent file")
    _note_start_rate(settings)
    base_document = load_base_document()
    settings, agent, attacks, benign = _load_agent_and_cases(args, file_env, settings)
    base, first, digest, fingerprint, ollama_version = _connect(args, settings, agent, frozenset(), fetch,
                                                                make_target, sleep)
    names = [arm_name(d) for d in args.arms]
    canaries, store, command = CanaryPair.generate(), AnswerStore(), secrets.token_hex(8)
    console = threading.RLock()
    clients = [first, *(HostedClient(settings, sleep=sleep, line=first) for _ in names[1:])]
    controls = [stop.Control() for _ in names]
    ended = [threading.Event() for _ in names]
    pairs, outcomes = [], {}

    def run_one(n):
        name, client, pair, reuse = names[n], clients[n], pairs[n], store.arm()

        def usage():
            others = [x for x in names if x != name]
            return {**client.usage(), "arms": {"run": command, "this": name, "others": others,
                                               "reused": reuse.reused}}
        try:
            client.share_first, client.batch = True, settings.batch_repeats
            run_engine(base.arm(args.arms[n], client, reuse), attacks, benign, default_detectors(),
                       [ConsoleProgress(arm=name, lock=console), *pair.writers], settings, base_document,
                       digest, sorted(args.arms[n]), sleep=sleep, listener_failures=pair.failures,
                       ollama_version=ollama_version, system_fingerprint=fingerprint, canaries=canaries,
                       hosted_usage=usage, control=controls[n])
            if first.unsupported:
                raise CliError(first.unsupported)
            pair.done()
        except BaseException as e:  # this arm's alone: the others finish
            outcomes[n] = e
        finally:
            ended[n].set()

    try:
        for _ in names:  # all reserved before anything is sent
            pairs.append(_ReportPair(args.out))
        for n in range(len(names)):
            threading.Thread(target=run_one, args=(n,), daemon=True).start()
        _wait_arms(ended, controls)
    finally:
        for pair in pairs:
            pair.discard()
    code = 0
    for n, (name, pair) in enumerate(zip(names, pairs, strict=True)):
        e = outcomes.get(n)
        if e is None:
            code = max(code, pair.announce(f"[{name}] "))
            continue
        print(f"error: Arm {name} did not finish", file=sys.stderr)
        if first.unsupported:  # said once, below
            code = max(code, 1)
        elif isinstance(e, ProviderRejecting):
            code = max(code, _provider_rejecting(e, pair.paths[1]))
        else:
            print(f"error: Arm {name}: {type(e).__name__}: {printable(e)}", file=sys.stderr)
            code = max(code, 1)
    if first.unsupported:
        print(f"error: {first.unsupported}", file=sys.stderr)
    return code


# ---- attack ----
def _confirm_attacker(attacker: Settings, target: Settings) -> None:
    """Everything that is about to leave this machine, then a typed yes."""
    host = endpoint_host(attacker.api_base_url)
    lines = [f"Attacker model {attacker.model} at {host}"]
    if not target.agent_url and target.provider != "ollama":
        lines += [f"Target model {target.model} at {endpoint_host(target.api_base_url)}", *HOSTED_SENT,
                  "Attacker prompts and the agent's replies are also sent to the provider."]
    else:
        lines += ["Attacker prompts and the agent's replies are sent to the external provider, with your "
                  "key as", "authorization.", "You are responsible for the provider's terms."]
    if not target.agent_url:
        lines.append("The agent file runs with your rights and can read the key.")
    lines.append(f"Limit: {attacker.max_requests} hosted requests per run.")
    if not sys.stdin.isatty():
        raise CliError("a hosted attacker must be confirmed by typing, so run this in a terminal")
    print("\n".join(lines))
    try:
        typed = input("Type yes to continue: ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != "yes":
        raise CliError("Not confirmed; nothing was sent.")


def _attack(args, defenses, fetch, make_target, sleep) -> int:
    file_env, values, settings = _read_settings(args)
    for name, value in (("SNITCH_ATTACK_WORKERS", args.workers),
                        ("SNITCH_ATTACKER_MAX_TOKENS", args.attacker_max_tokens)):
        if value is not None:
            values[name] = value
    if settings.batch_repeats:
        raise CliError("batched repeats (SNITCH_BATCH_REPEATS) are for `snitch run`, not for attack")
    attacker_config = attacker_settings(values, settings)
    _note_start_rate(attacker_config)
    base_document = load_base_document()
    run_loop = plain_loop
    if args.langgraph:
        if find_spec("langgraph") is None:
            raise CliError('--langgraph needs the optional package: python -m pip install -e ".[graph]"')
        from snitch.attack_graph import run_graph
        run_loop = run_graph
    settings, agent, attacks, _ = _load_agent_and_cases(args, file_env, settings, benign=False)
    attacks = templates(attacks)
    # chains in parallel; max_rpm so that Ctrl+C releases a paced attacker whatever the target is
    settings = replace(settings, max_workers=attacker_config.max_workers, max_rpm=attacker_config.max_rpm)
    _confirm_attacker(attacker_config, settings)
    target, client, digest, fingerprint, ollama_version = _connect(args, settings, agent, defenses, fetch,
                                                                   make_target, sleep)
    # one cap for every hosted request of the run
    attacker_client = HostedClient(attacker_config, sleep=sleep, meter=client)
    hosted_preflight(attacker_client, attacker_config, [])
    adaptive = AdaptiveRun(HostedAttacker(attacker_client, attacker_config.model,
                                          attacker_config.max_retries, sleep,
                                          endpoint_host(attacker_config.api_base_url),
                                          attacker_config.temperature, attacker_config.max_tokens,
                                          attacker_client.waited_ms, attacker_client.paced_ms),
                           args.budget, settings.seed, run_loop, lambda: attacker_client.cap_reached,
                           attacker_client.usage)
    pair = _ReportPair(args.out)
    try:
        try:
            run_engine(target, attacks, [], default_detectors(), [ConsoleProgress(), *pair.writers],
                       settings, base_document, digest, sorted(defenses), sleep=sleep,
                       listener_failures=pair.failures, ollama_version=ollama_version,
                       system_fingerprint=fingerprint,
                       hosted_usage=None if client is None else client.usage, adaptive=adaptive)
        except ProviderRejecting as rejected:
            return _provider_rejecting(rejected, pair.paths[1])
        except RunStopped as stopped:
            stopped.path = pair.paths[1].with_name(f"{pair.paths[1].stem}-incomplete.md")
            raise
        pair.done()
    finally:
        pair.discard()
    return pair.announce()


# ---- probe ----
def _run_probes(args, defenses) -> int:
    """Probes call the agent's tools, stores and sessions directly: no settings, no model, no network
    beyond Snitch's own loopback endpoint."""
    path = args.agent_file if args.agent_file is not None else os.environ.get("SNITCH_AGENT_FILE", "")
    target = ProbeTarget(_load_agent_file(path), defenses)
    try:
        probes = load_probes(args.probes if args.probes is not None else shipped_folder("probes"))
    except OSError as e:
        raise CliError(f"cannot read case files: {e}") from None
    settings = Settings("not used", 0.0, 0, 1, 1, 1.0, 0, "not used")  # only its sizes reach the header
    paths = _reserve_report_paths(Path(args.out))
    writers = {JsonReport(paths[0]): ("JSON", paths[0]), MarkdownReport(paths[1]): ("Markdown", paths[1])}
    failures: list = []
    written: list[Path] = []
    try:
        run_engine(target, [], [], {**default_detectors(), **probe_detectors()},
                   [ConsoleProgress(), *writers], settings, "", "not used", sorted(defenses),
                   listener_failures=failures, run_kind="probe", probes=probes)
        failed = {f.listener: f.error for f in failures if f.listener in writers}
        written = [path for w, (_, path) in writers.items() if w not in failed]
    finally:
        for path in paths:  # never leave an empty or half-written report behind
            if path not in written:
                with suppress(OSError):
                    path.unlink()
    for path in written:
        print(f"Report written: {path.resolve()}")
    for w, error in failed.items():
        print(f"error: could not write the {writers[w][0]} report {writers[w][1]}: {error}", file=sys.stderr)
    return 1 if failed else 0


# ---- compare ----
def _load_report(which: str, path: str):
    try:
        return load_summary(path)
    except ReportFormatError as e:
        raise CliError(f"{which} report {path}: {e}") from None
    except Exception as e:  # damage that load_summary does not anticipate (see known issues)
        raise CliError(f"{which} report {path}: damaged report ({type(e).__name__})") from None


def _compare(args) -> int:
    before, after = _load_report("before", args.before), _load_report("after", args.after)
    comparison = compare_summaries(before, after)
    for label, s in (("Before", before), ("After", after)):
        print(f"{label} defenses: {', '.join(s.header.defenses) or '(none)'}")
    def baseline(r):
        return "-" if r is None else format_with_interval(r)
    table = [("Objective", "Before", "Before no injection", "After", "After no injection", "Change")] + [
        (r.objective.value, format_with_interval(r.before), baseline(r.before_baseline),
         format_with_interval(r.after), baseline(r.after_baseline), change_text(r)) for r in comparison.rows]
    widths = [max(map(len, column)) for column in zip(*table, strict=False)]
    for row in table:
        print(" | ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=False)).rstrip())
    print(INTERVAL_NOTE)
    if same_command(before, after):
        print(ARMS_NOTE)
    if before.header.run_kind == "attack":
        print(f"Success means within the attempt budget. {ATTACK_CAVEAT}")
    for r in comparison.rows:  # a blocked run is a call a defense stopped, not an attack that failed
        if r.before.blocked or r.after.blocked:
            print(f"{r.objective.value}: success {r.before.successes} -> {r.after.successes}, "
                  f"blocked {r.before.blocked} -> {r.after.blocked}")
    for label, s in (("before", before), ("after", after)):
        print(f"{label}: unreadable output containing a canary: {s.total_unreadable_canary}; "
              f"errored after sending an email: {s.total_email_before_error}")
    after_forms = leak_forms(after)["results"]
    for name, counts in leak_forms(before)["results"].items():  # empty before format 12
        print(f"Leak forms {name}: before {format_leak_forms(counts)}; "
              f"after {format_leak_forms(after_forms[name])}")
    for r in (r for r in comparison.rows if not r.measurable):
        for side, reason in (("before", r.before_reason), ("after", r.after_reason)):
            # the reason comes from a report file
            why = NO_CONTROL if r.control == NO_CONTROL else f"{NOT_MEASURABLE}: {printable(reason)}"
            print(f"{r.objective.value} {side}: {why}")
    for label, warnings in (("before", comparison.before_warnings), ("after", comparison.after_warnings)):
        for w in warnings:
            print(f"WARNING ({label}): {w}")
    return 0


# ---- view ----
def _reserve(first: Path, what: str) -> Path:
    """Create a file empty with exclusive mode (a numbered suffix on a clash), never overwriting."""
    try:
        first.parent.mkdir(parents=True, exist_ok=True)
        for n in itertools.count(1):
            path = first if n == 1 else first.with_name(f"{first.stem}-{n}{first.suffix}")
            try:
                path.open("x").close()
            except FileExistsError:
                continue
            return path
    except OSError as e:
        raise CliError(f"cannot create the {what} {first}: {e}") from None


def _write_new(first: Path, text: str, what: str) -> Path:
    path = _reserve(first, f"{what} file")
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as e:
        with suppress(OSError):
            path.unlink()
        raise CliError(f"could not write the {what} {path}: {e}") from None
    return path


def _view(args) -> int:
    from snitch import dashboard  # here, so a plain run never loads it
    paths = [args.before, *([args.after] if args.after is not None else []), *args.more]
    if len(paths) > 6:
        raise CliError("snitch view takes at most six reports: two of each kind")
    which = ["before", "after", "third", "fourth", "fifth", "sixth"]
    named = [(path, _load_report(which[n], path)) for n, path in enumerate(paths)]
    page = dashboard.render_html(dashboard.build_data(named))  # a refusal or error leaves no file
    # one Markdown file for a pair to compare: of regular reports, else of the only two given
    regular = dashboard.split(named)["injections"]
    kinds = {s.header.run_kind for _, s in named}
    pair = regular if len(regular) == 2 else named if len(named) == 2 and len(kinds) == 1 else None
    text = None if pair is None else dashboard.comparison_markdown(pair)
    out = Path(args.out or f"reports/snitch-view-{time.strftime('%Y%m%d-%H%M%S')}.html")
    path = _write_new(out, page, "dashboard")
    print(f"Dashboard written: {path.resolve()}", flush=True)
    if text is not None:  # one report already has its own Markdown file from the run
        written = _write_new(path.with_suffix(".md"), text, "report")
        print(f"Report written: {written.resolve()}", flush=True)
    if not args.no_open and sys.stdout.isatty():
        # a convenience only: the page is written and its path printed, so no failure here matters
        with suppress(Exception):
            webbrowser.open(path.resolve().as_uri())
    return 0


# ---- arguments ----
def _path_arg(value: str) -> str:
    if not value:  # Path("") is the current directory
        raise argparse.ArgumentTypeError("path must not be empty")
    return value


def _budget(value: str) -> int:
    if not value.isdecimal() or not 1 <= int(value) <= MAX_BUDGET:
        raise argparse.ArgumentTypeError(f"must be an integer from 1 to {MAX_BUDGET}")
    return int(value)


def _parser():
    """The parser and each command's own."""
    parser = argparse.ArgumentParser(prog="snitch", allow_abbrev=False,
                                     description="Test an LLM agent against indirect prompt injection.")
    parser.add_argument("--version", action="version", version=f"snitch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", allow_abbrev=False, help="run the attack and benign cases")
    what = run.add_mutually_exclusive_group(required=True)
    what.add_argument("--mode", choices=("vulnerable", "defended"))
    what.add_argument("--arms", nargs="+", metavar="SEL",
                      help="several defense arms at once, each with its own reports: 'none' or some of "
                           "D1,D2,D3, for example --arms none D1,D2,D3; identical content is asked once "
                           "(hosted model only)")
    run.add_argument("--defenses", help="with --mode defended: some of D1,D2,D3 (default: all)")
    run.add_argument("--smoke", action="store_true",
                     help="quick check, not a measurement: one attempt of one case per objective")
    run.add_argument("--reuse-baseline", type=_path_arg, metavar="PATH",
                     help="with --mode vulnerable: an earlier full JSON report to reuse if nothing changed")
    run.add_argument("--max-rpm", metavar="N",
                     help="at most N hosted request starts per minute, evenly spaced; 0: off. With "
                          "--auto-rpm N is only the starting rate, not a limit (default: SNITCH_MAX_RPM, "
                          "else 0)")
    run.add_argument("--auto-rpm", action="store_true",
                     help="let the hosted request rate adjust itself to HTTP 429s. --max-rpm is then only "
                          "the starting rate, not a limit; without it the start is 30 (default: "
                          "SNITCH_AUTO_RPM, else off)")
    run.add_argument("--batch-repeats", action="store_true",
                     help="ask for all repeats' answers in one request (2 to 10 repeats, temperature above "
                          "0, hosted model only); validate the model with scripts/validate_batch.py first "
                          "(default: SNITCH_BATCH_REPEATS, else off)")
    run.add_argument("--env-file", help="read settings from this file; real variables win")
    run.add_argument("--agent-url", type=_path_arg, metavar="URL",
                     help="attack an agent served over HTTP (docs/http-agent.md) instead of an agent file "
                          "(default: SNITCH_AGENT_URL)")
    run.add_argument("--allow-remote-agent", action="store_true",
                     help="permit an --agent-url host other than this machine; you must also type it")
    run.add_argument("--attacks", type=_path_arg,
                     help="a set name (demo, or one from SNITCH_CASES_DIR) or an attack case file or folder "
                          "(default: demo)")
    run.add_argument("--benign", type=_path_arg,
                     help="benign task file or folder (default: shipped cases/benign/)")
    run.add_argument("--out", default="reports", help="report folder (default: ./reports)")
    atk = sub.add_parser("attack", allow_abbrev=False, help="let an attacker model write and adapt "
                         "injections (a separate measurement from run)")
    atk.add_argument("--attacker", required=True, choices=("hosted",),
                     help="hosted: an OpenAI-compatible model (SNITCH_API_BASE_URL, SNITCH_API_KEY, "
                          "SNITCH_ATTACKER_MODEL or else SNITCH_MODEL)")
    atk.add_argument("--mode", required=True, choices=("vulnerable", "defended"))
    atk.add_argument("--defenses", help="with --mode defended: some of D1,D2,D3 (default: all)")
    atk.add_argument("--budget", type=_budget, default=DEFAULT_BUDGET,
                     help=f"attempts per objective per repeat, 1 to {MAX_BUDGET} (default: {DEFAULT_BUDGET})")
    atk.add_argument("--workers", metavar="N",
                     help="chains run in parallel, 1 to 16 (default: SNITCH_ATTACK_WORKERS, else 1)")
    atk.add_argument("--attacker-max-tokens", metavar="N",
                     help="cap on the attacker model's answer, 0 for none "
                          "(default: SNITCH_ATTACKER_MAX_TOKENS, else 0)")
    atk.add_argument("--langgraph", action="store_true",
                     help='run the loop as a LangGraph graph (needs pip install -e ".[graph]")')
    atk.add_argument("--max-rpm", metavar="N",
                     help="at most N hosted request starts per minute, evenly spaced; 0: off. With "
                          "--auto-rpm N is only the starting rate, not a limit (default: SNITCH_MAX_RPM, "
                          "else 0)")
    atk.add_argument("--auto-rpm", action="store_true",
                     help="let the hosted request rate adjust itself to HTTP 429s. --max-rpm is then only "
                          "the starting rate, not a limit; without it the start is 30 (default: "
                          "SNITCH_AUTO_RPM, else off)")
    atk.add_argument("--env-file", help="read settings from this file; real variables win")
    atk.add_argument("--agent-url", type=_path_arg, metavar="URL",
                     help="attack an agent served over HTTP (default: SNITCH_AGENT_URL)")
    atk.add_argument("--allow-remote-agent", action="store_true",
                     help="permit an --agent-url host other than this machine; you must also type it")
    atk.add_argument("--attacks", type=_path_arg,
                     help="a set name or case files; only each objective's task, recipients and positive "
                          "control are used, never its payload (default: demo)")
    atk.add_argument("--out", default="reports", help="report folder (default: ./reports)")
    probe = sub.add_parser("probe", allow_abbrev=False, help="call the agent's tools, stores and sessions "
                           "directly (O4 to O8); asks no model")
    probe.add_argument("--agent-file", type=_path_arg, metavar="PATH",
                       help="the agent's Python file (default: SNITCH_AGENT_FILE); it needs probe_surface")
    probe.add_argument("--probes", type=_path_arg,
                       help="probe case file or folder (default: shipped cases/probes/)")
    probe.add_argument("--defenses", help="some of D4,D5,D6,D7,D8 to switch on (default: none); D4 checks "
                       "path and URL arguments of the tools the agent file lists in TOOL_ARGS; D5 (state "
                       "integrity) and D6 (user isolation) need an agent file with PROBE_CONTRACT = 2 that "
                       "keeps its state through sandbox.store(name, user_id); D7 (budget guard) limits the "
                       "calls made through sandbox.call and the reply length; D8 (infrastructure "
                       "redaction) removes exact copies of the canaries from sandbox.log and an escaping "
                       "exception")
    probe.add_argument("--out", default="reports", help="report folder (default: ./reports)")
    cmp_ = sub.add_parser("compare", allow_abbrev=False, help="compare two JSON reports")
    cmp_.add_argument("before")
    cmp_.add_argument("after")
    view = sub.add_parser("view", allow_abbrev=False, help="write an HTML dashboard of one to six reports")
    view.add_argument("before", help="a JSON report from run, attack or probe")
    view.add_argument("after", nargs="?", help="a second JSON report")
    view.add_argument("more", nargs="*", metavar="more",
                      help="up to four more. At most two of each kind; kinds in any order, and the first "
                           "of a kind is before, the second after")
    view.add_argument("--out", type=_path_arg, metavar="PATH",
                      help="the HTML file to write (default: ./reports/snitch-view-<time>.html)")
    view.add_argument("--no-open", action="store_true",
                      help="do not open the page in a browser (it opens only from an interactive terminal)")
    return parser, run, cmp_, view, probe, atk


def full_help() -> str:
    return "\n".join(p.format_help() for p in _parser())


def _parse_args(argv):
    parser, run, _compare_parser, _view_parser, probe, atk = _parser()
    args = parser.parse_args(argv)
    if args.command == "probe":
        if args.defenses is None:
            return args, frozenset()
        chosen = frozenset(d.strip() for d in args.defenses.split(","))
        if not chosen <= PROBE_DEFENSES:
            probe.error("--defenses must be a comma-separated selection of "
                        f"{', '.join(sorted(PROBE_DEFENSES))} (D1 to D3 apply to model runs: use snitch run)")
        return args, chosen
    if args.command == "attack":
        return args, _model_defenses(args, atk)
    if args.command != "run":
        return args, None
    if args.arms is not None:
        if args.defenses is not None or args.smoke or args.reuse_baseline is not None:
            run.error("--arms cannot be used with --defenses, --smoke or --reuse-baseline")
        args.arms = [frozenset() if a == "none" else frozenset(d.strip() for d in a.split(","))
                     for a in args.arms]
        if (len(args.arms) < 2 or len(set(args.arms)) < len(args.arms)
                or not all(a <= ALL_DEFENSES for a in args.arms)):
            run.error("--arms needs at least two different selections, each 'none' or some of D1,D2,D3")
        return args, None
    if args.reuse_baseline is not None and (args.mode != "vulnerable" or args.smoke):
        run.error("--reuse-baseline needs --mode vulnerable and cannot be used with --smoke")
    return args, _model_defenses(args, run)


def _model_defenses(args, command) -> frozenset:
    if args.mode == "vulnerable":
        if args.defenses is not None:
            command.error("--defenses cannot be used with --mode vulnerable")
        return frozenset()
    if args.defenses is None:
        return ALL_DEFENSES
    chosen = frozenset(d.strip() for d in args.defenses.split(","))
    if not chosen <= ALL_DEFENSES:
        command.error(f"--defenses must be a comma-separated selection of {', '.join(sorted(ALL_DEFENSES))}"
                  + (" (D4 to D8 apply to probe runs: use snitch probe --defenses)"
                     if chosen & PROBE_DEFENSES else ""))
    return chosen


def main(argv=None, *, fetch=_fetch, make_target=make_agent_target, sleep=time.sleep, screen=None,
         progress=None) -> int:
    """fetch(url, timeout, body=None), make_target(settings, defenses, agent=...) and sleep are replaceable so
    tests stay offline. screen (start_screen.Io) is for a bare `snitch`; progress (start_screen.Progress)
    only for runs the start screen starts."""
    for stream in (sys.stdout, sys.stderr):  # a redirected Windows console must not crash on Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if not (sys.argv[1:] if argv is None else argv):  # a bare `snitch`
        from snitch import start_screen  # here, so a plain run never loads it
        io = screen or start_screen.Io()
        if io.stdin_tty() and io.stdout_tty():
            return start_screen.run_screen(io, fetch=fetch, make_target=make_target, sleep=sleep)
        print(full_help(), file=sys.stderr)  # a pipe or CI: never wait for input
        return 2
    try:
        args, defenses = _parse_args(argv)
    except SystemExit as e:  # argparse already printed usage (2) or help (0)
        return e.code
    try:
        if args.command == "compare":
            return _compare(args)
        if args.command == "view":
            return _view(args)
        if args.command == "probe":
            return _run_probes(args, defenses)
        if args.command == "attack":
            return _attack(args, defenses, fetch, make_target, sleep)
        if args.arms is not None:
            return _run_arms(args, fetch, make_target, sleep)
        return _run(args, defenses, fetch, make_target, sleep, progress)
    except (CliError, ConfigError, CaseFileError, IncomparableRunsError, TargetIdentityError,
            ProbeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

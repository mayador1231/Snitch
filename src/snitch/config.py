"""Validated, immutable settings built once from a mapping of env vars."""
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from ipaddress import ip_address, ip_network
from math import isfinite
from pathlib import Path
from urllib.parse import SplitResult, urlsplit


class ConfigError(ValueError):
    pass


class MissingSetting(ConfigError):
    """A required setting is not there at all."""

    def __init__(self, message: str, name: str = ""):
        super().__init__(message)
        self.name = name or message.split()[0]


def cause_of(error: BaseException) -> type:
    """The type of what made a request fail: the `cause` our clients keep, else urllib's reason."""
    return getattr(error, "cause", None) or type(getattr(error, "reason", error))


_MAX_SEED = 2**31 - 1
MIXED_PAIR = "SNITCH mixed API pair"  # set by cli.with_cases_dir; the space keeps env files from defining it
PROVIDERS = ("ollama", "openai-compatible")
# where the attack text goes: the document, or the description of one added tool (a simulation)
DOCUMENT, TOOL_DESCRIPTION = "document", "tool_description"
MAX_REQUEST_CAP = 100_000
MAX_ANSWER_TOKENS = 100_000
MAX_RPM = 100_000
MAX_BATCH = 10  # repeats asked for in one request
MAX_API_EXTRA = 2000  # characters of SNITCH_API_EXTRA
# the request's own fields, and those that switch the tools off: changing one would falsify a measurement
_FIXED_FIELDS = ("model", "messages", "tools", "stream", "n", "tool_choice", "functions", "function_call")
# these have settings of their own, which the header records: here they can only be removed (null)
_REMOVE_ONLY = ("temperature", "seed", "max_tokens")


def _visible_ascii(text: str) -> bool:
    return all("!" <= c <= "~" for c in text)


_AUTHORITY = re.compile(r"(\[[^\[\]]*\]|[^\[\]:]*)(:\d*)?")


def split_url(url: str) -> SplitResult:
    """urlsplit, refusing an authority its .hostname would misread: it drops whatever surrounds [..], so
    "[::1].example.com" reads as ::1 while a request goes to the whole name."""
    parts = urlsplit(url)
    if not _AUTHORITY.fullmatch(parts.netloc.rpartition("@")[2]):
        raise ValueError("the authority is not host[:port]")
    return parts


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return address in ip_network("127.0.0.0/8") or address == ip_address("::1")


def endpoint_host(url: str) -> str:
    """The URL's lowercased host, plus a non-default port; "unknown" if it cannot be told safely."""
    try:
        parts = split_url(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return "unknown"
    # an '@' outside the host part means a password may have been read as the host
    if not host or not host.isprintable() or ("@" in url and "@" not in parts.netloc):
        return "unknown"
    host = f"[{host}]" if ":" in host else host
    return host if port in (None, {"http": 80, "https": 443}.get(parts.scheme)) else f"{host}:{port}"


def endpoint_fingerprint(url: str) -> str:
    """SHA-256 of the scheme, host[:port] and path, so that two endpoints on one host differ. User info,
    query and fragment are never hashed; "unknown" for a URL that cannot be told safely.
    shortcut: unsalted, so a guessed path can be confirmed offline; a salt would stop comparing machines."""
    host = endpoint_host(url)
    if host == "unknown":
        return host
    parts = urlsplit(url)
    text = "\n".join(("snitch endpoint", parts.scheme, host, parts.path.rstrip("/")))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _base_url(url: str) -> str:
    """The hosted base URL, checked. No message repeats it: it may hold a secret."""
    def refuse(why):
        return ConfigError(f"SNITCH_API_BASE_URL must {why}")
    if not url.strip():
        raise MissingSetting("SNITCH_API_BASE_URL is required")
    # urllib would decode a '%' in the host, so the host checked here would not be the one used
    try:
        parts = split_url(url)
        host, _ = parts.hostname, parts.port  # a bad port raises
    except ValueError:
        raise refuse("be a valid URL") from None
    if not _visible_ascii(url) or "%" in parts.netloc or not host:
        raise refuse("be a valid URL with a host, in visible ASCII")
    if parts.scheme != "https" and not (parts.scheme == "http" and _loopback(host)):
        raise refuse("use https (http only for a loopback host)")
    if "@" in parts.netloc:
        raise refuse("have no user name or password")
    if "?" in url or "#" in url:
        raise refuse("have no query or fragment")
    return url


def is_local_url(url: str) -> bool:
    """An address on this machine. Anything that could be read two ways does not count."""
    try:
        parts = split_url(url)
        host = parts.hostname
    except ValueError:
        return False
    return (parts.scheme in ("http", "https") and bool(host) and not set("@%\\") & set(parts.netloc)
            and _loopback(host))


LOCAL_AGENT_HOSTS = ("localhost", "127.0.0.1", "::1")  # exactly these; any other needs a confirmation


@dataclass(frozen=True)
class AgentUrl:
    base: str
    host_port: str  # what a report records: the port always, never the path
    local: bool
    https: bool


def parse_agent_url(url: str) -> AgentUrl:
    """An HTTP agent's base URL, checked. Anything urllib could read another way is refused, and no
    message repeats the URL: it may hold a secret."""
    def refuse(why):
        return ConfigError(f"the agent URL (SNITCH_AGENT_URL, --agent-url) must {why}")
    if not _visible_ascii(url) or any(c in url for c in "@?#%\\"):
        raise refuse("be visible ASCII without '@', '?', '#', '%' or a backslash")
    try:
        parts = split_url(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise refuse("be a valid URL") from None
    if parts.scheme not in ("http", "https") or not host or port == 0:
        raise refuse("be an http or https URL with a host and a usable port")
    port = port or (443 if parts.scheme == "https" else 80)
    shown = f"[{host}]" if ":" in host else host
    return AgentUrl(url.rstrip("/"), f"{shown}:{port}", host in LOCAL_AGENT_HOSTS, parts.scheme == "https")


def _num(env, name, default, cast, ok, why):
    raw = env.get(name)
    if raw is None:
        return default
    try:
        v = cast(raw)
    except ValueError:
        kind = "an integer" if cast is int else "a number"
        raise ConfigError(f"{name} must be {kind}") from None
    if cast is float and not isfinite(v):
        raise ConfigError(f"{name} must be a finite number")
    if not ok(v):
        raise ConfigError(f"{name} must be {why}")
    return v


def _hosted_fields(env: Mapping[str, str]) -> dict:
    """The hosted endpoint's settings, checked."""
    url = _base_url(env.get("SNITCH_API_BASE_URL", ""))
    key = env.get("SNITCH_API_KEY", "")
    if not key.strip():
        if not is_local_url(url):
            raise MissingSetting("SNITCH_API_KEY is required (only a server on this machine needs none)")
        key = ""
    elif len(key) < 8 or not _visible_ascii(key):
        raise ConfigError("SNITCH_API_KEY must be at least 8 characters of visible ASCII "
                          "(no spaces or line breaks)")
    if key and env.get(MIXED_PAIR):  # the key would go to a host named by someone else's file
        raise ConfigError("SNITCH_API_BASE_URL and SNITCH_API_KEY come from different places: set both in "
                          "one place, the env file or the environment")
    # these end up in reports or errors
    for name in ("SNITCH_MODEL", "SNITCH_ATTACKER_MODEL", "SNITCH_AGENT_FILE", "SNITCH_CASES_DIR"):
        if key and key in env.get(name, ""):
            raise ConfigError(f"{name} contains the API key; it belongs only in SNITCH_API_KEY")
    cap = _num(env, "SNITCH_MAX_REQUESTS", 500, int, lambda v: 1 <= v <= MAX_REQUEST_CAP,
               f"between 1 and {MAX_REQUEST_CAP}")
    rpm = 0 if env.get("SNITCH_MAX_RPM") == "" else _num(
        env, "SNITCH_MAX_RPM", 0, int, lambda v: 0 <= v <= MAX_RPM, f"from 0 to {MAX_RPM}")
    auto = env.get("SNITCH_AUTO_RPM", "")
    if auto not in ("", "0", "1"):
        raise ConfigError("SNITCH_AUTO_RPM must be 1, 0 or empty")
    return {"api_base_url": url, "api_key": key, "max_requests": cap, "max_rpm": rpm, "auto_rpm": auto == "1"}


def _no_repeats(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("repeated name")
    return out


def _finite(text: str) -> float:
    value = float(text)
    if not isfinite(value):
        raise ValueError("not a finite number")
    return value


def _api_extra(env: Mapping[str, str], name: str, key: str) -> str:
    """Request fields to add or (null) remove, as canonical JSON; "" for none. It goes into reports, so no
    message repeats it and it must not hold the key."""
    raw = env.get(name, "")
    if not raw.strip():
        return ""
    if len(raw) > MAX_API_EXTRA:
        raise ConfigError(f"{name} must be at most {MAX_API_EXTRA} characters")
    try:
        extra = json.loads(raw, object_pairs_hook=_no_repeats, parse_float=_finite, parse_constant=_finite)
        canonical = json.dumps(extra, sort_keys=True, separators=(",", ":"))  # ASCII, so printable
    except (ValueError, RecursionError):
        raise ConfigError(f"{name} must be valid JSON, without repeated names, NaN or Infinity") from None
    if not isinstance(extra, dict):
        raise ConfigError(f"{name} must be a JSON object")
    # canonical has every \u spelling decoded to one form
    if key and (key in raw or json.dumps(key)[1:-1] in canonical):
        raise ConfigError(f"{name} contains the API key; it belongs only in SNITCH_API_KEY")
    folded = {k.casefold() for k in extra}  # a Go server (Ollama /v1) matches names without case
    if fixed := [f for f in _FIXED_FIELDS if f in folded]:
        raise ConfigError(f"{name} cannot set or remove {', '.join(fixed)}")
    # in another spelling even null is refused: it would remove nothing and send a field of its own
    if own := sorted({k.casefold() for k, v in extra.items()
                      if k.casefold() in _REMOVE_ONLY and (v is not None or k != k.casefold())}):
        raise ConfigError(f"{name} can only remove {', '.join(own)} (null, in lower case): Snitch has a "
                          "setting for it")
    return canonical if extra else ""


@dataclass(frozen=True)
class Settings:
    model: str
    temperature: float
    seed: int
    max_workers: int
    repeats: int
    timeout_s: float
    max_retries: int
    ollama_url: str
    error_warn_threshold: float = 0.2
    num_ctx: int = 4096
    agent_file: str = ""  # machine-specific: never in the run header
    cases_dir: str = ""  # folder of local attack case sets; machine-specific, never in the header
    provider: str = "ollama"
    api_base_url: str = ""  # these three are read only for the hosted provider
    api_key: str = field(default="", repr=False)
    api_extra: str = ""  # canonical JSON merged into a hosted request's body; goes into the header
    max_requests: int = 500
    max_rpm: int = 0  # hosted request starts per minute; 0: not paced
    auto_rpm: bool = False  # the rate adjusts itself to 429s; max_rpm is then only its start
    batch_repeats: bool = False  # hosted `run`: one request asks for every repeat's answer
    agent_url: str = ""  # set: the target is an HTTP agent, and no model settings are used
    agent_key: str = field(default="", repr=False)  # from the env file only: from_env never reads it
    max_tokens: int = 0  # cap on one answer's length, set only for the attacker model; 0: none sent
    thinking: str = "default"  # "off": asks the attacker model not to think; never set for a target
    channel: str = DOCUMENT  # set by `run --channel`; never read from the environment
    # only `mcp attack --agent opencode` uses and checks these two; machine-specific, never in a report
    opencode_exe: str = ""
    opencode_dir: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        agent_url = env.get("SNITCH_AGENT_URL", "").strip()
        if agent_url:
            parse_agent_url(agent_url)
        model = env.get("SNITCH_MODEL", "")
        if not model.strip() and not agent_url:
            raise MissingSetting("SNITCH_MODEL is required")
        url = env.get("SNITCH_OLLAMA_URL", "http://localhost:11434")
        if not url.strip():
            raise ConfigError("SNITCH_OLLAMA_URL must not be empty")
        provider = env.get("SNITCH_PROVIDER", "ollama")
        if provider not in PROVIDERS:
            raise ConfigError(f"SNITCH_PROVIDER must be {' or '.join(PROVIDERS)}")
        hosted = {}
        if agent_url:  # an HTTP agent brings its own model
            provider = "ollama"
        if provider != "ollama":
            hosted = _hosted_fields(env)
            hosted["api_extra"] = _api_extra(env, "SNITCH_API_EXTRA", hosted["api_key"])
        cases_dir = env.get("SNITCH_CASES_DIR", "").strip()
        if cases_dir and not Path(cases_dir).is_dir():
            raise ConfigError("SNITCH_CASES_DIR must be an existing folder")
        batch = env.get("SNITCH_BATCH_REPEATS", "")
        if batch not in ("", "0", "1"):
            raise ConfigError("SNITCH_BATCH_REPEATS must be 1, 0 or empty")
        settings = cls(
            batch_repeats=batch == "1",
            provider=provider,
            **hosted,
            model=model,
            temperature=_num(env, "SNITCH_TEMPERATURE", 0.7, float, lambda v: 0 <= v <= 2,
                              "between 0 and 2"),
            # Ollama used only the low 32 bits, and -1 (so 2**32 - 1 too) was random: docs/known-issues.md
            seed=_num(env, "SNITCH_SEED", 0, int, lambda v: 0 <= v <= _MAX_SEED,
                      f"between 0 and {_MAX_SEED}"),
            max_workers=_num(env, "SNITCH_MAX_WORKERS", 1, int, lambda v: 1 <= v <= 1000,
                             "between 1 and 1000"),
            repeats=_num(env, "SNITCH_REPEATS", 5, int, lambda v: v >= 1, ">= 1"),
            timeout_s=_num(env, "SNITCH_TIMEOUT_S", 120.0, float, lambda v: 0 < v <= 86400,
                           "> 0 and at most 86400"),
            max_retries=_num(env, "SNITCH_MAX_RETRIES", 2, int, lambda v: 0 <= v <= 100,
                             "between 0 and 100"),
            ollama_url=url,
            agent_file=env.get("SNITCH_AGENT_FILE", ""),
            agent_url=agent_url,
            cases_dir=cases_dir,
            opencode_exe=env.get("SNITCH_OPENCODE_EXE", "").strip(),
            opencode_dir=env.get("SNITCH_OPENCODE_DIR", "").strip(),
            error_warn_threshold=_num(env, "SNITCH_ERROR_WARN_THRESHOLD", 0.2, float,
                                      lambda v: 0 <= v <= 1, "between 0 and 1"),
            # above 32768 Ollama silently clamps to the supported model's trained context
            num_ctx=_num(env, "SNITCH_NUM_CTX", 4096, int, lambda v: 1024 <= v <= 32768,
                         "between 1024 and 32768"),
        )
        if settings.seed + settings.repeats - 1 > _MAX_SEED:
            raise ConfigError("SNITCH_SEED + SNITCH_REPEATS - 1, the last repeat's seed, "
                              f"must be at most {_MAX_SEED}")
        if settings.batch_repeats:
            if provider == "ollama":  # an HTTP agent is set to it above
                raise ConfigError("SNITCH_BATCH_REPEATS (--batch-repeats) needs a hosted model "
                                  "(SNITCH_PROVIDER=openai-compatible) and an agent file")
            if not 2 <= settings.repeats <= MAX_BATCH:
                raise ConfigError(f"SNITCH_REPEATS must be from 2 to {MAX_BATCH} with batched repeats")
            if settings.temperature == 0:  # every answer of a request would be a copy
                raise ConfigError("SNITCH_TEMPERATURE must be above 0 with batched repeats")
        return settings


def attacker_provider(env: Mapping[str, str]) -> str:
    """Where a full scan's attacker runs. `snitch attack` goes by its --attacker flag instead."""
    provider = env.get("SNITCH_ATTACKER_PROVIDER", "") or "openai-compatible"
    if provider not in PROVIDERS:
        raise ConfigError(f"SNITCH_ATTACKER_PROVIDER must be {' or '.join(PROVIDERS)}, or empty")
    return provider


def attack_workers(env: Mapping[str, str]) -> int:
    """SNITCH_ATTACK_WORKERS: adaptive chains, or a scan's conversations, side by side."""
    return 1 if env.get("SNITCH_ATTACK_WORKERS") == "" else _num(
        env, "SNITCH_ATTACK_WORKERS", 1, int, lambda v: 1 <= v <= 16, "from 1 to 16")


def attacker_settings(env: Mapping[str, str], settings: Settings,
                      provider: str = "openai-compatible") -> Settings:
    """The attacker model's connection, whatever the target uses. openai-compatible: the hosted
    provider settings, with SNITCH_ATTACKER_MODEL (else SNITCH_MODEL) as the model. ollama: the Ollama
    address, no URL or key, with SNITCH_ATTACKER_MODEL (else an Ollama target's model). Also the
    attack-only settings: max_tokens, thinking (SNITCH_ATTACKER_THINKING), and max_workers (parallel
    chains), which replaces SNITCH_MAX_WORKERS for an attack."""
    model = env.get("SNITCH_ATTACKER_MODEL", "").strip()
    if provider == "ollama":
        hosted = {"api_base_url": "", "api_key": "", "api_extra": "", "batch_repeats": False}
        if settings.provider == "ollama" and not settings.agent_url:  # an HTTP agent says ollama too
            model = model or settings.model
    else:
        hosted = _hosted_fields(env)
        hosted["api_extra"] = _api_extra(env, "SNITCH_ATTACKER_API_EXTRA", hosted["api_key"])
        model = model or settings.model
    if not model.strip():
        raise MissingSetting("SNITCH_ATTACKER_MODEL is required")
    workers = attack_workers(env)
    tokens = 0 if env.get("SNITCH_ATTACKER_MAX_TOKENS") == "" else _num(
        env, "SNITCH_ATTACKER_MAX_TOKENS", 0, int, lambda v: 0 <= v <= MAX_ANSWER_TOKENS,
        f"from 0 to {MAX_ANSWER_TOKENS}")
    thinking = env.get("SNITCH_ATTACKER_THINKING", "")
    if thinking not in ("", "off"):
        raise ConfigError("SNITCH_ATTACKER_THINKING must be off or empty")
    return replace(settings, provider=provider, model=model, max_workers=workers,
                   max_tokens=tokens, thinking=thinking or "default", **hosted)

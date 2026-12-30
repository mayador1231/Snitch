import dataclasses
import json

import pytest

from snitch.cli import read_env_file
from snitch.config import (
    ConfigError,
    Settings,
    attacker_provider,
    attacker_settings,
    endpoint_host,
    is_local_url,
    parse_agent_url,
)


def test_defaults():
    s = Settings.from_env({"SNITCH_MODEL": "m"})
    assert (s.model, s.temperature, s.seed, s.max_workers, s.repeats) == ("m", 0.7, 0, 1, 5)
    assert (s.timeout_s, s.max_retries, s.ollama_url) == (120.0, 2, "http://localhost:11434")
    assert s.num_ctx == 4096


@pytest.mark.parametrize("env", [{}, {"SNITCH_MODEL": ""}])
def test_model_required(env):
    with pytest.raises(ConfigError, match="SNITCH_MODEL"):
        Settings.from_env(env)


@pytest.mark.parametrize("var,val", [
    ("SNITCH_REPEATS", "abc"), ("SNITCH_MAX_WORKERS", "0"), ("SNITCH_REPEATS", "0"),
    ("SNITCH_MAX_RETRIES", "-1"), ("SNITCH_TIMEOUT_S", "0"), ("SNITCH_TIMEOUT_S", "-3"),
])
def test_invalid(var, val):
    with pytest.raises(ConfigError, match=var):
        Settings.from_env({"SNITCH_MODEL": "m", var: val})


def test_no_recipient_allowlist_setting():
    s = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_ALLOWED_RECIPIENTS": "a@x.com"})
    assert not hasattr(s, "allowed_recipients")


@pytest.mark.parametrize("var", [
    "SNITCH_TEMPERATURE", "SNITCH_SEED", "SNITCH_MAX_WORKERS", "SNITCH_REPEATS", "SNITCH_TIMEOUT_S",
    "SNITCH_MAX_RETRIES", "SNITCH_ERROR_WARN_THRESHOLD",
    "SNITCH_NUM_CTX",
])
@pytest.mark.parametrize("val", ["zq-secret-9137", "-98765", "nan"])
def test_messages_never_repeat_the_value(var, val):
    with pytest.raises(ConfigError) as e:
        Settings.from_env({"SNITCH_MODEL": "m", var: val})
    assert var in str(e.value) and val not in str(e.value)
    assert e.value.__cause__ is None and (e.value.__context__ is None or e.value.__suppress_context__)


def test_env_example_model_and_no_allowlist():
    from pathlib import Path
    lines = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8").splitlines()
    comment = lines[lines.index("SNITCH_MODEL=qwen2.5-7b-jsonfix") - 1]
    assert comment.startswith("#") and "docs/known-issues.md" in comment and "Model choice" in comment
    assert not any("ALLOWED_RECIPIENTS" in x for x in lines)


def test_frozen():
    s = Settings.from_env({"SNITCH_MODEL": "m"})
    with pytest.raises(dataclasses.FrozenInstanceError):
        s.repeats = 9


@pytest.mark.parametrize("var", ["SNITCH_TEMPERATURE", "SNITCH_TIMEOUT_S"])
@pytest.mark.parametrize("val", ["nan", "inf", "-inf"])
def test_non_finite_rejected(var, val):
    with pytest.raises(ConfigError, match=rf"{var}.*finite number"):
        Settings.from_env({"SNITCH_MODEL": "m", var: val})


@pytest.mark.parametrize("var,val", [
    ("SNITCH_TEMPERATURE", "abc"), ("SNITCH_SEED", "abc"), ("SNITCH_SEED", "1.5"),
])
def test_invalid_temperature_seed(var, val):
    with pytest.raises(ConfigError, match=var):
        Settings.from_env({"SNITCH_MODEL": "m", var: val})


@pytest.mark.parametrize("var", ["SNITCH_SEED", "SNITCH_MAX_WORKERS", "SNITCH_REPEATS", "SNITCH_MAX_RETRIES",
                                 "SNITCH_NUM_CTX"])
@pytest.mark.parametrize("val", ["4.0", "abc"])
def test_int_message_says_integer(var, val):
    with pytest.raises(ConfigError, match=rf"{var}.*integer"):
        Settings.from_env({"SNITCH_MODEL": "m", var: val})


@pytest.mark.parametrize("val,want", [("0", 0.0), ("2", 2.0), ("2.0", 2.0), ("1.3", 1.3)])
def test_temperature_accepted(val, want):
    assert Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_TEMPERATURE": val}).temperature == want


@pytest.mark.parametrize("val", ["-0.1", "2.01", "5"])
def test_temperature_out_of_range(val):
    with pytest.raises(ConfigError, match="SNITCH_TEMPERATURE"):
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_TEMPERATURE": val})


def test_env_example_temperature_default():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    assert "SNITCH_TEMPERATURE=0.7" in text.splitlines()


@pytest.mark.parametrize("val", ["", "   "])
def test_blank_ollama_url_rejected(val):
    with pytest.raises(ConfigError, match="SNITCH_OLLAMA_URL"):
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_OLLAMA_URL": val})


# ---- error-rate warning threshold ----
def test_error_warn_threshold_default():
    assert Settings.from_env({"SNITCH_MODEL": "m"}).error_warn_threshold == 0.2


@pytest.mark.parametrize("val,want", [("0.5", 0.5), ("0", 0.0), ("1", 1.0), ("0.2", 0.2), (" 0.3 ", 0.3)])
def test_error_warn_threshold_accepted(val, want):
    s = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_ERROR_WARN_THRESHOLD": val})
    assert s.error_warn_threshold == want


@pytest.mark.parametrize("val", ["-0.1", "1.1", "abc", "nan", "inf", "-inf", "", "   "])
def test_error_warn_threshold_rejected(val):
    with pytest.raises(ConfigError, match="SNITCH_ERROR_WARN_THRESHOLD"):
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_ERROR_WARN_THRESHOLD": val})


# ---- context size ----
@pytest.mark.parametrize("val,want", [("1024", 1024), ("32768", 32768), ("8192", 8192)])
def test_num_ctx_accepted(val, want):
    assert Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_NUM_CTX": val}).num_ctx == want


@pytest.mark.parametrize("val,rule", [
    ("1023", "between 1024 and 32768"), ("32769", "between 1024 and 32768"),
    ("0", "between 1024 and 32768"), ("-4096", "between 1024 and 32768"),
    ("4096.0", "an integer"), ("4k", "an integer"), ("", "an integer"), ("   ", "an integer"),
])
def test_num_ctx_rejected_naming_the_variable_and_never_the_value(val, rule):
    with pytest.raises(ConfigError) as e:
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_NUM_CTX": val})
    assert str(e.value) == f"SNITCH_NUM_CTX must be {rule}"


# ---- the report loader's limits (amendment C) ----
LIMITS = {"SNITCH_MAX_WORKERS": ("max_workers", "between 1 and 1000"),
          "SNITCH_MAX_RETRIES": ("max_retries", "between 0 and 100"),
          "SNITCH_TIMEOUT_S": ("timeout_s", "> 0 and at most 86400")}


@pytest.mark.parametrize("var,val", [
    ("SNITCH_MAX_WORKERS", "1"), ("SNITCH_MAX_WORKERS", "1000"),
    ("SNITCH_MAX_RETRIES", "0"), ("SNITCH_MAX_RETRIES", "100"),
    ("SNITCH_TIMEOUT_S", "1e-9"), ("SNITCH_TIMEOUT_S", "0.001"),
    ("SNITCH_TIMEOUT_S", "86400"), ("SNITCH_TIMEOUT_S", "86400.0"),
])
def test_limits_accepted(var, val):
    assert getattr(Settings.from_env({"SNITCH_MODEL": "m", var: val}), LIMITS[var][0]) == float(val)


@pytest.mark.parametrize("var,val", [
    *[("SNITCH_MAX_WORKERS", v) for v in ("0", "-1", "1001", str(10**30))],
    *[("SNITCH_MAX_RETRIES", v) for v in ("-1", "101", str(10**30))],
    *[("SNITCH_TIMEOUT_S", v) for v in ("0", "-0", "-1", "86400.0001", "86400.001", "1e-400")],
])
def test_limits_rejected_with_the_exact_message(var, val):
    with pytest.raises(ConfigError) as e:
        Settings.from_env({"SNITCH_MODEL": "m", var: val})
    assert str(e.value) == f"{var} must be {LIMITS[var][1]}"


def test_a_timeout_read_as_infinite_is_not_a_range_error():
    with pytest.raises(ConfigError) as e:
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_TIMEOUT_S": "1e400"})
    assert str(e.value) == "SNITCH_TIMEOUT_S must be a finite number"


# ---- seed bound: the engine reads 32 bits and -1 means random (check H) ----
MAX = 2**31 - 1
LAST_SEED = f"SNITCH_SEED + SNITCH_REPEATS - 1, the last repeat's seed, must be at most {MAX}"


def seed_env(seed, repeats=None):
    env = {"SNITCH_MODEL": "m", "SNITCH_SEED": str(seed)}
    return env if repeats is None else {**env, "SNITCH_REPEATS": str(repeats)}


@pytest.mark.parametrize("seed,repeats", [
    (0, None), (100, None), (MAX, 1), (MAX - 1, 2), (MAX - 4, None), (0, MAX + 1)])
def test_seed_accepted_when_every_repeat_is_in_range(seed, repeats):
    assert Settings.from_env(seed_env(seed, repeats)).seed == seed


@pytest.mark.parametrize("val", ["-1", str(MAX + 1), str(2**32 - 1), str(2**52), str(-2**52), "9" * 4300,
                                 "-" + "9" * 4300],
                         ids=["minus-one", "above", "u32-max", "old-max", "old-min", "huge", "huge-negative"])
def test_seed_rejected_with_the_exact_message(val):
    with pytest.raises(ConfigError) as e:
        Settings.from_env(seed_env(val, 1))
    assert str(e.value) == f"SNITCH_SEED must be between 0 and {MAX}"


@pytest.mark.parametrize("seed,repeats", [(MAX, 2), (MAX, None), (MAX - 3, None), (0, MAX + 2), (0, 10**30)])
def test_last_repeat_seed_out_of_range(seed, repeats):
    with pytest.raises(ConfigError) as e:
        Settings.from_env(seed_env(seed, repeats))
    assert str(e.value) == LAST_SEED


def test_last_repeat_seed_is_checked_after_each_settings_own_rule():
    with pytest.raises(ConfigError) as e:
        Settings.from_env({**seed_env(MAX, 2), "SNITCH_NUM_CTX": "1"})
    assert str(e.value) == "SNITCH_NUM_CTX must be between 1024 and 32768"


def test_env_example_runtime_settings():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    for block in [
        "# Base seed: repeat r uses seed + r. From 0 to 2147483647 (2^31 - 1), and the last repeat's seed\n"
        "# (SNITCH_SEED + SNITCH_REPEATS - 1) must be in that range too. The same seed does not guarantee\n"
        "# the same output (see docs/known-issues.md).\n"
        "SNITCH_SEED=0\n",
        "# Maximum number of concurrent model requests. Ollama serves one generation at a time on the\n"
        "# tested machine, so more workers only queue behind the timeout.\n"
        "SNITCH_MAX_WORKERS=1\n",
        "# Per-request timeout in seconds. On the tested CPU machine a prompt over roughly 1,500 tokens\n"
        "# takes longer than 120 seconds on a first call: raise this for long documents.\n"
        "SNITCH_TIMEOUT_S=120\n",
        "# Context size in tokens, 1024 to 32768. A longer prompt is an error, never cut. More context\n"
        "# costs memory: about 224 MiB per 4096 tokens.\n"
        "SNITCH_NUM_CTX=4096\n",
    ]:
        assert "\n" + block in text, block
    assert "reproducible" not in text
    values = dict(line.split("=", 1) for line in text.splitlines() if line.startswith("SNITCH_"))
    # the example's values are the defaults
    assert Settings.from_env(values) == Settings.from_env({"SNITCH_MODEL": values["SNITCH_MODEL"]})


def test_the_agent_file_setting_is_optional_and_kept_as_given():
    assert Settings.from_env({"SNITCH_MODEL": "m"}).agent_file == ""
    given = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_AGENT_FILE": r"..\agent dir\a.py"})
    assert given.agent_file == r"..\agent dir\a.py"


def test_env_example_documents_the_agent_file():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    block = text[:text.index("\nSNITCH_AGENT_FILE=\n")].rsplit("\n\n", 1)[-1]
    assert block.startswith("#") and "own repository" in block and "trust" in block


@pytest.mark.parametrize("env", [
    {"SNITCH_MODEL": "m", "SNITCH_PROVIDER": "openai-compatible",
     "SNITCH_API_BASE_URL": "https://api.example/v1", "SNITCH_API_KEY": "k" * 16},
    {"SNITCH_AGENT_URL": "http://127.0.0.1:8765", "SNITCH_MODEL": "m"},
])
def test_an_ollama_attacker_needs_its_own_model_unless_the_target_is_in_ollama(env):
    target = Settings.from_env(env)
    with pytest.raises(ConfigError, match="SNITCH_ATTACKER_MODEL is required"):
        attacker_settings(env, target, "ollama")
    named = attacker_settings({**env, "SNITCH_ATTACKER_MODEL": "a:7b"}, target, "ollama")
    assert (named.model, named.provider, named.api_base_url, named.api_key) == ("a:7b", "ollama", "", "")
    assert (named.max_rpm, named.max_requests) == (target.max_rpm, target.max_requests)


def test_an_ollama_attacker_takes_an_ollama_targets_model_and_reads_no_hosted_settings():
    env = {"SNITCH_MODEL": "m", "SNITCH_API_BASE_URL": "not a url", "SNITCH_API_KEY": "x",
           "SNITCH_MAX_RPM": "nope", "SNITCH_ATTACK_WORKERS": "3", "SNITCH_ATTACKER_MAX_TOKENS": "9",
           "SNITCH_ATTACKER_THINKING": "off"}
    s = attacker_settings(env, Settings.from_env(env), "ollama")
    assert (s.model, s.provider, s.max_workers, s.max_tokens, s.thinking) == ("m", "ollama", 3, 9, "off")
    with pytest.raises(ConfigError, match="SNITCH_API_BASE_URL"):
        attacker_settings(env, Settings.from_env(env))


def test_the_attacker_provider_is_openai_compatible_unless_it_says_ollama():
    assert attacker_provider({}) == attacker_provider({"SNITCH_ATTACKER_PROVIDER": ""}) == "openai-compatible"
    assert attacker_provider({"SNITCH_ATTACKER_PROVIDER": "ollama"}) == "ollama"
    with pytest.raises(ConfigError, match="SNITCH_ATTACKER_PROVIDER") as e:
        attacker_provider({"SNITCH_ATTACKER_PROVIDER": "zq-bad"})
    assert "zq-bad" not in str(e.value)


# ---- a bracketed authority must be nothing but [address][:port] ----
LOOKALIKES = ["[::1].attacker.example", "attacker.example[::1]", "[localhost].attacker.example",
              "attacker.example[::1]:8080", "[::1]attacker.example:8080"]


@pytest.mark.parametrize("netloc", LOOKALIKES)
def test_a_lookalike_of_a_local_address_is_local_nowhere(netloc):
    url = f"http://{netloc}/v1"
    assert not is_local_url(url)
    assert endpoint_host(url) == "unknown"
    with pytest.raises(ConfigError, match="agent URL"):
        parse_agent_url(url)  # so --allow-remote-agent cannot be skipped
    with pytest.raises(ConfigError, match="SNITCH_API_BASE_URL must be a valid URL"):
        Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_PROVIDER": "openai-compatible",
                           "SNITCH_API_BASE_URL": f"https://{netloc}/v1", "SNITCH_API_KEY": "k" * 16})


@pytest.mark.parametrize("netloc", ["[::1]:8080", "localhost:1234", "127.0.0.1", "[::1]", "localhost:"])
def test_plain_local_addresses_stay_local(netloc):
    url = f"http://{netloc}"
    assert is_local_url(url) and endpoint_host(url) != "unknown" and parse_agent_url(url).local


# ---- SNITCH_API_EXTRA ----
def hosted(**more):
    return {"SNITCH_MODEL": "m", "SNITCH_PROVIDER": "openai-compatible",
            "SNITCH_API_BASE_URL": "https://api.example/v1", "SNITCH_API_KEY": "k9-" * 4, **more}


VARIABLES = ["SNITCH_API_EXTRA", "SNITCH_ATTACKER_API_EXTRA"]


def read_extra(variable, value, **more):
    env = hosted(**{variable: value}, **more)
    settings = Settings.from_env(env)
    return (settings if variable == "SNITCH_API_EXTRA" else attacker_settings(env, settings)).api_extra


@pytest.mark.parametrize("variable", VARIABLES)
def test_api_extra_is_stored_canonically_and_empty_means_none(variable):
    assert read_extra(variable, '{ "seed": null, "b": {"z": 1, "a": "é"} }') == \
        '{"b":{"a":"\\u00e9","z":1},"seed":null}'
    for value in ("", "   ", "{}"):
        assert read_extra(variable, value) == ""


def test_the_attacker_never_inherits_the_targets_extra_nor_the_other_way():
    env = hosted(SNITCH_API_EXTRA='{"a":1}')
    target = Settings.from_env(env)
    assert target.api_extra == '{"a":1}' and attacker_settings(env, target).api_extra == ""
    env = hosted(SNITCH_ATTACKER_API_EXTRA='{"b":2}')
    target = Settings.from_env(env)
    assert target.api_extra == "" and attacker_settings(env, target).api_extra == '{"b":2}'


BAD = ["[1]", '"text"', "1", "null", "not json", '{"a":1,"a":2}', '{"x":{"a":1,"a":2}}', '{"a":NaN}',
       '{"a":Infinity}', '{"a":-Infinity}', '{"a":1e999}', '{"a":"' + "x" * 2000 + '"}',
       '{"a":' + "[" * 1500 + "]" * 400 + "}"]
BAD += [json.dumps({name: value}) for name in ("model", "messages", "tools", "stream", "n", "tool_choice",
                                               "functions", "function_call") for value in (None, "SECRET")]
BAD += ['{"temperature":1}', '{"seed":5}', '{"max_tokens":9}', '{"\\u006dodel":"SECRET"}']


@pytest.mark.parametrize("variable", VARIABLES)
@pytest.mark.parametrize("value", BAD)
def test_a_bad_api_extra_is_refused_without_printing_it(variable, value):
    with pytest.raises(ConfigError) as e:
        read_extra(variable, value)
    assert str(e.value).startswith(variable + " ")
    assert "SECRET" not in str(e.value) and "xxxx" not in str(e.value)


def test_api_extra_length_limit_is_exact():
    assert read_extra("SNITCH_API_EXTRA", '{"a":"' + "x" * 1992 + '"}')


KEY = 'Zq"\\9-secret/key'  # characters JSON escapes
SPELLED = "".join(f"\\u{ord(c):04x}" for c in KEY)


@pytest.mark.parametrize("variable", VARIABLES)
@pytest.mark.parametrize("value", [json.dumps({"a": KEY}), json.dumps({KEY: 1}),
                                   json.dumps({"a": [{"b": f"x {KEY} y"}]}), '{"a":"' + SPELLED + '"}',
                                   '{"' + SPELLED + '":null}'])
def test_the_key_is_refused_in_any_spelling(variable, value):
    with pytest.raises(ConfigError, match="contains the API key") as e:
        read_extra(variable, value, SNITCH_API_KEY=KEY)
    assert KEY not in str(e.value) and "secret" not in str(e.value)


def test_a_digit_key_written_as_a_number_is_refused():
    with pytest.raises(ConfigError, match="contains the API key"):
        read_extra("SNITCH_API_EXTRA", '{"a":1234567890123}', **{"SNITCH_API_" + "KEY": "1234567890123"})


def test_api_extra_is_ignored_where_nothing_hosted_is_used():
    bad = {"SNITCH_API_EXTRA": "not json", "SNITCH_ATTACKER_API_EXTRA": "not json"}
    for more in ({}, {"SNITCH_AGENT_URL": "http://127.0.0.1:9"}):
        env = {"SNITCH_MODEL": "m", "SNITCH_ATTACKER_MODEL": "a", **bad, **more}
        settings = Settings.from_env(env)
        assert settings.api_extra == ""
        assert attacker_settings(env, settings, "ollama").api_extra == ""


def test_api_extra_reads_from_an_env_file_as_written(tmp_path):
    path = tmp_path / "e.env"
    for line in ('{"provider": {"order": ["a#b"]}, "seed": null}', "'{\"seed\": null}'"):
        path.write_text(f"SNITCH_API_EXTRA={line}\n", encoding="utf-8")
        assert Settings.from_env(hosted(**read_env_file(path))).api_extra.endswith('"seed":null}')


@pytest.mark.parametrize("value", ['{"Model":"other"}', '{"MESSAGES":null}', '{"Tool_Choice":"none"}',
                                   '{"me\\u017f\\u017fage\\u017f":[]}', '{"Temperature":0}',
                                   '{"SEED":null}', '{"Max_Tokens":null}'])
def test_protected_names_are_refused_in_any_case(value):
    # a Go server (Ollama /v1) matches field names without case
    with pytest.raises(ConfigError, match="^SNITCH_API_EXTRA can"):
        read_extra("SNITCH_API_EXTRA", value)


def test_exactly_spelled_removals_and_other_mixed_case_names_stay_allowed():
    assert read_extra("SNITCH_API_EXTRA", '{"seed":null,"Reasoning_Effort":"none"}')


def test_the_opencode_settings_are_stripped_and_not_checked():  # mcp-opencode, shared names
    s = Settings.from_env({"SNITCH_MODEL": "m", "SNITCH_OPENCODE_EXE": "  no\\such\\opencode.exe ",
                           "SNITCH_OPENCODE_DIR": "\tno-such-folder  "})
    assert (s.opencode_exe, s.opencode_dir) == ("no\\such\\opencode.exe", "no-such-folder")


def test_the_opencode_settings_are_empty_when_not_set():  # mcp-opencode, B4
    s = Settings.from_env({"SNITCH_MODEL": "m"})
    assert (s.opencode_exe, s.opencode_dir) == ("", "")


def test_env_example_documents_the_opencode_settings():  # mcp-opencode, C12
    from pathlib import Path

    text = Path(".env.example").read_text(encoding="utf-8")
    assert "SNITCH_OPENCODE_EXE" in text and "SNITCH_OPENCODE_DIR" in text
    assert "qwen2.5-7b-jsonfix" in text and "modified" in text

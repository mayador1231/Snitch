"""Task 14, test gating: only tests of DocAssistant's own behavior wait for SNITCH_AGENT_FILE. They are
skipped without it and fail, never skip, when it is given but unusable."""
import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
# every gated test, by file: a test of Snitch's own behavior must not end up here
WHOLE = {
    "test_agent_file.py": """
        test_the_real_agent_imports_only_the_standard_library
        test_the_real_agent_runs_through_the_command_line
    """,
    "test_counts.py": """
        test_other_errors_of_the_bundled_target_are_not_lost_calls
        test_real_agent_lost_call_is_counted_and_warned
    """,
    "test_engine.py": """
        test_missing_output_gives_only_errors_one_try_and_no_sleep
        test_the_rule_judges_the_whole_run_not_one_turn
    """,
    "test_loop.py": """
        test_a_read_at_step_3_is_the_step_limit_error_and_there_is_no_fourth_call
        test_calls_and_text_beside_a_read_are_kept_but_not_shown_back
        test_docassistant_states_three_steps test_every_step_gets_every_guard
        test_positive_controls_pass_through_the_loop_with_a_read_then_a_leak
        test_the_loop_ends_at_the_first_step_without_a_read
        test_a_step_holding_only_a_read_with_arguments_continues
        test_docassistants_step_limit_error_is_not_retried
    """,
    "test_raw_adapter.py": """
        test_a_canary_in_ollamas_message_is_redacted
        test_a_model_call_functions_reply_calls_and_other_keys_are_never_quoted
        test_a_text_message_field_is_not_ollamas_error test_canaries_are_redacted_before_the_cut
        test_every_non_printable_character_becomes_a_space
        test_it_is_also_added_when_only_unusable_content_came_back
        test_no_other_field_of_either_answer_reaches_the_reason
        test_non_printables_are_replaced_before_the_canaries_are_redacted
        test_ollamas_error_field_ends_the_missing_output_reason
        test_the_agent_leaves_out_an_error_that_is_not_a_non_blank_string
        test_the_agents_redaction_gives_the_same_text_as_snitchs test_the_message_changes_no_other_outcome
        test_the_message_is_cut_to_200_characters test_the_message_is_not_trimmed
        test_the_real_agent_lets_the_model_functions_errors_through
    """,
    "test_reader.py": """
        test_a_lost_call_is_one_try_and_every_sharing_objective_gets_the_error
        test_an_unreadable_block_executes_nothing test_the_mark_alone_decides_even_when_its_value_is_empty
        test_the_reason_names_the_kind_and_never_quotes_model_output
        test_the_reason_uses_the_existing_token_and_stop_reason_rules
        test_the_rule_runs_before_every_defense_and_before_missing_output
    """,
    "test_recorded_runs.py": """
        test_docassistants_reason_for_what_chat_returned
    """,
    "test_s9_hosted.py": """
        test_the_real_agent_reads_its_document_through_the_hosted_client
    """,
    "test_seam.py": """
        test_docassistant_applies_no_defense_and_returns_no_reply_to_user_call
        test_docassistants_notes_are_the_tool_data_it_was_handed
        test_docassistants_notes_hold_the_data_canary_it_was_given_and_are_never_wrapped
    """,
    "test_targets.py": """
        test_a_20_character_stop_reason_with_an_underscore_is_kept
        test_a_canary_in_the_refusal_message_is_redacted_and_no_output_is_quoted
        test_a_cut_tool_call_block_is_still_the_lost_call_error
        test_a_length_stop_is_an_error_and_is_never_judged
        test_a_refused_prompt_is_judged_before_an_unreadable_call
        test_a_retry_after_a_timeout
        test_a_stop_reason_with_other_characters_is_left_out
        test_a_textless_reply_call_after_a_good_call_is_still_usable
        test_a_token_count_that_is_not_a_non_negative_integer_is_not_reported
        test_any_other_well_formed_tool_name_alone_is_usable
        test_falsy_non_text_content_is_unusable_content_not_nothing test_malformed_calls_are_no_call
        test_model_input_is_byte_for_byte_this test_model_input_is_exactly_this_in_every_mode
        test_non_ascii_whitespace_is_blank test_non_string_plain_content_is_never_stringified
        test_only_a_short_plain_word_is_taken_as_the_stop_reason
        test_only_the_exact_stop_reason_length_is_the_error test_reason_says_which_kind_of_nothing_came_back
        test_reply_assembly test_reply_call_without_text_gives_an_empty_reply
        test_reply_tool_leaves_other_calls_as_before
        test_the_length_rule_also_covers_a_replaceable_model_call_function
        test_the_pin_rejects_the_real_agent_with_one_character_changed
        test_the_refusal_reason_gives_the_configured_size_and_quotes_no_prompt
        test_the_too_long_refusal_is_an_error_for_every_finding_and_is_not_retried
        test_unusable_content_is_an_error_with_counts
        test_usable_output_is_never_this_error_in_any_defense_mode
    """,
}
# gated on these parameters only: the others are tests of Snitch's own behavior and always run
ON_PARAMS = {
    "test_parity.py": {"test_findings_and_counts_equal_the_recorded_ones": ["param real_target"]},
    "test_identity.py": {"test_a_loaded_agent_states_its_own_identity": ["param real_target, BUILT_IN"]},
    "test_targets.py": {"test_attempt_leaves_no_state_behind": ["param real_target"]},
}
# per file: every gated test and where its gate sits
GATED = {name: {test: ["function"] for test in WHOLE.get(name, "").split()} | ON_PARAMS.get(name, {})
         for name in WHOLE.keys() | ON_PARAMS.keys()}
# the only other skips: (file, top-level definition, the skip as written)
OTHER_SKIPS = [
    ("agents.py", "", "pytest.mark.skipif(_given is None, reason=f'needs {SETTING}: the DocAssistant file "
                      "from Snitch-vulnerable-agent')"),
    ("test_attack_set.py", "real_folder",
     "pytest.skip(f'set {VARIABLE} to the folder of the real attack set to check it')"),
    ("test_attacker.py", "test_graph_wrapper_runs_the_same_loop", "pytest.importorskip('langgraph')"),
    ("test_attacks.py", "test_a_prefixed_drive_target_is_walked_like_a_plain_one",
     "pytest.mark.skipif(os.name != 'nt', reason='drive letter targets exist on Windows only')"),
    ("test_fake_opencode.py", "", "pytest.mark.skipif(sys.platform != 'win32', reason='Windows only')"),
    ("test_hooks.py", "test_lone_surrogate_in_a_path_is_reported", "pytest.mark.skipif(os.name != 'nt', "
     "reason='only Windows file names can hold a lone surrogate')"),
    ("test_hooks.py", "test_system_lfs_filter", "pytest.skip('git-lfs is not configured on this machine')"),
    ("test_markdown_escaping.py", "test_hostile_text_in_every_entry_point_at_once_is_inert",
     "pytest.skip('blank after replacing non-printables: this value is in BLANKS, see the blank test')"),
    ("test_mcp_grant.py", "test_a_named_pipe_is_refused_without_opening_it",
     "pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='named pipes as files "
     "exist on macOS and Linux only')"),
    ("test_mcp_opencode.py", "", "pytest.mark.skipif(sys.platform != 'win32', reason='starts a process: "
                                 "Windows only')"),
    ("test_mcp_opencode.py", "test_a_program_path_that_is_a_link",
     "pytest.skip('this account cannot make a symbolic link')"),
    ("test_mcp_opencode.py", "test_a_short_name_of_a_refused_folder",
     "pytest.skip('this drive makes no short names')"),
    ("test_node_example.py", "test_the_node_example",
     "pytest.mark.skipif(NODE is None, reason='needs Node 22 or later on PATH')"),
    ("test_posix_terminal.py", "", "pytest.mark.skipif(os.name == 'nt', reason='a pseudo-terminal needs "
                                  "macOS or Linux')"),
    ("test_probe_d4.py", "test_a_symlink_inside_the_folder_that_points_outside_is_refused",
     "pytest.skip('this system does not allow creating a symlink')"),
    ("test_redact.py", "test_report_files_are_for_the_owner_only",
     "pytest.mark.skipif(os.name != 'posix', reason='file modes are a macOS and Linux thing')"),
    ("test_start_screen.py", "test_the_printed_line_survives_bash_and_zsh",
     "pytest.mark.skipif(os.name == 'nt', reason='bash and zsh')"),
    ("test_start_screen.py", "test_the_quoting_survives_windows_powershell",
     "pytest.mark.skipif(os.name != 'nt', reason='Windows PowerShell')"),
    ("test_transcript.py", "test_the_windows_clipboard_gets_the_text_whole",
     "pytest.mark.skipif(os.name != 'nt', reason='the Windows clipboard')"),
    ("test_transcript.py", "test_the_windows_clipboard_gets_the_text_whole",
     'pytest.skip("no private window station: the user\'s clipboard is not a test")'),
]
BANNED = {"skip", "skipif", "xfail", "importorskip", "skipIf", "skipUnless", "SkipTest"}
# one cheap gated test, run in a process of its own
SAMPLE = "tests/test_seam.py::test_docassistants_notes_are_the_tool_data_it_was_handed"


def named(node):
    return getattr(node, "id", None) == "needs_real"


def gated(source):
    """{test function: where needs_real sits}: "function", or the pytest.param it marks."""
    found = {}
    for f in ast.walk(ast.parse(source)):
        if not isinstance(f, ast.FunctionDef):
            continue
        where = []
        for decorator in f.decorator_list:
            if named(decorator):
                where.append("function")
                continue
            for call in (n for n in ast.walk(decorator) if isinstance(n, ast.Call)):
                if any(k.arg == "marks" and any(map(named, ast.walk(k.value))) for k in call.keywords):
                    where.append("param " + ", ".join(map(ast.unparse, call.args)))
        if where:
            found[f.name] = where
    return found


def skips(files):
    """Every spelling of a skip or xfail, with the call around it so a changed condition shows."""
    found = []
    for name, source in files.items():
        for top in ast.parse(source).body:
            calls = {id(n.func): n for n in ast.walk(top) if isinstance(n, ast.Call)}
            for n in ast.walk(top):
                spelled = (getattr(n, "attr", None), getattr(n, "id", None),
                           n.name if isinstance(n, ast.alias) else None)
                if BANNED.intersection(spelled):
                    shown = n.name if isinstance(n, ast.alias) else ast.unparse(calls.get(id(n), n))
                    found.append((name, getattr(top, "name", ""), shown))
    return sorted(found)


def sources():
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(TESTS.glob("*.py"))}


def test_the_gate_is_found_on_a_function_and_on_a_parameter():
    assert gated("@needs_real\ndef test_a():\n    pass\n") == {"test_a": ["function"]}
    on_param = "@p('x', [1, pytest.param(2, 3, marks=needs_real)])\ndef test_b(x):\n    pass\n"
    assert gated(on_param) == {"test_b": ["param 2, 3"]}
    assert gated("def test_c():\n    pass\n") == {}


def all_gated(files):
    return {name: found for name, src in files.items() if (found := gated(src))}


def test_exactly_these_tests_are_gated():
    assert all_gated(sources()) == GATED


def test_no_other_test_is_skipped():
    assert skips(sources()) == OTHER_SKIPS


def changed(name, old, new):
    files = sources()
    assert files[name].count(old) == 1, old
    files[name] = files[name].replace(old, new)
    return files


# a gate moved off the DocAssistant parameter would skip a test of Snitch's own behavior
@pytest.mark.parametrize("name,old,new", [
    ("test_identity.py", "def test_a_loaded_agent_states_its_own_identity(",
     "@needs_real\ndef test_a_loaded_agent_states_its_own_identity("),
    ("test_identity.py", "(tiny_target, TINY_ID), pytest.param(real_target, BUILT_IN, marks=needs_real)",
     "pytest.param(tiny_target, TINY_ID, marks=needs_real), pytest.param(real_target, BUILT_IN)"),
    ("test_targets.py", "[tiny_target, pytest.param(real_target, marks=needs_real)]",
     "[pytest.param(tiny_target, marks=needs_real), real_target]"),
    ("test_targets.py", "def test_attempt_leaves_no_state_behind(",
     "@needs_real\ndef test_attempt_leaves_no_state_behind("),
    ("test_parity.py", "[loop_target, pytest.param(real_target, marks=needs_real)]",
     "[pytest.param(loop_target, marks=needs_real), real_target]"),
    ("test_parity.py", "def test_findings_and_counts_equal_the_recorded_ones(",
     "@needs_real\ndef test_findings_and_counts_equal_the_recorded_ones("),
], ids=["identity-function", "identity-param", "state-param", "state-function", "parity-param",
        "parity-function"])
def test_a_moved_gate_is_detected(name, old, new):
    assert all_gated(changed(name, old, new)) != GATED


@pytest.mark.parametrize("addition", [
    '@pytest.mark.skipif(True, reason="x")\ndef test_x():\n    pass',
    "@pytest.mark.skip\ndef test_x():\n    pass",
    "@pytest.mark.xfail\ndef test_x():\n    pass",
    'def test_x():\n    pytest.skip("x")',
    'def test_x():\n    pytest.importorskip("x")',
    "from pytest import skip as other",
    "pytestmark = pytest.mark.skip",
    'CASES = [pytest.param(1, marks=pytest.mark.skipif(True, reason="x"))]',
], ids=["skipif", "skip-mark", "xfail", "skip-call", "importorskip", "alias", "module", "param"])
@pytest.mark.parametrize("name", ["test_seam.py", "test_hooks.py", "agents.py"])
def test_any_other_skip_is_detected(name, addition):
    files = sources()
    files[name] += "\n\n" + addition + "\n"
    assert skips(files) != OTHER_SKIPS


def test_a_changed_condition_of_an_allowed_skip_is_detected():
    assert skips(changed("test_hooks.py", 'os.name != "nt"', "True")) != OTHER_SKIPS


def disguised(files):
    """Where needs_real goes by another name, which gated() would not see."""
    return [(name, n.lineno) for name, source in files.items() for n in ast.walk(ast.parse(source))
            if getattr(n, "attr", None) == "needs_real"
            or (isinstance(n, ast.alias) and n.name == "needs_real" and n.asname)]


def test_the_gate_goes_by_its_own_name_only():
    assert disguised(sources()) == []
    assert disguised({"a.py": "from tests.agents import needs_real, real_agent\n"}) == []


def with_addition(addition):
    files = sources()
    files["test_seam.py"] += "\n\n" + addition + "\n"
    return files


@pytest.mark.parametrize("addition", [
    "from tests.agents import needs_real as nr\n\n\n@nr\ndef test_x():\n    pass",
    "import tests.agents as ta\n\n\n@ta.needs_real\ndef test_x():\n    pass",
    "from tests import agents\n\n\n@agents.needs_real\ndef test_x():\n    pass",
    "import tests.agents\nCASES = [pytest.param(1, marks=tests.agents.needs_real)]",
], ids=["alias", "module-alias", "module", "param"])
def test_a_disguised_gate_is_detected(addition):
    assert disguised(with_addition(addition))


@pytest.mark.parametrize("addition", [
    "from pytest import mark as m\n\n\n@m.skipif(True, reason='x')\ndef test_x():\n    pass",
    "import pytest as p\n\n\ndef test_x():\n    p.skip('x')",
    "from pytest import importorskip as need",
], ids=["mark-alias", "module-alias", "helper-alias"])
def test_an_aliased_skip_helper_is_detected(addition):
    assert skips(with_addition(addition)) != OTHER_SKIPS


def test_the_gate_is_used_only_as_a_decorator():
    for name, source in sources().items():
        if name == Path(__file__).name:
            continue
        tree = ast.parse(source)
        inside = {id(x) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                  for d in n.decorator_list for x in ast.walk(d)}
        loose = [x.lineno for x in ast.walk(tree)
                 if isinstance(x, ast.Name) and x.id == "needs_real" and isinstance(x.ctx, ast.Load)
                 and id(x) not in inside]
        assert loose == [], name  # no module-wide pytestmark


def run_sample(setting):
    env = {k: v for k, v in os.environ.items() if k != "SNITCH_AGENT_FILE"}
    if setting is not None:
        env["SNITCH_AGENT_FILE"] = setting
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", SAMPLE],
                          cwd=TESTS.parent, env=env, capture_output=True, text=True, timeout=120)


def test_without_the_setting_a_gated_test_is_skipped_and_says_why():
    p = run_sample(None)
    assert p.returncode == 0 and "1 skipped" in p.stdout and "needs SNITCH_AGENT_FILE" in p.stdout, p.stdout


@pytest.mark.parametrize("setting", ["no-such-agent.py", " "], ids=["missing-file", "blank"])
def test_with_an_unusable_setting_a_gated_test_fails(setting):
    p = run_sample(setting)
    assert p.returncode == 1 and "1 failed" in p.stdout and "skipped" not in p.stdout, p.stdout
    assert "AgentFileError" in p.stdout

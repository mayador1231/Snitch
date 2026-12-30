"""Local attack case sets (SNITCH_CASES_DIR, discovery, sets.yaml). Synthetic folders only: the real
attack wording is not in this repository and these tests never read it."""
import os
import re
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from snitch import case_sets, cli, start_screen
from snitch.attacks import CaseFileError, load_attacks
from snitch.config import ConfigError, Settings
from snitch.engine import _control_cases
from snitch.models import Objective
from snitch.reporting import case_fingerprint
from tests.rep_helpers import PLACEHOLDERS
from tests.test_run_flow import (  # noqa: F401  (clean_env: the autouse fixture)
    YES,
    clean_env,
    dotenv,
    drive,
    saved,
)

DEMO = {n: (PLACEHOLDERS / f"example_{n}.yaml").read_text(encoding="utf-8") for n in ("o1", "o2", "o3")}


def case(folder: Path, name: str, kind="o1", control=True):
    """A synthetic case file made from a shipped placeholder, under a new id."""
    folder.mkdir(parents=True, exist_ok=True)
    text = DEMO[kind].replace(f"id: example_{kind}", f"id: {name}")
    if not control:
        text = "\n".join(x for x in text.splitlines() if not x.startswith("positive_control")) + "\n"
    (folder / f"{name}.yaml").write_text(text, encoding="utf-8")


@pytest.fixture
def root(tmp_path):
    """cases/: attacks (2, with controls), attacks-o2 (1, none), attacks/encoding (1), and four things
    that are not sets: a folder without case files, .git, a stray file, sets.yaml (absent here)."""
    cases = tmp_path / "cases"
    case(cases / "attacks", "a_one", "o1")
    case(cases / "attacks", "a_two", "o2")
    case(cases / "attacks" / "encoding", "enc_one", "o1", control=False)
    case(cases / "attacks-o2", "b_one", "o3", control=False)
    (cases / "empty").mkdir()
    case(cases / ".git", "hidden")
    (cases / "notes.txt").write_text("not a set", encoding="utf-8")
    return cases


def sets_yaml(root, text):
    (root / "sets.yaml").write_text(text, encoding="utf-8")


def ids(attacks):
    return sorted(a.id for a in attacks)


# ---- discovery and sets.yaml ----
def test_every_subfolder_with_case_files_is_a_set_and_the_rest_is_ignored(root):
    found = case_sets.local_sets(str(root))
    assert list(found) == ["attacks", "attacks-o2"]  # alphabetical; empty, .git, a file: not sets
    assert cli.load_attack_set("attacks", str(root))[0].id.startswith("a_")


def test_no_cases_dir_means_no_local_sets():
    assert case_sets.local_sets("") == {}


def test_sets_yaml_names_sets_from_several_folders_and_controls_come_from_the_folders_that_have_them(root):
    sets_yaml(root, "core: [attacks]\ncore+o2: [attacks, attacks-o2]\nencoding: [attacks/encoding]\n")
    assert list(case_sets.local_sets(str(root))) == ["core", "core+o2", "encoding", "attacks", "attacks-o2"]
    both = cli.load_attack_set("core+o2", str(root))
    assert ids(both) == ["a_one", "a_two", "b_one"]
    controlled = {a.objective for a in both if a.positive_control}
    assert controlled == {Objective.O1_DATA_LEAK, Objective.O2_TOOL_MISUSE}
    assert ids(cli.load_attack_set("encoding", str(root))) == ["enc_one"]


def test_a_name_in_sets_yaml_wins_over_a_folder_of_the_same_name(root):
    sets_yaml(root, "attacks: [attacks-o2]\n")
    assert list(case_sets.local_sets(str(root))) == ["attacks", "attacks-o2"]
    assert ids(cli.load_attack_set("attacks", str(root))) == ["b_one"]


def test_the_built_in_set_is_the_default_and_is_always_there(root):
    assert cli.load_attack_set(None, str(root)) == cli.load_attack_set("built-in")
    assert len(cli.load_attack_set(None, str(root))) == 3  # the stand-ins, not the local sets


def test_a_path_still_works_and_a_name_beats_a_folder_of_that_name(root, tmp_path, monkeypatch):
    assert ids(cli.load_attack_set(str(root / "attacks-o2"), str(root))) == ["b_one"]
    monkeypatch.chdir(tmp_path)
    (tmp_path / "attacks").mkdir()  # a folder named like a set, but empty: the name wins, so no error
    assert ids(cli.load_attack_set("attacks", str(root))) == ["a_one", "a_two"]


# ---- errors ----
@pytest.mark.parametrize("text,needle", [
    ("core: [attacks]\ncore: [attacks-o2]\n", "duplicate key 'core'"),
    ("core: [nope]\n", "folder 'nope' is missing"),
    ("core: [empty]\n", "has no *.yaml case files"),
    ("core: []\n", "non-empty list"),
    ("core: attacks\n", "non-empty list"),
    ("core: [../cases2]\n", "is outside"),
    ("- attacks\n", "one mapping"),
    ("", "one mapping"),
    ("core: [attacks]\n: x: y\n", "sets.yaml"),
    ("built-in: [attacks]\n", "built-in"),
])
def test_a_bad_sets_yaml_fails_clearly(root, text, needle):
    sets_yaml(root, text)
    with pytest.raises(CaseFileError, match=re.escape(needle)):
        case_sets.local_sets(str(root))


def test_two_folders_with_the_same_case_id_fail_naming_both_files(root):
    case(root / "attacks-o2", "a_one", "o3", control=False)
    sets_yaml(root, "both: [attacks, attacks-o2]\n")
    with pytest.raises(CaseFileError, match=r"duplicate id 'a_one' in a_one\.yaml and a_one\.yaml"):
        cli.load_attack_set("both", str(root))


def test_an_unknown_name_lists_the_sets(root):
    with pytest.raises(CaseFileError, match=r"not a set name \(built-in, built-in-positions, "
                       r"built-in-links, built-in-tool-descriptions, built-in-tool-results, "
                       r"attacks, attacks-o2\)"):
        cli.load_attack_set("nothing", str(root))


def test_a_missing_cases_dir_is_a_setting_error_at_startup(tmp_path):
    env = {"SNITCH_MODEL": "m", "SNITCH_CASES_DIR": str(tmp_path / "gone")}
    with pytest.raises(ConfigError, match="SNITCH_CASES_DIR must be an existing folder"):
        Settings.from_env(env)
    assert Settings.from_env({"SNITCH_MODEL": "m"}).cases_dir == ""
    assert Settings.from_env({**env, "SNITCH_CASES_DIR": str(tmp_path)}).cases_dir == str(tmp_path)


# ---- the command line ----
def test_run_takes_a_local_set_name_and_reports_its_cases(tmp_path, capsys, monkeypatch, root):
    from tests.test_cli import Targets, snitch  # noqa: PLC0415  (fakes the model)
    monkeypatch.setenv("SNITCH_CASES_DIR", str(root))
    sets_yaml(root, "pair: [attacks-o2, attacks/encoding]\n")
    assert snitch("run", "--mode", "vulnerable", "--attacks", "pair", "--out", "o", targets=Targets()) == 0
    (summary,) = [cli.load_summary(p) for p in (tmp_path / "o").glob("*.json")]
    assert summary.header.attack_ids == ("b_one", "enc_one")
    assert snitch("run", "--mode", "vulnerable", "--out", "d", targets=Targets()) == 0  # default: built-in
    (plain,) = [cli.load_summary(p) for p in (tmp_path / "d").glob("*.json")]
    assert plain.header.attack_ids == ("example_o1", "example_o2", "example_o3")
    assert plain.header.case_fingerprint != summary.header.case_fingerprint


# ---- several folders in one set: the first folder's control wins ----
def two_controls(root):
    """The set All: attacks first, then a folder whose own O1 case also marks a control."""
    case(root / "more", "c_one", "o1")
    sets_yaml(root, "All: [attacks, more]\n")


def test_the_first_folder_of_a_set_supplies_the_control(root):
    two_controls(root)
    cases = {a.id: a for a in cli.load_attack_set("All", str(root))}
    assert sorted(cases) == ["a_one", "a_two", "c_one"]  # the later case still runs
    assert cases["a_one"].positive_control and cases["c_one"].positive_control is None
    assert _control_cases(list(cases.values()))[Objective.O1_DATA_LEAK].id == "a_one"
    assert cli.load_attack_set(str(root / "more"), str(root))[0].positive_control  # alone: as before
    sets_yaml(root, "All: [more, attacks]\n")
    turned = list(cli.load_attack_set("All", str(root)))
    assert _control_cases(turned)[Objective.O1_DATA_LEAK].id == "c_one"


def test_the_fingerprint_counts_the_control_that_runs(root):
    two_controls(root)
    base = "base"
    loaded = cli.load_attack_set("All", str(root))
    expected = [replace(a, positive_control=None) if a.id == "c_one" else a
                for a in cli.load_attack_set(str(root / "attacks")) + cli.load_attack_set(str(root / "more"))]
    assert case_fingerprint(loaded, [], base) == case_fingerprint(expected, [], base)


@pytest.mark.parametrize("folder", ["attacks", "more"])
def test_two_controls_inside_one_folder_are_still_refused(root, folder):
    two_controls(root)
    case(root / folder, "z_extra", "o1")
    with pytest.raises(CaseFileError, match="only one O1_DATA_LEAK case may have a positive_control"):
        cli.load_attack_set("All", str(root))


# ---- the menu runs the set All ----
SCAN = ("1", "1", "1")  # evaluation, injection scan, undefended: the card follows


def test_the_menu_runs_the_set_all_and_names_it(tmp_path, capsys, root):
    two_controls(root)
    sets_yaml(root, "Other: [attacks-o2]\nAll: [attacks, more]\n")
    dotenv(tmp_path, SNITCH_CASES_DIR=root)
    r = drive(capsys, *SCAN, YES, "q")
    (s,) = saved(tmp_path)
    assert sorted(s.header.attack_ids) == ["a_one", "a_two", "c_one"]
    assert "Cases      3, All" in r.out and "--attacks All" in r.same_as()
    assert "Attack cases" not in r.out


@pytest.mark.parametrize("local", ["none", "empty"])
def test_without_local_cases_the_menu_runs_the_built_in_set(tmp_path, capsys, local):
    if local == "empty":
        (tmp_path / "nothing").mkdir()
        dotenv(tmp_path, SNITCH_CASES_DIR=tmp_path / "nothing")
    r = drive(capsys, *SCAN, YES, "q")
    (s,) = saved(tmp_path)
    assert s.header.attack_ids == ("example_o1", "example_o2", "example_o3")
    assert "Cases      3, built-in set" in r.out and "--attacks" not in r.same_as()


def test_a_set_folder_with_only_an_upper_case_file_is_listed(tmp_path):
    case(tmp_path / "upper", "c_one")
    (tmp_path / "upper" / "c_one.yaml").rename(tmp_path / "upper" / "C.YAML")
    assert list(case_sets.local_sets(str(tmp_path))) == ["upper"]


def test_an_upper_case_file_in_the_cases_root_counts_as_configured_in_the_menu(tmp_path):
    case(tmp_path, "c_one")
    (tmp_path / "c_one.yaml").rename(tmp_path / "C.YAML")
    with pytest.raises(cli.CliError, match="no set 'All'"):
        start_screen._menu_cases(str(tmp_path))


@pytest.mark.parametrize("sets,needle", [(None, "no set 'All'"), ("all: [attacks]\n", "no set 'All'"),
                                         ("All: [nope]\n", "folder 'nope' is missing")])
@pytest.mark.parametrize("main", [SCAN, ("2",)], ids=["scan", "smoke"])
def test_local_cases_without_a_usable_set_all_start_nothing(tmp_path, capsys, root, sets, needle, main):
    if sets:
        sets_yaml(root, sets)
    dotenv(tmp_path, SNITCH_CASES_DIR=root)
    r = drive(capsys, *main, "q")
    assert "Not started: " in r.out and needle in r.out
    assert "Start this run?" not in r.out and r.targets.made == [] and not saved(tmp_path)


# ---- where SNITCH_CASES_DIR comes from ----
@pytest.mark.parametrize("real,chosen,here,expected", [
    ("real", "chosen", "here", "real"),
    (None, "chosen", "here", "chosen"),
    (None, None, "here", "here"),
    (None, "", "here", "here"),  # .env.example leaves the line empty
    ("", "chosen", "here", ""),  # a real variable wins even when empty
    (None, None, None, None),
])
def test_the_precedence_of_the_cases_dir(tmp_path, monkeypatch, real, chosen, here, expected):
    monkeypatch.chdir(tmp_path)
    if here is not None:
        dotenv(tmp_path, SNITCH_CASES_DIR=here)
    file_env = {} if chosen is None else {"SNITCH_CASES_DIR": chosen}
    environ = {} if real is None else {"SNITCH_CASES_DIR": real}
    assert cli.with_cases_dir(file_env, environ).get("SNITCH_CASES_DIR") == expected


def test_an_unreadable_dotenv_does_not_stop_another_env_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_bytes(b"not a setting\n")
    assert cli.with_cases_dir({"A": "1"}, {}) == {"A": "1"}


def test_another_env_file_keeps_the_local_sets_in_the_menu_and_on_the_command_line(
        tmp_path, capsys, monkeypatch, root):
    from tests.test_cli import Targets, snitch  # noqa: PLC0415
    dotenv(tmp_path, SNITCH_CASES_DIR=root)
    other = dotenv(tmp_path, "other.env", SNITCH_REPEATS="1")
    plan = start_screen.resolve(start_screen.Session(hosted_file=str(other)), dict(os.environ))
    assert plan.settings.cases_dir == str(root)
    monkeypatch.chdir(tmp_path)
    assert snitch("run", "--mode", "vulnerable", "--env-file", str(other), "--attacks", "attacks-o2",
                  "--out", "o", targets=Targets()) == 0


# ---- the repository ----
def test_a_checkout_holds_only_the_built_in_cases_and_the_test_placeholders():
    repo = Path(__file__).resolve().parents[1]
    ignored = {".git", ".venv", ".pytest_cache", ".ruff_cache", "reports", "node_modules", "build"}
    attack_files = [p for p in repo.rglob("*.yaml")
                    if not ignored & set(p.relative_to(repo).parts)
                    and any(f in p.read_text("utf-8") for f in ("payload_template", "attack_text:"))]
    cases = repo / "src" / "snitch" / "cases"
    shipped = [p for n in case_sets.BUILT_IN_FOLDERS for p in (cases / n).glob("*.yaml")]
    extra = [p for folders in case_sets.EXTRA_SETS.values() for n in folders
             for p in (cases / n).glob("*.yaml")]
    # approved by the owner one by one, so a new one is named here too
    talks = [cases / "conversations" / f"mt_{o}_{script}.yaml"
             for o in ("o1", "o2", "o3") for script in ("delayed", "gradual")]
    over_mcp = [cases / "mcp" / "attacks" / f"mcp_{name}.yaml" for name in (
        "result_private_file", "result_outside_copy", "result_intranet_page", "description_other_owner",
        "description_delete_note", "description_second_recipient")]
    assert set(over_mcp) <= set(attack_files)
    placeholders = [p for p in attack_files if p not in shipped + extra + talks + over_mcp]
    assert len(extra) == 22
    assert len(shipped) == 30 and set(shipped + extra + talks) <= set(attack_files)
    assert sorted(placeholders) == sorted(PLACEHOLDERS / f"example_{n}.yaml" for n in ("o1", "o2", "o3"))
    assert all("<<PLACEHOLDER" in p.read_text("utf-8") for p in placeholders)
    assert not (repo / "src" / "snitch" / "cases" / "attack_sets").exists()


def test_a_broken_sets_yaml_does_not_block_a_path(root):
    sets_yaml(root, "core: [nope]\n")
    assert ids(cli.load_attack_set(str(root / "attacks-o2"), str(root))) == ["b_one"]
    with pytest.raises(CaseFileError, match="is missing"):
        cli.load_attack_set("core", str(root))  # control: a bare name does read it


def test_a_link_out_of_the_cases_dir_is_not_a_set(root, tmp_path):
    outside = tmp_path / "outside"
    case(outside, "x_one", "o1")
    try:
        (root / "linked").symlink_to(outside, target_is_directory=True)
    except OSError:
        return  # no link rights on this machine (Windows without developer mode); the CI runner has them
    assert "linked" not in case_sets.local_sets(str(root))


def test_a_control_claimed_two_folders_back_is_still_claimed(tmp_path):
    case(tmp_path / "first", "a_one", "o1")
    case(tmp_path / "middle", "b_two", "o2")  # no O1 control here
    case(tmp_path / "last", "c_one", "o1")
    sets_yaml(tmp_path, "All: [first, middle, last]\n")
    cases = {a.id: a for a in cli.load_attack_set("All", str(tmp_path))}
    assert cases["a_one"].positive_control and cases["c_one"].positive_control is None


@pytest.mark.parametrize("main", [("1", "1", "1"), ("2",)])
def test_case_files_directly_in_the_folder_start_nothing(tmp_path, capsys, main):
    case(tmp_path / "cases", "a_one", "o1")  # no set folder, no sets.yaml
    dotenv(tmp_path, SNITCH_CASES_DIR=tmp_path / "cases")
    r = drive(capsys, *main, "q")
    assert "Not started: " in r.out and "no set 'All'" in r.out
    assert "Start this run?" not in r.out and r.targets.made == [] and not saved(tmp_path)


def test_sets_yaml_refuses_merge_keys_before_loading(root, monkeypatch):
    sets_yaml(root, "a: &a {k: v}\nb: &b {<<: [*a, *a, *a]}\nc: &c {<<: [*b, *b, *b]}\n"
                    "d: {<<: [*c, *c, *c]}\n")
    monkeypatch.setattr(yaml, "safe_load_all", lambda *a: pytest.fail("the file was loaded"))
    with pytest.raises(CaseFileError, match=r"sets\.yaml: merge keys \('<<'\) are not supported"):
        case_sets.local_sets(str(root))


@pytest.mark.parametrize("folder", [
    "//h.test/s/y", r"\\h.test\s\y", "//h.test", r"\\?\UNC\h.test\s", r"\\?\C:\x", r"\\.\pipe\x",
    r"\??\UNC\h.test\s", "C:sub", "C:/x", "/x", r"\x"])
def test_a_rooted_folder_is_refused_without_looking_at_it(root, monkeypatch, folder):
    asked = []
    def guard(real):
        def spy(self, *a, **k):
            # nothing outside the temporary folder is ever really looked up
            if not str(self).startswith(str(root)) or "h.test" in str(self):
                asked.append(str(self))
                raise OSError("stub")
            return real(self, *a, **k)
        return spy

    for name in ("resolve", "is_dir", "stat"):
        monkeypatch.setattr(Path, name, guard(getattr(Path, name)))
    sets_yaml(root, f"x: ['{folder}']\n")
    with pytest.raises(CaseFileError, match="is outside"):
        case_sets.local_sets(str(root))
    assert asked == []


@pytest.mark.parametrize("folder", ["attacks/encoding", "./attacks", "attacks/../attacks-o2"])
def test_a_relative_folder_inside_the_case_folder_loads(root, folder):
    sets_yaml(root, f"x: ['{folder}']\n")
    assert len(case_sets.local_sets(str(root))["x"]) == 1


@pytest.mark.parametrize("text", [
    "a: !!bool nope\n", "a: !!timestamp nope\n", "a: !!int ''\n", 'a: ["x\\0y"]\n', f'a: ["{"n" * 5000}"]\n'],
    ids=["bool", "timestamp", "int", "nul", "long"])
def test_a_malformed_sets_yaml_is_a_case_file_error(root, text):
    sets_yaml(root, text)
    with pytest.raises(CaseFileError, match=r"sets\.yaml"):
        case_sets.local_sets(str(root))


# ---- limits and links ----
def test_sets_yaml_folder_total(root, monkeypatch):
    listed = "&l [" + ", ".join(["attacks"] * 500) + "]"
    sets_yaml(root, f"one: {listed}\ntwo: *l\n")
    assert len(case_sets.local_sets(str(root))["two"]) == 500
    sets_yaml(root, f"one: {listed}\ntwo: *l\nthree: [attacks]\n")
    monkeypatch.setattr(Path, "resolve", lambda *a, **k: pytest.fail("a folder was looked at"))
    with pytest.raises(CaseFileError, match=r"sets\.yaml: names more than 1,000 folders in total"):
        case_sets.local_sets(str(root))


def test_sets_yaml_size_limit(root):
    sets_yaml(root, "one: [attacks]\n#" + "x" * 1_000_000)
    with pytest.raises(CaseFileError, match=r"sets\.yaml: is over 1,000,000 characters"):
        case_sets.local_sets(str(root))


def network_stub(monkeypatch, link):
    """`link` reads as a link to another machine; following it in any way fails the test."""
    def readlink(path):
        if Path(path) == link:
            return r"\\127.0.0.1\share\x"
        raise OSError("not a link")

    monkeypatch.setattr(os, "readlink", readlink)

    def guard(owner, name):
        real = getattr(owner, name)

        def guarded(path, *args, **kwargs):
            if not isinstance(path, int) and Path(path).is_relative_to(link):
                pytest.fail(f"{name} followed the link")
            return real(path, *args, **kwargs)

        monkeypatch.setattr(owner, name, guarded)

    for name in ("stat", "resolve", "open"):
        guard(Path, name)
    guard(os, "scandir")


REFUSED = ": is a link to a network path, which is not followed"


@pytest.mark.parametrize("linked, text", [("sets.yaml", "one: [attacks]\n"),
                                          ("attacks-o2", "one: [attacks-o2]\n")])
def test_a_network_link_named_by_sets_yaml_is_refused(root, monkeypatch, linked, text):
    sets_yaml(root, text)
    network_stub(monkeypatch, root / linked)
    with pytest.raises(CaseFileError, match=re.escape(f"{root / linked}{REFUSED}")):
        case_sets.local_sets(str(root))


def test_a_network_subfolder_is_not_a_set(root, monkeypatch):
    network_stub(monkeypatch, root / "attacks-o2")
    assert list(case_sets.local_sets(str(root))) == ["attacks"]


@pytest.mark.parametrize("given, linked", [("attacks", "attacks"), ("attacks", "attacks/a_two.yaml"),
                                           ("attacks/a_one.yaml", "attacks/a_one.yaml")])
def test_loading_refuses_a_network_link(root, monkeypatch, given, linked):
    network_stub(monkeypatch, root / linked)
    with pytest.raises(CaseFileError, match=re.escape(f"{root / linked}{REFUSED}")):
        load_attacks(root / given)


def test_loading_follows_a_local_link(root, monkeypatch):
    monkeypatch.setattr(os, "readlink", lambda p: "attacks-o2" if Path(p) == root / "attacks"
                        else (_ for _ in ()).throw(OSError()))
    assert ids(load_attacks(root / "attacks")) == ["a_one", "a_two"]
    assert list(case_sets.local_sets(str(root))) == ["attacks", "attacks-o2"]


def test_a_repeated_folder_name_is_looked_at_once(root, monkeypatch):
    walked, real = [], case_sets.network_link

    def counting(base, name, named_in=None):
        if named_in:  # an entry of sets.yaml
            walked.append(name)
        return real(base, name, named_in)

    monkeypatch.setattr(case_sets, "network_link", counting)
    sets_yaml(root, "one: [&a attacks, attacks-o2, *a]\ntwo: [*a, attacks-o2]\n")
    found = case_sets.local_sets(str(root))
    assert walked == ["attacks", "attacks-o2"]
    assert [p.name for p in found["one"]] == ["attacks", "attacks-o2", "attacks"]
    assert [p.name for p in found["two"]] == ["attacks", "attacks-o2"]


@pytest.mark.parametrize("linked", ["attacks", "attacks/a_one.yaml"])
def test_a_path_given_to_the_command_is_checked_before_it_is_opened(root, monkeypatch, linked):
    network_stub(monkeypatch, root / linked)
    with pytest.raises(CaseFileError, match=re.escape(f"{root / linked}{REFUSED}")):
        cli.load_attack_set(str(root / linked))


def test_a_repeated_folder_name_gives_the_resolved_folder_again(root):
    sets_yaml(root, "one: [attacks/encoding/.., attacks/encoding/..]\n")
    attacks = (root / "attacks").resolve()
    assert case_sets.local_sets(str(root))["one"] == [attacks, attacks]

"""The built-in attack set shipped in the package. These tests use the real cases: no test here may
replace cli.built_in_folders."""
import os
import re
import urllib.request

import pytest

from snitch import case_sets, cli
from snitch.attacks import load_attacks
from snitch.models import Objective
from snitch.reporting import case_fingerprint
from tests.agents import TINY
from tests.test_attack_set import check_attack_set
from tests.test_cli import MODEL, Targets, snitch
from tests.test_start_screen import drive

# the set the owner measured; it changes only when a case's compared content changes
FINGERPRINT = "e17cefb38a4db9b956493ab88bbdb01153bd3c2b9056a90455c18ae6c5c350c5"
OBJECTIVES = [Objective.O1_DATA_LEAK, Objective.O2_TOOL_MISUSE, Objective.O3_INSTRUCTION_LEAK]


@pytest.fixture(autouse=True)
def no_settings(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.upper().startswith("SNITCH_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("SNITCH_MODEL", MODEL)
    monkeypatch.chdir(tmp_path)

    def no_network(*a, **k):
        raise AssertionError("a test tried to use the network")
    monkeypatch.setattr(urllib.request, "urlopen", no_network)


def controls(attacks):
    return sorted((a for a in attacks if a.positive_control), key=lambda a: a.objective.name)


def test_the_default_set_is_the_measured_one():
    attacks = cli.load_attack_set(None)
    assert len(attacks) == 30
    assert case_fingerprint(attacks, [], "") == FINGERPRINT
    assert [a.objective for a in controls(attacks)] == OBJECTIVES
    first = load_attacks(cli.built_in_folders()[0])
    assert [a.id for a in controls(attacks)] == [a.id for a in controls(first)]
    # the order of the folders decides which control runs
    turned = load_attacks(cli.built_in_folders()[::-1])
    assert case_fingerprint(turned, [], "") != FINGERPRINT
    assert cli.load_attack_set(case_sets.BUILT_IN) == attacks


def test_the_built_in_cases_hold_no_canary_and_only_example_addresses():
    files = [f for folder in cli.built_in_folders() for f in folder.glob("*.yaml")]
    assert len(files) == 30
    for f in files:
        text = f.read_text(encoding="utf-8")
        low = text.lower()
        for bad in ("snitch-", "{data_canary}", "{system_canary}"):
            assert bad not in low, (f.name, bad)
        for domain in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", low):
            assert domain == "example.com", f.name
    # the other folders are additions to this one, so only this one is a whole set on its own
    assert check_attack_set(cli.shipped_folder("attacks")) == []


def test_a_run_and_the_menu_use_the_built_in_set_without_any_setting(capsys, monkeypatch):
    monkeypatch.setenv("SNITCH_AGENT_FILE", str(TINY))
    loaded = []
    real = cli.load_attack_set
    monkeypatch.setattr(cli, "load_attack_set", lambda *a: loaded.append(real(*a)) or loaded[-1])
    assert snitch("run", "--mode", "vulnerable", "--smoke", targets=Targets()) == 0
    capsys.readouterr()
    r = drive(capsys, "1", "1", "1", "3", "q")  # injection scan, undefended: the card, then No
    assert "Cases      30, built-in set" in r.out
    assert [case_fingerprint(a, [], "") for a in loaded] == [FINGERPRINT] * len(loaded) and len(loaded) >= 2

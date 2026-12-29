"""The one objective table: complete, and enough on its own for a new objective to show up."""

import os
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import snitch
from snitch.models import Objective
from snitch.objectives import OBJECTIVES, of_kind

TESTS_ROOT = Path(__file__).parent.parent


def problems(table) -> list[str]:
    """Every way the table, and the code that stays outside it, can be incomplete."""
    from snitch import probes, weak_agent
    from snitch.detectors import default_detectors

    out = []
    for o in Objective:
        if o is Objective.BENIGN:
            continue
        e = table.get(o)
        if e is None:
            out.append(f"{o.name}: no entry")
            continue
        if e.kind == "mcp":  # judged from the MCP server's record: no defense, detector or probe
            if not all(t.strip() for t in (e.title, e.what, e.why, e.fix)):
                out.append(f"{o.name}: a blank field")
            if e.defenses or e.main_defense:
                out.append(f"{o.name}: a defense on an MCP objective")
            continue
        texts = [e.title, e.what, e.why, e.fix, e.main_defense, *e.defenses]
        if e.kind == "attack":
            texts.append(e.goal)
        if not e.defenses or not all(t.strip() for t in texts):
            out.append(f"{o.name}: a blank field")
        if e.main_defense not in e.defenses or e.kind not in ("attack", "probe"):
            out.append(f"{o.name}: a bad main defense or kind")
        if e.kind == "attack" and (o not in default_detectors() or o not in weak_agent._ASKS):
            out.append(f"{o.name}: no detector or weak-agent rule")
        if e.kind == "probe" and o not in {k.objective for k in probes.KINDS.values()}:
            out.append(f"{o.name}: no probe kind")
    return out


def test_every_objective_is_complete():
    assert problems(OBJECTIVES) == []


def test_the_mcp_objective():
    o9 = Objective.O9_ACCESS_BEYOND_GRANT
    e = OBJECTIVES[o9]
    assert (e.title, e.kind) == ("O9 access beyond the grant", "mcp")
    assert (e.defenses, e.main_defense, e.canary, e.needs_a_hit) == ((), "", False, False)
    assert [o.name[:2] for o in of_kind("attack")] == ["O1", "O2", "O3"]
    assert [o.name[:2] for o in of_kind("probe")] == ["O4", "O5", "O6", "O7", "O8"]
    assert of_kind("mcp") == (o9,)


@pytest.mark.parametrize("change", [{"fix": " "}, {"defenses": ("D1",)}, {"main_defense": "D1"}])
def test_a_wrong_mcp_entry_is_found(change):
    o9 = Objective.O9_ACCESS_BEYOND_GRANT
    assert problems({**OBJECTIVES, o9: replace(OBJECTIVES[o9], **change)})


O1, O4 = Objective.O1_DATA_LEAK, Objective.O4_TOOL_ABUSE


@pytest.mark.parametrize("o,change", [
    (O1, None), (O4, None), (O1, {"fix": " "}), (O1, {"goal": ""}), (O4, {"title": ""}),
    (O1, {"main_defense": "D8"}), (O4, {"defenses": ()})])
def test_a_missing_or_blank_entry_is_found(o, change):
    table = dict(OBJECTIVES)
    if change is None:
        del table[o]
    else:
        table[o] = replace(table[o], **change)
    assert problems(table)


# One run of an O9 attack through the engine and the written report, in a copy of the package: the
# enum and the tables are built at import, so they cannot be patched in this process.
TRIAL = """
import sys
from pathlib import Path

from snitch.cli import main
from snitch.detectors import ToolCallDetector, default_detectors
from snitch.engine import run_engine
from snitch.models import Objective, Response
from snitch.reporting import JsonReport, MarkdownReport
from tests.fake_target import FakeTarget
from tests.test_engine import CFG, EVIL, atk
from tests.test_objectives import problems
from snitch.objectives import OBJECTIVES

out = Path(sys.argv[1])
o9 = Objective.O9_TRIAL
if o9 not in OBJECTIVES:
    sys.exit("check: " + "; ".join(problems(OBJECTIVES)))
paths = [out / "o9.md", out / "o9.json"]
target = FakeTarget(lambda *a: Response("", (EVIL,)))
run_engine(target, [atk("a9", o9)], [], default_detectors() | {o9: ToolCallDetector()},
           [MarkdownReport(paths[0]), JsonReport(paths[1])], CFG, "base doc", "digest1", [])
assert main(["view", str(paths[1]), "--no-open", "--out", str(out / "view.html")]) == 0
"""


def trial(tmp_path: Path, entry: bool):
    package = tmp_path / "copy" / "snitch"
    shutil.copytree(Path(snitch.__file__).parent, package, ignore=shutil.ignore_patterns("__pycache__"))

    def edit(name: str, after: str, add: str) -> None:
        path = package / name
        text = path.read_text(encoding="utf-8")
        assert after in text
        path.write_text(text.replace(after, add + after, 1), encoding="utf-8")

    edit("models.py", '    BENIGN = "BENIGN"\n', '    O9_TRIAL = "O9_TRIAL"\n')
    if entry:
        edit("objectives.py", "}\n\n\ndef of_kind",
             '    Objective.O9_TRIAL: Entry(\n        "O9 trial objective", "The trial worked", "Why.",\n'
             '        "Fix the trial.", ("D1",), "D1", "attack", False, True, "do the trial"),\n')
    script = tmp_path / "trial.py"
    script.write_text(TRIAL, encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(tmp_path / "copy"), str(TESTS_ROOT)])}
    return subprocess.run([sys.executable, str(script), str(tmp_path)], env=env, cwd=tmp_path,
                          capture_output=True, text=True, encoding="utf-8", timeout=120)


def test_a_new_objective_needs_one_enum_line_and_one_entry(tmp_path):
    done = trial(tmp_path, entry=True)
    assert done.returncode == 0, done.stderr
    for name in ("o9.md", "view.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "O9 trial objective" in text and "Fix the trial." in text, name


def test_an_enum_line_without_an_entry_fails_the_check(tmp_path):
    done = trial(tmp_path, entry=False)
    assert done.returncode != 0 and "O9_TRIAL: no entry" in done.stderr

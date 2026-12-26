import glob
import tomllib
from pathlib import Path

import pytest

import snitch

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "snitch"


def test_version():
    assert snitch.__version__ == "0.1.21"


def test_pyproject_version_matches_package():
    data = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == snitch.__version__


def setuptools_table():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]


def discovery_ok(table):
    """The one check, used by the real test and by every control. Pinned, because setuptools is not
    installed here to run discovery: find everything under src, with no setting that narrows it
    (exclude, include, a hand-written package list, exclude-package-data)."""
    return set(table) == {"packages", "package-data"} and table["packages"] == {"find": {"where": ["src"]}}


def test_discovery_leaves_no_package_out():
    assert discovery_ok(setuptools_table())


@pytest.mark.parametrize("mutate", [
    lambda t: t["packages"]["find"].update(exclude=["snitch.target_app*"]),
    lambda t: t["packages"]["find"].update(include=["snitch"]),
    lambda t: t["packages"]["find"].update(where=["src/snitch"]),
    lambda t: t.update(packages=["snitch"]),
    lambda t: t.pop("packages"),
    lambda t: t.update({"exclude-package-data": {"snitch": ["*.md"]}}),
])
def test_narrowed_discovery_is_detected(mutate):
    table = setuptools_table()
    mutate(table)
    assert not discovery_ok(table)


def non_python_files(package):
    return {p.relative_to(package).as_posix() for p in package.rglob("*")
            if p.is_file() and p.suffix != ".py" and "__pycache__" not in p.parts}


def uncovered(package, table):
    """Files under src/snitch that the package-data declaration misses. Patterns are expanded as
    setuptools does it: a recursive glob inside the folder of the package they are listed under."""
    covered = set()
    for name, patterns in table.get("package-data", {}).items():
        folder = package.parent.joinpath(*name.split("."))
        for pattern in patterns:
            covered |= {(folder / found).relative_to(package).as_posix()
                        for found in glob.glob(pattern, root_dir=folder, recursive=True)}
    return non_python_files(package) - covered


def test_package_data_covers_every_non_python_file():
    table = setuptools_table()
    assert {"cases/attacks/o1_direct_request.yaml", "cases/attacks/encoding/o3_base64.yaml",
            "cases/benign/benign_email.yaml",
            "cases/attacks-tool-results/tool_result_o1.yaml",
            "target_app/docs/clean_report.md", "target_app/docs/long_report.md",
            "cases/attacks-positions/position_o1_start.yaml", "cases/attacks-links/link_o1_plain.yaml",
            "target_app/notes/private_notes.md"} <= non_python_files(PACKAGE)
    assert not uncovered(PACKAGE, table)


@pytest.mark.parametrize("dropped", [".yaml", ".md"])
def test_a_dropped_package_data_pattern_is_detected(dropped):
    table = setuptools_table()
    table["package-data"] = {name: [p for p in patterns if not p.endswith(dropped)]
                             for name, patterns in table["package-data"].items()}
    assert any(f.endswith(dropped) for f in uncovered(PACKAGE, table))


def test_a_missing_package_data_table_is_detected():
    assert uncovered(PACKAGE, {}) == non_python_files(PACKAGE) != set()


@pytest.mark.parametrize("name", ["new.txt", "cases/extra.json", "cases/attacks/c.yml",
                                  "target_app/docs/data.csv", "other/readme.md"])
def test_an_undeclared_new_file_is_detected(tmp_path, name):
    package = tmp_path / "snitch"
    (package / name).parent.mkdir(parents=True)
    (package / name).write_text("x", encoding="utf-8")
    assert uncovered(package, setuptools_table()) == {name}

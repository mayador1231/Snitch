"""Local attack case sets: folders of case files under SNITCH_CASES_DIR, plus an optional sets.yaml.

The real attack wording is kept outside this repository; this module only finds it."""
from pathlib import Path

import yaml

from snitch.attacks import CaseFileError, _check_keys

SETS_FILE = "sets.yaml"
BUILT_IN = "demo"  # the placeholder cases shipped in the package; always available


def _has_cases(folder: Path) -> bool:
    return folder.is_dir() and any(folder.glob("*.yaml"))


def _named_sets(root: Path) -> dict[str, list[Path]]:
    """The sets of sets.yaml, in file order; {} when there is no such file."""
    path = root / SETS_FILE
    if not path.is_file():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
        for node in yaml.compose_all(text, Loader=yaml.SafeLoader):
            _check_keys(SETS_FILE, node, set())  # a repeated set name would silently keep the last
        docs = list(yaml.safe_load_all(text))
    except CaseFileError:
        raise
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as e:
        raise CaseFileError(f"{path}: cannot read file ({type(e).__name__})") from None
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise CaseFileError(f"{path}: must be one mapping of set name to a list of folders")
    sets = {}
    for name, folders in docs[0].items():
        if not isinstance(folders, list) or not folders or not all(isinstance(f, str) and f.strip()
                                                                    for f in folders):
            raise CaseFileError(f"{path}: set {name!r} must be a non-empty list of folder names")
        found = []
        for f in folders:
            folder = (root / f).resolve()
            if not folder.is_relative_to(root.resolve()):
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} is outside {root}")
            if not folder.is_dir():
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} is missing")
            if not _has_cases(folder):
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} has no *.yaml case files")
            found.append(folder)
        sets[name] = found
    return sets


def local_sets(cases_dir: str, named_only: bool = False) -> dict[str, list[Path]]:
    """Set name -> its folders. Sets named in sets.yaml come first, in file order and winning over a
    folder of the same name; then every other direct subfolder with case files, alphabetically.
    named_only (the menu): just the sets of sets.yaml, when there is that file."""
    if not cases_dir:
        return {}
    root = Path(cases_dir)
    if not root.is_dir():
        raise CaseFileError(f"SNITCH_CASES_DIR {root}: not a folder")
    sets = _named_sets(root)
    listed = named_only and (root / SETS_FILE).is_file()
    for folder in [] if listed else sorted(root.iterdir(), key=lambda p: p.name):
        inside = folder.resolve().is_relative_to(root.resolve())  # a link pointing outside is not a set
        if folder.name != ".git" and folder.name not in sets and inside and _has_cases(folder):
            sets[folder.name] = [folder]
    if BUILT_IN in sets:
        raise CaseFileError(f"{root}: a set named {BUILT_IN!r} clashes with the built-in placeholder set")
    return sets

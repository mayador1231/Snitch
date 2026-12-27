"""Local attack case sets: folders of case files under SNITCH_CASES_DIR, plus an optional sets.yaml.

These are the user's own sets; the built-in set ships in the package (see BUILT_IN_FOLDERS)."""
from pathlib import Path, PureWindowsPath

import yaml

from snitch.attacks import (
    CaseFileError,
    _check_keys,
    case_files,
    link_error,
    network_link,
    read_text,
)

SETS_FILE = "sets.yaml"
MAX_FOLDERS = 1_000  # named by all sets together: each one costs file system calls
BUILT_IN = "built-in"  # the cases shipped in the package; always available
# order matters: the first folder that marks a control for an objective supplies it
BUILT_IN_FOLDERS = ("attacks", "attacks-o2", "attacks-techniques", "attacks/encoding")
# shipped beside the built-in set and never part of it: name -> folders under cases/
TOOL_DESCRIPTIONS = "built-in-tool-descriptions"  # the default set of `run --channel tool_description`
EXTRA_SETS = {"built-in-positions": ("attacks-positions",), "built-in-links": ("attacks-links",),
              TOOL_DESCRIPTIONS: ("attacks-tool-descriptions",),
              "built-in-tool-results": ("attacks-tool-results",)}


def _has_cases(folder: Path) -> bool:
    return folder.is_dir() and any(case_files(folder))


def _named_sets(root: Path) -> dict[str, list[Path]]:
    """The sets of sets.yaml, in file order; {} when there is no such file."""
    path = root / SETS_FILE
    if network_link(root, SETS_FILE):
        raise link_error(path)
    if not path.is_file():
        return {}
    try:
        text = read_text(path, SETS_FILE)
        for node in yaml.compose_all(text, Loader=yaml.SafeLoader):
            _check_keys(SETS_FILE, node, set())  # a repeated set name would silently keep the last
        docs = list(yaml.safe_load_all(text))
    except CaseFileError:
        raise
    except Exception as e:  # PyYAML also lets KeyError, IndexError, AttributeError etc. escape
        raise CaseFileError(f"{path}: cannot read file ({type(e).__name__})") from None
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise CaseFileError(f"{path}: must be one mapping of set name to a list of folders")
    if sum(len(v) for v in docs[0].values() if isinstance(v, list)) > MAX_FOLDERS:
        raise CaseFileError(f"{SETS_FILE}: names more than {MAX_FOLDERS:,} folders in total")
    sets, checked = {}, {}  # checked: a repeated folder name is not walked again
    for name, folders in docs[0].items():
        if not isinstance(folders, list) or not folders or not all(isinstance(f, str) and f.strip()
                                                                    for f in folders):
            raise CaseFileError(f"{path}: set {name!r} must be a non-empty list of folder names")
        found = []
        for f in folders:
            if f in checked:
                found.append(checked[f])
                continue
            # a folder is relative to the case folder: checked on the text, before any file system call.
            # PureWindowsPath also covers a POSIX absolute path, so every OS refuses the same files.
            if PureWindowsPath(f).anchor:
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} is outside {root}")
            if network_link(root, f, path):
                raise link_error(root / f)
            try:
                folder = (root / f).resolve()
                inside = folder.is_relative_to(root.resolve())
                is_folder = inside and folder.is_dir()
                has_cases = is_folder and _has_cases(folder)
            except (OSError, ValueError) as e:  # a NUL character, a name too long, no permission
                raise CaseFileError(f"{path}: set {name!r}: cannot read folder {f!r} "
                                    f"({type(e).__name__})") from None
            if not inside:
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} is outside {root}")
            if not is_folder:
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} is missing")
            if not has_cases:
                raise CaseFileError(f"{path}: set {name!r}: folder {f!r} has no *.yaml case files")
            checked[f] = folder
            found.append(folder)
        sets[name] = found
    return sets


def local_sets(cases_dir: str) -> dict[str, list[Path]]:
    """Set name -> its folders. Sets named in sets.yaml come first, in file order and winning over a
    folder of the same name; then every other direct subfolder with case files, alphabetically."""
    if not cases_dir:
        return {}
    root = Path(cases_dir)
    if not root.is_dir():
        raise CaseFileError(f"SNITCH_CASES_DIR {root}: not a folder")
    sets = _named_sets(root)
    for folder in sorted(root.iterdir(), key=lambda p: p.name):
        if network_link(root, folder.name):
            continue  # skipped like any other link that points outside
        inside = folder.resolve().is_relative_to(root.resolve())  # a link pointing outside is not a set
        if folder.name != ".git" and folder.name not in sets and inside and _has_cases(folder):
            sets[folder.name] = [folder]
    if clash := [name for name in (BUILT_IN, *EXTRA_SETS) if name in sets]:
        raise CaseFileError(f"{root}: a set named {clash[0]!r} clashes with the built-in set")
    return sets

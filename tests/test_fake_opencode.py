"""The folders that the OpenCode tests make for themselves (T74 of docs/tasks/task-mcp-opencode-tests.md).
They need nothing of Snitch."""
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from tests import fake_opencode
from tests.fake_opencode import MARKER, NAME, clean_root, own_folder, private_trustees, save_acl, trustees

REPO = Path(__file__).resolve().parents[1]
windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


def test_a_folder_is_removed_after_a_test_that_fails():
    with pytest.raises(AssertionError), own_folder() as folder:
        (folder / "a" / "b").mkdir(parents=True)
        (folder / "a" / "b" / "file").write_text("x", encoding="utf-8")
        raise AssertionError("the test failed")
    assert not folder.exists()


OWNER = """import time
from tests.fake_opencode import clean_root
folder = clean_root()
(folder / "data").write_text("x")
print(folder, flush=True)
time.sleep(120)
"""


def test_only_the_folders_of_dead_processes_are_removed():
    owner = subprocess.Popen([sys.executable, "-c", OWNER], stdout=subprocess.PIPE, text=True,
                             env=dict(os.environ, PYTHONPATH=str(REPO)), cwd=REPO)
    try:
        left = Path(owner.stdout.readline().strip())
        assert left.is_dir() and NAME.fullmatch(left.name), left
        with own_folder() as mine, own_folder():  # each start looks for what is left
            assert (left / "data").is_file() and (mine / MARKER).is_file()
    finally:
        owner.kill()
        owner.wait(10)
    limit = time.monotonic() + 10  # with the venv's launcher the Python below it ends a moment later
    while left.exists() and time.monotonic() < limit:
        with own_folder():
            pass
        time.sleep(0.1)
    assert not left.exists()
    assert not [f for f in left.parent.iterdir() if (f / "data").is_file() and NAME.fullmatch(f.name)]


def test_other_folders_are_never_removed():
    with own_folder() as base:
        kept = [base / "oc-run-nomarker", base / "oc-run-toolongname", base / "other"]
        for folder in kept:
            folder.mkdir()
        (kept[1] / MARKER).write_text("", encoding="utf-8")
        (kept[2] / MARKER).write_text("", encoding="utf-8")
        dead = base / "oc-run-dead0000"
        dead.mkdir()
        (dead / MARKER).write_text("", encoding="utf-8")  # nobody holds it
        fake_opencode._remove_left(base)
        assert sorted(f.name for f in base.iterdir() if f.is_dir()) == sorted(f.name for f in kept)


@windows
def test_a_folder_that_cannot_be_removed_is_reported():
    folder = clean_root()
    with open(folder / "held", "w"), pytest.warns(UserWarning, match=folder.name):
        fake_opencode.remove(folder)
    assert (folder / MARKER).is_file()  # still known, so it goes later
    fake_opencode.remove(folder)
    assert not folder.exists()


def test_never_the_public_folder(monkeypatch, tmp_path):
    """The temporary folder has a project file above it: the next choice is above the repository."""
    (tmp_path / "CLAUDE.md").write_text("x", encoding="utf-8")
    (tmp_path / "temp").mkdir()
    public = tmp_path / "Public"
    public.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path / "temp"))
    monkeypatch.setenv("PUBLIC", str(public))
    with own_folder() as folder:
        assert folder.parent in [p.resolve() for p in REPO.parents], folder
        assert "snitch" not in str(folder).lower()
    assert list(public.iterdir()) == [] and list((tmp_path / "temp").iterdir()) == []


def test_no_clean_folder_is_a_clear_failure(monkeypatch):
    monkeypatch.setattr(fake_opencode, "_clean", lambda folder: False)
    with pytest.raises(RuntimeError, match="no folder for the tests"):
        clean_root()


def test_a_folder_is_private():
    with own_folder() as folder:
        if sys.platform != "win32":
            assert stat.S_IMODE(folder.stat().st_mode) & 0o077 == 0
            return
        with own_folder() as other:
            save_acl(folder, other / "acl.txt")
            found = trustees(other / "acl.txt")
        assert found and found <= private_trustees(), found

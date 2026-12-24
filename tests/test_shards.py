"""Every test runs in exactly one CI shard, a new file included."""
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from tests.conftest import shard, shard_of

ROOT = Path(__file__).resolve().parents[1]


def collect(folder, *args, seed="0"):
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                        "-m", "not slow", *args], cwd=folder, env={**os.environ, "PYTHONHASHSEED": seed},
                       capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    return Counter(line for line in p.stdout.splitlines() if "::" in line)


def test_a_shard_of_the_real_suite_is_what_the_rule_says():
    """Two processes with different hash seeds, as two CI machines are: the ids must not differ."""
    everything, second = collect(ROOT, seed="1"), collect(ROOT, "--shard", "2/3", seed="2")
    assert second == Counter({i: n for i, n in everything.items() if shard_of(i, 3) == 2})
    assert 0 < second.total() < everything.total()
    assert set(everything.values()) == {1}  # no two tests share an id


def test_a_new_file_lands_in_the_shards_by_itself(tmp_path):
    (tmp_path / "tests").mkdir()
    shutil.copy(ROOT / "tests" / "conftest.py", tmp_path / "tests")
    (tmp_path / "tests" / "test_brand_new.py").write_text(
        "import pytest\n\n\n@pytest.mark.parametrize('n', range(30))\ndef test_x(n):\n    pass\n",
        encoding="utf-8")
    parts = [collect(tmp_path, "--shard", f"{n}/3", "tests") for n in (1, 2, 3)]
    assert all(parts)
    assert sum(parts, Counter()) == {f"tests/test_brand_new.py::test_x[{n}]": 1 for n in range(30)}


@pytest.mark.parametrize("text", ["", "2", "0/6", "7/6", "2/6x", " 2/6", "2/6 ", "2/0", "-1/6", "a/b"])
def test_a_malformed_shard_is_an_error(text):
    with pytest.raises(pytest.UsageError):
        shard(text)


def test_a_shard_is_read():
    assert shard("2/6") == (2, 6)

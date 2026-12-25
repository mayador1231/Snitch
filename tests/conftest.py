"""Marks the hook and repo-config tests, which a plain local run leaves out, and keeps one CI
shard's tests when --shard is given."""

import re
import zlib

import pytest

from snitch import redact

HOOK_TEST_FILES = {"test_hooks.py", "test_repo_config.py"}


def shard(text):
    """(number, total) of "2/6". Anything else is an error, never "run nothing"."""
    found = re.fullmatch(r"([1-9][0-9]?)/([1-9][0-9]?)", text)
    if not found or int(found[1]) > int(found[2]):
        raise pytest.UsageError(f"--shard must be like 2/6, not {text!r}")
    return int(found[1]), int(found[2])


def shard_of(test_id, total):
    """The one shard a test belongs to: from its id alone, so a new test needs no list."""
    return zlib.crc32(test_id.encode()) % total + 1


@pytest.fixture(autouse=True)
def forget_env_file_secrets():
    """Or a fake key read by one test would be removed from another's output."""
    redact._from_files.clear()


def pytest_addoption(parser):
    parser.addoption("--shard", type=str, help="run one part of the suite, like 2/6")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if item.path.name in HOOK_TEST_FILES:
            item.add_marker(pytest.mark.hook)
    if (text := config.getoption("--shard")) is not None:
        number, total = shard(text)
        dropped = [i for i in items if shard_of(i.nodeid, total) != number]
        items[:] = [i for i in items if shard_of(i.nodeid, total) == number]
        config.hook.pytest_deselected(items=dropped)

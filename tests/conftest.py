"""Marks the hook and repo-config tests, which a plain local run leaves out."""

import pytest

HOOK_TEST_FILES = {"test_git_hook.py", "test_hooks.py", "test_repo_config.py"}


def pytest_collection_modifyitems(items):
    for item in items:
        if item.path.name in HOOK_TEST_FILES:
            item.add_marker(pytest.mark.hook)

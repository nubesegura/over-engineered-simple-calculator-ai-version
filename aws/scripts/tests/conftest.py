"""Fixtures shared by the script tests: a writable copy of the real aws tree."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from support import REAL_AWS


@pytest.fixture(autouse=True)
def on_a_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scripts run in GitHub Actions, where the mask commands are printed."""
    monkeypatch.setenv("GITHUB_ACTIONS", "true")


@pytest.fixture
def aws_tree(tmp_path: Path) -> Path:
    """A writable copy of aws/cloudformation and of the service and core sources (no tests)."""
    root = tmp_path / "aws"
    shutil.copytree(REAL_AWS / "cloudformation", root / "cloudformation")
    shutil.copytree(REAL_AWS / "src", root / "src", ignore=shutil.ignore_patterns("tests", "__pycache__", ".*"))
    return root

"""Shared fixtures for the CloudFormation template tests. Offline only."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from template_support import load_cfn, load_json, repo_root, repository_name

# The five nested stacks of the root, in deploy order (design: security and network, then scheduler, agent, api).
NESTED_NAMES = ("security", "network", "scheduler", "agent", "api")


@pytest.fixture(scope="session")
def cfn_load() -> Callable[[str | Path], dict[str, Any]]:
    return load_cfn


@pytest.fixture(scope="session")
def root_dir() -> Path:
    return repo_root()


@pytest.fixture(scope="session")
def repo_name(root_dir: Path) -> str:
    return repository_name(root_dir)


@pytest.fixture(scope="session")
def templates_dir(root_dir: Path) -> Path:
    return root_dir / "aws" / "cloudformation" / "templates"


@pytest.fixture(scope="session")
def fixtures_dir(root_dir: Path) -> Path:
    return root_dir / "aws" / "scripts" / "tests" / "fixtures" / "templates"


@pytest.fixture(scope="session")
def root_template(templates_dir: Path) -> dict[str, Any]:
    return load_cfn(templates_dir / "root.yaml")


@pytest.fixture(scope="session")
def nested_templates(templates_dir: Path) -> dict[str, dict[str, Any]]:
    """The nested templates that exist. The checks pick up any of them as soon as its file exists."""
    found: dict[str, dict[str, Any]] = {}
    for name in NESTED_NAMES:
        path = templates_dir / "nested" / f"{name}.yaml"
        if path.is_file():
            found[name] = load_cfn(path)
    return found


@pytest.fixture(scope="session")
def parameter_files(root_dir: Path) -> dict[str, dict[str, Any]]:
    folder = root_dir / "aws" / "cloudformation" / "parameters"
    result: dict[str, dict[str, Any]] = {}
    for env in ("dev", "prod"):
        result[env] = load_json(folder / f"{env}-us-east-2.json")
    return result


@pytest.fixture(scope="session")
def registry(templates_dir: Path) -> dict[str, Any]:
    loaded = load_json(templates_dir / "stacks.json")
    assert isinstance(loaded, dict)
    return loaded

"""Offline walk-through of review-only, deploy, evidence and destroy through the command line entry points.

Every route to the outside (boto3, botocore calls, sockets, processes) is replaced by a trap; the scripts run with the
injected fakes and the test fails on any attempt.
"""

from __future__ import annotations

import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import boto3  # type: ignore[import-untyped]
import botocore.client  # type: ignore[import-untyped]
import botocore.session  # type: ignore[import-untyped]
import pytest
from test_cfn_deploy import ENVIRON, World
from test_cfn_destroy import World as DestroyWorld

import cfn_deploy
import cfn_destroy
import cfn_package
import ensure_nat
from deploy_fakes import FakeDeployCfn
from fakes import FakeRunner
from support import REAL_AWS


@pytest.fixture
def attempts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace every route to the outside with a recorder that raises; the list holds what was tried."""
    tried: list[str] = []

    def trap(name: str) -> Any:
        def blocked(*args: Any, **kwargs: Any) -> Any:
            tried.append(name)
            raise AssertionError(f"offline walk-through reached the outside: {name}")

        return blocked

    for module, names in {
        boto3: ("client", "resource", "Session"),
        botocore.session.Session: ("create_client",),
        botocore.client.BaseClient: ("_make_api_call",),
        socket: ("create_connection", "getaddrinfo"),
        subprocess: ("run", "Popen", "check_output"),
        os: ("system", "popen"),
    }.items():
        for name in names:
            monkeypatch.setattr(module, name, trap(f"{getattr(module, '__name__', type(module).__name__)}.{name}"))
    for variable in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ensure_nat, "ensure_nat", lambda **_: None)
    monkeypatch.setattr(ensure_nat, "check_nat_margin", lambda *_, **__: None)
    monkeypatch.setattr(cfn_package, "verify_nested_integrity", lambda *_, **__: None)
    return tried


def test_the_traps_catch_a_real_client(attempts: list[str]) -> None:
    with pytest.raises(AssertionError):
        boto3.client("sts")
    assert attempts == ["boto3.client"]


def _main(world: World, summary: Path, *args: str) -> int:
    return cfn_deploy.main(
        ["deploy", "--env", "dev", *args],
        environ={**ENVIRON, "GITHUB_STEP_SUMMARY": str(summary)},
        runner=FakeRunner(),
        factory=world.factory,
        guard=lambda *_, **__: None,
        packager=world.packager,
        sleep=lambda _: None,
        aws_root=world.aws_tree,
    )


def test_review_only_walk_through_changes_nothing_and_reaches_nothing(
    attempts: list[str], tmp_path: Path, aws_tree: Path
) -> None:
    world = World(tmp_path, aws_tree, FakeDeployCfn())
    assert _main(world, tmp_path / "summary.md", "--review-only") == 0
    assert (attempts, world.cfn.executed, len(world.cfn.deleted_change_sets)) == ([], [], 1)


def test_deploy_walk_through_executes_the_change_set_and_reaches_nothing(
    attempts: list[str], tmp_path: Path, aws_tree: Path
) -> None:
    world = World(tmp_path, aws_tree, FakeDeployCfn())
    assert _main(world, tmp_path / "summary.md") == 0
    assert (attempts, len(world.cfn.executed)) == ([], 1)


def test_deploy_evidence_is_written_to_the_step_summary_without_values(
    attempts: list[str], tmp_path: Path, aws_tree: Path
) -> None:
    world = World(tmp_path, aws_tree, FakeDeployCfn())
    summary = tmp_path / "summary.md"
    assert _main(world, summary) == 0
    text = summary.read_text(encoding="utf-8")
    assert text.strip()
    assert [v for v in ENVIRON.values() if len(v) > 4 and v in text] == []


@pytest.mark.parametrize(("mode", "expects_calls"), [("plan", False), ("destroy", True)])
def test_destroy_walk_through_acts_only_in_destroy_mode(attempts: list[str], mode: str, expects_calls: bool) -> None:
    world = DestroyWorld()
    lines: list[str] = []
    code = cfn_destroy.main(
        ["--env", "dev", "--mode", mode],
        environ={"AWS_REGION": "us-east-2"},
        factory=world.factory(),
        sleep=lambda _: None,
        aws_root=REAL_AWS,
        emit=lines.append,
    )
    assert (code, attempts, "delete_stack" in world.events) == (0, [], expects_calls)
    assert lines


def test_without_injected_fakes_the_destroy_would_have_reached_for_aws(attempts: list[str]) -> None:
    code = cfn_destroy.main(["--env", "dev"], environ={"AWS_REGION": "us-east-2"}, aws_root=REAL_AWS)
    assert (code, "boto3.Session" in attempts) == (1, True)

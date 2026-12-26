"""Error surface: a failing AWS call gives a short cause with no account id, ARN or e-mail in what is printed."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from test_cfn_deploy import ENVIRON, World
from test_cfn_destroy import World as DestroyWorld

import cfn_deploy
import cfn_destroy
import cfn_package
import ensure_nat
from deploy_fakes import FakeDeployCfn
from fakes import FakeRunner, client_error
from support import FAKE_ACCOUNT, REAL_AWS

LEAKY = (
    f"User arn:aws:iam::{FAKE_ACCOUNT}:role/deployer in account {FAKE_ACCOUNT} cannot act; contact owner@example.org"
)
LEAK = re.compile(rf"arn:aws|{FAKE_ACCOUNT}|@example\.org")


@pytest.fixture(autouse=True)
def _no_nat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ensure_nat, "ensure_nat", lambda **_: None)
    monkeypatch.setattr(ensure_nat, "check_nat_margin", lambda *_, **__: None)
    monkeypatch.setattr(cfn_package, "verify_nested_integrity", lambda *_, **__: None)


def _deploy(world: World, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = cfn_deploy.main(
        ["deploy", "--env", "dev"],
        environ=ENVIRON,
        runner=FakeRunner(),
        factory=world.factory,
        guard=lambda *_, **__: None,
        packager=world.packager,
        sleep=lambda _: None,
        aws_root=world.aws_tree,
    )
    captured = capsys.readouterr()
    # ::add-mask:: lines are the masking command itself: the runner hides the value they carry.
    lines = (captured.out + captured.err).splitlines()
    return code, "\n".join(line for line in lines if not line.startswith("::add-mask::"))


def test_a_refused_change_set_shows_the_error_code_not_the_message(
    tmp_path: Path, aws_tree: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfn = FakeDeployCfn()

    def refuse(**_: Any) -> None:
        raise client_error("AccessDenied", LEAKY, "CreateChangeSet")

    monkeypatch.setattr(cfn, "create_change_set", refuse)
    code, shown = _deploy(World(tmp_path, aws_tree, cfn), capsys)
    assert (code, "refused: cannot create the change set: AccessDenied" in shown, LEAK.search(shown)) == (1, True, None)


def test_an_unexpected_error_names_only_its_class(
    tmp_path: Path, aws_tree: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfn = FakeDeployCfn()

    def explode(**_: Any) -> None:
        raise RuntimeError(LEAKY)

    monkeypatch.setattr(cfn, "create_change_set", explode)
    code, shown = _deploy(World(tmp_path, aws_tree, cfn), capsys)
    assert (code, shown.strip(), LEAK.search(shown)) == (1, "failed: unexpected RuntimeError in the deploy step", None)


def test_a_failing_destroy_call_is_short_and_redacted(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    world = DestroyWorld()

    def deny(**_: Any) -> None:
        raise client_error("AccessDenied", LEAKY, "GetParameter")

    monkeypatch.setattr(world, "get_parameter", deny)
    code = cfn_destroy.main(
        ["--env", "dev", "--mode", "destroy"],
        environ={"AWS_REGION": "us-east-2"},
        factory=world.factory(),
        sleep=lambda _: None,
        aws_root=REAL_AWS,
        emit=lambda _: None,
    )
    shown = (lambda c: c.out + c.err)(capsys.readouterr())
    assert (code, LEAK.search(shown), len(shown) < 300, world.events) == (1, None, True, [])

"""Harness steps of the Terraform path: untracked endpoint, comparison and repair, second pass and destroy."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]
from test_tf_deploy import KEY, DestroyWorld, destroy, make_run, noon, unit_tree
from test_tf_deploy import fake_terragrunt as install_terragrunt

import tf_deploy
import tf_guard
import tf_harness
from fakes import Output
from iac_common import ScriptError, hide_ids

__all__ = ["noon"]

AGENT = "services/agent"
ENDPOINT_STATE = [{"mode": "managed", "type": tf_harness.ENDPOINT_TYPE}]


class Harness(DestroyWorld):
    """A harness on version 2 and its endpoint; an update or a delete takes effect on the next read."""

    def __init__(self, live: str | None = "2", states: list[dict[str, str]] | None = None) -> None:
        super().__init__({KEY.format(AGENT): states} if states else None)
        self.harnesses = [{"harnessName": tf_harness.harness_name("dev"), "harnessId": "h-1"}]
        self.live = live
        self.calls: list[str] = []
        self.moves = True
        self.denied = False
        self.status = "READY"

    def get_harness(self, **kwargs: Any) -> dict[str, Any]:
        return {"harness": {"harnessVersion": "2"}}

    def get_harness_endpoint(self, **kwargs: Any) -> dict[str, Any]:
        if self.denied or self.live is None:
            code = "AccessDeniedException" if self.denied else "ResourceNotFoundException"
            raise ClientError({"Error": {"Code": code, "Message": "x"}}, "GetHarnessEndpoint")
        return {"endpoint": {"status": self.status, "liveVersion": self.live}}

    def update_harness_endpoint(self, **kwargs: Any) -> None:
        self.calls.append(f"update {kwargs['targetVersion']}")
        if self.moves:
            self.live = kwargs["targetVersion"]

    def delete_harness_endpoint(self, **kwargs: Any) -> None:
        self.calls.append("delete")
        self.live = None


def deploy(world: Harness, root: Path, mode: str = "deploy", seconds: float = 2000) -> Output:
    run = make_run(unit_tree(root), Output(), seconds)
    policy = tf_guard.load_policy()
    tf_deploy.deploy(run, mode, "agent", factory=world.factory(), policy=policy, sleep=lambda _s: None)
    assert isinstance(run.emit, Output)
    return run.emit


def test_a_moved_endpoint_gets_one_repair_call_and_is_compared_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_terragrunt(monkeypatch)
    world = Harness(live="1", states=ENDPOINT_STATE)
    out = deploy(world, tmp_path)
    assert world.calls == ["update 2"]
    assert "repaired: live endpoint moved from version 1 to 2" in out.lines


def test_a_repair_that_does_not_move_the_endpoint_fails_after_a_bounded_wait() -> None:
    world, waits = Harness(live="1"), list[float]()
    world.moves = False
    with pytest.raises(ScriptError, match="not on harness version 2 after one repair"):
        tf_harness.sync_endpoint(world, Output(), sleep=waits.append, clock=lambda: 0, deadline=1)
    assert (world.calls, len(waits)) == (["update 2"], tf_harness.ENDPOINT_MAX_POLLS)


def test_review_only_never_repairs_and_only_reports_an_untracked_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, world = install_terragrunt(monkeypatch), Harness(live="1")
    out = deploy(world, tmp_path, "review-only")
    assert (world.calls, fake.commands()) == ([], ["plan", "show"])
    assert any("not in the Terraform state" in line for line in out.lines)


def test_an_untracked_endpoint_stops_the_deploy_before_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_terragrunt(monkeypatch)
    with pytest.raises(ScriptError, match="`live` exists in AWS and is not in the Terraform state"):
        deploy(Harness(), tmp_path)
    assert fake.calls == []


@pytest.mark.parametrize(("seconds", "applies"), [(960, 2), (840, 1)])
def test_a_failed_apply_gets_a_second_pass_only_with_fifteen_minutes_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seconds: float, applies: int
) -> None:
    fake = install_terragrunt(monkeypatch)
    failed: list[str] = []

    def once(run: tf_deploy.Run, unit: str, *arguments: str) -> str:
        output = fake(run, unit, *arguments)
        if arguments[0] == "apply" and not failed:
            failed.append(unit)
            raise tf_deploy.CommandError("the apply of services/agent failed")
        return output

    monkeypatch.setattr(tf_deploy, "terragrunt", once)
    world = Harness(states=ENDPOINT_STATE)
    if applies == 2:
        deploy(world, tmp_path, seconds=seconds)
    else:
        with pytest.raises(ScriptError, match="run again to continue"):
            deploy(world, tmp_path, seconds=seconds)
    assert fake.commands().count("apply") == applies


@pytest.mark.parametrize(
    ("second", "match"),
    [("stopped", "stopped at the time limit"), ("refused", "the guard refused"), ("untracked", "not in the Terraform")],
)
def test_what_ends_the_agent_unit_without_another_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second: str, match: str
) -> None:
    fake = install_terragrunt(monkeypatch)
    world = Harness(states=list(ENDPOINT_STATE))

    def failing(run: tf_deploy.Run, unit: str, *arguments: str) -> str:
        output = fake(run, unit, *arguments)
        if arguments[0] != "apply":
            return output
        if second == "stopped":  # by the limit or a cancel: no second pass
            raise ScriptError("stopped at the time limit or by a cancel")
        if second == "refused":
            fake.change = fake.change | {"change": {"actions": ["delete"]}}
        else:
            world.state.states[KEY.format(AGENT)] = [{"mode": "managed", "type": "aws_iam_role"}]
        raise tf_deploy.CommandError("the apply failed")

    monkeypatch.setattr(tf_deploy, "terragrunt", failing)
    with pytest.raises(ScriptError, match=match):
        deploy(world, tmp_path)
    assert (fake.commands().count("apply"), world.calls) == (1, [])


@pytest.mark.parametrize(("status", "deadline", "match"), [("UPDATING", 1, "still changing"), ("READY", 0, "no time")])
def test_no_endpoint_call_while_it_is_busy_or_after_the_deadline(status: str, deadline: int, match: str) -> None:
    world = Harness(live="1")
    world.status = status
    with pytest.raises(ScriptError, match=match):
        if status == "UPDATING":
            tf_harness.delete_endpoint(world, "h-1", sleep=lambda _s: None, clock=lambda: 0, deadline=deadline)
        else:
            tf_harness.sync_endpoint(world, Output(), sleep=lambda _s: None, clock=lambda: 0, deadline=deadline)
    assert world.calls == []


def test_access_denied_is_not_read_as_gone() -> None:
    world = Harness()
    world.denied = True
    with pytest.raises(ScriptError, match="AccessDeniedException"):
        tf_harness.read_endpoint(world, "h-1")


@pytest.mark.parametrize(
    ("states", "mode", "calls"),
    [
        ([{"mode": "managed", "type": "aws_iam_role"}], "destroy", ["delete"]),
        ([{"mode": "managed", "type": "aws_iam_role"}], "plan", []),
        (ENDPOINT_STATE, "destroy", []),
    ],
)
def test_the_destroy_deletes_an_untracked_endpoint_before_the_unit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    noon: None,
    states: list[dict[str, str]],
    mode: str,
    calls: list[str],
) -> None:
    install_terragrunt(monkeypatch)
    world = Harness(states=states)
    seen: list[list[str]] = []

    def unit_destroy(*_: object, **__: object) -> None:
        seen.append(list(world.calls))
        world.harnesses = []

    monkeypatch.setattr(tf_deploy, "plan_and_apply", unit_destroy)
    destroy(world, unit_tree(tmp_path), mode, "agent")
    assert seen == [calls]


def test_resource_ids_are_hidden_in_an_error_line(tmp_path: Path) -> None:
    kinds = ("vpc", "subnet", "sg", "eni", "rtb", "vpce", "nat", "eipalloc", "igw", "sgr", "rtbassoc")
    ids = " ".join(f"{kind}-0123456789abcdef0" for kind in kinds)
    uuid = "1234abcd-12ab-34cd-56ef-1234567890ab"
    stderr = f"Error: {ids} {uuid} mrk-{'a1' * 16} stay: vpc-useast2-oecalc-ai-dev"
    hidden = tf_deploy._failure(make_run(tmp_path, Output()), stderr)
    assert hidden == "*** " * (len(kinds) + 2) + "stay: vpc-useast2-oecalc-ai-dev"


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("bedrock:guardrail/abcdefgh", "bedrock:guardrail/***"),
        ("Guardrail Version (a1b2c3d4e5f6,1)", "Guardrail Version (***,1)"),
        ("gateway agcg-useast2-oecalc-ai-calc-dev-abcdefghij", "gateway agcg-useast2-oecalc-ai-calc-dev-***"),
        ("harness/h_1/harness-endpoint/live", "harness/***/harness-endpoint/live"),
        (
            "runtimes/harness_agch_useast2_oecalc_ai_dev-AbCdEf1234-live",
            "runtimes/harness_agch_useast2_oecalc_ai_dev-***-live",
        ),
        ("apigateway:/restapis/a1b2c3/stages/api", "apigateway:/restapis/***/stages/api"),
        ("stk-useast2-oecalc-ai-dev-AgentStack-1A2B3C", "stk-useast2-oecalc-ai-dev-AgentStack-1A2B3C"),
        ("Call to base64sha256 failed", "Call to base64sha256 failed"),
        ("send to (a.b@example.com) failed", "send to *** failed"),
    ],
)
def test_guardrail_gateway_harness_and_api_ids_are_hidden(text: str, hidden: str) -> None:
    assert hide_ids(text) == hidden


def test_the_terraform_smoke_test_needs_the_endpoint_on_the_harness_version() -> None:
    tf_harness.check_live_version(Harness(), "dev")
    with pytest.raises(ScriptError, match="live endpoint is on version 1, the harness on version 2"):
        tf_harness.check_live_version(Harness(live="1"), "dev")
    with pytest.raises(ScriptError, match="not found"):
        tf_harness.check_live_version(Harness(live=None), "dev")

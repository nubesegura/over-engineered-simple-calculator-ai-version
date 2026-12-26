"""Tests of the deploy script: change set flow, refusals, prod hardening, security group lock, NAT step."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import cfn_deploy
import cfn_guard
import cfn_package
import ensure_nat
from cfn_deploy import GuardRefusalError
from deploy_fakes import NESTED, OUTPUTS, FakeAcm, FakeDeployCfn, FakeRulesEc2
from fakes import FakeFactory, FakeRunner, FakeSsm, Output, client_error
from iac_common import ScriptError
from mask import Masker
from support import FAKE_ACCOUNT

CERT_ARN = f"arn:aws:acm:us-east-2:{FAKE_ACCOUNT}:certificate/abc-123"
ENVIRON = {
    "AWS_REGION": "us-east-2",
    "WEB_ORIGIN": "https://web.example.org",
    "COGNITO_USER_POOL_ID": "us-east-2_AbCdEf123",
    "COGNITO_APP_CLIENT_ID": "client123456789",
    "SUPPORT_EMAIL": "team@example.org",
    "GITHUB_RUN_ID": "77",
}
NOON = datetime(2026, 12, 21, 17, 0, tzinfo=UTC)
EVENING = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)


class World:
    """One deploy run against fakes: the clients, the output and what the NAT step was asked."""

    def __init__(self, tmp_path: Path, aws_tree: Path, cfn: FakeDeployCfn, acm: str = "ISSUED") -> None:
        pointers = {"/oecalc/dev/ai-certificate-arn": CERT_ARN, "/oecalc/prod/ai-certificate-arn": CERT_ARN}
        self.cfn, self.ec2, self.out, self.aws_tree = cfn, FakeRulesEc2(), Output(), aws_tree
        self.factory = FakeFactory(
            cloudformation=cfn,
            ec2=self.ec2,
            ssm=FakeSsm(pointers),
            acm=FakeAcm(acm),
            s3=object(),
            **{"lambda": object()},
        )
        self.packaged = tmp_path / "packaged.yaml"
        self.packaged.write_text("Resources: {}\n", encoding="utf-8")

    def packager(self, env: str, **_: Any) -> cfn_package.PackageResult:
        return cfn_package.PackageResult(self.packaged, "bucket-x-1")

    def deploy(self, env: str = "dev", **kwargs: Any) -> cfn_deploy.DeployResult:
        arguments: dict[str, Any] = {
            "environ": ENVIRON,
            "factory": self.factory,
            "runner": FakeRunner(),
            "emit": self.out,
            "sleep": lambda _: None,
            "guard": lambda *_, **__: None,
            "packager": self.packager,
            "aws_root": self.aws_tree,
            "clock": lambda: NOON,
        }
        return cfn_deploy.deploy(env, **{**arguments, **kwargs})


@pytest.fixture
def nat_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(ensure_nat, "ensure_nat", lambda **kwargs: calls.append(kwargs))
    monkeypatch.setattr(cfn_package, "verify_nested_integrity", lambda *_, **__: None)
    return calls


def world(tmp_path: Path, aws_tree: Path, status: str | None = None, **kwargs: Any) -> World:
    return World(tmp_path, aws_tree, FakeDeployCfn(status), **kwargs)


def test_dev_create_executes_locks_the_default_group_and_turns_the_nat_on(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree)
    result = w.deploy()
    assert (result.executed, w.ec2.revoked, [c["function_name"] for c in nat_calls], w.cfn.set_calls) == (
        True,
        [("ingress", ["sgr-1"]), ("egress", ["sgr-2"])],
        [OUTPUTS["NatFunctionName"]],
        [],
    )


def test_no_line_shows_an_input_or_an_output_value(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree)
    result = w.deploy()
    shown = [line for line in [*w.out.lines, *result.summary] if not line.startswith("::add-mask::")]
    values = [*ENVIRON.values(), *OUTPUTS.values(), CERT_ARN]
    assert [v for v in values if any(v in line for line in shown) and len(v) > 4] == []


def test_the_change_set_carries_parameters_tags_and_nested_stacks(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree)
    w.deploy()
    sent = w.cfn.created[0]
    assert (sent["ChangeSetType"], sent["IncludeNestedStacks"], {t["Key"] for t in sent["Tags"]}) == (
        "CREATE",
        True,
        {"team-owner", "project-name", "app-name", "repo-name", "env-type"},
    )


def test_review_only_deletes_the_change_set_and_runs_no_step(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree)
    result = w.deploy(review_only=True)
    assert (result.executed, len(w.cfn.deleted_change_sets), w.cfn.executed, w.ec2.revoked, nat_calls) == (
        False,
        1,
        [],
        [],
        [],
    )


def test_review_only_is_refused_for_prod(tmp_path: Path, aws_tree: Path) -> None:
    with pytest.raises(ScriptError, match="only available for dev"):
        world(tmp_path, aws_tree).deploy("prod", review_only=True)


def test_an_unchanged_stack_deletes_the_empty_change_set(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    w.cfn.change_set_status, w.cfn.reason = "FAILED", "The submitted information didn't contain changes"
    result = w.deploy()
    assert (result.executed, result.summary[0], len(w.cfn.deleted_change_sets)) == (
        False,
        "the root stack: no changes",
        1,
    )


def test_prod_update_sets_protection_and_the_three_policies_on_the_real_stack_names(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    w.deploy("prod")
    root = "stk-useast2-oecalc-ai-prod"
    assert (w.cfn.protected, w.cfn.set_calls) == (True, [root, NESTED["SecurityStack"], NESTED["ApiStack"]])
    assert "LogicalResourceId/KeyProd" in w.cfn.policies[NESTED["SecurityStack"]]


def test_a_policy_that_reads_back_different_stops_the_hardening(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    w.cfn.break_policy_of = NESTED["ApiStack"]
    target = cfn_deploy._target("prod", aws_tree)
    with pytest.raises(ScriptError, match="of ApiStack read back differs"):
        cfn_deploy.harden_prod(w.cfn, target, aws_tree)


def test_a_guard_refusal_stops_before_any_execution(tmp_path: Path, aws_tree: Path) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise GuardRefusalError("the change set guard refused the root stack")

    w = world(tmp_path, aws_tree)
    with pytest.raises(GuardRefusalError):
        w.deploy(guard=refuse)
    assert w.cfn.executed == []


def test_a_dev_start_near_the_off_time_is_refused_before_any_aws_call(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree)
    with pytest.raises(ScriptError, match="start more than 90 minutes before"):
        w.deploy(clock=lambda: EVENING)
    assert w.factory.requested == []


def test_a_missing_certificate_stops_before_any_change_set(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree)
    w.factory.clients["ssm"] = FakeSsm({})
    with pytest.raises(ScriptError, match="owner action: apply shared-resources for dev"):
        w.deploy()
    assert w.cfn.created == []


def test_a_certificate_that_is_not_issued_stops_before_any_change_set(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, acm="PENDING_VALIDATION")
    with pytest.raises(ScriptError, match="not ISSUED"):
        w.deploy()
    assert w.cfn.created == []


@pytest.mark.parametrize(
    ("status", "env", "message"),
    [
        ("ROLLBACK_COMPLETE", "prod", "the owner reviews the stack events"),
        ("UPDATE_IN_PROGRESS", "dev", "investigate it"),
    ],
)
def test_a_stack_in_a_bad_status_is_not_touched(
    tmp_path: Path, aws_tree: Path, status: str, env: str, message: str
) -> None:
    w = world(tmp_path, aws_tree, status)
    with pytest.raises(ScriptError, match=message):
        w.deploy(env)
    assert (w.cfn.created, w.cfn.deleted_stacks) == ([], [])


def test_dev_recreates_a_stack_that_rolled_back(
    tmp_path: Path, aws_tree: Path, nat_calls: list[dict[str, Any]]
) -> None:
    w = world(tmp_path, aws_tree, "ROLLBACK_COMPLETE")
    w.deploy()
    assert (len(w.cfn.deleted_stacks), w.cfn.created[0]["ChangeSetType"]) == (1, "CREATE")


def test_the_rehearsal_sets_the_policies_and_restores_allow_all(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    cfn_deploy.check_nested_policy("dev", factory=w.factory, emit=w.out, aws_root=aws_tree)
    final = {name: json.loads(w.cfn.policies[arn]) for name, arn in NESTED.items()}
    assert final == {name: json.loads(cfn_deploy.ALLOW_ALL_POLICY) for name in NESTED}


def test_the_rehearsal_sends_the_dev_logical_ids_and_leaves_any_other(
    tmp_path: Path, aws_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    file = aws_tree / "cloudformation" / "templates" / "stack-policy-security-prod.json"
    file.write_text(
        file.read_text(encoding="utf-8").replace(
            '"LogicalResourceId/KeyProd",', '"LogicalResourceId/KeyProd", "LogicalResourceId/Other",'
        ),
        encoding="utf-8",
    )
    sent: list[str] = []
    record = w.cfn.set_stack_policy

    def spy(**kwargs: Any) -> dict[str, Any]:
        sent.append(kwargs["StackPolicyBody"])
        return record(**kwargs)

    monkeypatch.setattr(w.cfn, "set_stack_policy", spy)
    cfn_deploy.check_nested_policy("dev", factory=w.factory, emit=w.out, aws_root=aws_tree)
    assert json.loads(sent[0])["Statement"][1]["Resource"] == [
        f"LogicalResourceId/{name}" for name in ("KeyDev", "Other", "KeyAliasDev")
    ]


def test_the_rehearsal_restores_allow_all_even_when_a_policy_differs(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    w.cfn.break_policy_of = NESTED["SecurityStack"]
    with pytest.raises(ScriptError, match="read back differs"):
        cfn_deploy.check_nested_policy("dev", factory=w.factory, emit=w.out, aws_root=aws_tree)
    assert json.loads(w.cfn.policies[NESTED["ApiStack"]]) == json.loads(cfn_deploy.ALLOW_ALL_POLICY)


def test_the_rehearsal_only_runs_on_dev(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree)
    with pytest.raises(ScriptError, match="only runs on dev"):
        cfn_deploy.check_nested_policy("prod", factory=w.factory, emit=w.out, aws_root=aws_tree)


def test_lock_default_security_group_failure_names_the_code() -> None:
    ec2 = FakeRulesEc2()
    ec2.describe_security_group_rules = lambda **_: (_ for _ in ()).throw(client_error("UnauthorizedOperation"))  # type: ignore[method-assign]
    with pytest.raises(ScriptError, match="UnauthorizedOperation"):
        cfn_deploy.lock_default_security_group(ec2, "sg-1", "sgp-x", {})


@pytest.mark.parametrize("error", [RuntimeError("payload"), TimeoutError("late")])
def test_a_failed_nat_step_is_a_refusal_without_the_message(
    tmp_path: Path, aws_tree: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def fail(**_: Any) -> None:
        raise error

    monkeypatch.setattr(ensure_nat, "ensure_nat", fail)
    w = world(tmp_path, aws_tree)
    target = cfn_deploy._target("dev", aws_tree)
    with pytest.raises(ScriptError, match=type(error).__name__) as caught:
        cfn_deploy.nat_step(w.factory, target, "fn")
    assert "payload" not in str(caught.value)


def test_missing_outputs_stop_the_post_steps(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, "CREATE_IN_PROGRESS")
    target = cfn_deploy._target("dev", aws_tree)
    with pytest.raises(ScriptError, match="lacks the outputs: DefaultSecurityGroupId, NatFunctionName"):
        cfn_deploy.read_outputs(w.cfn, target, Masker(w.out))


def test_main_reports_a_refusal_without_a_value(
    tmp_path: Path, aws_tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    w = world(tmp_path, aws_tree)
    code = cfn_deploy.main(
        ["deploy", "--env", "prod", "--review-only"], environ=ENVIRON, factory=w.factory, aws_root=aws_tree
    )
    assert (code, capsys.readouterr().err) == (1, "refused: review-only is only available for dev\n")


def test_main_runs_the_rehearsal(tmp_path: Path, aws_tree: Path) -> None:
    w = world(tmp_path, aws_tree, "UPDATE_COMPLETE")
    assert (
        cfn_deploy.main(["check-nested-policy", "--env", "dev"], environ=ENVIRON, factory=w.factory, aws_root=aws_tree)
        == 0
    )


def test_main_hides_an_unexpected_error(tmp_path: Path, aws_tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = world(tmp_path, aws_tree)
    w.factory.clients.pop("cloudformation")
    code = cfn_deploy.main(
        ["deploy", "--env", "dev"], environ=ENVIRON, factory=w.factory, aws_root=aws_tree, packager=w.packager
    )
    assert (code, capsys.readouterr().err) == (1, "failed: unexpected KeyError in the deploy step\n")


def test_a_refusal_deletes_the_empty_root_and_a_failed_cleanup_does_not_hide_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise cfn_guard.GuardRefusedError(["a change is refused"])

    class Cfn:
        def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
            return {"Stacks": [{"StackStatus": "REVIEW_IN_PROGRESS"}]}

        def delete_stack(self, **kwargs: Any) -> None:
            raise client_error("AccessDenied", operation="DeleteStack")

    monkeypatch.setattr(cfn_guard, "check_root_change_set", refuse)
    with pytest.raises(GuardRefusalError, match="a change is refused"):
        cfn_deploy.make_guard("dev")(Cfn(), stack_name="s", change_set_name="c")
    assert "cleanup after the refusal failed: ClientError" in capsys.readouterr().err

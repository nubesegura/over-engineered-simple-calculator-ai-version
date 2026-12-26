"""Destroy DEV: plan by default, the refusals, the order of the steps and the masking."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

import cfn_destroy
from fakes import FakeFactory, Output, client_error
from iac_common import ScriptError, stack_status
from mask import Masker
from support import REAL_AWS

ROOT = "stk-useast2-oecalc-ai-dev"
POINTER_VALUE = "d-fake0001.execute-api.us-east-2.amazonaws.com"
RECORD = "/oecalc/dev/dns-contract/records/alias-ai"
POINTER = "/oecalc/dev/api-backends/ai/dns-name"
REPOSITORY = "over-engineered-simple-calculator-ai-version"


class World:
    """One fake account: SSM, the root stack, the NAT gateway and the events in call order."""

    def __init__(self) -> None:
        self.events: list[str] = []
        self.parameters: dict[str, str] = {POINTER: POINTER_VALUE}
        self.stack_exists = True
        self.stack_final = "DELETE_COMPLETE"
        self.delete_polls = 2
        self.nat_polls = 2
        self.stuck_nat = False
        self.eip_stays = False
        self.function_error = ""
        self.blockers = 0
        self.address_filters: list[Any] = []
        self.nat_live = True
        self.stopping = False

    # ssm
    def get_parameter(self, **kwargs: Any) -> dict[str, Any]:
        if kwargs["Name"] not in self.parameters:
            raise client_error("ParameterNotFound", operation="GetParameter")
        return {"Parameter": {"Value": self.parameters[kwargs["Name"]]}}

    # cloudformation
    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        if not self.stack_exists:
            raise client_error("ValidationError", "Stack with id x does not exist", "DescribeStacks")
        if self.events and "delete_stack" in self.events:
            self.delete_polls -= 1
            if self.delete_polls < 0:
                if self.stack_final == "DELETE_COMPLETE":
                    self.stack_exists = False
                    raise client_error("ValidationError", "Stack with id x does not exist", "DescribeStacks")
                return {"Stacks": [{"StackStatus": self.stack_final}]}
            return {"Stacks": [{"StackStatus": "DELETE_IN_PROGRESS"}]}
        outputs = [
            {"OutputKey": "VpcId", "OutputValue": "vpc-0fake000000000001"},
            {"OutputKey": "NatFunctionName", "OutputValue": "fnc-fake-nat-scheduler-dev"},
        ]
        return {"Stacks": [{"StackStatus": "CREATE_COMPLETE", "Outputs": outputs}]}

    def delete_stack(self, **kwargs: Any) -> dict[str, Any]:
        self.events.append("delete_stack")
        return {}

    # lambda
    def invoke(self, **kwargs: Any) -> dict[str, Any]:
        self.events.append(f"nat_{json.loads(kwargs['Payload'])['action']}")
        self.stopping = True
        return {"FunctionError": self.function_error} if self.function_error else {"StatusCode": 200}

    # ec2
    def describe_nat_gateways(self, **kwargs: Any) -> dict[str, Any]:
        if self.stopping and not self.stuck_nat:
            self.nat_polls -= 1
            if self.nat_polls < 0:
                self.nat_live = False
                self.events.append("nat_deleted")
        return {"NatGateways": [{"NatGatewayId": "nat-0fake1"}] if self.nat_live else []}

    def describe_addresses(self, **kwargs: Any) -> dict[str, Any]:
        self.address_filters.append(kwargs["Filters"])
        released = not self.nat_live and not self.eip_stays
        return {"Addresses": [{} if released else {"AssociationId": "eipassoc-0fake1"}]}

    def describe_vpc_endpoints(self, **kwargs: Any) -> dict[str, Any]:
        return {"VpcEndpoints": [{}] * self.blockers}

    def describe_security_groups(self, **kwargs: Any) -> dict[str, Any]:
        return {"SecurityGroups": []}

    def factory(self) -> FakeFactory:
        return FakeFactory(**{"ssm": self, "cloudformation": self, "lambda": self, "ec2": self})


NOON = datetime(2026, 12, 21, 17, 0, tzinfo=UTC)  # 12:00 in Panama: far from the 08:00 NAT-on schedule


def run(world: World, mode: str = "plan", env: str = "dev", clock: datetime = NOON) -> tuple[Output, Any]:
    out = Output()
    factory = world.factory()
    try:
        result = cfn_destroy.destroy(
            env,
            mode=mode,
            region="us-east-2",
            factory=factory,
            emit=out,
            sleep=lambda _s: None,
            masker=Masker(out),
            aws_root=REAL_AWS,
            clock=lambda: clock,
        )
    except ScriptError as exc:
        return out, exc
    return out, result


@pytest.fixture
def world() -> World:
    return World()


def test_the_default_mode_is_plan(capsys: pytest.CaptureFixture[str], world: World) -> None:
    out = Output()
    code = cfn_destroy.main(
        ["--env", "dev"],
        environ={"AWS_REGION": "us-east-2"},
        factory=world.factory(),
        aws_root=REAL_AWS,
        emit=out,
    )
    assert (code, world.events) == (0, [])


def test_a_plan_changes_nothing_and_says_so(world: World) -> None:
    out, _ = run(world)
    assert ("nothing is changed" in out.text, world.events) == (True, [])


def test_only_dev_can_be_destroyed(world: World) -> None:
    _, error = run(world, "destroy", "prod")
    assert "only dev" in str(error)


def test_a_region_other_than_the_registry_one_is_refused(world: World) -> None:
    code = cfn_destroy.main(["--env", "dev"], environ={"AWS_REGION": "us-west-2"}, aws_root=REAL_AWS, emit=Output())
    assert code == 1


def test_the_alias_pointing_at_dev_refuses_the_destroy(world: World) -> None:
    world.parameters[RECORD] = json.dumps({"alias": {"dns_name": POINTER_VALUE.upper() + "."}})
    _, error = run(world, "destroy")
    assert ("still points" in str(error), world.events) == (True, [])


def test_an_alias_pointing_elsewhere_does_not_refuse(world: World) -> None:
    world.parameters[RECORD] = json.dumps({"alias": {"dns_name": "other.example.test"}})
    _, result = run(world, "destroy")
    assert result.executed


def test_an_unreadable_alias_record_refuses(world: World) -> None:
    world.parameters[RECORD] = "not json"
    _, error = run(world, "destroy")
    assert "cannot be read" in str(error)


def test_the_order_is_nat_off_awaited_then_the_root_delete(world: World) -> None:
    run(world, "destroy")
    assert world.events == ["nat_off", "nat_deleted", "delete_stack"]


def test_a_nat_that_never_goes_away_stops_before_the_delete(world: World) -> None:
    world.stuck_nat = True
    _, error = run(world, "destroy")
    assert ("timed out" in str(error), "delete_stack" in world.events) == (True, False)


def test_a_nat_address_that_stays_associated_stops_before_the_delete(world: World) -> None:
    world.eip_stays = True
    _, error = run(world, "destroy")
    assert ("Elastic IP" in str(error), "delete_stack" in world.events) == (True, False)


def test_the_elastic_ip_lookup_uses_the_repository_and_environment_tags(world: World) -> None:
    run(world, "destroy")
    assert world.address_filters[0] == [
        {"Name": "tag:repo-name", "Values": [REPOSITORY]},
        {"Name": "tag:env-type", "Values": ["dev"]},
    ]


def test_a_scheduler_error_stops_the_destroy(world: World) -> None:
    world.function_error = "Unhandled"
    _, error = run(world, "destroy")
    assert ("scheduler returned an error" in str(error), "delete_stack" in world.events) == (True, False)


def test_a_guardduty_endpoint_blocks_before_the_delete(world: World) -> None:
    world.blockers = 1
    _, error = run(world, "destroy")
    assert ("GuardDuty" in str(error), "delete_stack" in world.events) == (True, False)


def test_a_failed_deletion_is_reported(world: World) -> None:
    world.stack_final = "DELETE_FAILED"
    _, error = run(world, "destroy")
    assert "DELETE_FAILED" in str(error)


def test_the_wait_for_the_root_lasts_120_minutes() -> None:
    assert cfn_destroy.STACK_MAX_POLLS * cfn_destroy.STACK_POLL_SECONDS == 120 * 60


def test_a_root_that_is_already_gone_is_skipped(world: World) -> None:
    world.stack_exists = False
    out, _ = run(world, "destroy")
    assert ("nothing to delete" in out.text, world.events) == (True, [])


def test_a_destroy_near_the_morning_nat_on_schedule_is_refused_before_anything_changes(world: World) -> None:
    out, result = run(world, "destroy", clock=datetime(2026, 12, 21, 11, 0, tzinfo=UTC))  # 06:00 in Panama
    assert (isinstance(result, ScriptError), "08:00" in str(result), world.events) == (True, True, [])


def test_an_unrelated_validation_error_is_not_read_as_a_gone_stack() -> None:
    cfn = type(
        "Cfn", (), {"describe_stacks": lambda self, **_: (_ for _ in ()).throw(client_error("ValidationError"))}
    )()
    with pytest.raises(ScriptError, match="ValidationError"):
        stack_status(cfn, "x")


def test_identifiers_are_masked_before_use_and_never_printed(world: World) -> None:
    out, _ = run(world, "destroy")
    first_use = min(i for i, line in enumerate(out.lines) if "nat" in line.lower() and "::" not in line)
    masked = [line for line in out.lines[:first_use] if line.startswith("::add-mask::")]
    assert ("::add-mask::vpc-0fake000000000001" in masked, "vpc-0fake" in "\n".join(out.lines[first_use:])) == (
        True,
        False,
    )

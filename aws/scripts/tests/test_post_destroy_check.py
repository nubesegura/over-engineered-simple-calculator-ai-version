"""Leftover check after the destroy: tags, NAT gateway, Elastic IP, labelled keys and the ignored role."""

from __future__ import annotations

from typing import Any

import pytest

import post_destroy_check
from fakes import FakeFactory, Output, client_error

REPOSITORY = "over-engineered-simple-calculator-ai-version"
ACCOUNT = "123456789012"
KEY = f"arn:aws:kms:us-east-2:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555"
TABLE = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/tbl-fake-dev"
ROLE = (
    f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/network.bedrock-agentcore.amazonaws.com/"
    "AWSServiceRoleForBedrockAgentCoreNetwork"
)


class World:
    def __init__(self) -> None:
        self.resources: list[str] = []
        self.gateways: list[dict[str, str]] = []
        self.addresses: list[dict[str, str]] = []
        self.key_state = "PendingDeletion"
        self.key_missing = False
        self.nat_filters: list[Any] = []
        self.pages = 0

    def get_resources(self, **kwargs: Any) -> dict[str, Any]:
        self.pages += 1
        return {"ResourceTagMappingList": [{"ResourceARN": a} for a in self.resources], "PaginationToken": ""}

    def describe_nat_gateways(self, **kwargs: Any) -> dict[str, Any]:
        self.nat_filters = kwargs["Filter"]
        return {"NatGateways": self.gateways}

    def describe_addresses(self, **kwargs: Any) -> dict[str, Any]:
        return {"Addresses": self.addresses}

    def describe_key(self, **kwargs: Any) -> dict[str, Any]:
        if self.key_missing:
            raise client_error("NotFoundException", operation="DescribeKey")
        return {"KeyMetadata": {"KeyState": self.key_state}}

    def factory(self) -> FakeFactory:
        return FakeFactory(resourcegroupstaggingapi=self, ec2=self, kms=self)


@pytest.fixture
def world() -> World:
    return World()


def check(world: World, retries: int = 1) -> tuple[int, Output, list[float]]:
    out, waits = Output(), list[float]()
    code = post_destroy_check.run(
        REPOSITORY, "dev", "us-east-2", factory=world.factory(), retries=retries, wait=5, sleep=waits.append, emit=out
    )
    return code, out, waits


def test_nothing_left_exits_zero(world: World) -> None:
    assert check(world)[0] == 0


def test_a_tagged_resource_is_a_leftover(world: World) -> None:
    world.resources = [TABLE]
    code, out, _ = check(world)
    assert (code, "dynamodb:table/tbl-fake-dev" in out.text) == (1, True)


def test_a_nat_gateway_by_tag_is_a_leftover_with_its_state(world: World) -> None:
    world.gateways = [{"NatGatewayId": "nat-0fake1", "State": "deleting"}]
    code, out, _ = check(world)
    assert (code, "nat-0fake1 (deleting)" in out.text) == (1, True)


def test_the_nat_lookup_asks_only_for_live_states_of_this_repository(world: World) -> None:
    check(world)
    assert world.nat_filters[2] == {"Name": "state", "Values": ["pending", "available", "deleting"]}


def test_an_elastic_ip_is_a_leftover(world: World) -> None:
    world.addresses = [{"AllocationId": "eipalloc-0fake1"}]
    code, out, _ = check(world)
    assert (code, "elastic ip: eipalloc-0fake1" in out.text) == (1, True)


def test_a_key_pending_deletion_is_labelled_and_not_counted(world: World) -> None:
    world.resources = [KEY]
    code, out, _ = check(world)
    assert (code, "Pending deletion (labelled, not counted): 1" in out.text) == (0, True)


def test_a_key_that_is_not_pending_deletion_is_a_leftover(world: World) -> None:
    world.resources = [KEY]
    world.key_state = "Enabled"
    assert check(world)[0] == 1


def test_a_listed_key_that_is_gone_is_not_counted(world: World) -> None:
    world.resources = [KEY]
    world.key_missing = True
    assert check(world)[0] == 0


def test_the_account_wide_agentcore_network_role_is_ignored(world: World) -> None:
    world.resources = [ROLE]
    code, out, _ = check(world)
    assert (code, "service-linked role (ignored): 1" in out.text) == (0, True)


def test_the_output_never_holds_an_account_id(world: World) -> None:
    world.resources = [TABLE, KEY]
    world.key_state = "Enabled"
    assert ACCOUNT not in check(world)[1].text


def test_a_leftover_is_retried_and_the_last_pass_decides(world: World) -> None:
    world.resources = [TABLE]
    code, _, waits = check(world, retries=3)
    assert (code, waits, world.pages) == (1, [5, 5], 3)


def test_an_aws_error_exits_two(world: World) -> None:
    class Broken(World):
        def get_resources(self, **kwargs: Any) -> dict[str, Any]:
            raise client_error("AccessDenied", operation="GetResources")

    out = Output()
    code = post_destroy_check.main(["--repo-name", REPOSITORY, "--env", "dev"], factory=Broken().factory(), emit=out)
    assert (code, "AccessDenied" in out.text) == (2, True)


def test_nat_and_address_ids_are_masked_before_they_are_listed(world: World) -> None:
    world.gateways = [{"NatGatewayId": "nat-0fake1", "State": "deleting"}]
    world.addresses = [{"AllocationId": "eipalloc-0fake1"}]
    lines = check(world)[1].lines
    assert max(lines.index("::add-mask::nat-0fake1"), lines.index("::add-mask::eipalloc-0fake1")) < min(
        i for i, line in enumerate(lines) if line.startswith("  - ")
    )


def test_an_unknown_environment_is_refused_and_an_unexpected_error_is_named_only(world: World) -> None:
    with pytest.raises(SystemExit):
        post_destroy_check.main(["--repo-name", REPOSITORY, "--env", "stage"], factory=world.factory())

    class Odd(World):
        def get_resources(self, **kwargs: Any) -> dict[str, Any]:
            raise ValueError("arn:aws:iam::123456789012:role/x")

    out = Output()
    code = post_destroy_check.main(["--repo-name", REPOSITORY, "--env", "dev"], factory=Odd().factory(), emit=out)
    assert (code, "unexpected ValueError" in out.text, ACCOUNT in out.text) == (2, True, False)

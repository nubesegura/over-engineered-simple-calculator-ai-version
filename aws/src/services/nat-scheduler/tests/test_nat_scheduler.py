"""Unit tests for NAT scheduler Lambda handler."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]
from conftest import capture_log_lines

from nat_scheduler.handler import ConfigurationError, ScheduleDisabledError, lambda_handler


@pytest.fixture
def mock_ec2_client() -> MagicMock:
    """Mock EC2 client for testing."""
    client = MagicMock()
    return client


def test_lambda_handler_invalid_action() -> None:
    """Test that invalid action raises ValueError."""
    with pytest.raises(ValueError, match="Invalid or missing action"):
        lambda_handler({"action": "invalid"})


def test_lambda_handler_empty_event() -> None:
    """Test that empty event raises ValueError."""
    with pytest.raises(ValueError, match="Invalid or missing action"):
        lambda_handler({})


def test_handle_nat_on_creates_new_gateway(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'on' action creates NAT gateway when none exists and adds route."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("NAT_EIP_ALLOCATION_ID", "eipalloc-67890")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    # describe_nat_gateways returns empty (no active NAT)
    mock_ec2_client.describe_nat_gateways.return_value = {"NatGateways": []}
    mock_ec2_client.create_nat_gateway.return_value = {
        "NatGateway": {"NatGatewayId": "nat-new123", "State": "pending"}
    }
    # Mock waiter
    mock_waiter = MagicMock()
    mock_ec2_client.get_waiter.return_value = mock_waiter

    # describe_route_tables returns route table with no 0.0.0.0/0 route
    mock_ec2_client.describe_route_tables.return_value = {
        "RouteTables": [
            {
                "RouteTableId": "rtb-abcde",
                "Routes": [{"DestinationCidrBlock": "10.22.0.0/24", "GatewayId": "local"}],
            }
        ]
    }

    result = lambda_handler({"action": "on"}, ec2_client=mock_ec2_client, wait_for_available=True)

    assert result["status"] == "active"
    assert result["nat_gateway_id"] == "nat-new123"

    mock_ec2_client.create_nat_gateway.assert_called_once()
    mock_waiter.wait.assert_called_once_with(
        NatGatewayIds=["nat-new123"],
        WaiterConfig={"Delay": 15, "MaxAttempts": 40},
    )
    mock_ec2_client.create_route.assert_called_once_with(
        RouteTableId="rtb-abcde",
        DestinationCidrBlock="0.0.0.0/0",
        NatGatewayId="nat-new123",
    )


def test_handle_nat_on_existing_available_gateway(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'on' action reuses existing available NAT gateway and replaces mismatched route."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("NAT_EIP_ALLOCATION_ID", "eipalloc-67890")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    # Existing available gateway with matching tag
    mock_ec2_client.describe_nat_gateways.return_value = {
        "NatGateways": [
            {
                "NatGatewayId": "nat-exist999",
                "State": "available",
                "Tags": [{"Key": "Name", "Value": "nat-useast2-oecalc-ai-dev"}],
            }
        ]
    }
    # Route table has old default route pointing to something else
    mock_ec2_client.describe_route_tables.return_value = {
        "RouteTables": [
            {
                "RouteTableId": "rtb-abcde",
                "Routes": [
                    {"DestinationCidrBlock": "10.22.0.0/24", "GatewayId": "local"},
                    {
                        "DestinationCidrBlock": "0.0.0.0/0",
                        "NatGatewayId": "nat-old111",
                        "State": "blackhole",
                    },
                ],
            }
        ]
    }

    result = lambda_handler({"action": "on"}, ec2_client=mock_ec2_client, wait_for_available=True)

    assert result["status"] == "active"
    assert result["nat_gateway_id"] == "nat-exist999"
    # create_nat_gateway should NOT be called
    mock_ec2_client.create_nat_gateway.assert_not_called()
    mock_ec2_client.replace_route.assert_called_once_with(
        RouteTableId="rtb-abcde",
        DestinationCidrBlock="0.0.0.0/0",
        NatGatewayId="nat-exist999",
    )


def test_handle_nat_on_route_already_active(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'on' action is idempotent when route already correctly points to active NAT."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    mock_ec2_client.describe_nat_gateways.return_value = {
        "NatGateways": [
            {
                "NatGatewayId": "nat-exist999",
                "State": "available",
                "Tags": [{"Key": "Name", "Value": "nat-useast2-oecalc-ai-dev"}],
            }
        ]
    }
    mock_ec2_client.describe_route_tables.return_value = {
        "RouteTables": [
            {
                "RouteTableId": "rtb-abcde",
                "Routes": [
                    {"DestinationCidrBlock": "10.22.0.0/24", "GatewayId": "local"},
                    {
                        "DestinationCidrBlock": "0.0.0.0/0",
                        "NatGatewayId": "nat-exist999",
                        "State": "active",
                    },
                ],
            }
        ]
    }

    result = lambda_handler({"action": "on"}, ec2_client=mock_ec2_client, wait_for_available=False)

    assert result["status"] == "active"
    mock_ec2_client.create_route.assert_not_called()
    mock_ec2_client.replace_route.assert_not_called()


def test_handle_nat_off_deletes_gateway_and_route(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'off' action deletes active NAT gateway and default route."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    mock_ec2_client.describe_nat_gateways.return_value = {
        "NatGateways": [
            {
                "NatGatewayId": "nat-active1",
                "State": "available",
                "Tags": [{"Key": "Name", "Value": "nat-useast2-oecalc-ai-dev"}],
            }
        ]
    }

    result = lambda_handler({"action": "off"}, ec2_client=mock_ec2_client)

    assert result["status"] == "inactive"
    assert result["deleted_gateways"] == ["nat-active1"]
    mock_ec2_client.delete_nat_gateway.assert_called_once_with(NatGatewayId="nat-active1")
    mock_ec2_client.delete_route.assert_called_once_with(
        RouteTableId="rtb-abcde",
        DestinationCidrBlock="0.0.0.0/0",
    )


def test_handle_nat_off_idempotent_when_already_off(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'off' action is idempotent when no NAT exists and route delete raises
    InvalidRoute.NotFound.
    """
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    mock_ec2_client.describe_nat_gateways.return_value = {"NatGateways": []}
    mock_ec2_client.delete_route.side_effect = ClientError(
        {"Error": {"Code": "InvalidRoute.NotFound", "Message": "Route not found"}},
        "DeleteRoute",
    )

    result = lambda_handler({"action": "off"}, ec2_client=mock_ec2_client)

    assert result["status"] == "inactive"
    assert result["deleted_gateways"] == []
    mock_ec2_client.delete_nat_gateway.assert_not_called()
    mock_ec2_client.delete_route.assert_called_once_with(
        RouteTableId="rtb-abcde",
        DestinationCidrBlock="0.0.0.0/0",
    )


def test_handle_nat_off_propagates_unexpected_client_error(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 'off' action propagates unexpected AWS client errors."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-abcde")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    mock_ec2_client.describe_nat_gateways.return_value = {"NatGateways": []}
    mock_ec2_client.delete_route.side_effect = ClientError(
        {"Error": {"Code": "UnauthorizedOperation", "Message": "Access denied"}},
        "DeleteRoute",
    )

    with pytest.raises(ClientError):
        lambda_handler({"action": "off"}, ec2_client=mock_ec2_client)


def test_ensure_route_table_not_found(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test that missing route table raises ValueError."""
    monkeypatch.setenv("PUBLIC_SUBNET_ID", "subnet-12345")
    monkeypatch.setenv("PRIVATE_ROUTE_TABLE_ID", "rtb-notfound")
    monkeypatch.setenv("NAT_NAME", "nat-useast2-oecalc-ai-dev")

    mock_ec2_client.describe_nat_gateways.return_value = {
        "NatGateways": [
            {
                "NatGatewayId": "nat-gw1",
                "State": "available",
                "Tags": [{"Key": "Name", "Value": "other-nat"}],
            }
        ]
    }
    mock_ec2_client.create_nat_gateway.return_value = {
        "NatGateway": {"NatGatewayId": "nat-created", "State": "available"}
    }
    mock_ec2_client.describe_route_tables.return_value = {"RouteTables": []}

    with pytest.raises(ValueError, match="Route table rtb-notfound not found"):
        lambda_handler({"action": "on"}, ec2_client=mock_ec2_client, wait_for_available=False)


def test_missing_required_env_fails_with_clear_error(
    mock_ec2_client: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No silent defaults; every missing variable is named."""
    monkeypatch.delenv("PUBLIC_SUBNET_ID")
    monkeypatch.delenv("ENV_TYPE")
    with pytest.raises(ConfigurationError, match="ENV_TYPE, PUBLIC_SUBNET_ID"):
        lambda_handler({"action": "on"}, ec2_client=mock_ec2_client)
    mock_ec2_client.create_nat_gateway.assert_not_called()


def test_scheduler_log_lines_are_valid_json(mock_ec2_client: MagicMock) -> None:
    """Handler output parses with json.loads."""
    buffer, _ = capture_log_lines("nat_scheduler.handler")
    mock_ec2_client.describe_nat_gateways.return_value = {"NatGateways": []}
    lambda_handler({"action": "off"}, ec2_client=mock_ec2_client)
    entries = [json.loads(line) for line in buffer.getvalue().splitlines()]
    assert entries
    assert all({"timestamp", "level", "name", "message"} <= e.keys() for e in entries)


class FakeEc2:
    """Small in-memory EC2 double: gateways are only tagged by what the create call carries."""

    def __init__(self) -> None:
        self.gateways: dict[str, dict[str, Any]] = {}
        self.routes: dict[str, str] = {}
        self.create_calls: list[dict[str, Any]] = []
        self.calls: list[str] = []

    def describe_nat_gateways(self, Filters: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: N803
        self.calls.append("describe_nat_gateways")
        subnet = next(f["Values"] for f in Filters if f["Name"] == "subnet-id")
        states = next(f["Values"] for f in Filters if f["Name"] == "state")
        found = [
            g for g in self.gateways.values() if g["SubnetId"] in subnet and g["State"] in states
        ]
        return {"NatGateways": found}

    def create_nat_gateway(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("create_nat_gateway")
        self.create_calls.append(kwargs)
        nat_id = f"nat-{len(self.gateways) + 1:04d}"
        tags = kwargs["TagSpecifications"][0]["Tags"]
        gateway = {
            "NatGatewayId": nat_id,
            "SubnetId": kwargs["SubnetId"],
            "State": "available",
            "Tags": tags,
        }
        self.gateways[nat_id] = gateway
        return {"NatGateway": gateway}

    def delete_nat_gateway(self, NatGatewayId: str) -> None:  # noqa: N803
        self.calls.append("delete_nat_gateway")
        self.gateways[NatGatewayId]["State"] = "deleted"

    def describe_route_tables(self, RouteTableIds: list[str]) -> dict[str, Any]:  # noqa: N803
        self.calls.append("describe_route_tables")
        routes: list[dict[str, Any]] = [{"DestinationCidrBlock": "10.0.0.0/16"}]
        if RouteTableIds[0] in self.routes:
            routes.append(
                {
                    "DestinationCidrBlock": "0.0.0.0/0",
                    "NatGatewayId": self.routes[RouteTableIds[0]],
                    "State": "active",
                }
            )
        return {"RouteTables": [{"Routes": routes}]}

    def create_route(self, RouteTableId: str, NatGatewayId: str, **_: Any) -> None:  # noqa: N803
        self.calls.append("create_route")
        self.routes[RouteTableId] = NatGatewayId

    def replace_route(self, RouteTableId: str, NatGatewayId: str, **_: Any) -> None:  # noqa: N803
        self.calls.append("replace_route")
        self.routes[RouteTableId] = NatGatewayId

    def delete_route(self, RouteTableId: str, **_: Any) -> None:  # noqa: N803
        self.calls.append("delete_route")
        if self.routes.pop(RouteTableId, None) is None:
            raise ClientError(
                {"Error": {"Code": "InvalidRoute.NotFound", "Message": "absent"}}, "DeleteRoute"
            )


EXPECTED_TAG_KEYS = {"Name", "team-owner", "project-name", "app-name", "repo-name", "env-type"}


def test_on_creates_gateway_with_name_and_five_tags_at_creation() -> None:
    """The create call itself carries the name and the five mandatory tags (tag on create)."""
    ec2 = FakeEc2()
    result = lambda_handler({"action": "on"}, ec2_client=ec2)
    spec = ec2.create_calls[0]["TagSpecifications"][0]
    tags = {t["Key"]: t["Value"] for t in spec["Tags"]}
    assert spec["ResourceType"] == "natgateway"
    assert set(tags) == EXPECTED_TAG_KEYS
    assert tags["Name"] == "nat-test"
    assert tags["env-type"] == "dev"
    assert ec2.routes["rtb-abcde"] == result["nat_gateway_id"]
    assert ec2.create_calls[0]["AllocationId"] == "eipalloc-67890"


def test_on_repeated_creates_one_gateway() -> None:
    """A second and third 'on' confirm the gateway and the route without creating more."""
    ec2 = FakeEc2()
    first = lambda_handler({"action": "on"}, ec2_client=ec2)
    second = lambda_handler({"action": "on"}, ec2_client=ec2)
    third = lambda_handler({"action": "on"}, ec2_client=ec2)
    assert len(ec2.create_calls) == 1
    assert first["nat_gateway_id"] == second["nat_gateway_id"] == third["nat_gateway_id"]


def test_off_after_on_removes_gateway_and_route_and_repeats_cleanly() -> None:
    """'off' deletes what 'on' created; a second 'off' changes nothing and does not fail."""
    ec2 = FakeEc2()
    created = lambda_handler({"action": "on"}, ec2_client=ec2)
    first = lambda_handler({"action": "off"}, ec2_client=ec2)
    second = lambda_handler({"action": "off"}, ec2_client=ec2)
    assert first["deleted_gateways"] == [created["nat_gateway_id"]]
    assert second["deleted_gateways"] == []
    assert not ec2.routes
    again = lambda_handler({"action": "on"}, ec2_client=ec2)
    assert again["nat_gateway_id"] != created["nat_gateway_id"]


def test_off_is_refused_when_schedule_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prod runs the gateway 24 hours: 'off' fails before any EC2 call and nothing is deleted."""
    ec2 = FakeEc2()
    monkeypatch.setenv("NAT_SCHEDULE_ENABLED", "false")
    created = lambda_handler({"action": "on"}, ec2_client=ec2)
    calls_before = list(ec2.calls)
    with pytest.raises(ScheduleDisabledError, match="NAT_SCHEDULE_ENABLED"):
        lambda_handler({"action": "off"}, ec2_client=ec2)
    assert ec2.calls == calls_before
    assert ec2.gateways[created["nat_gateway_id"]]["State"] == "available"
    assert ec2.routes["rtb-abcde"] == created["nat_gateway_id"]


def test_on_is_allowed_when_schedule_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusal covers only removal: prod still creates the gateway once."""
    monkeypatch.setenv("NAT_SCHEDULE_ENABLED", "false")
    ec2 = FakeEc2()
    assert lambda_handler({"action": "on"}, ec2_client=ec2)["status"] == "active"


@pytest.mark.parametrize("value", ["", "yes", "1", "enabled"])
def test_schedule_flag_must_be_true_or_false(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """A malformed flag fails closed before any EC2 call."""
    monkeypatch.setenv("NAT_SCHEDULE_ENABLED", value)
    ec2 = FakeEc2()
    with pytest.raises(ConfigurationError):
        lambda_handler({"action": "off"}, ec2_client=ec2)
    assert ec2.calls == []


def test_missing_schedule_flag_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """No default: the missing flag is reported by name."""
    monkeypatch.delenv("NAT_SCHEDULE_ENABLED")
    with pytest.raises(ConfigurationError, match="NAT_SCHEDULE_ENABLED"):
        lambda_handler({"action": "off"}, ec2_client=FakeEc2())


def _add_untagged_gateway(ec2: FakeEc2) -> None:
    ec2.gateways["nat-foreign"] = {
        "NatGatewayId": "nat-foreign",
        "SubnetId": "subnet-12345",
        "State": "available",
        "Tags": [],
    }


def test_off_does_not_delete_a_gateway_without_the_name_tag() -> None:
    """A gateway this function did not create is never deleted."""
    ec2 = FakeEc2()
    _add_untagged_gateway(ec2)
    result = lambda_handler({"action": "off"}, ec2_client=ec2)
    assert result["deleted_gateways"] == []
    assert ec2.gateways["nat-foreign"]["State"] == "available"


def test_on_does_not_adopt_a_gateway_without_the_name_tag() -> None:
    """'on' creates its own named gateway and routes through it, not through the foreign one."""
    ec2 = FakeEc2()
    _add_untagged_gateway(ec2)
    result = lambda_handler({"action": "on"}, ec2_client=ec2)
    assert result["nat_gateway_id"] != "nat-foreign"
    assert len(ec2.create_calls) == 1
    assert ec2.routes["rtb-abcde"] == result["nat_gateway_id"]

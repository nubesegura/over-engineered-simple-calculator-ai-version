"""NAT Scheduler Lambda handler for scheduled on/off management of the NAT gateway."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from typing import Any

import boto3  # type: ignore[import-untyped]
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from nat_scheduler.json_logging import configure_json_logger

logger = logging.getLogger(__name__)
configure_json_logger(logger)


class ConfigurationError(Exception):
    """Raised when required environment configuration is missing or malformed."""


class ScheduleDisabledError(Exception):
    """Raised when the gateway removal is requested while the schedule is disabled."""


_REQUIRED_ENV: dict[str, str] = {
    "public_subnet_id": "PUBLIC_SUBNET_ID",
    "nat_eip_allocation_id": "NAT_EIP_ALLOCATION_ID",
    "private_route_table_id": "PRIVATE_ROUTE_TABLE_ID",
    "nat_name": "NAT_NAME",
    "repo_name": "REPO_NAME",
    "team_owner": "TEAM_OWNER",
    "project_name": "PROJECT_NAME",
    "app_name": "APP_NAME",
    "env_type": "ENV_TYPE",
    "schedule_enabled": "NAT_SCHEDULE_ENABLED",
}
_BOOLEAN_VALUES: dict[str, bool] = {"true": True, "false": False}


def _get_env_config() -> dict[str, str]:
    """Load configuration from environment variables; fail clearly if any is missing."""
    config = {key: os.environ.get(var, "").strip() for key, var in _REQUIRED_ENV.items()}
    missing = sorted(_REQUIRED_ENV[key] for key, value in config.items() if not value)
    if missing:
        msg = f"Missing required environment variables: {', '.join(missing)}"
        raise ConfigurationError(msg)
    if config["schedule_enabled"].lower() not in _BOOLEAN_VALUES:
        msg = "NAT_SCHEDULE_ENABLED must be 'true' or 'false'"
        raise ConfigurationError(msg)
    return config


def _find_active_nat_gateways(
    ec2_client: Any, subnet_id: str, nat_name: str
) -> list[dict[str, Any]]:
    """Return non-deleted NAT gateways matching subnet and name."""
    filters = [
        {"Name": "subnet-id", "Values": [subnet_id]},
        {"Name": "state", "Values": ["pending", "available"]},
    ]
    response = ec2_client.describe_nat_gateways(Filters=filters)
    gateways: list[dict[str, Any]] = response.get("NatGateways", [])
    # Only gateways named by this function are ours
    matching: list[dict[str, Any]] = []
    for gw in gateways:
        tags = {t.get("Key"): t.get("Value") for t in gw.get("Tags", [])}
        if tags.get("Name") == nat_name:
            matching.append(gw)
    return matching


def _ensure_private_default_route(
    ec2_client: Any, route_table_id: str, nat_gateway_id: str
) -> None:
    """Create or replace default route (0.0.0.0/0) pointing to NAT gateway."""
    rt_response = ec2_client.describe_route_tables(RouteTableIds=[route_table_id])
    route_tables = rt_response.get("RouteTables", [])
    if not route_tables:
        msg = f"Route table {route_table_id} not found"
        raise ValueError(msg)

    routes = route_tables[0].get("Routes", [])
    default_route = next(
        (r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"),
        None,
    )

    if default_route is None:
        logger.info(
            "Creating default route 0.0.0.0/0 -> %s in %s",
            nat_gateway_id,
            route_table_id,
        )
        ec2_client.create_route(
            RouteTableId=route_table_id,
            DestinationCidrBlock="0.0.0.0/0",
            NatGatewayId=nat_gateway_id,
        )
    elif (
        default_route.get("NatGatewayId") == nat_gateway_id
        and default_route.get("State") == "active"
    ):
        logger.info(
            "Default route 0.0.0.0/0 already points to active NAT %s in %s",
            nat_gateway_id,
            route_table_id,
        )
    else:
        logger.info(
            "Replacing default route 0.0.0.0/0 -> %s in %s",
            nat_gateway_id,
            route_table_id,
        )
        ec2_client.replace_route(
            RouteTableId=route_table_id,
            DestinationCidrBlock="0.0.0.0/0",
            NatGatewayId=nat_gateway_id,
        )


def _handle_nat_on(
    ec2_client: Any, config: Mapping[str, str], wait_for_available: bool = True
) -> dict[str, Any]:
    """Ensure NAT gateway is created and private route table default route is set."""
    subnet_id = config["public_subnet_id"]
    eip_alloc_id = config["nat_eip_allocation_id"]
    rtb_id = config["private_route_table_id"]
    nat_name = config["nat_name"]

    active_gws = _find_active_nat_gateways(ec2_client, subnet_id, nat_name)

    if active_gws:
        nat_gw = active_gws[0]
        nat_id = nat_gw["NatGatewayId"]
        state = nat_gw.get("State", "")
        logger.info("Found existing NAT gateway %s in state %s", nat_id, state)
    else:
        logger.info(
            "Creating new NAT gateway in subnet %s with allocation %s",
            subnet_id,
            eip_alloc_id,
        )
        tags = [
            {"Key": "Name", "Value": nat_name},
            {"Key": "team-owner", "Value": config["team_owner"]},
            {"Key": "project-name", "Value": config["project_name"]},
            {"Key": "app-name", "Value": config["app_name"]},
            {"Key": "repo-name", "Value": config["repo_name"]},
            {"Key": "env-type", "Value": config["env_type"]},
        ]
        create_resp = ec2_client.create_nat_gateway(
            SubnetId=subnet_id,
            AllocationId=eip_alloc_id,
            TagSpecifications=[{"ResourceType": "natgateway", "Tags": tags}],
        )
        nat_gw = create_resp["NatGateway"]
        nat_id = nat_gw["NatGatewayId"]
        state = nat_gw.get("State", "pending")
        logger.info("Created NAT gateway %s in state %s", nat_id, state)

    if state != "available" and wait_for_available:
        logger.info("Waiting for NAT gateway %s to become available...", nat_id)
        waiter = ec2_client.get_waiter("nat_gateway_available")
        waiter.wait(
            NatGatewayIds=[nat_id],
            WaiterConfig={"Delay": 15, "MaxAttempts": 40},
        )
        logger.info("NAT gateway %s is now available", nat_id)

    _ensure_private_default_route(ec2_client, rtb_id, nat_id)
    return {"action": "on", "nat_gateway_id": nat_id, "status": "active"}


def _handle_nat_off(ec2_client: Any, config: Mapping[str, str]) -> dict[str, Any]:
    """Ensure NAT gateway is deleted and private route table default route is removed."""
    subnet_id = config["public_subnet_id"]
    rtb_id = config["private_route_table_id"]
    nat_name = config["nat_name"]

    active_gws = _find_active_nat_gateways(ec2_client, subnet_id, nat_name)
    deleted_ids: list[str] = []

    for gw in active_gws:
        nat_id = gw["NatGatewayId"]
        logger.info("Deleting NAT gateway %s", nat_id)
        ec2_client.delete_nat_gateway(NatGatewayId=nat_id)
        deleted_ids.append(nat_id)

    if not active_gws:
        logger.info("No active NAT gateway found to delete in subnet %s", subnet_id)

    # Remove default route from private route table
    try:
        logger.info("Deleting default route 0.0.0.0/0 from route table %s", rtb_id)
        ec2_client.delete_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("InvalidRoute.NotFound", "InvalidRouteTableID.NotFound"):
            logger.info("Default route 0.0.0.0/0 already absent in %s (%s)", rtb_id, code)
        else:
            raise

    return {"action": "off", "deleted_gateways": deleted_ids, "status": "inactive"}


def lambda_handler(
    event: Mapping[str, Any] | None,
    context: Any | None = None,
    ec2_client: Any | None = None,
    wait_for_available: bool = True,
) -> dict[str, Any]:
    """Lambda entry point for NAT on/off scheduler.

    Event schema:
        {"action": "on" | "off"}
    """
    event = event or {}
    action = event.get("action", "").lower().strip()
    if action not in ("on", "off"):
        msg = f"Invalid or missing action in event: '{action}'. Expected 'on' or 'off'."
        logger.error(msg)
        raise ValueError(msg)

    config = _get_env_config()
    if action == "off" and not _BOOLEAN_VALUES[config["schedule_enabled"].lower()]:
        msg = "Refusing 'off': NAT_SCHEDULE_ENABLED is false, so the gateway stays up"
        logger.error(msg)
        raise ScheduleDisabledError(msg)
    client = ec2_client or boto3.client("ec2")

    logger.info("Executing NAT scheduler with action=%s", action)
    if action == "on":
        return _handle_nat_on(client, config, wait_for_available=wait_for_available)
    return _handle_nat_off(client, config)

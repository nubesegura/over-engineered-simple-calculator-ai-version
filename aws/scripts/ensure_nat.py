#!/usr/bin/env python3
"""Pre-deploy script to ensure NAT gateway is active before deployment.

Called by cfn_deploy after the change set runs (and runnable alone) to guarantee outbound connectivity for
VPC-bound resources during deployment and the post-deploy smoke test, without altering the scheduled
EventBridge rules. `check_nat_margin` refuses a dev start too close to the nightly off time (90 minutes with
CloudFormation, 120 with Terraform); `check_destroy_margin` does the same before the morning on time (150 and 270).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import boto3  # type: ignore[import-untyped]
from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import (
    AWS_ROOT,
    ScriptError,
    aws_error,
    environment_entry,
    error_code,
    print_line,
    read_json_object,
    read_registry,
    redact,
)

# Minutes before the schedule in which a dev run is refused, per tool.
NAT_MARGIN_MINUTES = {"cloudformation": 90, "terraform": 120}
# CloudFormation: NAT off wait (15) + root stack deletion (up to 120) + leftover check. Terraform: its job limit.
DESTROY_MARGIN_MINUTES = {"cloudformation": 150, "terraform": 270}
_CRON_TIME = re.compile(r"^cron\(\s*(\d{1,2})\s+(\d{1,2})\s")


def _check_window(
    env: str, key: str, minutes: int, aws_root: Path, clock: Callable[[], datetime] | None, what: str, advice: str
) -> None:
    """Dev only: refuse when the next run of the schedule `key` is less than `minutes` away (midnight included)."""
    if env != "dev":
        return
    entry = environment_entry(read_registry(aws_root), env)
    document = read_json_object(aws_root / "cloudformation" / str(entry["parameters"]), "parameter file")
    parameters = document.get("Parameters") or {}
    if str(parameters.get("NatScheduleEnabled", "")).lower() != "true":
        return
    match = _CRON_TIME.match(str(parameters.get(key, "")))
    if not match:
        raise ScriptError(f"{key} is not a cron expression with a fixed minute and hour")
    try:
        now = (clock or (lambda: datetime.now(UTC)))().astimezone(ZoneInfo(str(parameters.get("NatTimeZone", ""))))
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ScriptError("NatTimeZone is not a known time zone") from exc
    scheduled = now.replace(hour=int(match.group(2)), minute=int(match.group(1)), second=0, microsecond=0)
    if scheduled <= now:
        scheduled += timedelta(days=1)
    if scheduled - now <= timedelta(minutes=minutes):
        raise ScriptError(f"{what} at {scheduled:%H:%M} ({parameters['NatTimeZone']}): {advice}")


def check_nat_margin(
    env: str,
    aws_root: Path = AWS_ROOT,
    clock: Callable[[], datetime] | None = None,
    tool: str = "cloudformation",
) -> None:
    """Dev only: refuse to start too close before the nightly NAT off time of the parameter file."""
    minutes = NAT_MARGIN_MINUTES[tool]
    _check_window(
        env,
        "NatOffSchedule",
        minutes,
        aws_root,
        clock,
        "the NAT is switched off",
        f"start more than {minutes} minutes before, or after the off time",
    )


def check_destroy_margin(
    env: str,
    aws_root: Path = AWS_ROOT,
    clock: Callable[[], datetime] | None = None,
    tool: str = "cloudformation",
) -> None:
    """Dev only: refuse a destroy that could still be running when the morning NAT-on schedule fires."""
    minutes = DESTROY_MARGIN_MINUTES[tool]
    _check_window(
        env,
        "NatOnSchedule",
        minutes,
        aws_root,
        clock,
        "the NAT scheduler turns the NAT on",
        f"a destroy needs up to {minutes} minutes and the scheduler would create a NAT in the middle of it: "
        "start it after that time",
    )


def get_active_nat(ec2_client: Any, nat_name: str) -> dict[str, Any] | None:
    """Find an active (pending or available) NAT gateway with the given name tag."""
    try:
        response = ec2_client.describe_nat_gateways(
            Filters=[
                {"Name": "state", "Values": ["pending", "available"]},
                {"Name": "tag:Name", "Values": [nat_name]},
            ]
        )
        gateways = response.get("NatGateways", [])
        return gateways[0] if gateways else None
    except ClientError as exc:
        raise ScriptError(f"cannot describe the NAT gateways: {aws_error(exc)}") from exc


def turn_on_via_lambda(lambda_client: Any, function_name: str) -> None:
    """Invoke the NAT scheduler Lambda function to turn on the NAT gateway."""
    print_line("Invoking the NAT scheduler function with action=on")
    payload = json.dumps({"action": "on"}).encode("utf-8")
    response = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="RequestResponse",
        Payload=payload,
    )
    status_code = response.get("StatusCode", 500)
    if status_code != 200 or "FunctionError" in response:
        # The payload of a failed invocation can hold ARNs or ids: only the status and the error kind are named.
        kind = response.get("FunctionError", "no error kind")
        raise ScriptError(f"NAT scheduler Lambda invocation failed (status {status_code}, {kind})")
    print_line("NAT scheduler Lambda returned status 200")


def wait_for_nat_available(ec2_client: Any, nat_id: str, timeout_seconds: int = 600) -> None:
    """Wait for the specified NAT gateway to reach 'available' state."""
    print_line("Waiting for the NAT gateway to become available...")
    start_time = time.time()
    while time.time() - start_time < timeout_seconds:
        resp = ec2_client.describe_nat_gateways(NatGatewayIds=[nat_id])
        gateways = resp.get("NatGateways", [])
        if not gateways:
            raise ScriptError("the NAT gateway was not found while waiting")
        state = gateways[0].get("State")
        print_line(f"NAT gateway state: {state}")
        if state == "available":
            print_line("NAT gateway is active and available.")
            return
        if state in ("failed", "deleted", "deleting"):
            raise ScriptError(f"the NAT gateway entered an unexpected state: {state}")
        time.sleep(15)

    raise ScriptError(f"timed out waiting for the NAT gateway to become available after {timeout_seconds}s")


def ensure_nat(
    env: str,
    region: str = "us-east-2",
    timeout_seconds: int = 600,
    ec2_client: Any | None = None,
    lambda_client: Any | None = None,
    function_name: str | None = None,
    required: bool = False,
) -> None:
    """Ensure NAT gateway is active for the given environment.

    A missing scheduler function is skipped (first deploy of the CloudFormation stack) unless `required`.
    """
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    lam = lambda_client or boto3.client("lambda", region_name=region)

    nat_name = f"nat-useast2-oecalc-ai-{env}"
    function_name = function_name or f"fnc-useast2-oecalc-ai-nat-scheduler-{env}"

    active_gw = get_active_nat(ec2, nat_name)
    if active_gw:
        state = active_gw.get("State")
        nat_id = str(active_gw.get("NatGatewayId", ""))
        if not nat_id:
            raise ScriptError("the active NAT gateway record has no NatGatewayId")
        print_line(f"Found an existing NAT gateway in state '{state}'")
        if state == "available":
            print_line("NAT gateway is already available. Pre-deploy gate passed.")
            return
        wait_for_nat_available(ec2, nat_id, timeout_seconds)
        return

    print_line("No active NAT gateway found. Invoking the scheduler function to create one.")
    try:
        turn_on_via_lambda(lam, function_name)
    except ClientError as exc:
        if error_code(exc) == "ResourceNotFoundException" and not required:
            print_line(
                "NAT scheduler function does not exist yet (initial stack deploy). Skipping pre-deploy NAT turn-on."
            )
            return
        raise ScriptError(f"cannot invoke the NAT scheduler: {aws_error(exc)}") from exc

    active_gw = get_active_nat(ec2, nat_name)
    if not active_gw:
        raise ScriptError("the NAT gateway was not created after the scheduler function invocation")
    nat_id = active_gw["NatGatewayId"]
    wait_for_nat_available(ec2, nat_id, timeout_seconds)


def main() -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env", default="dev", choices=["dev", "prod"], help="Environment type")
    parser.add_argument("--region", default="us-east-2", help="AWS region")
    parser.add_argument("--timeout", type=int, default=600, help="Timeout in seconds")
    args = parser.parse_args()

    try:
        check_nat_margin(args.env)
        ensure_nat(env=args.env, region=args.region, timeout_seconds=args.timeout)
        return 0
    except ScriptError as exc:
        print_line(f"refused: {redact(str(exc))}")
        return 1
    except (ClientError, BotoCoreError) as exc:
        print_line(f"failed to ensure the NAT gateway: {aws_error(exc)}")
        return 1
    except Exception as exc:  # noqa: BLE001
        print_line(f"failed to ensure the NAT gateway: unexpected {type(exc).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

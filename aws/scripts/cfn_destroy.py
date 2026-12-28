#!/usr/bin/env python3
"""Destroy of the dev environment: one root stack, plan by default.

`--mode plan` (the default) only reads: it checks the alias contract and prints what `destroy` would do.
`--mode destroy` runs, in this order:

1. read-only check that the shared alias contract does not point at this dev API (the `ai` record of
   shared-resources would otherwise point at a deleted custom domain); a record that points elsewhere is fine;
2. NAT off (the scheduler function is invoked), wait until the gateway is deleted and the NAT Elastic IP is
   released;
3. report a GuardDuty-added VPC endpoint or security group as blocking (they keep the VPC from being deleted);
4. delete the root stack (the nested stacks go with it) and wait up to two hours: the network interfaces of
   the harness are released only after its deletion completes.

Only dev can be destroyed. The typed repository name is checked by the workflow. `IAC_TOOL` is not read.
The Terraform destroy (`tf_deploy.py destroy`) runs the same checks and NAT steps through `clear_the_way`.
Identifiers are masked before use and never printed.

Exit codes: 0 done; 1 refused or failed (the message names the cause, never a value).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from ensure_nat import check_destroy_margin
from iac_common import (
    AWS_ROOT,
    ClientFactory,
    Emit,
    ScriptError,
    Sleep,
    append_lines,
    aws_error,
    environment_entry,
    make_client_factory,
    print_line,
    read_json_object,
    read_registry,
    redact,
    ssm_value,
    stack_status,
)
from mask import Masker

DESTROYABLE_ENV = "dev"
MODES = ("plan", "destroy")
LIVE_NAT_STATES = ["pending", "available", "deleting"]
NAT_POLL_SECONDS = 15
NAT_MAX_POLLS = 40
STACK_POLL_SECONDS = 30
STACK_MAX_POLLS = 240  # 120 minutes, the timeout of the workflow job
NONE_VALUE = "none"  # what the API pointers hold while the custom domain is off
CONTRACT_RECORD = "/{context}/{env}/dns-contract/records/alias-{descriptor}"
POINTER = "/{context}/{env}/api-backends/{descriptor}/dns-name"


@dataclass
class DestroyResult:
    """What the workflow summary needs: lines without identifiers and whether anything was changed."""

    summary: list[str] = field(default_factory=list)
    executed: bool = False


@dataclass(frozen=True)
class RootOutputs:
    """The root outputs the destroy needs; an empty value means the output is missing."""

    vpc_id: str
    scheduler: str


@contextmanager
def _aws(action: str) -> Iterator[None]:
    """Turn an AWS failure into a ScriptError that names the action and the error code only."""
    try:
        yield
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot {action}: {aws_error(exc)}") from exc


# --------------------------------------------------------------------------------------------------
# Front check: the alias contract of shared-resources
# --------------------------------------------------------------------------------------------------


def _host(value: str) -> str:
    return value.strip().rstrip(".").lower()


def check_alias_contract(
    env: str, factory: ClientFactory, region: str, names: Mapping[str, str], masker: Masker
) -> str:
    """Refuse while the `ai` alias record points at this API; returns a line for the plan."""
    with _aws("read the alias contract"):
        ssm = factory("ssm", region)
        record = ssm_value(ssm, CONTRACT_RECORD.format(**names))
        if record is None:
            return "front check: no ai alias record in the shared contract"
        pointer = ssm_value(ssm, POINTER.format(**names))
    try:
        document = json.loads(record)
        target = str(document["alias"]["dns_name"])
    except ValueError, KeyError, TypeError:
        raise ScriptError("refusing: the ai alias record of the shared contract cannot be read") from None
    masker.mask(target, always=True)
    if pointer and _host(pointer) != NONE_VALUE and _host(pointer) == _host(target):
        raise ScriptError(
            f"refusing: the shared ai alias still points at this {env} API. "
            "Ask the owner of shared-resources to remove the alias, publish its contract and run this again"
        )
    return "front check: the ai alias record does not point at this API"


# --------------------------------------------------------------------------------------------------
# Root outputs, NAT and stack
# --------------------------------------------------------------------------------------------------


def read_outputs(cfn: Any, name: str, masker: Masker) -> RootOutputs | None:
    """The outputs the destroy needs, masked on reading; None when the root stack does not exist."""
    if stack_status(cfn, name) is None:
        return None
    with _aws("read the root outputs"):
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    outputs = {str(item["OutputKey"]): str(item["OutputValue"]) for item in stack.get("Outputs", [])}
    masker.mask_outputs(outputs)
    return RootOutputs(vpc_id=outputs.get("VpcId", ""), scheduler=outputs.get("NatFunctionName", ""))


def live_nat_count(ec2: Any, vpc_id: str) -> int:
    with _aws("read the NAT gateways"):
        gateways = ec2.describe_nat_gateways(
            Filter=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "state", "Values": LIVE_NAT_STATES}]
        )
    return len(gateways.get("NatGateways", []))


def associated_addresses(ec2: Any, repository: str, env: str) -> int:
    """How many Elastic IPs of this repository and environment are still associated with something."""
    with _aws("read the Elastic IPs"):
        page = ec2.describe_addresses(
            Filters=[{"Name": "tag:repo-name", "Values": [repository]}, {"Name": "tag:env-type", "Values": [env]}]
        )
    return sum(1 for address in page.get("Addresses", []) if address.get("AssociationId"))


def _poll(done: Callable[[], bool], sleep: Sleep, failure: str) -> None:
    for _ in range(NAT_MAX_POLLS):
        if done():
            return
        sleep(NAT_POLL_SECONDS)
    raise ScriptError(failure)


def nat_off(
    lambda_client: Any, ec2: Any, found: RootOutputs, repository: str, env: str, sleep: Sleep, emit: Emit
) -> None:
    """Turn the NAT off, wait until the gateway is deleted and check that its Elastic IP is released."""
    with _aws("invoke the NAT scheduler"):
        response = lambda_client.invoke(
            FunctionName=found.scheduler,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "off"}).encode("utf-8"),
        )
    if response.get("FunctionError"):
        raise ScriptError(f"the NAT scheduler returned an error ({response['FunctionError']})")
    emit("NAT scheduler invoked with action 'off'")
    _poll(lambda: live_nat_count(ec2, found.vpc_id) == 0, sleep, "timed out waiting for the NAT gateway to be deleted")
    emit("NAT gateway deleted")
    _poll(
        lambda: associated_addresses(ec2, repository, env) == 0,
        sleep,
        "the NAT Elastic IP is still associated: it was not released",
    )
    emit("NAT Elastic IP released")


def guardduty_blockers(ec2: Any, vpc_id: str) -> str:
    """A sentence naming the GuardDuty-managed endpoints and groups of the VPC, or an empty string."""
    guard_filters = [{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "tag:GuardDutyManaged", "Values": ["true"]}]
    with _aws("read the GuardDuty-managed network resources"):
        endpoints = ec2.describe_vpc_endpoints(Filters=guard_filters).get("VpcEndpoints", [])
        groups = ec2.describe_security_groups(Filters=guard_filters).get("SecurityGroups", [])
    if not endpoints and not groups:
        return ""
    return (
        f"blocking: GuardDuty added {len(endpoints)} VPC endpoint(s) and {len(groups)} security group(s) to the VPC; "
        "they keep the VPC from being deleted. Remove them (or turn off GuardDuty runtime monitoring "
        "automated agent management) and run the destroy again"
    )


def delete_root(cfn: Any, name: str, sleep: Sleep, emit: Emit) -> None:
    """Delete the root stack and wait for the end of the deletion; a root that does not exist is skipped."""
    if stack_status(cfn, name) is None:
        emit("root stack does not exist, nothing to delete")
        return
    with _aws("delete the root stack"):
        cfn.delete_stack(StackName=name)
    for _ in range(STACK_MAX_POLLS):
        status = stack_status(cfn, name)
        if status is None or status == "DELETE_COMPLETE":
            emit("root stack deleted")
            return
        if status == "DELETE_FAILED":
            raise ScriptError("the root stack was not deleted: DELETE_FAILED (read the stack events in the console)")
        sleep(STACK_POLL_SECONDS)
    raise ScriptError("timed out waiting for the root stack to be deleted")


# --------------------------------------------------------------------------------------------------
# Plan and destroy
# --------------------------------------------------------------------------------------------------


def _plan(env: str, found: RootOutputs | None, factory: ClientFactory, region: str, emit: Emit) -> list[str]:
    lines = [f"Destroy plan for {env}: nothing is changed in this mode"]
    lines.append(f"root stack: {'exists, would be deleted with its nested stacks' if found else 'does not exist'}")
    if found and found.vpc_id:
        ec2 = factory("ec2", region)
        lines.append(f"NAT gateways live (would be turned off and awaited): {live_nat_count(ec2, found.vpc_id)}")
        lines.append(guardduty_blockers(ec2, found.vpc_id) or "no GuardDuty-managed endpoint or security group")
    for line in lines:
        emit(line)
    return lines


def _settings(env: str, aws_root: Path) -> tuple[str, str, Mapping[str, Any], dict[str, str]]:
    """Root stack, repository, parameter values and contract names of dev; any other environment is refused."""
    if env != DESTROYABLE_ENV:
        raise ScriptError(f"refusing: only {DESTROYABLE_ENV} can be destroyed")
    registry = read_registry(aws_root)
    entry = environment_entry(registry, env)
    parameters = read_json_object(aws_root / "cloudformation" / str(entry["parameters"]), "parameter file")
    values = parameters.get("Parameters") or {}
    names = {"env": env, "context": str(values.get("Context", "")), "descriptor": str(values.get("Descriptor", ""))}
    if not names["context"] or not names["descriptor"]:
        raise ScriptError("Context or Descriptor is missing in the parameter file")
    return str(entry["rootStack"]), str(registry["repository"]), values, names


def _terraform_network(ec2: Any, values: Mapping[str, Any], masker: Masker) -> RootOutputs | None:
    """What the root outputs give the CloudFormation path, found by name; None when the VPC does not exist."""
    stem = "{StrippedRegion}-{Context}-{Descriptor}".format_map(values)
    env = values["EnvironmentType"]
    with _aws("read the VPC"):
        vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [f"vpc-{stem}-{env}"]}])["Vpcs"]
    if not vpcs:
        return None
    vpc_id = str(vpcs[0]["VpcId"])
    masker.mask(vpc_id, always=True)
    return RootOutputs(vpc_id=vpc_id, scheduler=f"fnc-{stem}-nat-scheduler-{env}")


def clear_the_way(
    env: str,
    *,
    mode: str,
    region: str,
    factory: ClientFactory,
    emit: Emit,
    sleep: Sleep,
    masker: Masker,
    check_margin: bool,
    aws_root: Path = AWS_ROOT,
    clock: Callable[[], datetime] | None = None,
) -> None:
    """What a Terraform destroy step does before it plans: margin, alias, NAT and blockers.

    In mode `plan` it only reads. `check_margin` belongs to the first step of a run: the margin covers the whole
    job, so a later step must not apply it again. A NAT that is absent is already off.
    """
    _, repository, values, names = _settings(env, aws_root)
    if mode == "destroy" and check_margin:
        check_destroy_margin(env, aws_root, clock, "terraform")
    emit(check_alias_contract(env, factory, region, names, masker))
    ec2 = factory("ec2", region)
    found = _terraform_network(ec2, values, masker)
    if found is None:
        emit("no network: there is no NAT gateway")
        return
    live = live_nat_count(ec2, found.vpc_id)
    if mode == "plan":
        emit(f"NAT gateways live (would be turned off and awaited): {live}")
        emit(guardduty_blockers(ec2, found.vpc_id) or "no GuardDuty-managed endpoint or security group")
        return
    if live:
        nat_off(factory("lambda", region), ec2, found, repository, env, sleep, emit)
    else:
        emit("the NAT is already off")
    blockers = guardduty_blockers(ec2, found.vpc_id)
    if blockers:
        raise ScriptError(blockers)


def destroy(
    env: str,
    *,
    mode: str,
    region: str,
    factory: ClientFactory,
    emit: Emit,
    sleep: Sleep,
    masker: Masker,
    aws_root: Path = AWS_ROOT,
    clock: Callable[[], datetime] | None = None,
) -> DestroyResult:
    """Plan or run the destroy of the dev environment."""
    if mode not in MODES:
        raise ScriptError(f"unknown mode '{mode}' (expected one of {', '.join(MODES)})")
    root, repository, _, names = _settings(env, aws_root)
    if mode == "destroy":
        check_destroy_margin(env, aws_root, clock)
    emit(check_alias_contract(env, factory, region, names, masker))
    cfn = factory("cloudformation", region)
    found = read_outputs(cfn, root, masker)
    if mode == "plan":
        return DestroyResult(_plan(env, found, factory, region, emit))
    ec2 = factory("ec2", region)
    if found and found.scheduler and found.vpc_id:
        nat_off(factory("lambda", region), ec2, found, repository, env, sleep, emit)
        blockers = guardduty_blockers(ec2, found.vpc_id)
        if blockers:
            raise ScriptError(blockers)
    else:
        emit("NAT step skipped: the root stack has no VPC or NAT function output")
    delete_root(cfn, root, sleep, emit)
    return DestroyResult(["Destroy of dev finished; run the leftover check next"], executed=True)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    factory: ClientFactory | None = None,
    sleep: Sleep = time.sleep,
    aws_root: Path = AWS_ROOT,
    emit: Emit = print_line,
    clock: Callable[[], datetime] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--env", required=True)
    parser.add_argument("--mode", choices=MODES, default="plan")
    parser.add_argument("--profile")
    args = parser.parse_args(argv)
    variables = os.environ if environ is None else environ
    masker = Masker(emit)
    try:
        entry = environment_entry(read_registry(aws_root), args.env) if args.env == DESTROYABLE_ENV else {}
        region = variables.get("AWS_REGION", "").strip()
        if entry and region != entry["region"]:
            raise ScriptError("region mismatch: AWS_REGION differs from the registry region")
        result = destroy(
            args.env,
            mode=args.mode,
            region=region,
            factory=factory or make_client_factory(args.profile),
            emit=emit,
            sleep=sleep,
            masker=masker,
            aws_root=aws_root,
            clock=clock,
        )
        append_lines(variables.get("GITHUB_STEP_SUMMARY"), [redact(masker.scrub(line)) for line in result.summary])
    except ScriptError as exc:
        print(f"refused: {redact(masker.scrub(str(exc)))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: the message and arguments of these errors can hold ARNs, account ids or bucket names.
        print(f"failed: unexpected {type(exc).__name__} in the destroy", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

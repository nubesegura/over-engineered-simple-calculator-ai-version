#!/usr/bin/env python3
"""Read-only check that nothing of this repository is left in an environment after a destroy.

1. NAT gateways and Elastic IPs carrying the repository tags, looked up directly (the tagging index lags and
   a NAT gateway in State=deleted stays visible for about an hour): a gateway that is pending, available or
   deleting and any Elastic IP of the repository is a leftover.
2. Every other resource the Resource Groups Tagging API lists with the `repo-name` (and `env-type`) tags, each
   confirmed with a direct read of its own service, because the index keeps deleted resources for a while.
   Gone is not counted. A type without a direct read is a leftover; a read that fails (access denied,
   throttling) is "not confirmed", never gone. KMS keys pending deletion are labelled, not counted.
3. Untagged names that would collide with the next deploy: the key alias, the two DNS contract parameters and
   the runtime log groups of the harness.
4. dev: the Terraform state files of the environment hold no managed resource (after either tool).

Not counted: the account-wide service-linked role of the AgentCore network service (shared by every VPC-bound
harness) and the certificate contract of shared-resources.

The baseline log bucket is never read or changed (no S3 call), the output holds no account id, ARN, or secret,
and `IAC_TOOL` is not read. Only list, describe and get calls are made.

Exit codes: 0 nothing left; 1 something is left after the last pass; 2 the check could not be completed (nothing
known to be left, but a resource could not be read).
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import (
    AWS_ROOT,
    ENVIRONMENTS,
    ClientFactory,
    Emit,
    ScriptError,
    Sleep,
    aws_error,
    environment_entry,
    error_code,
    hide_ids,
    make_client_factory,
    print_line,
    read_json_object,
    read_registry,
    redact,
    ssm_value,
)
from mask import Masker
from tf_state_checks import STATE_REGION, list_state_keys, managed_resources, read_state_bucket, state_prefix

LIVE_NAT_STATES = ["pending", "available", "deleting"]
DIRECT_KINDS = ("natgateway", "elastic-ip")  # looked up directly, so the tagging pass skips them
MAX_LISTED = 60
ABSENT_CODES = frozenset(
    {
        "AWS.SimpleQueueService.NonExistentQueue",
        "NoSuchEntity",
        "NotFound",
        "NotFoundException",
        "ParameterNotFound",
        "QueueDoesNotExist",
        "ResourceNotFoundException",
    }
)
AGENTCORE_NETWORK_ROLE = "AWSServiceRoleForBedrockAgentCoreNetwork"
RUNTIME_LOG_PREFIX = "/aws/bedrock-agentcore/runtimes/"

# (client, match of the resource part, ARN) -> falsy when the resource is gone; an "absent" error means the same.
Read = Callable[[Any, re.Match[str], str], object]

# EC2 type -> (describe call, key of its answer, id filter). An id filter answers an empty list once it is gone.
EC2_LOOKUPS = {
    "vpc": ("describe_vpcs", "Vpcs", "vpc-id"),
    "subnet": ("describe_subnets", "Subnets", "subnet-id"),
    "security-group": ("describe_security_groups", "SecurityGroups", "group-id"),
    "security-group-rule": ("describe_security_group_rules", "SecurityGroupRules", "security-group-rule-id"),
    "route-table": ("describe_route_tables", "RouteTables", "route-table-id"),
    "internet-gateway": ("describe_internet_gateways", "InternetGateways", "internet-gateway-id"),
    "network-acl": ("describe_network_acls", "NetworkAcls", "network-acl-id"),
    "network-interface": ("describe_network_interfaces", "NetworkInterfaces", "network-interface-id"),
    "vpc-endpoint": ("describe_vpc_endpoints", "VpcEndpoints", "vpc-endpoint-id"),
    "vpc-flow-log": ("describe_flow_logs", "FlowLogs", "flow-log-id"),
}


def _ec2_read(method: str, key: str, id_filter: str) -> Read:
    def read(ec2: Any, match: re.Match[str], arn: str) -> object:
        parameter = "Filter" if method == "describe_flow_logs" else "Filters"
        items = getattr(ec2, method)(**{parameter: [{"Name": id_filter, "Values": [match[1]]}]})[key]
        # A deleted VPC endpoint stays listed for a while.
        return [item for item in items if str(item.get("State", "")).lower() != "deleted"]

    return read


def _log_group(logs: Any, match: re.Match[str], arn: str) -> object:
    groups = logs.describe_log_groups(logGroupNamePrefix=match[1])["logGroups"]
    return any(group["logGroupName"] == match[1] for group in groups)


def _alarm(cloudwatch: Any, match: re.Match[str], arn: str) -> object:
    answer = cloudwatch.describe_alarms(AlarmNames=[match[1]])
    return answer.get("MetricAlarms") or answer.get("CompositeAlarms")


def _stack(cloudformation: Any, match: re.Match[str], arn: str) -> object:
    try:
        stacks = cloudformation.describe_stacks(StackName=arn)["Stacks"]
    except ClientError as exc:
        if error_code(exc) == "ValidationError" and "does not exist" in str(exc):
            return False
        raise
    return any(stack["StackStatus"] != "DELETE_COMPLETE" for stack in stacks)


# (ARN service, pattern of the whole resource part, boto3 client, read)
READS: tuple[tuple[str, str, str, Read], ...] = (
    *(("ec2", rf"{kind}/([^/]+)", "ec2", _ec2_read(*lookup)) for kind, lookup in EC2_LOOKUPS.items()),
    ("lambda", r"function:([^:]+)", "lambda", lambda c, m, a: c.get_function(FunctionName=m[1])),
    ("logs", r"log-group:(.+?)(?::\*)?", "logs", _log_group),
    ("iam", r"role/(?:.*/)?([^/]+)", "iam", lambda c, m, a: c.get_role(RoleName=m[1])),
    ("dynamodb", r"table/([^/]+)", "dynamodb", lambda c, m, a: c.describe_table(TableName=m[1])),
    ("sqs", r"([^:/]+)", "sqs", lambda c, m, a: c.get_queue_url(QueueName=m[1])),
    ("sns", r"[^:]+", "sns", lambda c, m, a: c.get_topic_attributes(TopicArn=a)),
    ("sns", r"[^:]+:[^:]+", "sns", lambda c, m, a: c.get_subscription_attributes(SubscriptionArn=a)),
    ("ssm", r"parameter(/.+)", "ssm", lambda c, m, a: c.get_parameter(Name=m[1])),
    ("cloudwatch", r"alarm:(.+)", "cloudwatch", _alarm),
    ("cloudformation", r"stack/.+", "cloudformation", _stack),
    ("bedrock", r"guardrail/[^/]+", "bedrock", lambda c, m, a: c.get_guardrail(guardrailIdentifier=a)),
    ("apigateway", r"/restapis/([^/]+)", "apigateway", lambda c, m, a: c.get_rest_api(restApiId=m[1])),
    (
        "apigateway",
        r"/restapis/([^/]+)/stages/([^/]+)",
        "apigateway",
        lambda c, m, a: c.get_stage(restApiId=m[1], stageName=m[2]),
    ),
    ("apigateway", r"/domainnames/([^/]+)", "apigateway", lambda c, m, a: c.get_domain_name(domainName=m[1])),
    (
        "bedrock-agentcore",
        r"gateway/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_gateway(gatewayIdentifier=m[1]),
    ),
    (
        "bedrock-agentcore",
        r"harness/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_harness(harnessId=m[1]),
    ),
    (
        "bedrock-agentcore",
        r"harness/([^/]+)/harness-endpoint/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_harness_endpoint(harnessId=m[1], endpointName=m[2]),
    ),
    (
        "bedrock-agentcore",
        r"runtime/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_agent_runtime(agentRuntimeId=m[1]),
    ),
    (
        "bedrock-agentcore",
        r"runtime/([^/]+)/runtime-endpoint/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_agent_runtime_endpoint(agentRuntimeId=m[1], endpointName=m[2]),
    ),
    (
        "bedrock-agentcore",
        r"workload-identity-directory/[^/]+/workload-identity/([^/]+)",
        "bedrock-agentcore-control",
        lambda c, m, a: c.get_workload_identity(name=m[1]),
    ),
)


@dataclass
class Findings:
    """One pass as (category, item) pairs, plus the counts of what is not listed."""

    left: list[tuple[str, str]] = field(default_factory=list)
    unconfirmed: list[tuple[str, str]] = field(default_factory=list)
    expected: list[tuple[str, str]] = field(default_factory=list)
    stale: int = 0
    ignored: int = 0
    shared: int = 0


def _short(arn: str) -> str:
    """`service:resource` of an ARN, without partition, region, account or resource ids."""
    parts = arn.split(":", 5)
    return hide_ids(f"{parts[2]}:{parts[5]}" if len(parts) > 5 else arn)


def _present(read: Callable[[], object]) -> bool:
    """False only when the service says the resource is gone; any other error propagates."""
    try:
        return bool(read())
    except ClientError as exc:
        if error_code(exc) in ABSENT_CODES:
            return False
        raise


def _classify(arn: str, factory: ClientFactory, region: str) -> str:
    """`ignored`, `left`, `unread` (no direct read), `expected` (pending deletion) or `stale` (gone)."""
    service, resource = arn.split(":")[2], arn.split(":", 5)[5]
    if service == "iam" and resource.rsplit("/", 1)[-1] == AGENTCORE_NETWORK_ROLE:
        return "ignored"
    if service == "kms" and resource.startswith("key/"):
        try:
            state = factory("kms", region).describe_key(KeyId=arn)["KeyMetadata"]["KeyState"]
        except ClientError as exc:
            if error_code(exc) in ABSENT_CODES:
                return "stale"
            raise
        return "expected" if state == "PendingDeletion" else "left"
    for read_service, pattern, client_name, read in READS:
        match = re.fullmatch(pattern, resource) if read_service == service else None
        if match:
            client = factory(client_name, region)
            return "left" if _present(partial(read, client, match, arn)) else "stale"
    return "unread"


@dataclass(frozen=True)
class Names:
    """What the repository names without tags, and the certificate parameter that shared-resources owns."""

    alias: str
    parameters: tuple[str, ...]
    log_prefix: str
    certificate_parameter: str


def read_names(env: str, aws_root: Path = AWS_ROOT) -> Names:
    """The names of one environment, from the stack registry and its parameter file."""
    registry = read_registry(aws_root)
    entry = environment_entry(registry, env)
    parameters = read_json_object(aws_root / "cloudformation" / str(entry["parameters"]), "parameter file")
    values = parameters["Parameters"]
    region, context, descriptor = (str(values[key]) for key in ("StrippedRegion", "Context", "Descriptor"))
    return Names(
        alias=f"alias/kms-{region}-{context}-{descriptor}-{env}",
        parameters=tuple(registry["dnsContractParameters"][env]),
        log_prefix=f"{RUNTIME_LOG_PREFIX}harness_agch_{region}_{context}_{descriptor}_{env}-",
        certificate_parameter=str(registry["certificateParameter"][env]),
    )


def _is_shared(arn: str, names: Names, factory: ClientFactory, region: str) -> bool:
    """True for the certificate contract of shared-resources: its parameter and the certificate it names."""
    service, resource = arn.split(":")[2], arn.split(":", 5)[5]
    if service == "ssm":
        return resource == f"parameter{names.certificate_parameter}"
    return service == "acm" and ssm_value(factory("ssm", region), names.certificate_parameter) == arn


def _check_tagged(findings: Findings, arn: str, names: Names, factory: ClientFactory, region: str) -> None:
    try:
        outcome = "shared" if _is_shared(arn, names, factory, region) else _classify(arn, factory, region)
    except (ClientError, BotoCoreError) as exc:
        findings.unconfirmed.append(("read failed", f"{_short(arn)} ({aws_error(exc)})"))
        return
    except ScriptError:
        findings.unconfirmed.append(("read failed", f"{_short(arn)} (certificate parameter)"))
        return
    if outcome == "stale":
        findings.stale += 1
    elif outcome == "ignored":
        findings.ignored += 1
    elif outcome == "shared":
        findings.shared += 1
    elif outcome == "expected":
        findings.expected.append(("pending deletion", _short(arn)))
    else:
        findings.left.append(("tagged resource" if outcome == "left" else "no direct read", _short(arn)))


def _runtime_log_groups(logs: Any, prefix: str) -> list[str]:
    found: list[str] = []
    query: dict[str, str] = {"logGroupNamePrefix": prefix}
    while True:
        page = logs.describe_log_groups(**query)
        found += [str(group["logGroupName"]) for group in page["logGroups"]]
        if not page.get("nextToken"):
            return found
        query["nextToken"] = page["nextToken"]


def _check_names(findings: Findings, names: Names, factory: ClientFactory, region: str) -> None:
    """Untagged names that would make the next deploy collide."""
    kms, ssm, logs = (factory(service, region) for service in ("kms", "ssm", "logs"))

    def present(item: str, read: Callable[[], object]) -> list[str]:
        return [item] if _present(read) else []

    lookups: list[tuple[str, Callable[[], list[str]]]] = [
        (names.alias, lambda: present(names.alias, lambda: kms.describe_key(KeyId=names.alias))),
        *((name, partial(present, name, partial(ssm.get_parameter, Name=name))) for name in names.parameters),
        (f"{names.log_prefix}*", lambda: _runtime_log_groups(logs, names.log_prefix)),
    ]
    for label, lookup in lookups:
        try:
            findings.left += [("untagged name", hide_ids(item)) for item in lookup()]
        except (ClientError, BotoCoreError) as exc:
            findings.unconfirmed.append(("read failed", f"{hide_ids(label)} ({aws_error(exc)})"))


def _check_states(findings: Findings, env: str, factory: ClientFactory, aws_root: Path) -> None:
    """A state file of the environment that still holds a managed resource is a leftover."""
    prefix = state_prefix(env, aws_root)
    try:
        bucket = read_state_bucket(factory)
        s3 = factory("s3", STATE_REGION)
        for key in list_state_keys(s3, bucket, prefix):
            count = managed_resources(s3, bucket, key)
            if count:
                unit = key.removeprefix(prefix).rsplit("/", 1)[0]
                findings.left.append(("terraform state", f"{unit}: {count} managed resource(s)"))
    except ScriptError as exc:
        findings.unconfirmed.append(("read failed", f"terraform state ({exc})"))


def _tag_filters(repo_name: str, env: str) -> list[dict[str, Any]]:
    return [{"Key": "repo-name", "Values": [repo_name]}, {"Key": "env-type", "Values": [env]}]


def _tagged_arns(tagging: Any, repo_name: str, env: str) -> list[str]:
    arns: list[str] = []
    token = ""
    while True:
        page = tagging.get_resources(TagFilters=_tag_filters(repo_name, env), PaginationToken=token)
        arns += [str(item["ResourceARN"]) for item in page.get("ResourceTagMappingList", [])]
        token = page.get("PaginationToken", "")
        if not token:
            return arns


def collect(
    repo_name: str, env: str, region: str, factory: ClientFactory, names: Names, aws_root: Path = AWS_ROOT
) -> Findings:
    """One read-only pass."""
    findings = Findings()
    ec2 = factory("ec2", region)
    tags = [{"Name": "tag:repo-name", "Values": [repo_name]}, {"Name": "tag:env-type", "Values": [env]}]
    gateways = ec2.describe_nat_gateways(Filter=[*tags, {"Name": "state", "Values": LIVE_NAT_STATES}])
    findings.left += [("nat gateway", f"{item['NatGatewayId']} ({item['State']})") for item in gateways["NatGateways"]]
    findings.left += [
        ("elastic ip", str(item["AllocationId"])) for item in ec2.describe_addresses(Filters=tags)["Addresses"]
    ]
    for arn in _tagged_arns(factory("resourcegroupstaggingapi", region), repo_name, env):
        if arn.split(":", 5)[5].partition("/")[0] in DIRECT_KINDS:
            continue
        _check_tagged(findings, arn, names, factory, region)
    _check_names(findings, names, factory, region)
    if env == "dev":
        _check_states(findings, env, factory, aws_root)
    return findings


def _report(findings: Findings, repo_name: str, env: str, emit: Emit) -> None:
    # The ids of a gateway and an address are masked before they are listed (the runner hides them in the log).
    Masker(emit).mask_many(
        (item.split(" ")[0] for category, item in findings.left if category in ("nat gateway", "elastic ip")),
        always=True,
    )
    emit(f"Post-destroy check: repo-name={repo_name} env={env} (read-only)")
    for title, rows in (
        ("LEFT OVER", findings.left),
        ("NOT CONFIRMED (never counted as gone)", findings.unconfirmed),
        ("Pending deletion (labelled, not counted)", findings.expected),
    ):
        emit(f"{title}: {len(rows)}")
        for category, item in rows[:MAX_LISTED]:
            emit(redact(f"  - {category}: {item}"))
        if len(rows) > MAX_LISTED:
            emit(f"  ... {len(rows) - MAX_LISTED} more not listed")
    emit(f"Already gone (not counted): {findings.stale}")
    emit(f"Owned by shared-resources (not counted): {findings.shared}")
    emit(f"Account-wide AgentCore network service-linked role (ignored): {findings.ignored}")


def run(
    repo_name: str,
    env: str,
    region: str,
    *,
    factory: ClientFactory,
    retries: int,
    wait: float,
    sleep: Sleep,
    emit: Emit,
    aws_root: Path = AWS_ROOT,
) -> int:
    """Up to `retries` passes while something is left or unconfirmed; the last pass is reported."""
    names = read_names(env, aws_root)
    findings = Findings()
    for attempt in range(1, max(retries, 1) + 1):
        findings = collect(repo_name, env, region, factory, names, aws_root)
        if not (findings.left or findings.unconfirmed) or attempt == max(retries, 1):
            break
        emit(f"pass {attempt}: {len(findings.left)} left, {len(findings.unconfirmed)} not confirmed, waiting {wait:g}s")
        sleep(wait)
    _report(findings, repo_name, env, emit)
    if findings.left:
        return 1
    return 2 if findings.unconfirmed else 0


def main(
    argv: Sequence[str] | None = None,
    *,
    factory: ClientFactory | None = None,
    sleep: Sleep = time.sleep,
    emit: Emit = print_line,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--repo-name", required=True)
    parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    parser.add_argument("--region", default="us-east-2")
    parser.add_argument("--retries", type=int, default=1, help="passes while something is left (deletes can lag)")
    parser.add_argument("--wait", type=float, default=60, help="seconds between passes")
    parser.add_argument("--profile")
    args = parser.parse_args(argv)
    try:
        return run(
            args.repo_name,
            args.env,
            args.region,
            factory=factory or make_client_factory(args.profile),
            retries=args.retries,
            wait=args.wait,
            sleep=sleep,
            emit=emit,
        )
    except (ClientError, BotoCoreError) as exc:
        emit(f"cannot complete the check: {aws_error(exc)}")
    except (ScriptError, KeyError) as exc:
        emit(f"cannot complete the check: {type(exc).__name__}")
    except Exception as exc:  # noqa: BLE001
        # Safety net: the message of an unexpected error can hold ARNs or bucket names.
        emit(f"cannot complete the check: unexpected {type(exc).__name__}")
    return 2


if __name__ == "__main__":
    sys.exit(main())

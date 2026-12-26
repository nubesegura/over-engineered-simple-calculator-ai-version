#!/usr/bin/env python3
"""Deploy of the root stack with its nested stacks through one reviewed change set.

`deploy --env <env>` runs, in this order:

1. refusals before any change: dev start too close to the nightly NAT off time (`ensure_nat`), certificate of the
   custom domain missing or not ISSUED (`front_checks`);
2. the assembly of parameters and tags (`cfn_params`) and the packaging (`cfn_package`);
3. one root change set (`IncludeNestedStacks`), the integrity check of every nested template, the change set guard
   (`cfn_guard`, closed allow-list) and the execution of the root change set only;
4. after the execution: prod termination protection and the three stack policies on the real physical stack
   names (root, SecurityStack, ApiStack), each read back; the lock of the default security group of the VPC
   (every deploy: no rule is left); the NAT step (`ensure_nat`: function invoked, gateway awaited).

`deploy --env dev --review-only` stops after the guard: it deletes the change set (and the empty
`REVIEW_IN_PROGRESS` root a first create leaves), executes nothing and runs no step after the execution.

`check-nested-policy --env dev` sets the prod nested stack policies on the dev nested stacks, reads them back and
restores allow-all, so dev stays destroyable.

Nothing prints an identifier: summaries list the action, logical id, type and replacement of each change;
every value that holds an id is masked before any line can show it; nothing is written to `GITHUB_OUTPUT`
(the smoke test reads what it needs itself). Parameters go to the change set call only.

Exit codes: 0 done; 1 refused or failed (the message names the cause, never a value).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

import cfn_guard
import cfn_package
import ensure_nat
import front_checks
from cfn_params import assemble
from iac_common import (
    AWS_ROOT,
    ClientFactory,
    Emit,
    Runner,
    ScriptError,
    Sleep,
    append_lines,
    aws_error,
    default_runner,
    environment_entry,
    make_client_factory,
    print_line,
    read_registry,
    redact,
    require_environment,
    stack_status,
)
from mask import Masker

CAPABILITIES = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"]
OK_TO_DEPLOY = frozenset({"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"})
EMPTY_CHANGE_SET_REASONS = ("didn't contain changes", "No updates are to be performed")
POLL_SECONDS = 15
MAX_POLLS = 240  # 60 minutes, the timeout of the deploy job
REASON_LIMIT = 300
POLICY_MAP_KEY = "prodStackPolicies"
ROOT_POLICY_KEY = "root"
NESTED_POLICY_STACKS = ("SecurityStack", "ApiStack")
STACK_TYPE = "AWS::CloudFormation::Stack"
# The prod policies name resources that dev creates under another logical id; only the rehearsal maps them.
DEV_LOGICAL_IDS = {"KeyProd": "KeyDev", "KeyAliasProd": "KeyAliasDev"}
ALLOW_ALL_POLICY = json.dumps(
    {"Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}]}
)
REQUIRED_OUTPUTS = ("DefaultSecurityGroupId", "NatFunctionName")
NAT_TIMEOUT_SECONDS = 900

Packager = Callable[..., cfn_package.PackageResult]
Clock = Callable[[], datetime]


class ChangeSetGuard(Protocol):
    """Refuses a root change set that holds a forbidden change, nested stacks included.

    An implementation deletes the change set before it raises `ScriptError` that names the logical ids.
    `make_guard` builds the real one.
    """

    def __call__(self, cfn: Any, *, stack_name: str, change_set_name: str) -> None: ...


class GuardRefusalError(ScriptError):
    """The real guard refused; it has already deleted the change set (and the empty root)."""


@dataclass(frozen=True)
class DeployResult:
    """What the workflow needs: the job summary lines and whether the change set was executed."""

    summary: list[str] = field(default_factory=list)
    executed: bool = False


@dataclass(frozen=True)
class _Target:
    env: str
    stack_name: str
    region: str


def _target(env: str, aws_root: Path) -> _Target:
    entry = environment_entry(read_registry(aws_root), env)
    stack = entry.get("rootStack")
    if not stack:
        raise ScriptError(f"environment '{env}' has no root stack in the stack registry")
    return _Target(env, str(stack), str(entry["region"]))


def wait_stack(cfn: Any, name: str, sleep: Sleep, accepted: frozenset[str]) -> str | None:
    """Poll until the stack leaves *_IN_PROGRESS; return the status, or None when it is gone."""
    for _ in range(MAX_POLLS):
        status = stack_status(cfn, name)
        if status is None or not status.endswith("_IN_PROGRESS"):
            if status is not None and status not in accepted:
                raise ScriptError(f"the stack ended in {status}")
            return status
        sleep(POLL_SECONDS)
    raise ScriptError("timed out waiting for the stack")


def _change_set_name(environ: Mapping[str, str]) -> str:
    run_id = environ.get("GITHUB_RUN_ID", "").strip() or f"local-{uuid.uuid4().hex[:8]}"
    attempt = environ.get("GITHUB_RUN_ATTEMPT", "").strip() or "1"
    return re.sub(r"[^A-Za-z0-9-]", "-", f"deploy-{run_id}-{attempt}")[:128]


def _prepare_stack(cfn: Any, target: _Target, sleep: Sleep, emit: Emit, review_only: bool = False) -> str:
    """The change set type for the current status; dev recovers a failed first create (never in a review)."""
    status = stack_status(cfn, target.stack_name)
    if status is None or status == "REVIEW_IN_PROGRESS":
        return "CREATE"
    if status in OK_TO_DEPLOY:
        return "UPDATE"
    if status == "ROLLBACK_COMPLETE":
        if review_only:
            raise ScriptError("the root stack is in ROLLBACK_COMPLETE; a review deletes nothing: run the deploy")
        if target.env != "dev":
            raise ScriptError(
                "the root stack is in ROLLBACK_COMPLETE; next step: the owner reviews the stack events "
                "and deletes it by hand, then runs the deploy again"
            )
        emit("the root stack is in ROLLBACK_COMPLETE, deleting it to create it again (dev)")
        try:
            cfn.delete_stack(StackName=target.stack_name)
        except (ClientError, BotoCoreError) as exc:
            raise ScriptError(f"cannot delete the stack: {aws_error(exc)}") from exc
        wait_stack(cfn, target.stack_name, sleep, frozenset({"DELETE_COMPLETE"}))
        return "CREATE"
    raise ScriptError(f"the root stack is in {status}: investigate it (read-only) before deploying again")


def _all_changes(cfn: Any, stack_name: str | None, change_set_name: str) -> tuple[str, str, list[dict[str, Any]]]:
    """Status, reason and every change of a change set (all pages).

    DescribeChangeSet has no IncludeNestedStacks input. The nested changes come from following the
    `ChangeSetId` of each nested stack change; that id is an ARN, so a nested call passes no stack name.
    """
    changes: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        arguments: dict[str, Any] = {"ChangeSetName": change_set_name}
        if stack_name:
            arguments["StackName"] = stack_name
        if token:
            arguments["NextToken"] = token
        page = cfn.describe_change_set(**arguments)
        changes.extend(page.get("Changes", []))
        token = page.get("NextToken")
        if not token:
            return str(page.get("Status", "")), str(page.get("StatusReason", "")), changes


def _wait_change_set(
    cfn: Any, stack_name: str, change_set_name: str, sleep: Sleep, hidden: tuple[str, ...] = ()
) -> str | None:
    """Wait for the change set; None means it holds no changes. `hidden` values never reach the message."""
    for _ in range(MAX_POLLS):
        try:
            status, reason, _ = _all_changes(cfn, stack_name, change_set_name)
        except (ClientError, BotoCoreError) as exc:
            raise ScriptError(f"cannot read the change set: {aws_error(exc)}") from exc
        if status == "CREATE_COMPLETE":
            return "ready"
        if status == "FAILED":
            if any(text in reason for text in EMPTY_CHANGE_SET_REASONS):
                return None
            raise ScriptError(f"change set failed: {redact(reason, hidden)[:REASON_LIMIT]}")
        sleep(POLL_SECONDS)
    raise ScriptError("timed out waiting for the change set")


def _describe(change: Mapping[str, Any]) -> str:
    detail = change.get("ResourceChange", {})
    return (
        f"{detail.get('Action', '-')} {detail.get('LogicalResourceId', '-')} {detail.get('ResourceType', '-')}"
        f" replacement={detail.get('Replacement', '-')}"
    )


def change_summary(cfn: Any, stack_name: str, change_set_name: str) -> list[str]:
    """One line per change (action, logical id, type, replacement), nested stacks included."""
    lines: list[str] = []
    _, _, changes = _all_changes(cfn, stack_name, change_set_name)
    for change in changes:
        lines.append(_describe(change))
        detail = change.get("ResourceChange", {})
        if detail.get("ChangeSetId"):
            _, _, nested = _all_changes(cfn, None, str(detail["ChangeSetId"]))
            lines.extend(f"{detail.get('LogicalResourceId')}: {_describe(item)}" for item in nested)
    return lines


def _discard(cfn: Any, stack_name: str, change_set_name: str, kind: str) -> None:
    """Delete the change set and, after a first create, the empty stack it leaves behind."""
    try:
        cfn.delete_change_set(StackName=stack_name, ChangeSetName=change_set_name)
        if kind == "CREATE" and stack_status(cfn, stack_name) == "REVIEW_IN_PROGRESS":
            cfn.delete_stack(StackName=stack_name)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot delete the change set: {aws_error(exc)}") from exc


def _discard_quietly(cfn: Any, stack_name: str, change_set_name: str, kind: str) -> None:
    """Best-effort cleanup of a review that failed; the original error is the one to report."""
    try:
        _discard(cfn, stack_name, change_set_name, kind)
    except ScriptError as exc:
        print(f"cleanup after the refusal failed: {exc}", file=sys.stderr)


def make_guard(env: str, sleep: Sleep = time.sleep) -> ChangeSetGuard:
    """The change set guard of `cfn_guard` for one environment; a refusal also removes the empty root."""

    def guard(cfn: Any, *, stack_name: str, change_set_name: str) -> None:
        try:
            cfn_guard.check_root_change_set(cfn, stack_name, change_set_name, sleep, env=env)
        except cfn_guard.GuardRefusedError as exc:
            try:
                if stack_status(cfn, stack_name) == "REVIEW_IN_PROGRESS":
                    cfn.delete_stack(StackName=stack_name)
            except (ClientError, BotoCoreError, ScriptError) as cleanup:
                print(f"cleanup after the refusal failed: {type(cleanup).__name__}", file=sys.stderr)
            raise GuardRefusalError(
                "the change set guard refused the root stack and the change set was deleted: "
                + "; ".join(redact(violation) for violation in exc.violations)
            ) from exc

    return guard


def _read_back(cfn: Any, stack_name: str) -> dict[str, Any]:
    stack: dict[str, Any] = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    return stack


def _policy_files(aws_root: Path) -> dict[str, str]:
    """Logical id (`root`, `SecurityStack`, `ApiStack`) -> policy file name, from the stack registry."""
    mapping = read_registry(aws_root).get(POLICY_MAP_KEY)
    wanted = (ROOT_POLICY_KEY, *NESTED_POLICY_STACKS)
    if not isinstance(mapping, dict) or any(not isinstance(mapping.get(key), str) for key in wanted):
        raise ScriptError(f"the stack registry lacks {POLICY_MAP_KEY} for: {', '.join(wanted)}")
    return {key: str(mapping[key]) for key in wanted}


def _read_policy(aws_root: Path, file_name: str) -> str:
    try:
        return (aws_root / "cloudformation" / "templates" / file_name).read_text(encoding="utf-8")
    except OSError as exc:
        raise ScriptError(f"cannot read the stack policy file: {type(exc).__name__}") from exc


def _for_dev(policy: str) -> str:
    """The prod policy with the dev logical ids, in memory; any other id is left for CloudFormation to judge."""
    for prod_id, dev_id in DEV_LOGICAL_IDS.items():
        policy = policy.replace(f'"LogicalResourceId/{prod_id}"', f'"LogicalResourceId/{dev_id}"')
    return policy


def _same_json(left: str, right: str, label: str) -> bool:
    try:
        return bool(json.loads(left) == json.loads(right))
    except ValueError as exc:
        raise ScriptError(f"the stack policy of {label} is not valid JSON") from exc


def _apply_policy(cfn: Any, stack: str, policy: str, label: str) -> None:
    """SetStackPolicy, then GetStackPolicy and compare; `label` (never the stack id) names the stack."""
    try:
        cfn.set_stack_policy(StackName=stack, StackPolicyBody=policy)
        applied = cfn.get_stack_policy(StackName=stack).get("StackPolicyBody", "")
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot set the stack policy of {label}: {aws_error(exc)}") from exc
    if not applied or not _same_json(applied, policy, label):
        raise ScriptError(f"the stack policy of {label} read back differs from the versioned one")


def _nested_stack_ids(cfn: Any, root: str, logical_ids: Sequence[str]) -> dict[str, str]:
    """Physical stack ids of the nested stacks, by logical id; a missing one fails."""
    found: dict[str, str] = {}
    token: str | None = None
    try:
        while True:
            page = cfn.list_stack_resources(StackName=root, **({"NextToken": token} if token else {}))
            for item in page.get("StackResourceSummaries", []):
                if item.get("ResourceType") == STACK_TYPE and item.get("LogicalResourceId") in logical_ids:
                    found[str(item["LogicalResourceId"])] = str(item["PhysicalResourceId"])
            token = page.get("NextToken")
            if not token:
                break
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot list the nested stacks: {aws_error(exc)}") from exc
    missing = [logical for logical in logical_ids if logical not in found]
    if missing:
        raise ScriptError(f"nested stack not found in the root stack: {', '.join(missing)}")
    return found


def harden_prod(cfn: Any, target: _Target, aws_root: Path) -> list[str]:
    """Termination protection on the root, then the root policy and the nested policies, each read back.

    The nested policies are set on the physical stacks found in the root, never on names built by hand.
    """
    files = _policy_files(aws_root)
    policy = _read_policy(aws_root, files[ROOT_POLICY_KEY])
    nested = {logical: _read_policy(aws_root, files[logical]) for logical in NESTED_POLICY_STACKS}
    try:
        cfn.update_termination_protection(StackName=target.stack_name, EnableTerminationProtection=True)
        if not _read_back(cfn, target.stack_name).get("EnableTerminationProtection"):
            raise ScriptError("termination protection is not on after it was set")
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot protect the root stack: {aws_error(exc)}") from exc
    _apply_policy(cfn, target.stack_name, policy, "the root stack")
    ids = _nested_stack_ids(cfn, target.stack_name, NESTED_POLICY_STACKS)
    for logical in NESTED_POLICY_STACKS:
        _apply_policy(cfn, ids[logical], nested[logical], logical)
    return [
        "termination protection on, root stack policy attached",
        f"nested stack policies attached ({', '.join(NESTED_POLICY_STACKS)})",
    ]


def check_nested_policy(env: str, *, factory: ClientFactory, emit: Emit, aws_root: Path = AWS_ROOT) -> list[str]:
    """Dev rehearsal of the prod nested policies: set them, read them back, restore allow-all.

    The only write is SetStackPolicy on the dev nested stacks; allow-all is restored even when a policy is
    refused or differs, so dev stays destroyable.
    """
    if env != "dev":
        raise ScriptError("the nested policy rehearsal only runs on dev")
    target = _target(env, aws_root)
    files = _policy_files(aws_root)
    policies = {logical: _for_dev(_read_policy(aws_root, files[logical])) for logical in NESTED_POLICY_STACKS}
    cfn = factory("cloudformation", target.region)
    if stack_status(cfn, target.stack_name) is None:
        raise ScriptError("the dev root stack was not found: deploy dev first")
    ids = _nested_stack_ids(cfn, target.stack_name, NESTED_POLICY_STACKS)
    lines: list[str] = []
    failure: ScriptError | None = None
    for logical in NESTED_POLICY_STACKS:
        try:
            _apply_policy(cfn, ids[logical], policies[logical], logical)
            lines.append(f"{logical}: prod policy set and read back")
        except ScriptError as exc:
            failure = failure or exc
    for logical in NESTED_POLICY_STACKS:
        try:
            _apply_policy(cfn, ids[logical], ALLOW_ALL_POLICY, logical)
            lines.append(f"{logical}: allow-all restored")
        except ScriptError as exc:
            failure = failure or exc
    if failure:
        raise failure
    for line in lines:
        emit(line)
    return lines


def read_outputs(cfn: Any, target: _Target, masker: Masker) -> dict[str, str]:
    """Every root output, masked before any is used; the ones the post steps need must be present."""
    try:
        values = {
            str(item["OutputKey"]): str(item["OutputValue"])
            for item in _read_back(cfn, target.stack_name).get("Outputs", [])
        }
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the stack outputs: {aws_error(exc)}") from exc
    masker.mask_outputs(values)
    missing = [key for key in REQUIRED_OUTPUTS if not values.get(key)]
    if missing:
        raise ScriptError(f"the root stack lacks the outputs: {', '.join(missing)}")
    return values


def lock_default_security_group(ec2: Any, group_id: str, name: str, tags: Mapping[str, str]) -> str:
    """Remove every rule of the VPC default security group and tag it. Idempotent."""
    rules: list[dict[str, Any]] = []
    token: str | None = None
    try:
        while True:
            arguments: dict[str, Any] = {"Filters": [{"Name": "group-id", "Values": [group_id]}]}
            if token:
                arguments["NextToken"] = token
            page = ec2.describe_security_group_rules(**arguments)
            rules.extend(page.get("SecurityGroupRules", []))
            token = page.get("NextToken")
            if not token:
                break
        ingress = [r["SecurityGroupRuleId"] for r in rules if not r["IsEgress"]]
        egress = [r["SecurityGroupRuleId"] for r in rules if r["IsEgress"]]
        if ingress:
            ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=ingress)
        if egress:
            ec2.revoke_security_group_egress(GroupId=group_id, SecurityGroupRuleIds=egress)
        ec2.create_tags(
            Resources=[group_id],
            Tags=[{"Key": "Name", "Value": name}, *({"Key": k, "Value": v} for k, v in tags.items())],
        )
    except (ClientError, BotoCoreError, KeyError) as exc:
        label = aws_error(exc) if isinstance(exc, ClientError | BotoCoreError) else "KeyError"
        raise ScriptError(f"cannot lock the default security group: {label}") from exc
    return f"default security group locked: {len(ingress)} ingress and {len(egress)} egress rules removed"


def nat_step(factory: ClientFactory, target: _Target, function_name: str) -> str:
    """Turn the NAT gateway on through the scheduler function and wait for it (idempotent)."""
    try:
        ensure_nat.ensure_nat(
            env=target.env,
            region=target.region,
            timeout_seconds=NAT_TIMEOUT_SECONDS,
            ec2_client=factory("ec2", target.region),
            lambda_client=factory("lambda", target.region),
            function_name=function_name,
        )
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"the NAT step failed: {aws_error(exc)}") from exc
    except (RuntimeError, TimeoutError) as exc:
        raise ScriptError(f"the NAT step failed ({type(exc).__name__})") from exc
    return "NAT gateway on: scheduler function invoked and gateway available"


def _post_deploy(
    target: _Target,
    *,
    cfn: Any,
    factory: ClientFactory,
    masker: Masker,
    tags: Mapping[str, str],
    parameters: Mapping[str, str],
    emit: Emit,
    aws_root: Path,
) -> list[str]:
    lines: list[str] = []
    if target.env == "prod":
        lines += harden_prod(cfn, target, aws_root)
    outputs = read_outputs(cfn, target, masker)
    name = f"sgp-{parameters['StrippedRegion']}-{parameters['Context']}-{parameters['Descriptor']}-default-{target.env}"
    lines.append(
        lock_default_security_group(factory("ec2", target.region), outputs["DefaultSecurityGroupId"], name, tags)
    )
    lines.append(nat_step(factory, target, outputs["NatFunctionName"]))
    for line in lines:
        emit(line)
    return lines


def _review_and_execute(
    cfn: Any,
    target: _Target,
    name: str,
    kind: str,
    *,
    packaged_template: Path,
    s3: Any,
    guard: ChangeSetGuard,
    sleep: Sleep,
    emit: Emit,
    summary: list[str],
    review_only: bool = False,
    bucket: str = "",
) -> bool:
    """Wait for the change set, check it and execute it; False when nothing was executed.

    A review stops after the guard: the change set (and an empty first-create root) is deleted.
    """
    try:
        ready = _wait_change_set(cfn, target.stack_name, name, sleep, (bucket,) if bucket else ())
        lines = change_summary(cfn, target.stack_name, name) if ready else []
    except (ClientError, BotoCoreError) as exc:
        _discard_quietly(cfn, target.stack_name, name, kind)
        raise ScriptError(f"cannot read the change set: {aws_error(exc)}") from exc
    except ScriptError:
        _discard_quietly(cfn, target.stack_name, name, kind)
        raise
    if ready is None:
        _discard(cfn, target.stack_name, name, kind)
        summary.append("the root stack: no changes")
        emit(summary[-1])
        return False
    for line in lines:
        emit(line)
    summary.extend(lines)
    try:
        # The guard waits for every nested change set, so the integrity check reads them only when ready.
        guard(cfn, stack_name=target.stack_name, change_set_name=name)
        cfn_package.verify_nested_integrity(
            cfn,
            s3,
            stack_name=target.stack_name,
            change_set_name=name,
            packaged_template=packaged_template,
            change_set_type=kind,
            bucket=bucket or None,
        )
    except GuardRefusalError:
        raise
    except ScriptError:
        _discard_quietly(cfn, target.stack_name, name, kind)
        raise
    if review_only:
        _discard(cfn, target.stack_name, name, kind)
        summary.append("review only: change set deleted, nothing executed")
        emit(summary[-1])
        return False
    try:
        cfn.execute_change_set(StackName=target.stack_name, ChangeSetName=name)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot execute the change set: {aws_error(exc)}") from exc
    wait_stack(cfn, target.stack_name, sleep, frozenset({"CREATE_COMPLETE" if kind == "CREATE" else "UPDATE_COMPLETE"}))
    emit(f"the root stack: {kind.lower()} complete")
    return True


def deploy(
    env: str,
    *,
    environ: Mapping[str, str],
    factory: ClientFactory,
    runner: Runner,
    emit: Emit,
    sleep: Sleep,
    guard: ChangeSetGuard,
    packager: Packager = cfn_package.package,
    aws_root: Path = AWS_ROOT,
    review_only: bool = False,
    clock: Clock | None = None,
) -> DeployResult:
    """Deploy one environment (or only review it); raises ScriptError on any refusal."""
    require_environment(env)
    if review_only and env != "dev":
        raise ScriptError("review-only is only available for dev")
    target = _target(env, aws_root)
    masker = Masker(emit)
    if not review_only:
        ensure_nat.check_nat_margin(env, aws_root, clock or (lambda: datetime.now(UTC)))
    if front_checks.certificate_expected(env, aws_root):
        try:
            front_checks.check_certificate(env, factory, masker, aws_root)
        except front_checks.FrontCheckError as exc:
            raise ScriptError(str(exc)) from exc
    assembly = assemble(env, environ=environ, factory=factory, masker=masker, aws_root=aws_root)
    packaged = packager(env, environ=environ, factory=factory, runner=runner, masker=masker, aws_root=aws_root)
    cfn = factory("cloudformation", target.region)
    kind = _prepare_stack(cfn, target, sleep, emit, review_only)

    name = _change_set_name(environ)
    try:
        cfn.create_change_set(
            StackName=target.stack_name,
            ChangeSetName=name,
            ChangeSetType=kind,
            TemplateBody=packaged.packaged_template.read_text(encoding="utf-8"),
            Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in assembly.parameters.items()],
            Tags=[{"Key": k, "Value": v} for k, v in assembly.tags.items()],
            Capabilities=CAPABILITIES,
            IncludeNestedStacks=True,
        )
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot create the change set: {aws_error(exc)}") from exc

    summary = list(assembly.summary)
    executed = _review_and_execute(
        cfn,
        target,
        name,
        kind,
        packaged_template=packaged.packaged_template,
        s3=factory("s3", target.region),
        guard=guard,
        sleep=sleep,
        emit=emit,
        summary=summary,
        review_only=review_only,
        bucket=packaged.bucket,
    )
    if review_only:
        return DeployResult(summary=summary)
    lines = _post_deploy(
        target,
        cfn=cfn,
        factory=factory,
        masker=masker,
        tags=assembly.tags,
        parameters=assembly.parameters,
        emit=emit,
        aws_root=aws_root,
    )
    return DeployResult(summary=[*summary, *lines], executed=executed)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    runner: Runner = default_runner,
    factory: ClientFactory | None = None,
    guard: ChangeSetGuard | None = None,
    packager: Packager = cfn_package.package,
    sleep: Sleep = time.sleep,
    aws_root: Path = AWS_ROOT,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    deploy_parser = commands.add_parser("deploy", help="deploy the root stack")
    deploy_parser.add_argument("--env", required=True)
    deploy_parser.add_argument("--review-only", action="store_true", help="create, check and delete the change set")
    rehearsal_parser = commands.add_parser(
        "check-nested-policy", help="dev rehearsal of the prod nested stack policies (restores allow-all)"
    )
    rehearsal_parser.add_argument("--env", required=True)
    args = parser.parse_args(argv)
    environment = os.environ if environ is None else environ
    try:
        if args.command == "check-nested-policy":
            check_nested_policy(args.env, factory=factory or make_client_factory(), emit=print_line, aws_root=aws_root)
            return 0
        result = deploy(
            args.env,
            environ=environment,
            factory=factory or make_client_factory(),
            runner=runner,
            emit=print_line,
            sleep=sleep,
            guard=guard or make_guard(args.env, sleep),
            packager=packager,
            aws_root=aws_root,
            review_only=args.review_only,
        )
        append_lines(environment.get("GITHUB_STEP_SUMMARY"), result.summary)
    except ScriptError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: the message and arguments of these errors can hold ARNs, account ids or bucket names.
        print(f"failed: unexpected {type(exc).__name__} in the {args.command} step", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

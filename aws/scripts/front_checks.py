#!/usr/bin/env python3
"""Read-only front checks of the deploy workflow. Nothing is created or changed.

    python aws/scripts/front_checks.py --env dev|prod [--tool cloudformation|terraform] [--mode deploy|review-only]
        [--bucket] [--require-secrets] [--profile P]

With `--require-secrets` the first check is that `ROLE_ARN` and `AWS_ACCOUNT_ID` are non-empty; when one is
empty the run stops there, before any AWS call. Then: (1) `IAC_TOOL` matches `--tool`: unset or `cloudformation`
for CloudFormation (the default), `terraform` for Terraform and only in dev; (2) the Cognito values are present in
the environment (presence only, never printed); (3) dev: no start within 90 minutes (Terraform: 120) before the
nightly NAT off time; (4) the verified account equals `AWS_ACCOUNT_ID`; (5) the baseline permissions boundary policy
exists; (6) the certificate named by SSM exists and is ISSUED; (7) prod: FinOps/budget record
(`PROD_FINOPS_BUDGET_RECORD`), nested policy rehearsal (`PROD_NESTED_POLICY_REHEARSAL` equal to `passed`) and, after
2027-03-31, a non-empty regional web ACL pointer; (8) Terraform: when the network does not exist yet, a VPC slot is
free (only a warning with `--mode review-only`). `--bucket` (deploy): the SAM artifacts bucket named by SSM resolves,
belongs to the verified account and lives in the Region. Every check runs even after a failure (except the one
above); exit code 0 when every check passes, 1 when one fails, 2 on wrong arguments.

No message holds an account id, an ARN, a bucket name or a Cognito value: values are masked before use.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from ensure_nat import check_nat_margin
from iac_common import (
    AWS_ROOT,
    ENVIRONMENTS,
    ClientFactory,
    ScriptError,
    aws_error,
    environment_entry,
    error_code,
    make_client_factory,
    print_line,
    read_json_object,
    read_registry,
    redact,
    require_environment,
)
from mask import Masker

BUCKET_REGION = "us-east-2"  # the Region of the project
ADDONS_ACTION = "owner action: account add-ons"
BASELINE_ACTION = "owner action: account baseline"
REHEARSAL_PASSED = "passed"
WAF_DEADLINE = date(2027, 3, 31)
COGNITO_VARIABLES = ("COGNITO_USER_POOL_ID", "COGNITO_APP_CLIENT_ID")
TOOLS = ("cloudformation", "terraform")
VPC_QUOTA = {"ServiceCode": "vpc", "QuotaCode": "L-F678F1CE"}  # VPCs per Region
MAX_VPC_PAGES = 20

Clock = Callable[[], datetime]


class FrontCheckError(Exception):
    """A front check failed; the message names the next step."""


@dataclass
class Report:
    """Outcome of all the checks: names of the passed ones, failure messages and warnings."""

    passed: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _parameters(env: str, aws_root: Path) -> dict[str, Any]:
    entry = _entry(env, aws_root)
    path = aws_root / "cloudformation" / str(entry["parameters"])
    parameters = read_json_object(path, "parameter file").get("Parameters")
    if not isinstance(parameters, dict):
        raise FrontCheckError(f"{path.name}: no Parameters object")
    return parameters


def _entry(env: str, aws_root: Path) -> dict[str, Any]:
    try:
        return environment_entry(read_registry(aws_root), env)
    except ScriptError as exc:
        raise FrontCheckError(str(exc)) from exc


def boundary_name(env: str, aws_root: Path = AWS_ROOT) -> str:
    """Parameters.PermissionsBoundaryName of the parameter file of the environment."""
    name = _parameters(env, aws_root).get("PermissionsBoundaryName")
    if not isinstance(name, str) or not name:
        raise FrontCheckError("PermissionsBoundaryName must be a non-empty string in the parameter file")
    return name


def check_iac_tool(environ: Mapping[str, str], env: str = "dev", tool: str = "cloudformation") -> None:
    """IAC_TOOL matches the path that runs, and Terraform runs only in dev; the value is never shown."""
    value = environ.get("IAC_TOOL", "").strip()
    if tool == "cloudformation":
        if value not in ("", "cloudformation"):
            raise FrontCheckError("IAC_TOOL must be cloudformation (or unset) for the CloudFormation path")
    elif env != "dev" or value != "terraform":
        raise FrontCheckError("the Terraform path runs only in dev with IAC_TOOL set to terraform")


def check_secrets_present(environ: Mapping[str, str]) -> None:
    """ROLE_ARN and AWS_ACCOUNT_ID are non-empty; only the names are listed."""
    empty = [name for name in ("ROLE_ARN", "AWS_ACCOUNT_ID") if not environ.get(name, "").strip()]
    if empty:
        raise FrontCheckError(f"empty or missing secrets: {', '.join(empty)}; pass them by name from the caller")


def verified_account(factory: ClientFactory, masker: Masker) -> str:
    """The account of the credentials, masked at once."""
    try:
        account = str(factory("sts", BUCKET_REGION).get_caller_identity()["Account"])
    except (ClientError, BotoCoreError, KeyError) as exc:
        raise FrontCheckError(f"cannot verify the caller identity ({type(exc).__name__})") from exc
    masker.mask(account, always=True)
    return account


def check_account(account: str, environ: Mapping[str, str]) -> None:
    """The verified account equals AWS_ACCOUNT_ID when that is given."""
    expected = environ.get("AWS_ACCOUNT_ID", "").strip()
    if expected and expected != account:
        raise FrontCheckError("the credentials do not point to the account configured for this environment")


def check_boundary(factory: ClientFactory, account: str, name: str) -> None:
    """The baseline permissions boundary policy exists (ARN built from the verified account)."""
    arn = f"arn:aws:iam::{account}:policy/{name}"
    try:
        factory("iam", BUCKET_REGION).get_policy(PolicyArn=arn)
    except ClientError as exc:
        if error_code(exc) == "NoSuchEntity":
            raise FrontCheckError(
                f"{BASELINE_ACTION}: the permissions boundary policy {name} does not exist in this account"
            ) from exc
        raise FrontCheckError(f"cannot read the permissions boundary ({error_code(exc)})") from exc


def check_certificate(env: str, factory: ClientFactory, masker: Masker, aws_root: Path) -> None:
    """The certificate named by SSM exists and is ISSUED ."""
    registry = read_registry(aws_root)
    region = str(_entry(env, aws_root)["region"])
    name = (registry.get("certificateParameter") or {}).get(env)
    if not name:
        raise FrontCheckError(f"certificateParameter of {env} is missing in the stack registry")
    action = f"owner action: apply shared-resources for {env}"
    try:
        arn = str(factory("ssm", region).get_parameter(Name=name)["Parameter"]["Value"]).strip()
    except ClientError as exc:
        if error_code(exc) == "ParameterNotFound":
            raise FrontCheckError(f"{action}: the certificate parameter {name} does not exist") from exc
        raise FrontCheckError(f"cannot read the certificate parameter ({error_code(exc)})") from exc
    except (BotoCoreError, KeyError) as exc:
        raise FrontCheckError(f"cannot read the certificate parameter ({type(exc).__name__})") from exc
    masker.mask(arn, always=True)
    try:
        status = factory("acm", region).describe_certificate(CertificateArn=arn)["Certificate"]["Status"]
    except (ClientError, BotoCoreError, KeyError) as exc:
        label = aws_error(exc) if isinstance(exc, ClientError | BotoCoreError) else "KeyError"
        raise FrontCheckError(f"cannot read the certificate ({label})") from exc
    if status != "ISSUED":
        raise FrontCheckError(f"{action}: the certificate is not ISSUED (status {status})")


def certificate_expected(env: str, aws_root: Path) -> bool:
    """True when the environment serves the API on a custom domain (parameter `CustomDomainEnabled`)."""
    return str(_parameters(env, aws_root).get("CustomDomainEnabled")) == "true"


def check_cognito(environ: Mapping[str, str], masker: Masker) -> None:
    """Both Cognito values are present; values are masked and never printed."""
    values = {name: environ.get(name, "").strip() for name in COGNITO_VARIABLES}
    masker.mask_many(values.values(), always=True)
    empty = [name for name, value in values.items() if not value]
    if empty:
        raise FrontCheckError(f"empty or missing variables: {', '.join(empty)}")


def _bucket_problem(factory: ClientFactory, account: str, bucket: str) -> str | None:
    s3 = factory("s3", BUCKET_REGION)
    try:
        s3.head_bucket(Bucket=bucket, ExpectedBucketOwner=account)
    except (ClientError, BotoCoreError) as exc:
        return f"head-bucket with the expected owner failed ({aws_error(exc)})"
    try:
        location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    except (ClientError, BotoCoreError) as exc:
        return f"cannot read the bucket Region ({aws_error(exc)})"
    if location != BUCKET_REGION:
        return f"the bucket Region is not {BUCKET_REGION}"
    return None


def check_artifacts_bucket(factory: ClientFactory, account: str, parameter: str, masker: Masker) -> None:
    """The SAM artifacts bucket of the account (the name is masked and never printed)."""
    try:
        bucket = str(factory("ssm", BUCKET_REGION).get_parameter(Name=parameter)["Parameter"]["Value"]).strip()
    except (ClientError, BotoCoreError, KeyError) as exc:
        label = aws_error(exc) if isinstance(exc, ClientError | BotoCoreError) else "KeyError"
        raise FrontCheckError(f"{ADDONS_ACTION}: SSM parameter {parameter} cannot be read ({label})") from exc
    if not bucket:
        raise FrontCheckError(f"{ADDONS_ACTION}: SSM parameter {parameter} is empty")
    masker.mask(bucket, always=True)
    problem = _bucket_problem(factory, account, bucket)
    if problem:
        raise FrontCheckError(f"{ADDONS_ACTION}: {problem}")


def _vpc_count(ec2: Any) -> int:
    arguments: dict[str, Any] = {}
    count = 0
    for _ in range(MAX_VPC_PAGES):
        page = ec2.describe_vpcs(**arguments)
        count += len(page["Vpcs"])
        if not page.get("NextToken"):
            return count
        arguments["NextToken"] = page["NextToken"]
    raise FrontCheckError(f"cannot count the VPCs: more than {MAX_VPC_PAGES} pages")


def vpc_slot_problem(env: str, factory: ClientFactory, aws_root: Path) -> str | None:
    """Why the network cannot be created, or None when it exists or a VPC slot is free. Read errors raise."""
    values = _parameters(env, aws_root)
    name = "vpc-{StrippedRegion}-{Context}-{Descriptor}-{EnvironmentType}".format_map(values)
    region = str(_entry(env, aws_root)["region"])
    ec2 = factory("ec2", region)
    if ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [name]}])["Vpcs"]:
        return None
    quota = int(factory("service-quotas", region).get_service_quota(**VPC_QUOTA)["Quota"]["Value"])
    used = _vpc_count(ec2)
    if used < quota:
        return None
    return f"no free VPC slot for the network {name}: {used} of {quota} VPCs of the Region are in use"


def check_prod_gates(
    factory: ClientFactory, environ: Mapping[str, str], aws_root: Path, clock: Clock, masker: Masker
) -> None:
    """Prod only: FinOps/budget record, nested policy rehearsal, web ACL after the deviation date."""
    problems: list[str] = []
    if not environ.get("PROD_FINOPS_BUDGET_RECORD", "").strip():
        problems.append("PROD_FINOPS_BUDGET_RECORD is empty: record the FinOps estimate and the owner budget decision")
    if environ.get("PROD_NESTED_POLICY_REHEARSAL", "").strip() != REHEARSAL_PASSED:
        problems.append(
            f"PROD_NESTED_POLICY_REHEARSAL is not '{REHEARSAL_PASSED}': run check-nested-policy in dev first"
        )
    if clock().astimezone(UTC).date() > WAF_DEADLINE and not _web_acl_value(factory, aws_root, masker):
        problems.append(f"WebAclArn is empty after {WAF_DEADLINE}: the regional web ACL date gate has expired")
    if problems:
        raise FrontCheckError("; ".join(problems))


def _web_acl_value(factory: ClientFactory, aws_root: Path, masker: Masker) -> str:
    name = (read_registry(aws_root).get("webAclArnParameter") or {}).get("prod") or ""
    if not name:
        return ""
    try:
        value = str(
            factory("ssm", str(_entry("prod", aws_root)["region"])).get_parameter(Name=name)["Parameter"]["Value"]
        )
    except ClientError as exc:
        if error_code(exc) == "ParameterNotFound":
            return ""
        raise FrontCheckError(f"cannot read WebAclArn ({error_code(exc)})") from exc
    masker.mask(value, always=True)
    return value.strip()


def _now() -> datetime:
    return datetime.now(UTC)


def run_checks(
    env: str,
    factory: ClientFactory,
    *,
    environ: Mapping[str, str],
    masker: Masker,
    bucket: bool = False,
    require_secrets: bool = False,
    tool: str = "cloudformation",
    review_only: bool = False,
    aws_root: Path = AWS_ROOT,
    clock: Clock = _now,
) -> Report:
    """Run every check; each one runs even after a failure."""
    report = Report()

    def attempt(label: str, check: Callable[[], object]) -> None:
        try:
            check()
        except (FrontCheckError, ScriptError) as exc:
            report.failures.append(str(exc))
        except (ClientError, BotoCoreError) as exc:
            report.failures.append(f"{label}: AWS call failed ({aws_error(exc)})")
        else:
            report.passed.append(label)

    masker.mask_many(
        (environ.get(name, "") for name in ("ROLE_ARN", "AWS_ACCOUNT_ID", *COGNITO_VARIABLES)), always=True
    )
    if require_secrets:
        attempt("secrets present", lambda: check_secrets_present(environ))
        if report.failures:
            return report  # no AWS call is made with an empty role or account secret
    attempt("IAC_TOOL", lambda: check_iac_tool(environ, env, tool))
    attempt("cognito values", lambda: check_cognito(environ, masker))
    attempt("NAT margin", lambda: check_nat_margin(env, aws_root, clock, tool))
    try:
        account = verified_account(factory, masker)
        boundary = boundary_name(env, aws_root)
    except (FrontCheckError, ScriptError) as exc:
        report.failures.append(str(exc))
        return report
    attempt("account", lambda: check_account(account, environ))
    attempt("permissions boundary", lambda: check_boundary(factory, account, boundary))
    if certificate_expected(env, aws_root):
        attempt("certificate", lambda: check_certificate(env, factory, masker, aws_root))
    if bucket:
        parameter = str(read_registry(aws_root)["artifactsBucketParameter"])
        attempt("artifacts bucket", lambda: check_artifacts_bucket(factory, account, parameter, masker))
    if tool == "terraform" and env == "dev":

        def slot() -> None:
            problem = vpc_slot_problem(env, factory, aws_root)
            if problem and not review_only:
                raise FrontCheckError(problem)
            if problem:
                report.warnings.append(problem)

        attempt("VPC slot", slot)
    if env == "prod":
        attempt("prod gates", lambda: check_prod_gates(factory, environ, aws_root, clock, masker))
    return report


def main(
    argv: Sequence[str] | None = None,
    factory: ClientFactory | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    aws_root: Path = AWS_ROOT,
    clock: Clock = _now,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    parser.add_argument("--tool", choices=TOOLS, default="cloudformation")
    parser.add_argument("--mode", choices=("deploy", "review-only"), default="deploy")
    parser.add_argument("--bucket", action="store_true", help="also check the SAM artifacts bucket")
    parser.add_argument("--require-secrets", action="store_true", help="ROLE_ARN and AWS_ACCOUNT_ID must be set")
    parser.add_argument("--profile")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    variables = os.environ if environ is None else environ
    masker = Masker(print_line)
    try:
        require_environment(args.env)
        report = run_checks(
            args.env,
            factory or make_client_factory(args.profile),
            environ=variables,
            masker=masker,
            bucket=args.bucket,
            require_secrets=args.require_secrets,
            tool=args.tool,
            review_only=args.mode == "review-only",
            aws_root=aws_root,
            clock=clock,
        )
    except (ScriptError, KeyError) as exc:
        print(f"::error::{redact(masker.scrub(str(exc)))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, which can show ARNs or bucket names.
        print(f"::error::front checks failed: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    for label in report.passed:
        print(f"front check {label}: ok")
    for message in report.warnings:
        print(f"::warning::{redact(masker.scrub(message))}")
    for message in report.failures:
        print(f"::error::{redact(masker.scrub(message))}", file=sys.stderr)
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())

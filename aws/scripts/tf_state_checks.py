#!/usr/bin/env python3
"""Read-only access to the Terraform state bucket (owned by the account baseline, never created here).

    python aws/scripts/tf_state_checks.py check-state-bucket --env dev [--profile P]

The bucket name comes from SSM `/addons/org/tfstate/bucket-name` and is masked before any call on the bucket. The
check is that the bucket exists (head-bucket) and that the state prefix of the repository can be listed; the
baseline owns every other setting. State keys are
`<repository>/<env>/us-east-2/<group>/<unit>/terraform.tfstate`. No message holds a bucket name or an id.

Exit codes: 0 the bucket is usable; 1 missing or unreadable; 2 wrong arguments.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import (
    AWS_ROOT,
    ClientFactory,
    Emit,
    ScriptError,
    aws_error,
    make_client_factory,
    print_line,
    read_registry,
    redact,
    require_environment,
)
from mask import Masker

STATE_REGION = "us-east-2"
BUCKET_PARAMETER = "/addons/org/tfstate/bucket-name"
STATE_SUFFIX = "/terraform.tfstate"
BASELINE_ACTION = "owner action: account baseline"
MAX_LIST_PAGES = 50


def _closed(label: str, exc: Exception) -> ScriptError:
    code = aws_error(exc) if isinstance(exc, ClientError | BotoCoreError) else type(exc).__name__
    return ScriptError(f"{BASELINE_ACTION}: {label} failed ({code})")


def state_prefix(env: str, aws_root: Path = AWS_ROOT) -> str:
    """The key prefix of the state of one environment."""
    require_environment(env)
    return f"{read_registry(aws_root)['repository']}/{env}/"


def read_state_bucket(factory: ClientFactory, emit: Emit = print_line) -> str:
    """The state bucket name from SSM, masked before anything can print it."""
    try:
        value = str(factory("ssm", STATE_REGION).get_parameter(Name=BUCKET_PARAMETER)["Parameter"]["Value"]).strip()
    except (ClientError, BotoCoreError, KeyError) as exc:
        raise _closed(f"reading the SSM parameter {BUCKET_PARAMETER}", exc) from exc
    if not value:
        raise ScriptError(f"{BASELINE_ACTION}: the SSM parameter {BUCKET_PARAMETER} is empty")
    Masker(emit).mask(value, always=True)
    return value


def list_state_keys(s3: Any, bucket: str, prefix: str) -> list[str]:
    """Every state file under the prefix (lock files and other objects are left out)."""
    keys: list[str] = []
    arguments: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
    for _ in range(MAX_LIST_PAGES):
        try:
            page = s3.list_objects_v2(**arguments)
        except (ClientError, BotoCoreError) as exc:
            raise _closed("listing the state prefix", exc) from exc
        keys.extend(str(item["Key"]) for item in page.get("Contents", []) if str(item["Key"]).endswith(STATE_SUFFIX))
        if not page.get("IsTruncated"):
            return keys
        arguments["ContinuationToken"] = page.get("NextContinuationToken")
    raise ScriptError(f"{BASELINE_ACTION}: the state prefix has more than {MAX_LIST_PAGES} pages")


def managed_resources(s3: Any, bucket: str, key: str) -> int:
    """How many managed resources one state file holds; a file that cannot be read or parsed stops."""
    try:
        resources = json.load(s3.get_object(Bucket=bucket, Key=key)["Body"])["resources"]
        return sum(1 for item in resources if item.get("mode") == "managed")
    except (ClientError, BotoCoreError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise _closed("reading a state file", exc) from exc


def check_state_bucket(env: str, factory: ClientFactory, emit: Emit = print_line) -> None:
    """The bucket exists and the state prefix can be listed."""
    prefix = state_prefix(env)
    bucket = read_state_bucket(factory, emit)
    s3 = factory("s3", STATE_REGION)
    try:
        s3.head_bucket(Bucket=bucket)
    except (ClientError, BotoCoreError) as exc:
        raise _closed("head-bucket of the state bucket", exc) from exc
    list_state_keys(s3, bucket, prefix)


def main(argv: Sequence[str] | None = None, factory: ClientFactory | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check-state-bucket", help="read-only check of the state bucket")
    check.add_argument("--env", required=True, choices=("dev",))
    check.add_argument("--profile")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        check_state_bucket(args.env, factory or make_client_factory(args.profile))
    except ScriptError as exc:
        print(f"::error::{redact(str(exc))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, which can show the bucket name.
        print(f"::error::state bucket check failed: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    print("front check state bucket: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())

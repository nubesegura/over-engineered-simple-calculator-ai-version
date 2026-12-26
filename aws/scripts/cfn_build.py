#!/usr/bin/env python3
"""Build of the code packages of one environment (no AWS credential and no AWS call).

Checks the stack registry against the files (root template and every nested template), finds the Lambda
packages the nested templates reference (`CodeUri: ../../../.build/lambdas/<service>`) and builds each one
with `package_lambda` (service code, `calculator_core` where it is imported and the hash-locked dependencies of
the service, downloaded from the package index). `cfn_package`
then runs `sam build` and `sam package` on the unchanged templates.

Usage (repository root):

    python aws/scripts/cfn_build.py --env dev

Exit codes: 0 done; 1 refused or failed (the message names the cause, never a value).
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

import package_lambda
from iac_common import (
    AWS_ROOT,
    Emit,
    ScriptError,
    environment_entry,
    print_line,
    read_registry,
    require_environment,
)

_SERVICE_REFERENCE = re.compile(r"^\s*CodeUri:\s*\S*\.build/lambdas/([\w.-]+)\s*$", re.MULTILINE)


def check_sources(aws_root: Path, env: str) -> list[str]:
    """The root and every nested template of the registry exist; returns the services the templates reference."""
    registry = read_registry(aws_root)
    cloudformation = aws_root / "cloudformation"
    if not (cloudformation / str(environment_entry(registry, env)["template"])).is_file():
        raise ScriptError("the root template is missing")
    services: list[str] = []
    for nested in registry.get("nestedStacks", []):
        template = cloudformation / str(nested["template"])
        if not template.is_file():
            raise ScriptError(f"the template of {nested['logicalId']} is missing")
        services.extend(_SERVICE_REFERENCE.findall(template.read_text(encoding="utf-8")))
    if not services:
        raise ScriptError("the nested templates reference no Lambda package")
    return list(dict.fromkeys(services))


def build(env: str, *, emit: Emit, aws_root: Path = AWS_ROOT) -> list[Path]:
    """Build every Lambda package the templates reference; returns the folders."""
    require_environment(env)
    folders = [package_lambda.package(service, aws_root) for service in check_sources(aws_root, env)]
    emit(f"Build ready for {env}: {len(folders)} Lambda packages")
    return folders


def main(argv: Sequence[str] | None = None, *, aws_root: Path = AWS_ROOT) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--env", required=True, help="dev or prod")
    args = parser.parse_args(argv)
    try:
        build(args.env, emit=print_line, aws_root=aws_root)
    except ScriptError as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, and no message or arguments, can reach the job log.
        print(f"build failed: unexpected {type(exc).__name__} in the build step", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

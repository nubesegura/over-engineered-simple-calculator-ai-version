#!/usr/bin/env python3
"""Read-only ownership check: only one tool (CloudFormation or Terraform) owns dev.

    python aws/scripts/tf_coexistence.py check --env dev|prod --tool cloudformation|terraform
        --mode deploy|review-only|destroy [--profile P]

CloudFormation owns dev while its root stack exists in any status other than `DELETE_COMPLETE`. Terraform owns it
while any state file of dev holds a managed resource. A run stops when the other tool owns dev, and a Terraform
destroy also stops when Terraform owns nothing (a CloudFormation destroy of an absent stack goes on, as before).
`review-only` only reports the owner. Any read error stops the run, in every mode. Prod is not checked: it runs
CloudFormation only. Nothing is written, and no message holds a bucket name, an id or an ARN.

Exit codes: 0 the run may go on; 1 it must stop (the message names the owner or the read that failed);
2 wrong arguments.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from iac_common import (
    ClientFactory,
    ScriptError,
    environment_entry,
    make_client_factory,
    read_registry,
    redact,
    stack_status,
)
from tf_state_checks import (
    STATE_REGION,
    list_state_keys,
    managed_resources,
    read_state_bucket,
    state_prefix,
)

TOOLS = ("cloudformation", "terraform")
MODES = ("deploy", "review-only", "destroy")


def cloudformation_present(env: str, factory: ClientFactory) -> bool:
    """True while the root stack exists in any status other than DELETE_COMPLETE."""
    entry = environment_entry(read_registry(), env)
    status = stack_status(factory("cloudformation", str(entry["region"])), str(entry["rootStack"]))
    return status not in (None, "DELETE_COMPLETE")


def terraform_present(env: str, factory: ClientFactory) -> bool:
    """True when a state file of the environment holds a managed resource."""
    bucket = read_state_bucket(factory)
    s3 = factory("s3", STATE_REGION)
    # Every state file is read, so that an unreadable one stops the run even after an owner was found.
    counts = [managed_resources(s3, bucket, key) for key in list_state_keys(s3, bucket, state_prefix(env))]
    return any(counts)


def evaluate(env: str, tool: str, mode: str, factory: ClientFactory) -> list[str]:
    """Information lines when the run may go on; ScriptError when it must stop."""
    if env == "prod":
        if tool != "cloudformation":
            raise ScriptError("refusing: prod runs with CloudFormation only")
        return ["ownership is checked in dev only"]
    present = {
        "cloudformation": cloudformation_present(env, factory),
        "terraform": terraform_present(env, factory),
    }
    owners = [name for name in TOOLS if present[name]]
    lines = [f"{env} is owned by: {', '.join(owners) or 'no tool'}"]
    if mode == "review-only":
        return [*lines, "review-only applies nothing; the owner above is information"]
    others = [name for name in owners if name != tool]
    if others:
        raise ScriptError(f"{others[0]} owns {env}: run its destroy before using {tool}")
    if mode == "destroy" and tool == "terraform" and not owners:
        raise ScriptError(f"nothing to destroy: terraform does not own {env}, and no tool does")
    return lines


def main(argv: Sequence[str] | None = None, factory: ClientFactory | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="read-only ownership check")
    check.add_argument("--env", required=True, choices=("dev", "prod"))
    check.add_argument("--tool", required=True, choices=TOOLS)
    check.add_argument("--mode", required=True, choices=MODES)
    check.add_argument("--profile")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        lines = evaluate(args.env, args.tool, args.mode, factory or make_client_factory(args.profile))
    except ScriptError as exc:
        print(f"::error::{redact(str(exc))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, which can show ARNs or the bucket name.
        print(f"::error::ownership check failed: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())

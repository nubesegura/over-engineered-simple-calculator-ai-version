#!/usr/bin/env python3
"""Deploy and destroy of dev with Terraform, unit by unit through Terragrunt.

One call runs one group of units, inside one AWS session and its time limit:

    python aws/scripts/tf_deploy.py deploy --env dev --mode deploy|review-only --group platform|agent|edge
    python aws/scripts/tf_deploy.py destroy --env dev --mode plan|destroy --group edge|agent|platform|network
        [--wait-interfaces --job-started <epoch seconds>]

Deploy groups, in this order (limit in minutes): `platform` (25: security, network, data, scheduler), `agent`
(50) and `edge` (25: NAT on, then the API). Destroy groups, in this order: `edge` (25), `agent` (50), `platform`
(25: scheduler, data, security) and `network` (45). `review-only` and destroy `plan` also take `--group all`.

Per unit: saved plan, guard (`tf_guard`), apply of that same file. The plan is never printed or kept: only the
action, address and type of each change, and the filtered error line of a failed command. `review-only` and
destroy `plan` apply nothing. A unit that is not written yet is skipped and named. Five minutes before the limit of
the group, Terragrunt gets one interrupt so that Terraform saves its state and releases the lock; the next run
continues from there. A locked state stops the run: nothing is ever unlocked automatically.

Agent unit: before its plan, a `live` endpoint that exists in AWS and not in the state stops a deploy
(`review-only` only reports it). A failed apply is planned, checked and applied once more when 15 minutes of the
group are left. After the apply, `live` must be on the harness version: one update call repairs it (`tf_harness`),
never in `review-only`. The destroy deletes an untracked `live` before the unit.

Destroy: every step first checks the shared alias, turns the NAT off when one is live and reports blockers
(`cfn_destroy.clear_the_way`); the `edge` step also applies the margin to the morning NAT schedule. The network
release is retried in the workflow: `--wait-interfaces` waits for the late network interfaces of the harness and
starts only when 50 minutes of the 270 of the job are left.

Needs `RUNNER_TEMP` and, non-empty, TG_STATE_BUCKET, AWS_ACCOUNT_ID, SUPPORT_EMAIL, WEB_ORIGIN,
COGNITO_USER_POOL_ID and COGNITO_APP_CLIENT_ID; their values are never printed. Sets TG_ALLOW_MOCKS (true only in
`review-only`) and TG_DESTROY (true only in a destroy) for the units.

Exit codes: 0 done; 1 refused, failed or stopped at the limit (the message names the cause); 2 wrong arguments.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

import cfn_destroy
import ensure_nat
import tf_guard
import tf_harness
import tf_package
from iac_common import (
    AWS_ROOT,
    ClientFactory,
    Emit,
    ScriptError,
    Sleep,
    append_lines,
    aws_error,
    make_client_factory,
    print_line,
    redact,
)
from mask import Masker
from tf_state_checks import STATE_REGION, list_state_keys, managed_resources, read_state_bucket, state_prefix

ENVIRONMENTS_ROOT = AWS_ROOT / "terraform" / "environments"
ENV = "dev"
REGION = "us-east-2"
UNIT_PATHS = {
    "platform/security": f"{REGION}/platform/security",
    "platform/network": f"{REGION}/platform/network",
    "platform/data": f"{REGION}/platform/data",
    "services/scheduler": f"{REGION}/services/scheduler",
    "services/agent": f"{REGION}/services/agent",
    "edge/api": f"{REGION}/edge/api",
}
# group -> (limit in minutes, units in the order they run)
DEPLOY_GROUPS: dict[str, tuple[int, tuple[str, ...]]] = {
    "platform": (25, ("platform/security", "platform/network", "platform/data", "services/scheduler")),
    "agent": (50, ("services/agent",)),
    "edge": (25, ("edge/api",)),
}
DESTROY_GROUPS: dict[str, tuple[int, tuple[str, ...]]] = {
    "edge": (25, ("edge/api",)),
    "agent": (50, ("services/agent",)),
    "platform": (25, ("services/scheduler", "platform/data", "platform/security")),
    "network": (45, ("platform/network",)),
}
REQUIRED_VARIABLES = (
    "TG_STATE_BUCKET",
    "AWS_ACCOUNT_ID",
    "SUPPORT_EMAIL",
    "WEB_ORIGIN",
    "COGNITO_USER_POOL_ID",
    "COGNITO_APP_CLIENT_ID",
)
STOP_MARGIN_MINUTES = 5  # the interrupt comes this long before the limit of the group
STOP_GRACE_SECONDS = 240  # for Terraform to stop by itself before it is killed
DESTROY_JOB_MINUTES = 270
CYCLE_MINUTES = 50  # a network cycle starts only with this much of the job left
INTERFACE_POLL_SECONDS = 60
INTERFACE_MAX_POLLS = 25
AGENT_UNIT = "services/agent"
SECOND_PASS_MINUTES = 15
HARNESS_NAME = tf_harness.harness_name(ENV)
RUNTIME_LOG_PREFIX = f"/aws/bedrock-agentcore/runtimes/harness_{HARNESS_NAME}-"
MAX_PAGES = 20
_ERROR = re.compile(r"Error: (?!execution halted)(.+)")
_EMAIL = re.compile(r"\S*@\S*")
# The logs are public: network resource ids and key ids (UUID or multi-region) are hidden too.
_RESOURCE_ID = re.compile(
    r"\b(?:(?:vpc|subnet|sg|sgr|eni|rtb|rtbassoc|vpce|nat|eipalloc|igw)-[0-9a-f]{8,}|mrk-[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\b"
)
_DENIED = re.compile(r"AccessDenied|Forbidden|StatusCode: 403")

Clock = Callable[[], float]


class CommandError(ScriptError):
    """A Terragrunt command ended by itself with an error (not stopped at the limit or by a cancel)."""


class ApplyError(ScriptError):
    """The apply of a checked plan failed."""


@dataclass
class Run:
    """What one call shares across its units."""

    environ: Mapping[str, str]
    emit: Emit
    deadline: float  # epoch seconds at which Terraform is interrupted
    environments_root: Path = ENVIRONMENTS_ROOT
    clock: Clock = time.time
    grace: float = STOP_GRACE_SECONDS
    manifest: Path = AWS_ROOT / tf_package.OUTPUT_DIR / f"artifacts-{ENV}.json"


def _artifact_buckets(manifest: Path) -> tuple[str, ...]:
    """The bucket names of the package manifest; none when it is not there (a destroy builds no package)."""
    try:
        artifacts = json.loads(manifest.read_text(encoding="utf-8"))["artifacts"]
        return tuple(str(item["bucket"]) for item in artifacts.values())
    except OSError, ValueError, KeyError, TypeError, AttributeError:
        return ()


def _filtered(run: Run, text: str) -> str:
    """One line of another tool without values of the run, ARNs, resource or account ids or e-mail addresses."""
    hidden = tuple(run.environ.get(name, "").strip() for name in REQUIRED_VARIABLES)
    hidden += _artifact_buckets(run.manifest)
    return _RESOURCE_ID.sub("***", _EMAIL.sub("***", redact(text, hidden)))[:200]


def _failure(run: Run, stderr: str) -> str:
    if "Error acquiring the state lock" in stderr:
        if _DENIED.search(stderr):
            return "owner action: account baseline (state write or lock denied)"
        return (
            "the state is locked. Check that no run is active; only the owner approves "
            "`terraform force-unlock`, nothing is unlocked automatically"
        )
    found = _ERROR.search(stderr)
    return _filtered(run, found.group(1).strip()) if found else "no error summary available"


def terragrunt(run: Run, unit: str, *arguments: str) -> str:
    """Run one Terragrunt command of a unit; at the deadline it is interrupted and left to stop by itself."""
    remaining = run.deadline - run.clock()
    what = f"{arguments[0]} of {unit}"
    if remaining <= 0:
        raise ScriptError(f"stopped at the time limit before the {what}: run again to continue")
    folder = run.environments_root / ENV / UNIT_PATHS[unit]
    command = ["terragrunt", "--working-dir", str(folder), "--non-interactive", *arguments]
    # A session of its own: the signal goes to Terragrunt alone, which forwards it once. A second interrupt would
    # make Terraform quit without saving the state.
    try:
        process = subprocess.Popen(  # noqa: S603
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=dict(run.environ),
            start_new_session=True,
        )
    except OSError as exc:
        raise ScriptError(f"terragrunt could not be run ({type(exc).__name__})") from exc
    try:
        stdout, stderr = process.communicate(timeout=remaining)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        run.emit(f"interrupting the {what}: waiting for Terraform to stop")
        if isinstance(exc, KeyboardInterrupt):
            # A cancelled job is killed within seconds, so a clean stop is not guaranteed: a lock can be left,
            # and it stops the next run. The saved plan is removed first, while there is still time.
            for argument in arguments:
                if argument.endswith(".tfplan"):
                    Path(argument.removeprefix("-out=")).unlink(missing_ok=True)
        process.send_signal(signal.SIGINT)
        try:
            process.communicate(timeout=run.grace)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise ScriptError(f"the {what} did not stop and was killed: its state may be locked") from exc
        raise ScriptError(f"stopped at the time limit or by a cancel in the {what}: run again to continue") from exc
    if process.returncode != 0:
        raise CommandError(f"the {what} failed (exit {process.returncode}): {_failure(run, stderr)}")
    return stdout


def plan_and_apply(
    run: Run, unit: str, folder: Path, policy: tf_guard.Policy, *, apply: bool, destroy: bool = False
) -> None:
    """Saved plan, guard and, when `apply`, the apply of that same file."""
    plan_file = folder / f"{unit.replace('/', '-')}.tfplan"
    options = ["-destroy"] if destroy else []
    terragrunt(run, unit, "plan", "-input=false", "-no-color", *options, f"-out={plan_file}")
    rendered = terragrunt(run, unit, "show", "-json", "-no-color", str(plan_file))
    try:
        plan = tf_guard.read_plan(io.BytesIO(rendered.encode("utf-8")))
        refused = tf_guard.refusals(plan, policy, unit, destroy)
    except tf_guard.GuardInputError as exc:
        raise ScriptError(f"the guard cannot read the plan of {unit}: {exc}") from exc
    for line in tf_guard.summary(plan):
        run.emit(f"{unit}: {line}")
    if refused:
        for line in refused:
            run.emit(f"{unit}: REFUSED: {line}")
        hint = ""
        if any(change.reason == "replace_because_tainted" for change in plan.changes):
            hint = ". A creation failed: unless the guard allows it, the way out is Destroy DEV and a new deploy"
        raise ScriptError(f"the guard refused the plan of {unit}{hint}")
    if apply:
        try:
            terragrunt(run, unit, "apply", "-input=false", "-no-color", str(plan_file))
        except CommandError as exc:
            raise ApplyError(str(exc)) from exc
    run.emit(f"{unit}: {'applied' if apply else 'planned, nothing applied'}")


def _written(run: Run, unit: str) -> bool:
    return (run.environments_root / ENV / UNIT_PATHS[unit] / "terragrunt.hcl").is_file()


def _selected(groups: Mapping[str, tuple[int, tuple[str, ...]]], group: str) -> tuple[int, list[str]]:
    """Limit and units of a group; `all` (read-only modes) is every group in order."""
    if group == "all":
        return sum(limit for limit, _ in groups.values()), [unit for _, units in groups.values() for unit in units]
    limit, units = groups[group]
    return limit, list(units)


def endpoint_in_state(factory: ClientFactory, emit: Emit) -> bool:
    """Whether the state of the agent unit holds the harness endpoint."""
    bucket = read_state_bucket(factory, emit)
    s3 = factory("s3", STATE_REGION)
    for key in list_state_keys(s3, bucket, f"{state_prefix(ENV)}{REGION}/{AGENT_UNIT}/"):
        try:
            resources = json.load(s3.get_object(Bucket=bucket, Key=key)["Body"])["resources"]
            if any(item.get("type") == tf_harness.ENDPOINT_TYPE for item in resources):
                return True
        except (ClientError, BotoCoreError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ScriptError(f"cannot read the state of {AGENT_UNIT} ({type(exc).__name__})") from exc
    return False


def untracked_endpoint(run: Run, factory: ClientFactory) -> str | None:
    """The harness id when `live` exists in AWS and Terraform does not know it (a creation that was cut)."""
    control = factory("bedrock-agentcore-control", REGION)
    harness_id = tf_harness.find_harness(control, ENV)
    if harness_id is None or tf_harness.read_endpoint(control, harness_id) is None:
        return None
    return None if endpoint_in_state(factory, run.emit) else harness_id


def deploy_agent(
    run: Run, folder: Path, policy: tf_guard.Policy, *, apply: bool, factory: ClientFactory, sleep: Sleep
) -> None:
    """The agent unit: plan and apply (twice at most), then the endpoint comparison."""

    def checked_pass() -> None:
        if untracked_endpoint(run, factory):
            found = "the harness endpoint `live` exists in AWS and is not in the Terraform state"
            if apply:
                raise ScriptError(f"{found}: run Destroy DEV, which deletes it, and deploy again")
            # A review must also work while the other tool owns the environment.
            run.emit(f"preview: {found}; a deploy would stop here")
        plan_and_apply(run, AGENT_UNIT, folder, policy, apply=apply)

    try:
        checked_pass()
    except ApplyError as exc:
        if run.deadline - run.clock() < SECOND_PASS_MINUTES * 60:
            raise ScriptError(
                f"{exc}. Less than {SECOND_PASS_MINUTES} minutes of the group are left: run again to continue"
            ) from exc
        run.emit(f"{exc}. Planning, checking and applying {AGENT_UNIT} once more")
        checked_pass()
    if apply:
        tf_harness.sync_endpoint(
            factory("bedrock-agentcore-control", REGION),
            run.emit,
            sleep=sleep,
            clock=run.clock,
            deadline=run.deadline,
            env=ENV,
        )


def deploy(
    run: Run,
    mode: str,
    group: str,
    *,
    factory: ClientFactory,
    policy: tf_guard.Policy,
    sleep: Sleep = time.sleep,
) -> None:
    """Plan, guard and apply the units of a group; `review-only` applies nothing."""
    apply = mode == "deploy"
    if not apply:
        run.emit("preview: the values of units that do not exist yet are placeholders")
    with tempfile.TemporaryDirectory(prefix="tf-deploy-", dir=run.environ["RUNNER_TEMP"]) as folder:
        for unit in _selected(DEPLOY_GROUPS, group)[1]:
            if not _written(run, unit):
                run.emit(f"{unit}: not written yet, skipped")
                continue
            if apply and unit == "edge/api":
                # The scheduler unit is applied before this one: a missing function is an error, not a first deploy.
                ensure_nat.ensure_nat(
                    ENV, ec2_client=factory("ec2", REGION), lambda_client=factory("lambda", REGION), required=True
                )
            if unit == AGENT_UNIT:
                deploy_agent(run, Path(folder), policy, apply=apply, factory=factory, sleep=sleep)
            else:
                plan_and_apply(run, unit, Path(folder), policy, apply=apply)


def state_counts(factory: ClientFactory, emit: Emit) -> dict[str, int]:
    """Unit -> managed resources of its state, read from the bucket: no dependency of a unit is evaluated."""
    bucket = read_state_bucket(factory, emit)
    s3 = factory("s3", STATE_REGION)
    prefix = state_prefix(ENV)
    return {
        key.removeprefix(prefix).rsplit("/", 1)[0].removeprefix(f"{REGION}/"): managed_resources(s3, bucket, key)
        for key in list_state_keys(s3, bucket, prefix)
    }


def confirm_harness_gone(factory: ClientFactory, emit: Emit) -> None:
    """AWS is asked directly (the provider reads "access denied" as deleted); then its runtime log groups go."""
    control = factory("bedrock-agentcore-control", REGION)
    logs = factory("logs", REGION)
    if tf_harness.find_harness(control, ENV) is not None:
        raise ScriptError("the harness still exists after the destroy of services/agent: run Destroy DEV again")
    try:
        # One page is enough: the service creates a group or two, and the leftover check reports any other.
        for group in logs.describe_log_groups(logGroupNamePrefix=RUNTIME_LOG_PREFIX)["logGroups"]:
            logs.delete_log_group(logGroupName=group["logGroupName"])
            emit("removed a runtime log group left by the harness")
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot confirm that the harness is gone: {aws_error(exc)}") from exc


def _late_interfaces(factory: ClientFactory) -> int:
    """Network interfaces in the VPC that no resource of the network unit removes (those of the harness)."""
    ec2 = factory("ec2", REGION)
    try:
        vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [f"vpc-useast2-oecalc-ai-{ENV}"]}])["Vpcs"]
        if not vpcs:
            return 0
        found = ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpcs[0]["VpcId"]]}])
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the network interfaces: {aws_error(exc)}") from exc
    return sum(1 for item in found["NetworkInterfaces"] if item.get("InterfaceType") != "vpc_endpoint")


def wait_for_interfaces(run: Run, factory: ClientFactory, sleep: Sleep) -> None:
    """Read-only wait; after the last poll the apply is tried anyway and its failure says what is left."""
    for _ in range(INTERFACE_MAX_POLLS):
        left = _late_interfaces(factory)
        if not left or run.clock() >= run.deadline:
            return
        run.emit(f"waiting for AWS to release {left} network interface(s)")
        sleep(INTERFACE_POLL_SECONDS)


def destroy(
    run: Run,
    mode: str,
    group: str,
    *,
    factory: ClientFactory,
    policy: tf_guard.Policy,
    sleep: Sleep = time.sleep,
    wait_interfaces: bool = False,
    aws_root: Path = AWS_ROOT,
) -> None:
    """One destroy step (or the whole plan): checks and NAT first, then each unit from a checked destroy plan."""
    cfn_destroy.clear_the_way(
        ENV,
        mode=mode,
        region=REGION,
        factory=factory,
        emit=run.emit,
        sleep=sleep,
        masker=Masker(run.emit),
        check_margin=group == "edge",
        aws_root=aws_root,
    )
    counts = state_counts(factory, run.emit)
    units = _selected(DESTROY_GROUPS, group)[1]
    with tempfile.TemporaryDirectory(prefix="tf-destroy-", dir=run.environ["RUNNER_TEMP"]) as folder:
        for unit in units:
            if not counts.get(unit):
                run.emit(f"{unit}: nothing in the state")
                continue
            if not _written(run, unit):
                raise ScriptError(f"{unit} has resources in its state but no unit in this commit")
            if wait_interfaces:
                wait_for_interfaces(run, factory, sleep)
            # Only with resources in the state: the harness of another tool is never touched.
            if unit == AGENT_UNIT and (harness_id := untracked_endpoint(run, factory)):
                if mode == "destroy":
                    control = factory("bedrock-agentcore-control", REGION)
                    tf_harness.delete_endpoint(control, harness_id, sleep=sleep, clock=run.clock, deadline=run.deadline)
                    run.emit("deleted the live endpoint that was not in the state")
                else:
                    run.emit("destroy would first delete the live endpoint that is not in the state")
            try:
                plan_and_apply(run, unit, Path(folder), policy, apply=mode == "destroy", destroy=True)
            except ScriptError as exc:
                if unit != "platform/network":
                    raise
                try:
                    left = (
                        f"Left: {state_counts(factory, run.emit).get(unit, 0)} resource(s) in the state of {unit}, "
                        f"{_late_interfaces(factory)} network interface(s) not yet released"
                    )
                except ScriptError as unread:
                    left = f"What is left cannot be read ({unread})"
                raise ScriptError(f"{exc}. {left}") from exc
    if mode == "destroy" and group == "agent":
        confirm_harness_gone(factory, run.emit)


def check_environment(environ: Mapping[str, str]) -> None:
    """Every value the units need is there; an empty one would plan deletions. Only names are reported."""
    missing = [name for name in (*REQUIRED_VARIABLES, "RUNNER_TEMP") if not environ.get(name, "").strip()]
    if missing:
        raise ScriptError(f"missing or empty variables: {', '.join(missing)}")


def deadline_for(command: str, group: str, *, job_started: float | None, clock: Clock) -> float:
    """When Terraform is interrupted: the limit of the group less the stop margin."""
    now = clock()
    limit, _ = _selected(DEPLOY_GROUPS if command == "deploy" else DESTROY_GROUPS, group)
    if job_started is not None:
        left = job_started + DESTROY_JOB_MINUTES * 60 - now
        if left < CYCLE_MINUTES * 60:
            raise ScriptError(f"less than {CYCLE_MINUTES} minutes of the job are left: run Destroy DEV again")
    return now + (limit - STOP_MARGIN_MINUTES) * 60


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name, modes, groups in (
        ("deploy", ("deploy", "review-only"), DEPLOY_GROUPS),
        ("destroy", ("plan", "destroy"), DESTROY_GROUPS),
    ):
        command = commands.add_parser(name)
        command.add_argument("--env", required=True, choices=(ENV,))
        command.add_argument("--mode", required=True, choices=modes)
        command.add_argument("--group", required=True, choices=(*groups, "all"))
        command.add_argument("--profile")
        if name == "destroy":
            command.add_argument("--wait-interfaces", action="store_true")
            command.add_argument("--job-started", type=float)
    return parser


def _cancel(*_: object) -> None:
    """Turn the first cancel signal into the interrupt path; later ones are ignored so Terraform gets one stop."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def main(
    argv: Sequence[str] | None = None,
    factory: ClientFactory | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    environments_root: Path = ENVIRONMENTS_ROOT,
    clock: Clock = time.time,
) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
        waiting = args.command == "destroy" and args.wait_interfaces
        if args.group == "all" and args.mode in ("deploy", "destroy"):
            parser.error("--group all is for review-only and plan: each step needs its own session")
        if waiting and (args.group != "network" or args.job_started is None):
            parser.error("--wait-interfaces needs --group network and --job-started")
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    lines: list[str] = []
    masker = Masker(print_line)

    def emit(line: str) -> None:
        # A mask command must reach the runner unchanged, and never the summary.
        if not line.startswith("::"):
            line = redact(masker.scrub(line))
            lines.append(line)
        print_line(line)

    variables = dict(os.environ if environ is None else environ)
    previous = {number: signal.signal(number, _cancel) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        check_environment(variables)
        masker.mask_many((variables[name] for name in REQUIRED_VARIABLES), always=True)
        variables["TG_ALLOW_MOCKS"] = "true" if args.mode == "review-only" else "false"
        variables["TG_DESTROY"] = "true" if args.command == "destroy" else "false"
        job_started = args.job_started if waiting else None
        run = Run(
            variables,
            emit,
            deadline_for(args.command, args.group, job_started=job_started, clock=clock),
            environments_root,
            clock,
        )
        policy = tf_guard.load_policy()
        clients = factory or make_client_factory(args.profile)
        if args.command == "deploy":
            deploy(run, args.mode, args.group, factory=clients, policy=policy)
        else:
            destroy(run, args.mode, args.group, factory=clients, policy=policy, wait_interfaces=waiting)
    except (ScriptError, tf_guard.GuardInputError) as exc:
        print(f"::error::{redact(masker.scrub(str(exc)))}", file=sys.stderr)
        lines.append(f"stopped: {redact(masker.scrub(str(exc)))}")
        code = 1
    except KeyboardInterrupt:
        print(f"::error::terraform {args.command} cancelled", file=sys.stderr)
        code = 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, which can show ARNs, values or the bucket name.
        print(f"::error::terraform {args.command} failed: unexpected {type(exc).__name__}", file=sys.stderr)
        code = 1
    else:
        code = 0
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    title = f"### Terraform {args.command} ({args.mode}, group {args.group})"
    append_lines(variables.get("GITHUB_STEP_SUMMARY"), [title, *(f"- {line}" for line in lines)])
    return code


if __name__ == "__main__":
    sys.exit(main())

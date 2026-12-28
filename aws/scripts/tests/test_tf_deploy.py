"""Terraform deploy and destroy: fakes for the flow, and two proofs with real Terraform on a local state."""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_cfn_destroy import NOON, RECORD, World
from test_tf_state_checks import BUCKET, FakeState

import tf_deploy
import tf_guard
from ensure_nat import check_destroy_margin
from fakes import FakeFactory, Output
from iac_common import AWS_ROOT, ScriptError, read_registry
from tf_state_checks import BUCKET_PARAMETER

VARIABLES = {
    "TG_STATE_BUCKET": BUCKET,
    "AWS_ACCOUNT_ID": "123456789012",
    "SUPPORT_EMAIL": "owner@example.com",
    "WEB_ORIGIN": "https://web.example.com",
    "COGNITO_USER_POOL_ID": "us-east-2_AbCdEf123",
    "COGNITO_APP_CLIENT_ID": "client123456789",
}
KEY = "over-engineered-simple-calculator-ai-version/dev/us-east-2/{}/terraform.tfstate"
SECURITY = "platform/security"
CREATE = {"type": "aws_sns_topic", "address": "aws_sns_topic.this", "change": {"actions": ["create"]}}
DELETE = CREATE | {"change": {"actions": ["delete"]}}


def unit_tree(root: Path, *, without: str = "") -> Path:
    for unit in sorted(set(tf_deploy.UNIT_PATHS) - {without}):
        folder = root / "dev" / tf_deploy.UNIT_PATHS[unit]
        folder.mkdir(parents=True)
        (folder / "terragrunt.hcl").write_text("", encoding="utf-8")
    return root


def make_run(root: Path, emit: Output, seconds: float = 600, **variables: str) -> tf_deploy.Run:
    environ = {**VARIABLES, "RUNNER_TEMP": str(root), **variables}
    return tf_deploy.Run(environ, emit, time.time() + seconds, root)


class FakeTerragrunt:
    """Records the commands and answers `show` with a plan of one change."""

    def __init__(self, change: dict[str, Any]) -> None:
        self.change = change
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def __call__(self, run: tf_deploy.Run, unit: str, *arguments: str) -> str:
        self.calls.append((unit, arguments))
        held = {"type": self.change["type"], "address": self.change["address"]}
        prior = {"values": {"root_module": {"resources": [held]}}}
        return json.dumps({"format_version": "1.2", "resource_changes": [self.change], "prior_state": prior})

    def commands(self) -> list[str]:
        return [arguments[0] for _, arguments in self.calls]


def one_platform_unit(monkeypatch: pytest.MonkeyPatch) -> None:
    """The platform group with its first unit only, so that a test follows one plan."""
    monkeypatch.setitem(tf_deploy.DEPLOY_GROUPS, "platform", (25, (SECURITY,)))


def fake_terragrunt(monkeypatch: pytest.MonkeyPatch, change: dict[str, Any] = CREATE) -> FakeTerragrunt:
    fake = FakeTerragrunt(change)
    monkeypatch.setattr(tf_deploy, "terragrunt", fake)
    one_platform_unit(monkeypatch)
    return fake


def deploy(run: tf_deploy.Run, mode: str = "deploy") -> None:
    tf_deploy.deploy(run, mode, "platform", factory=FakeFactory(), policy=tf_guard.load_policy())


def test_only_the_checked_plan_file_is_applied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake, out = fake_terragrunt(monkeypatch), Output()
    deploy(make_run(unit_tree(tmp_path), out))
    plan, show, apply = (arguments for _, arguments in fake.calls)
    assert plan[-1] == f"-out={apply[-1]}" and show[-1] == apply[-1]


def test_review_only_applies_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_terragrunt(monkeypatch)
    deploy(make_run(unit_tree(tmp_path), Output()), "review-only")
    assert fake.commands() == ["plan", "show"]


def test_a_refused_plan_is_not_applied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake, out = fake_terragrunt(monkeypatch, DELETE), Output()
    with pytest.raises(ScriptError, match="the guard refused"):
        deploy(make_run(unit_tree(tmp_path), out))
    assert "apply" not in fake.commands()


def test_a_missing_variable_stops_before_any_command_and_no_value_is_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = fake_terragrunt(monkeypatch)
    argv = ["deploy", "--env", "dev", "--mode", "deploy", "--group", "platform"]
    environ = {**VARIABLES, "RUNNER_TEMP": str(tmp_path), "SUPPORT_EMAIL": " "}
    assert tf_deploy.main(argv, FakeFactory(), environ=environ, environments_root=tmp_path) == 1
    error = capsys.readouterr().err
    assert ("SUPPORT_EMAIL" in error, "example.com" in error, fake.calls) == (True, False, [])


def test_the_summary_of_a_run_holds_changes_and_no_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_terragrunt(monkeypatch)
    summary = tmp_path / "summary.md"
    environ = {**VARIABLES, "RUNNER_TEMP": str(tmp_path), "GITHUB_STEP_SUMMARY": str(summary)}
    argv = ["deploy", "--env", "dev", "--mode", "review-only", "--group", "platform"]
    root = unit_tree(tmp_path)
    assert tf_deploy.main(argv, FakeFactory(), environ=environ, environments_root=root) == 0
    written = summary.read_text(encoding="utf-8")
    assert "create aws_sns_topic.this" in written
    assert not [value for value in VARIABLES.values() if value in written]


@pytest.mark.parametrize("mode", ["deploy", "review-only"])
def test_a_missing_unit_stops_before_any_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    fake = fake_terragrunt(monkeypatch)
    with pytest.raises(ScriptError, match="missing units, nothing was planned or applied: edge/api"):
        deploy(make_run(unit_tree(tmp_path, without="edge/api"), Output()), mode)
    assert fake.calls == []


@pytest.mark.parametrize(
    "argv",
    [
        ["deploy", "--env", "dev", "--mode", "deploy", "--group", "all"],
        ["destroy", "--env", "dev", "--mode", "destroy", "--group", "edge", "--wait-interfaces"],
        ["deploy", "--env", "prod", "--mode", "deploy", "--group", "edge"],
    ],
)
def test_wrong_arguments_exit_two(argv: list[str]) -> None:
    assert tf_deploy.main(argv, FakeFactory(), environ=VARIABLES) == 2


def test_the_error_line_is_filtered_and_a_locked_state_is_named(tmp_path: Path) -> None:
    run = make_run(tmp_path, Output())
    stderr = f"x STDERR terraform: Error: no {BUCKET} for owner@example.com arn:aws:iam::123456789012:role/r\nmore"
    assert tf_deploy._failure(run, stderr) == "no *** for *** ***"
    assert "force-unlock" in tf_deploy._failure(run, "Error: Error acquiring the state lock")
    denied = "Error: Error acquiring the state lock\nAccessDenied"
    assert "account baseline" in tf_deploy._failure(run, denied)


def test_the_artifacts_bucket_is_hidden_in_an_error_line(tmp_path: Path) -> None:
    run = make_run(tmp_path, Output())
    run.manifest = tmp_path / "artifacts-dev.json"
    run.manifest.write_text(json.dumps({"artifacts": {"nl-api": {"bucket": "bucket-code-1"}}}), encoding="utf-8")
    assert tf_deploy._failure(run, "Error: no key in bucket-code-1") == "no key in ***"


def test_a_cancel_forwards_one_stop_and_removes_the_saved_plan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = tmp_path / "terragrunt"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, signal, sys, time\n"
        f"folder = pathlib.Path({str(tmp_path)!r})\n"
        "plan = pathlib.Path(sys.argv[-1].removeprefix('-out='))\n"
        "def stop(*_):\n"
        "    (folder / 'stopped').write_text(f'{plan.exists()}')\n"
        "    sys.exit(1)\n"
        "signal.signal(signal.SIGINT, stop)\n"
        "plan.write_text('plan')\n"
        "(folder / 'started').touch()\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    def cancel() -> None:
        for _ in range(100):
            if (tmp_path / "started").exists():
                os.kill(os.getpid(), signal.SIGTERM)
                return
            time.sleep(0.1)

    environ = {**VARIABLES, "RUNNER_TEMP": str(tmp_path), "PATH": str(tmp_path)}
    argv = ["deploy", "--env", "dev", "--mode", "deploy", "--group", "platform"]
    before = signal.getsignal(signal.SIGTERM)
    canceller = threading.Thread(target=cancel)
    canceller.start()
    code = tf_deploy.main(argv, FakeFactory(), environ=environ, environments_root=unit_tree(tmp_path))
    canceller.join()
    assert (code, (tmp_path / "stopped").read_text(), signal.getsignal(signal.SIGTERM)) == (1, "False", before)
    assert "by a cancel" in capsys.readouterr().err
    assert list(tmp_path.glob("tf-deploy-*")) == []


def test_the_network_apply_error_survives_a_failed_read_of_what_is_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noon: None
) -> None:
    world = DestroyWorld({KEY.format("platform/network"): [{"mode": "managed"}]})

    def failing(*_: object, **__: object) -> None:
        world.state.errors["list_objects_v2"] = "AccessDenied"
        raise ScriptError("the apply failed: DependencyViolation")

    monkeypatch.setattr(tf_deploy, "plan_and_apply", failing)
    with pytest.raises(ScriptError, match="DependencyViolation.*cannot be read"):
        destroy(world, unit_tree(tmp_path), "destroy", "network")


def test_the_state_key_of_the_units_names_the_repository_of_the_registry() -> None:
    hcl = (AWS_ROOT / "terraform" / "environments" / "root.hcl").read_text(encoding="utf-8")
    assert re.findall(r'^\s*key\s*=\s*"([^"/]+)/', hcl, re.MULTILINE) == [read_registry()["repository"]]


class DestroyWorld(World):
    """The destroy fakes of the CloudFormation path plus the VPC and the state bucket found by the Terraform one."""

    def __init__(self, states: dict[str, list[dict[str, str]]] | None = None) -> None:
        super().__init__()
        self.parameters[BUCKET_PARAMETER] = BUCKET
        self.state = FakeState(states)
        self.harnesses: list[dict[str, str]] = []
        self.removed: list[str] = []

    def describe_vpcs(self, **kwargs: Any) -> dict[str, Any]:
        return {"Vpcs": [{"VpcId": "vpc-0fake000000000001"}]}

    def list_harnesses(self, **kwargs: Any) -> dict[str, Any]:
        return {"harnesses": self.harnesses}

    def describe_log_groups(self, **kwargs: Any) -> dict[str, Any]:
        return {"logGroups": [{"logGroupName": kwargs["logGroupNamePrefix"] + "live"}]}

    def delete_log_group(self, **kwargs: Any) -> None:
        self.removed.append(kwargs["logGroupName"])

    def factory(self) -> FakeFactory:
        fake = super().factory()
        fake.clients |= {"s3": self.state, "bedrock-agentcore-control": self, "logs": self}
        return fake


def destroy(world: DestroyWorld, root: Path, mode: str, group: str) -> None:
    tf_deploy.destroy(
        make_run(root, Output()),
        mode,
        group,
        factory=world.factory(),
        policy=tf_guard.load_policy(),
        sleep=lambda _s: None,
    )


@pytest.fixture
def noon(monkeypatch: pytest.MonkeyPatch) -> None:
    margin = check_destroy_margin
    monkeypatch.setattr(
        "cfn_destroy.check_destroy_margin", lambda env, root, clock, tool: margin(env, root, lambda: NOON, tool)
    )


def test_destroy_plan_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noon: None) -> None:
    fake = fake_terragrunt(monkeypatch, DELETE)
    world = DestroyWorld({KEY.format(SECURITY): [{"mode": "managed"}]})
    destroy(world, unit_tree(tmp_path), "plan", "all")
    assert (fake.commands(), world.events) == (["plan", "show"], [])
    assert "-destroy" in fake.calls[0][1]


def test_destroy_turns_the_nat_off_again_even_when_the_unit_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, noon: None
) -> None:
    fake, world = fake_terragrunt(monkeypatch), DestroyWorld()
    destroy(world, tmp_path, "destroy", "agent")
    assert (world.events[0], fake.calls) == ("nat_off", [])
    assert world.removed == [tf_deploy.RUNTIME_LOG_PREFIX + "live"]


def test_a_harness_still_listed_fails_the_agent_step(tmp_path: Path, noon: None) -> None:
    world = DestroyWorld()
    world.harnesses = [{"harnessName": tf_deploy.HARNESS_NAME, "harnessId": "h-1"}]
    with pytest.raises(ScriptError, match="harness still exists"):
        destroy(world, tmp_path, "destroy", "agent")
    assert world.removed == []


def test_the_shared_alias_refuses_before_the_nat_is_touched(tmp_path: Path, noon: None) -> None:
    world = DestroyWorld()
    pointer = world.parameters["/oecalc/dev/api-backends/ai/dns-name"]
    world.parameters[RECORD] = json.dumps({"alias": {"dns_name": pointer}})
    with pytest.raises(ScriptError, match="alias still points"):
        destroy(world, tmp_path, "destroy", "edge")
    assert world.events == []


def test_the_wait_for_interfaces_has_a_maximum_number_of_polls(tmp_path: Path) -> None:
    class Held(DestroyWorld):
        def describe_network_interfaces(self, **kwargs: Any) -> dict[str, Any]:
            return {"NetworkInterfaces": [{"InterfaceType": "interface"}, {"InterfaceType": "vpc_endpoint"}]}

    waits: list[float] = []
    out = Output()
    tf_deploy.wait_for_interfaces(make_run(tmp_path, out), Held().factory(), waits.append)
    assert len(waits) == tf_deploy.INTERFACE_MAX_POLLS
    assert "waiting for AWS to release 1 network interface(s)" in out.lines


def test_a_network_cycle_needs_fifty_minutes_of_the_job() -> None:
    def deadline(minutes_used: int) -> float:
        return tf_deploy.deadline_for("destroy", "network", job_started=0, clock=lambda: minutes_used * 60)

    assert deadline(220) == (220 + 40) * 60
    with pytest.raises(ScriptError, match="run Destroy DEV again"):
        deadline(221)


# --------------------------------------------------------------------------------------------------
# Proofs with real Terraform and Terragrunt: local state, built-in resources only
# --------------------------------------------------------------------------------------------------

real = pytest.mark.skipif(
    not (shutil.which("terraform") and shutil.which("terragrunt")),
    reason="the proofs need the terraform and terragrunt binaries",
)


@pytest.fixture
def scratch() -> Iterator[Path]:
    """A folder that is removed at once: Terragrunt leaves a cache in it."""
    with tempfile.TemporaryDirectory(prefix="tf-proof-") as folder:
        yield Path(folder)


@real
def test_clean_stop_keeps_the_state_and_a_held_lock_stops_the_next_run(
    scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    one_platform_unit(monkeypatch)
    unit = unit_tree(scratch) / "dev" / tf_deploy.UNIT_PATHS[SECURITY]
    (unit / "main.tf").write_text(
        'variable "seconds" {\n  type = number\n}\n'
        'resource "terraform_data" "first" {\n}\n'
        'resource "terraform_data" "slow" {\n  depends_on = [terraform_data.first]\n'
        '  provisioner "local-exec" {\n    command = "exec sleep ${var.seconds}"\n  }\n}\n',
        encoding="utf-8",
    )
    environ = {**VARIABLES, "RUNNER_TEMP": str(scratch), "PATH": os.environ["PATH"], "HOME": str(scratch)}

    def run(seconds: float, sleep: int) -> tf_deploy.Run:
        return tf_deploy.Run(environ | {"TF_VAR_seconds": str(sleep)}, out, time.time() + seconds, scratch)

    def state() -> list[str]:
        return tf_deploy.terragrunt(run(60, 0), SECURITY, "state", "list").split()

    out = Output()
    started = time.time()
    with pytest.raises(ScriptError, match="stopped at the time limit or by a cancel in the apply"):
        deploy(run(10, 120))
    assert time.time() - started < 60  # Terraform stopped by itself, long before the 120 s of the resource
    assert state() == ["terraform_data.first", "terraform_data.slow"]
    assert list(scratch.rglob(".terraform.tfstate.lock.info")) == []

    # The interrupted creation is tainted: the guard accepts that only for the four types of the design.
    with pytest.raises(ScriptError, match="Destroy DEV and a new deploy"):
        deploy(run(60, 0))
    monkeypatch.setattr(tf_guard, "TAINTED_REPLACEABLE", frozenset({"terraform_data"}))
    deploy(run(60, 0))
    assert f"{SECURITY}: applied" in out.lines

    [state_file] = scratch.rglob("terraform.tfstate")
    with state_file.open("r+") as held:
        fcntl.lockf(held, fcntl.LOCK_EX)
        with pytest.raises(ScriptError, match="the state is locked"):
            deploy(run(60, 0))


@real
def test_the_guard_reads_real_plans(scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def terraform(command: str, *arguments: str, fails: bool = False) -> str:
        line = ["terraform", command, "-no-color", *arguments]
        result = subprocess.run(line, cwd=scratch, capture_output=True, timeout=60, check=False)  # noqa: S603
        assert (result.returncode != 0) == fails, result.stderr
        return result.stdout.decode()

    def plan(main: str, *options: str) -> tuple[tf_guard.Plan, list[str], list[str]]:
        (scratch / "main.tf").write_text(main, encoding="utf-8")
        terraform("plan", "-input=false", "-out=plan.bin", *options)
        found = tf_guard.parse_plan(json.loads(terraform("show", "-json", "plan.bin")))
        policy = tf_guard.Policy({"u": frozenset()}, ())
        return found, tf_guard.summary(found), tf_guard.refusals(found, policy, "u", "-destroy" in options)

    def apply(fails: bool = False) -> None:
        terraform("apply", "-input=false", "plan.bin", fails=fails)

    def data(name: str, trigger: str = "1", command: str = "true", extra: str = "") -> str:
        provisioner = f'  provisioner "local-exec" {{\n    command = "{command}"\n  }}\n'
        return f'resource "terraform_data" "{name}" {{\n  triggers_replace = {trigger}\n{extra}{provisioner}}}\n'

    (scratch / "main.tf").write_text("", encoding="utf-8")
    terraform("init", "-input=false")
    _, summary, refused = plan('resource "terraform_data" "c" {\n  input = 1\n}\n')
    assert (summary, refused) == (["create terraform_data.c (terraform_data)"], [])
    apply()
    _, summary, refused = plan('resource "terraform_data" "c" {\n  input = 2\n}\n')
    assert (summary, refused) == (["update terraform_data.c (terraform_data)"], [])

    keep = "  lifecycle {\n    create_before_destroy = true\n  }\n"
    plan(data("t", command="false"))
    apply(fails=True)  # a failed creation leaves a tainted object
    found, _, refused = plan(data("t"))
    assert [c.reason for c in found.changes if c.address == "terraform_data.t"] == ["replace_because_tainted"]
    assert found.tainted == {("terraform_data.t", "terraform_data")}
    assert any("replacement is not allowed" in line for line in refused)
    monkeypatch.setattr(tf_guard, "TAINTED_REPLACEABLE", frozenset({"terraform_data"}))
    assert not any("terraform_data.t" in line for line in plan(data("t"))[2])
    apply()

    after = "terraform_data.a.id"
    plan(data("a", extra=keep) + data("b", after))
    apply()
    assert any(line.startswith("replace terraform_data.a ") for line in plan(data("a", "2", extra=keep))[1])
    plan(data("a", "2", extra=keep) + data("b", after, "false"))
    apply(fails=True)  # the old `a` stays as a deposed object
    found, summary, refused = plan(data("a", "2", extra=keep) + data("b", after))
    assert any(line.startswith("delete-deposed terraform_data.a ") for line in summary)
    assert any(key is not None for _, key in found.held)
    assert any("delete is not allowed: delete-deposed" in line for line in refused)

    found, summary, refused = plan(data("a", "2", extra=keep) + data("b", after), "-destroy")
    assert all(line.startswith("delete") for line in summary) and refused == []

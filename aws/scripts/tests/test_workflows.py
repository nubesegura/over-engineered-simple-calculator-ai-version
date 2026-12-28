"""Structure of the CI workflows and of the script they call: the tests lock the patterns, not the tools."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

import tf_deploy

REPO = Path(__file__).resolve().parents[3]
WORKFLOWS = REPO / ".github" / "workflows"
ACTIONS = REPO / ".github" / "actions"
SETUP_ACTION = ACTIONS / "setup-iac" / "action.yml"
SCRIPT = REPO / "scripts" / "ci_local.sh"
VERSIONS = REPO / "scripts" / "ci" / "versions.env"
LOCKS = REPO / "aws" / "scripts" / "locks"

CI_FILES = ["ci.yml", "aws-ci.yml", "azure-ci.yml"]
RULES_FILE = "custom-rules-scan.yml"
RULES_TOKEN = "CHECKOV_RULES_READ_TOKEN"  # noqa: S105 - the secret NAME, not a value
# Digest of the generated security-scan workflow. None while the file is absent; it is set, in the same change
# that generates the file, to the SHA-256 of the file as generated, and never edited by hand afterwards.
SECURITY_SCAN_SHA256: str | None = "eca30e6cb9ce954307f733efe581511674e335d3f05171901420324cdd65091f"

PINNED_ACTION = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
LOCAL_USE = re.compile(r"^\./\.github/(actions|workflows)/[\w.-]+(/action)?(\.yml)?$")
GATE = "vars.RUN_CI_ON_GITHUB != 'false' || github.event_name == 'workflow_dispatch'"
FORBIDDEN_WORDS = re.compile(r"milestone|\bspec\b|\bM\d\b", re.IGNORECASE)
CALL = re.compile(r"^bash scripts/ci_local\.sh (?P<job>[a-z]+)$")


def load(name: str) -> dict[Any, Any]:
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def triggers(data: dict[Any, Any]) -> dict[str, Any]:
    """The `on:` block (YAML 1.1 reads the bare key `on` as True)."""
    found = data.get(True, data.get("on"))
    assert isinstance(found, dict)
    return {str(key): value for key, value in found.items()}


def all_workflows() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.yml"))


def normalized(expression: str) -> str:
    return re.sub(r"\s+", " ", expression).strip()


def script_text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def script_jobs() -> list[str]:
    match = re.search(r"^ALL_JOBS=\((?P<jobs>[^)]*)\)$", script_text(), re.MULTILINE)
    assert match
    return match.group("jobs").split()


def dict_versions() -> dict[str, str]:
    pairs = (
        line.split("=", 1)
        for line in VERSIONS.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    return {key: value for key, value in pairs}


def check_command_violations(workflow: dict[Any, Any]) -> list[str]:
    """Steps of a CI workflow that run anything but the call of one script job, or use an unlisted action."""
    found: list[str] = []
    for job_name, job in workflow["jobs"].items():
        if "uses" in job:
            continue
        calls = 0
        for step in job["steps"]:
            run = step.get("run")
            if run is not None:
                if CALL.match(run.strip()):
                    calls += 1
                else:
                    found.append(f"{job_name}: {run.strip().splitlines()[0]}")
            uses = step.get("uses", "")
            if uses and not (uses.startswith("actions/checkout@") or uses == "./.github/actions/setup-iac"):
                found.append(f"{job_name}: uses {uses}")
        if calls != 1:
            found.append(f"{job_name}: calls the script {calls} times")
    return found


class TestSecurityOfTheWorkflows:
    @pytest.mark.parametrize("path", all_workflows(), ids=lambda p: p.name)
    def test_no_expression_in_run_blocks(self, path: Path) -> None:
        # Secrets, variables and event values reach the shell only through env: (no injection through run:).
        for job in load(path.name)["jobs"].values():
            for step in job.get("steps", []):
                assert "${{" not in step.get("run", ""), f"{path.name}: {step.get('name')}"

    def test_no_expression_in_the_run_of_the_composite_action(self) -> None:
        action = yaml.safe_load(SETUP_ACTION.read_text(encoding="utf-8"))
        for step in action["runs"]["steps"]:
            assert "${{" not in step.get("run", "")

    @pytest.mark.parametrize("path", all_workflows(), ids=lambda p: p.name)
    def test_every_action_is_pinned_by_commit_sha(self, path: Path) -> None:
        for job in load(path.name)["jobs"].values():
            uses = [job["uses"]] if "uses" in job else [step["uses"] for step in job["steps"] if "uses" in step]
            for reference in uses:
                assert PINNED_ACTION.match(reference) or LOCAL_USE.match(reference), reference

    def test_the_composite_action_pins_its_actions(self) -> None:
        action = yaml.safe_load(SETUP_ACTION.read_text(encoding="utf-8"))
        references = [step["uses"] for step in action["runs"]["steps"] if "uses" in step]
        assert references
        for reference in references:
            assert PINNED_ACTION.match(reference), reference

    @pytest.mark.parametrize("name", [*CI_FILES, RULES_FILE])
    def test_permissions_are_read_only(self, name: str) -> None:
        data = load(name)
        assert data["permissions"] == {"contents": "read"}
        for job in data["jobs"].values():
            assert "permissions" not in job
        assert "id-token" not in (WORKFLOWS / name).read_text(encoding="utf-8")

    @pytest.mark.parametrize("path", all_workflows(), ids=lambda p: p.name)
    def test_no_pull_request_target(self, path: Path) -> None:
        assert "pull_request_target" not in triggers(load(path.name))
        assert "pull_request_target" not in path.read_text(encoding="utf-8")

    @pytest.mark.parametrize("path", all_workflows(), ids=lambda p: p.name)
    def test_secrets_are_never_inherited(self, path: Path) -> None:
        assert not re.search(r"^\s*secrets:\s*inherit", path.read_text(encoding="utf-8"), re.MULTILINE)

    @pytest.mark.parametrize("name", CI_FILES)
    def test_the_ci_workflows_read_no_secret(self, name: str) -> None:
        body = (WORKFLOWS / name).read_text(encoding="utf-8")
        assert "secrets." not in body
        assert RULES_TOKEN not in body

    def test_the_rules_token_lives_only_in_the_two_rules_checkouts(self) -> None:
        # The generated security-scan.yml (digest-locked) also reads the rules, for its template drift check.
        holders = [p.name for p in all_workflows() if RULES_TOKEN in p.read_text(encoding="utf-8")]
        assert holders == [RULES_FILE, "security-scan.yml"]
        steps = load(RULES_FILE)["jobs"]["custom-rules-scan"]["steps"]
        users = [s for s in steps if RULES_TOKEN in str(s)]
        assert len(users) == 1
        assert users[0]["uses"].startswith("actions/checkout@")
        assert users[0]["with"]["token"] == "${{ secrets.CHECKOV_RULES_READ_TOKEN }}"  # noqa: S105

    def test_the_custom_rules_scan_skips_dependabot_and_forks_and_pins_its_rules(self) -> None:
        data = load(RULES_FILE)
        condition = normalized(data["jobs"]["custom-rules-scan"]["if"])
        assert condition.startswith("vars.RUN_CI_ON_GITHUB != 'false' &&")
        assert "dependabot[bot]" in condition
        assert "github.event.pull_request.head.repo.full_name == github.repository" in condition
        assert re.fullmatch(r"[0-9a-f]{40}", data["env"]["RULES_COMMIT"].split()[0])
        setup = next(s for s in data["jobs"]["custom-rules-scan"]["steps"] if "setup-python" in s.get("uses", ""))
        assert str(setup["with"]["python-version"]) == dict_versions()["PYTHON_VERSION"]

    def test_checkov_runs_only_in_the_custom_rules_scan(self) -> None:
        # No inline skips, no built-in run: the script, the locks and the requirements never name the tool.
        for path in [SCRIPT, *LOCKS.iterdir(), *(REPO / "aws" / "scripts").glob("requirements*.txt")]:
            assert "checkov" not in path.read_text(encoding="utf-8").lower(), path.name
        for path in all_workflows():
            if path.name != RULES_FILE:
                text = path.read_text(encoding="utf-8").lower()
                # The generated scan only names the rules repository and its read token.
                if path.name == "security-scan.yml":
                    text = text.replace("nubesegura-checkov-custom-rules", "").replace(RULES_TOKEN.lower(), "")
                assert "checkov" not in text, path.name

    @pytest.mark.parametrize("path", [*all_workflows(), SCRIPT, SETUP_ACTION], ids=lambda p: p.name)
    def test_no_forbidden_words(self, path: Path) -> None:
        assert FORBIDDEN_WORDS.search(path.read_text(encoding="utf-8")) is None


class TestGatesAndTriggers:
    @pytest.mark.parametrize("name", CI_FILES)
    def test_every_job_has_the_run_ci_on_github_gate(self, name: str) -> None:
        for job_name, job in load(name)["jobs"].items():
            assert normalized(job["if"]) == GATE, job_name

    def test_ci_runs_on_pull_requests_and_through_the_deploy_callers(self) -> None:
        found = triggers(load("ci.yml"))
        assert set(found) == {"pull_request", "workflow_call"}
        assert found["pull_request"]["branches"] == ["develop", "main"]

    @pytest.mark.parametrize("name", ["aws-ci.yml", "azure-ci.yml"])
    def test_the_cloud_workflows_are_only_called(self, name: str) -> None:
        assert set(triggers(load(name))) == {"workflow_call"}

    def test_ci_calls_the_cloud_workflows(self) -> None:
        jobs = load("ci.yml")["jobs"]
        assert jobs["aws-ci"]["uses"] == "./.github/workflows/aws-ci.yml"
        assert jobs["azure-ci"]["uses"] == "./.github/workflows/azure-ci.yml"

    def test_the_custom_rules_scan_runs_on_pull_requests_and_pushes_to_develop_and_main(self) -> None:
        found = triggers(load(RULES_FILE))
        assert set(found) == {"push", "pull_request"}
        assert found["push"]["branches"] == ["develop", "main"]
        assert found["pull_request"]["branches"] == ["develop", "main"]

    @pytest.mark.parametrize("name", CI_FILES)
    def test_every_job_has_a_timeout_and_every_workflow_a_concurrency_group(self, name: str) -> None:
        data = load(name)
        assert data["concurrency"]["group"]
        for job_name, job in data["jobs"].items():
            if "steps" in job:
                assert 0 < job["timeout-minutes"] <= 20, job_name


class TestOneScript:
    @pytest.mark.parametrize("name", CI_FILES)
    def test_no_check_command_in_the_yaml(self, name: str) -> None:
        assert check_command_violations(load(name)) == []

    def test_a_check_command_in_a_job_is_caught(self) -> None:
        workflow = {
            "jobs": {
                "lint": {"steps": [{"run": "ruff check ."}, {"run": "bash scripts/ci_local.sh docs"}]},
                "test": {"steps": [{"run": "pip install pytest"}]},
                "third": {"steps": [{"uses": "someone/action@v1"}, {"run": "bash scripts/ci_local.sh docs"}]},
            }
        }
        found = check_command_violations(workflow)
        assert "lint: ruff check ." in found
        assert "test: pip install pytest" in found
        assert "test: calls the script 0 times" in found
        assert "third: uses someone/action@v1" in found

    def test_every_script_job_is_called_by_exactly_one_workflow_job(self) -> None:
        called: list[str] = []
        for name in CI_FILES:
            for job in load(name)["jobs"].values():
                for step in job.get("steps", []):
                    match = CALL.match(step.get("run", "").strip())
                    if match:
                        called.append(match.group("job"))
        assert sorted(called) == sorted(script_jobs())
        for job in script_jobs():
            assert re.search(rf"^job_{job}\(\) \{{$", script_text(), re.MULTILINE), job

    def test_workflows_carry_no_tool_version(self) -> None:
        for name in CI_FILES:
            body = (WORKFLOWS / name).read_text(encoding="utf-8")
            assert "_VERSION" not in body
            assert "_SHA256" not in body
            assert "env" not in load(name)

    def test_the_jobs_that_need_python_set_it_up_before_the_script(self) -> None:
        for name in ("ci.yml", "aws-ci.yml"):
            for job_name, job in load(name)["jobs"].items():
                if "steps" not in job:
                    continue
                uses = [step.get("uses", "") for step in job["steps"]]
                run_at = next(i for i, step in enumerate(job["steps"]) if "run" in step)
                if job_name in {"governance", "actionlint"}:
                    assert "./.github/actions/setup-iac" not in uses
                else:
                    assert uses.index("./.github/actions/setup-iac") < run_at, job_name

    def test_the_setup_action_reads_the_pinned_interpreter_version(self) -> None:
        action = yaml.safe_load(SETUP_ACTION.read_text(encoding="utf-8"))
        steps = action["runs"]["steps"]
        assert "scripts/ci/versions.env" in steps[0]["run"]
        assert steps[1]["with"]["python-version"] == "${{ steps.pins.outputs.python-version }}"

    def test_the_pin_file_has_only_plain_assignments_and_the_expected_pins(self) -> None:
        for line in VERSIONS.read_text(encoding="utf-8").splitlines():
            assert not line or line.startswith("#") or re.fullmatch(r"[A-Z][A-Z0-9_]*=[A-Za-z0-9._-]+", line), line
        pins = dict_versions()
        assert pins["PYTHON_VERSION"] == "3.14"
        assert re.fullmatch(r"[0-9a-f]{64}", pins["ACTIONLINT_SHA256"])
        assert re.fullmatch(r"\d+\.\d+\.\d+", pins["ACTIONLINT_VERSION"])
        assert (pins["TERRAFORM_VERSION"], pins["TERRAGRUNT_VERSION"]) == ("1.16.2", "1.1.5")
        for name in ("TERRAFORM_SHA256", "TERRAGRUNT_SHA256"):
            assert re.fullmatch(r"[0-9a-f]{64}", pins[name]), name
        assert script_text().count("sha256sum -c") == 2  # both downloads are verified before use

    def test_the_script_reads_the_pin_file_without_executing_it(self) -> None:
        body = script_text()
        assert "scripts/ci/versions.env" in body
        assert not re.search(r"^\s*(source|\.)\s+\S*versions\.env", body, re.MULTILINE)

    def test_every_tool_environment_is_created_by_the_script_from_the_locks(self) -> None:
        body = script_text()
        assert '--require-hashes -r "$ROOT/aws/scripts/locks/requirements-cfn.txt"' in body
        assert 'rm -rf "$dir"' in body
        assert '"$python" -m venv "$dir"' in body
        for job in ("python", "cloudformation", "scripts", "docs", "terraform"):
            assert re.search(rf"^job_{job}\(\) \{{\n  env_", body, re.MULTILINE), job

    def test_an_unknown_job_is_refused_before_anything_runs(self) -> None:
        result = subprocess.run(  # noqa: S603 - fixed command, no shell
            ["bash", str(SCRIPT), "no-such-job"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 1
        assert "Unknown job 'no-such-job'" in result.stderr

    def test_the_jobs_run_without_cloud_credentials(self) -> None:
        body = script_text()
        assert "AWS_*" in body
        assert "AWS_SHARED_CREDENTIALS_FILE=/dev/null" in body


class TestRepoNameTagCheck:
    """The repo-name tag of every parameter file must equal the repository name (single check of the script)."""

    @staticmethod
    def run(
        tmp_path: Path, tags: dict[str, str] | None, expected: str = "example-repo"
    ) -> subprocess.CompletedProcess[str]:
        folder = tmp_path / "parameters"
        folder.mkdir()
        if tags is not None:
            document = '{"Parameters": {}, "Tags": {' + ", ".join(f'"{k}": "{v}"' for k, v in tags.items()) + "}}"
            (folder / "dev-us-east-2.json").write_text(document, encoding="utf-8")
        command = f'source "{SCRIPT}"; PARAMETERS="{folder}"; check_repo_name_tag'
        return subprocess.run(  # noqa: S603 - fixed command, no shell input from outside
            ["bash", "-c", command],  # noqa: S607
            env={"PATH": "/usr/bin:/bin", "REPO_NAME": expected},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_a_matching_tag_passes(self, tmp_path: Path) -> None:
        result = self.run(tmp_path, {"repo-name": "example-repo"})
        assert result.returncode == 0, result.stderr
        assert "repo-name = example-repo in 1 parameter files" in result.stdout

    def test_a_different_tag_fails(self, tmp_path: Path) -> None:
        result = self.run(tmp_path, {"repo-name": "other-repo"})
        assert result.returncode == 1
        assert "does not match the repository name (example-repo)" in result.stderr

    def test_a_missing_tag_fails(self, tmp_path: Path) -> None:
        result = self.run(tmp_path, {"app-name": "example-repo"})
        assert result.returncode == 1

    def test_the_cloudformation_job_passes_the_repository_name_from_the_event(self) -> None:
        steps = load("aws-ci.yml")["jobs"]["cloudformation"]["steps"]
        calling = next(s for s in steps if "run" in s)
        assert calling["env"] == {"REPO_NAME": "${{ github.event.repository.name }}"}
        assert '"${REPO_NAME:-$REPOSITORY_NAME}"' in script_text()
        assert dict_versions()["REPOSITORY_NAME"] == "over-engineered-simple-calculator-ai-version"


class TestToolLocks:
    @pytest.mark.parametrize(
        ("lock", "pins"),
        [("sam", ["aws-sam-cli==1.170.0"]), ("cfn", ["cfn-lint==1.58.0", "aws-sam-cli==1.170.0"])],
    )
    def test_tool_pins_and_locks(self, lock: str, pins: list[str]) -> None:
        assert (LOCKS / f"{lock}.in").read_text(encoding="utf-8").split() == pins
        body = (LOCKS / f"requirements-{lock}.txt").read_text(encoding="utf-8")
        for pin in pins:
            assert f"\n{pin} \\\n" in body
        requirement_lines = re.findall(r"^[A-Za-z0-9_.\-\[\]]+==\S+ \\$", body, re.MULTILINE)
        hashed = re.findall(r"^[A-Za-z0-9_.\-\[\]]+==\S+ \\\n    --hash=sha256:", body, re.MULTILINE)
        assert requirement_lines
        assert len(hashed) == len(requirement_lines)

    def test_the_runtime_lock_is_hashed_and_matches_requirements_txt(self) -> None:
        body = (LOCKS / "requirements-runtime.txt").read_text(encoding="utf-8")
        pins = re.findall(r"^([A-Za-z0-9_.\-]+==\S+) \\$", body, re.MULTILINE)
        assert pins
        assert len(re.findall(r"^    --hash=sha256:", body, re.MULTILINE)) >= len(pins)
        source = (LOCKS / "runtime.in").read_text(encoding="utf-8").split()
        assert source == ["boto3==1.44.23", "PyYAML==6.0.4"]
        plain = (REPO / "aws" / "scripts" / "requirements.txt").read_text(encoding="utf-8")
        wanted = {m.lower() for m in re.findall(r"^([A-Za-z0-9_.\-]+==\S+)$", plain, re.MULTILINE)}
        assert wanted == {pin.lower() for pin in pins}

    def test_there_is_no_checkov_lock(self) -> None:
        assert sorted(p.name for p in LOCKS.iterdir()) == [
            "cfn.in",
            "nl-api.in",
            "requirements-cfn.txt",
            "requirements-nl-api.txt",
            "requirements-runtime.txt",
            "requirements-sam.txt",
            "runtime.in",
            "sam.in",
        ]

    @pytest.mark.parametrize("path", CI_FILES)
    def test_tools_are_never_installed_by_a_ci_workflow(self, path: str) -> None:
        for line in (WORKFLOWS / path).read_text(encoding="utf-8").splitlines():
            if not line.lstrip().startswith("#"):
                assert not re.search(r"pip install|venv_pip", line), line


class TestGeneratedSecurityScan:
    def test_the_digest_of_the_generated_workflow_is_locked(self) -> None:
        target = WORKFLOWS / "security-scan.yml"
        if not target.exists():
            pytest.skip("no generated security-scan.yml in the repository: there is no digest to lock")
        assert SECURITY_SCAN_SHA256 is not None, "set SECURITY_SCAN_SHA256 in the change that generates the file"
        assert hashlib.sha256(target.read_bytes()).hexdigest() == SECURITY_SCAN_SHA256


DEPLOY = "deploy.yml"
FRONT_ACTION = ACTIONS / "front-checks" / "action.yml"
SECRET_NAMES = ["ROLE_ARN", "AWS_ACCOUNT_ID", "SUPPORT_EMAIL"]
CALLER_GATE = (
    "github.event_name == 'workflow_dispatch' || (vars.RUN_CI_ON_GITHUB != 'false' && vars.DEPLOY_ON_PUSH == 'true')"
)


def deploy_steps() -> list[dict[str, Any]]:
    return list(load(DEPLOY)["jobs"]["deploy"]["steps"])


def step_named(name: str) -> dict[str, Any]:
    return next(s for s in deploy_steps() if s.get("name") == name)


class TestDeployWorkflows:
    @pytest.mark.parametrize("name", ["deploy-dev.yml", "deploy-prod.yml"])
    def test_callers_pass_the_three_secrets_by_name_and_only_the_deploy_job_has_the_token(self, name: str) -> None:
        data = load(name)
        job = data["jobs"]["deploy"]
        assert data["permissions"] == {"contents": "read"}
        assert job["permissions"] == {"id-token": "write", "contents": "read"}
        assert job["secrets"] == {key: f"${{{{ secrets.{key} }}}}" for key in SECRET_NAMES}
        assert "permissions" not in data["jobs"]["ci"]

    def test_the_reusable_workflow_declares_the_secrets_and_the_token_is_only_on_its_job(self) -> None:
        data = load(DEPLOY)
        assert sorted(triggers(data)["workflow_call"]["secrets"]) == sorted(SECRET_NAMES)
        assert data["permissions"] == {"contents": "read"}
        assert list(data["jobs"]) == ["deploy"]
        assert data["jobs"]["deploy"]["permissions"]["id-token"] == "write"

    def test_prod_has_no_inputs_and_dev_offers_the_three_modes(self) -> None:
        assert triggers(load("deploy-prod.yml"))["workflow_dispatch"] in (None, {})
        mode = triggers(load("deploy-dev.yml"))["workflow_dispatch"]["inputs"]["mode"]
        assert (mode["options"], mode["default"]) == (["deploy", "review-only", "evidence"], "deploy")

    def test_the_modes_review_only_and_evidence_stop_after_the_change_set(self) -> None:
        deploy = step_named("Deploy")
        assert 'if [ "$MODE" != "deploy" ]; then FLAGS+=(--review-only); fi' in deploy["run"]
        for name in ("Smoke test", "Rehearse nested stack policies"):
            assert "inputs.mode == 'deploy'" in step_named(name)["if"]

    def test_the_job_times_out_after_the_work_and_the_nat_wait(self) -> None:
        assert load(DEPLOY)["jobs"]["deploy"]["timeout-minutes"] == 120
        assert step_named("Deploy")["timeout-minutes"] == 75  # the ceiling of the CloudFormation path

    def test_one_concurrency_group_per_environment_shared_with_the_destroy(self) -> None:
        group = load(DEPLOY)["jobs"]["deploy"]["concurrency"]
        assert group == {"group": "iac-${{ inputs.environment }}", "cancel-in-progress": False}

    def test_the_tool_selector_is_rejected_before_the_checkout(self) -> None:
        names = [s.get("name") for s in deploy_steps()]
        assert names.index("Reject an unsupported IaC selector") == 0
        assert names.index("Checkout repository") == 1

    @pytest.mark.parametrize("name", ["deploy-dev.yml", "deploy-prod.yml"])
    def test_a_push_deploys_only_when_deploy_on_push_is_true(self, name: str) -> None:
        for job in load(name)["jobs"].values():
            assert normalized(job["if"]) == CALLER_GATE

    def test_prod_runs_only_from_main_and_dev_only_from_develop(self) -> None:
        assert triggers(load("deploy-prod.yml"))["push"]["branches"] == ["main"]
        assert triggers(load("deploy-dev.yml"))["push"]["branches"] == ["develop"]
        assert "dev:refs/heads/develop | prod:refs/heads/main" in step_named("Validate the branch and the mode")["run"]

    def test_the_script_order_is_build_front_checks_renewed_credentials_deploy_renewed_credentials_smoke(self) -> None:
        text = "\n".join(str(s) for s in deploy_steps())
        order = [
            "cfn_build.py",
            "front-checks",
            "Renew AWS credentials (deploy)",
            "cfn_deploy.py deploy",
            "Renew AWS credentials (after the deploy)",
            "smoke_test.py",
        ]
        assert [text.index(item) for item in order] == sorted(text.index(item) for item in order)

    def test_the_front_checks_action_runs_the_script_with_secrets_and_bucket(self) -> None:
        action = yaml.safe_load(FRONT_ACTION.read_text(encoding="utf-8"))
        run = action["runs"]["steps"][-1]["run"]
        assert "front_checks.py" in run
        assert "--require-secrets --bucket" in run
        for step in action["runs"]["steps"]:
            assert "${{" not in step.get("run", "")
            if "uses" in step:
                assert PINNED_ACTION.match(step["uses"])

    def test_the_credentials_action_has_one_version_in_every_workflow(self) -> None:
        found = set()
        for path in [*all_workflows(), FRONT_ACTION]:
            found.update(re.findall(r"configure-aws-credentials@\S+ # \S+", path.read_text(encoding="utf-8")))
        assert len(found) == 1
        assert next(iter(found)).endswith("# v6.3.2")


TF = "env.IAC_TOOL == 'terraform'"
CFN = "env.IAC_TOOL == 'cloudformation'"
SELECTOR = "Reject an unsupported IaC selector"
MAPPED_TOOL = (
    "${{ (vars.IAC_TOOL == '' || vars.IAC_TOOL == 'cloudformation') && 'cloudformation'"
    " || (vars.IAC_TOOL == 'terraform' && 'terraform' || 'unsupported') }}"
)


def job_of(name: str) -> dict[str, Any]:
    [job] = load(name)["jobs"].values()
    return dict(job)


def run_selector(name: str, tool: str, target: str) -> subprocess.CompletedProcess[str]:
    script = next(s for s in job_of(name)["steps"] if s.get("name") == SELECTOR)["run"]
    return subprocess.run(  # noqa: S603 - the step of this repository, no outside input
        ["bash", "-e", "-c", script],  # noqa: S607
        env={"PATH": "/usr/bin:/bin", "IAC_TOOL": tool, "TARGET": target},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class TestToolSelection:
    @pytest.mark.parametrize("name", [DEPLOY, "destroy-dev.yml"])
    def test_the_log_only_ever_holds_one_of_three_words(self, name: str) -> None:
        assert job_of(name)["env"]["IAC_TOOL"] == MAPPED_TOOL

    @pytest.mark.parametrize(
        ("name", "tool", "target", "passes"),
        [
            (DEPLOY, "cloudformation", "dev", True),
            (DEPLOY, "cloudformation", "prod", True),
            (DEPLOY, "terraform", "dev", True),
            (DEPLOY, "terraform", "prod", False),
            (DEPLOY, "unsupported", "dev", False),
            ("destroy-dev.yml", "terraform", "dev", True),
            ("destroy-dev.yml", "unsupported", "dev", False),
        ],
    )
    def test_the_selector_accepts_terraform_in_dev_only_and_stays_silent(
        self, name: str, tool: str, target: str, passes: bool
    ) -> None:
        result = run_selector(name, tool, target)
        assert (result.returncode == 0) == passes
        if passes:
            assert result.stdout == ""
        else:
            assert tool not in result.stdout.replace("IAC_TOOL", "")

    @pytest.mark.parametrize("name", [DEPLOY, "destroy-dev.yml"])
    def test_each_tool_runs_only_its_own_steps(self, name: str) -> None:
        for step in job_of(name)["steps"]:
            run = step.get("run", "")
            if "tf_deploy.py" in run or "tf_package.py upload" in run:
                assert TF in step["if"], step["name"]
            if re.search(r"cfn_(deploy|destroy)\.py", run) or step.get("uses") == "./.github/actions/front-checks":
                assert CFN in step["if"], step.get("name")

    @pytest.mark.parametrize("name", [DEPLOY, "destroy-dev.yml"])
    def test_ownership_is_checked_with_either_tool_before_any_write(self, name: str) -> None:
        steps = job_of(name)["steps"]
        runs = [s.get("run", "") for s in steps]
        owner = next(i for i, run in enumerate(runs) if "tf_coexistence.py check" in run)
        writes = [
            i for i, run in enumerate(runs) if re.search(r"(tf|cfn)_(deploy|destroy)\.py|package\.py upload", run)
        ]
        assert owner < min(writes)
        assert "IAC_TOOL" not in str(steps[owner].get("if", ""))

    def test_the_nested_rehearsal_is_for_cloudformation_only(self) -> None:
        assert CFN in step_named("Rehearse nested stack policies")["if"]

    @pytest.mark.parametrize("path", all_workflows(), ids=lambda p: p.name)
    def test_no_plan_file_is_uploaded(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        assert "tfplan" not in text
        if path.name in (DEPLOY, "destroy-dev.yml", "aws-ci.yml"):
            assert "upload-artifact" not in text


def group_steps(name: str) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
    """(session step, group step, group) of every Terraform group step."""
    steps = job_of(name)["steps"]
    found = []
    for i, step in enumerate(steps):
        match = re.search(r"tf_deploy\.py \w+ .*--group (\w+)", step.get("run", ""))
        if match:
            found.append((steps[i - 1], step, match.group(1)))
    return found


class TestTerraformGroups:
    def test_deploy_groups_run_in_order_with_their_limit_and_a_new_session(self) -> None:
        found = group_steps(DEPLOY)
        assert [group for _, _, group in found] == list(tf_deploy.DEPLOY_GROUPS)
        for session, step, group in found:
            assert "configure-aws-credentials@" in session["uses"], group
            assert step["timeout-minutes"] == tf_deploy.DEPLOY_GROUPS[group][0], group
            assert "continue-on-error" not in step

    @pytest.mark.parametrize("name", [DEPLOY, "destroy-dev.yml"])
    def test_every_variable_the_script_requires_reaches_the_groups(self, name: str) -> None:
        runs = [s.get("run", "") for s in job_of(name)["steps"]]
        first = next(i for i, run in enumerate(runs) if "tf_deploy.py" in run)
        exported = "".join(runs[:first])
        for _, step, group in group_steps(name):
            assert step["run"].startswith("exec python "), group  # the cancel signal reaches the script
            missing = {v for v in tf_deploy.REQUIRED_VARIABLES if v not in step["env"] and f"{v}=" not in exported}
            assert missing == set(), group

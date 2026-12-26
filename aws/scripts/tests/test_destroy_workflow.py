"""Destroy DEV workflow: plan by default, typed name, 150 minutes, dev only, no tool selector, secrets by name."""

from __future__ import annotations

import re
from typing import Any

from test_workflows import WORKFLOWS, load, triggers

NAME = "destroy-dev.yml"


def job() -> dict[str, Any]:
    jobs = load(NAME)["jobs"]
    assert list(jobs) == ["destroy"]
    return dict(jobs["destroy"])


def steps_text() -> str:
    return "\n".join(str(step) for step in job()["steps"])


def test_the_only_trigger_is_a_manual_dispatch_whose_default_mode_is_plan() -> None:
    found = triggers(load(NAME))
    assert (set(found), found["workflow_dispatch"]["inputs"]["mode"]["default"]) == ({"workflow_dispatch"}, "plan")


def test_destroy_needs_the_repository_name_typed_in_confirm() -> None:
    check = next(s for s in job()["steps"] if s.get("name") == "Validate the request")
    assert '"$MODE" = "destroy" ] && [ "$CONFIRM" != "$REPO_NAME"' in check["run"]


def test_the_job_times_out_after_the_nat_wait_the_deletion_and_the_check() -> None:
    assert job()["timeout-minutes"] == 150


def test_the_job_runs_in_the_dev_environment_and_only_from_develop() -> None:
    check = next(s for s in job()["steps"] if s.get("name") == "Validate the request")
    assert (job()["environment"], "refs/heads/develop" in check["run"]) == ("dev", True)


def test_a_deployment_and_a_destroy_share_one_concurrency_group_without_cancelling() -> None:
    assert job()["concurrency"] == {"group": "iac-dev", "cancel-in-progress": False}


def test_the_id_token_permission_is_only_on_the_job() -> None:
    data = load(NAME)
    assert (data["permissions"], job()["permissions"]["id-token"]) == ({"contents": "read"}, "write")


def test_the_tool_selector_is_rejected_before_the_checkout() -> None:
    names = [s.get("name") for s in job()["steps"]]
    assert names.index("Reject an unsupported IaC selector") < names.index("Checkout Repository")


def test_the_leftover_check_runs_after_a_destroy_with_the_repository_tag() -> None:
    step = next(s for s in job()["steps"] if s.get("name") == "Verify nothing is left behind")
    assert (step["if"], "post_destroy_check.py" in step["run"], "--repo-name" in step["run"]) == (
        "${{ always() && inputs.mode == 'destroy' && steps.credentials.outcome == 'success' }}",
        True,
        True,
    )


def test_no_secret_is_inherited_and_none_reaches_the_summary() -> None:
    text = (WORKFLOWS / NAME).read_text(encoding="utf-8")
    assert (re.search(r"secrets:\s*inherit", text), "GITHUB_STEP_SUMMARY" in text) == (None, False)

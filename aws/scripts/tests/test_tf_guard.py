"""Tests of tf_guard.py on small plan documents (no Terraform, no AWS access)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

import tf_guard as guard

AGENT = "services/agent"
API_DEPLOYMENT = ("edge/api", "aws_api_gateway_deployment")
GUARDRAIL_VERSION = (AGENT, "aws_bedrock_guardrail_version")
LISTED = [API_DEPLOYMENT, GUARDRAIL_VERSION]
TAINTABLE = [
    "aws_bedrockagentcore_gateway",
    "aws_bedrockagentcore_gateway_target",
    "aws_bedrockagentcore_harness",
    "awscc_bedrockagentcore_harness_endpoint",
]
NEVER = [
    "awscc_bedrockagentcore_harness_endpoint",
    "aws_bedrockagentcore_harness",
    "aws_bedrockagentcore_gateway",
    "aws_bedrockagentcore_gateway_target",
    "aws_kms_key",
    "aws_kms_alias",
    "aws_dynamodb_table",
    "aws_cloudwatch_log_group",
    "aws_bedrock_guardrail",
    "aws_iam_role",
    "aws_iam_role_policy",
    "aws_lambda_function",
    "aws_sns_topic",
    "aws_sqs_queue",
    "aws_ssm_parameter",
    "aws_api_gateway_rest_api",
    "aws_api_gateway_stage",
    "aws_api_gateway_domain_name",
    "aws_vpc",
    "aws_subnet",
    "aws_eip",
    "aws_vpc_endpoint",
    "aws_security_group",
]
REPLACEMENTS = [["delete", "create"], ["create", "delete"]]
OTHER = "aws_sqs_queue_policy"


def change(kind: str, *actions: str, address: str = "", **extra: str) -> dict[str, Any]:
    reason = {"action_reason": extra.pop("reason")} if "reason" in extra else {}
    body = {"actions": list(actions), "before": {"secret": "do-not-print"}}
    return {"type": kind, "address": address or f"{kind}.this", "change": body, **reason, **extra}


def held(kind: str, address: str = "", **extra: Any) -> dict[str, Any]:
    return {"type": kind, "address": address or f"{kind}.this", "values": {"secret": "do-not-print"}, **extra}


def document(*changes: dict[str, Any], state: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    plan: dict[str, Any] = {"format_version": "1.2", "resource_changes": list(changes)}
    if state is not None:
        plan["prior_state"] = {"values": {"root_module": {"child_modules": [{"resources": state}]}}}
    return plan


def run(plan: Any, unit: str = AGENT, *flags: str, policy: Path | None = None) -> tuple[int, str]:
    raw = plan if isinstance(plan, bytes) else json.dumps(plan).encode()
    lines: list[str] = []
    kwargs = {"guard_dir": policy} if policy else {}
    code = guard.main(["--unit", unit, *flags], io.BytesIO(raw), lines.append, **kwargs)
    return code, "\n".join(lines)


def tainted(*kinds: str, actions: list[str] | None = None) -> dict[str, Any]:
    changes = [change(k, *(actions or REPLACEMENTS[0]), reason="replace_because_tainted") for k in kinds]
    return document(*changes, state=[held(k, tainted=True) for k in kinds])


@pytest.mark.parametrize(("unit", "kind"), LISTED)
@pytest.mark.parametrize("actions", REPLACEMENTS)
def test_listed_replacement_passes(unit: str, kind: str, actions: list[str]) -> None:
    assert run(document(change(kind, *actions)), unit)[0] == 0


@pytest.mark.parametrize(("unit", "kind"), LISTED)
def test_deposed_delete_passes_only_at_the_listed_address(unit: str, kind: str) -> None:
    assert run(document(change(kind, "delete", deposed="0a1b")), unit)[0] == 0
    for plan in (
        document(change(kind, "delete")),
        document(change(kind, "delete", deposed="0a1b", address=f"{kind}.other")),
        document(change(kind, *REPLACEMENTS[0], address=f"module.x.{kind}.this")),
    ):
        assert run(plan, unit)[0] == 1
    assert run(document(change(kind, "delete", deposed="0a1b")), "platform/data")[0] == 1


@pytest.mark.parametrize(
    "actions", [["delete"], *REPLACEMENTS, ["forget"], ["create", "forget"], ["explode"], ["update", "delete"]]
)
def test_destructive_or_unknown_action_elsewhere_is_refused(actions: list[str]) -> None:
    code, out = run(document(change(OTHER, *actions)))
    assert code == 1
    assert f"{OTHER}.this ({OTHER})" in out


@pytest.mark.parametrize(("unit", "kind"), LISTED)
@pytest.mark.parametrize("actions", [["forget"], ["create", "forget"]])
def test_listed_address_cannot_be_forgotten(unit: str, kind: str, actions: list[str]) -> None:
    assert run(document(change(kind, *actions)), unit)[0] == 1


def test_harmless_changes_pass_and_no_value_is_printed() -> None:
    plan = document(
        change("aws_iam_role", "create"),
        change("aws_kms_key", "update"),
        change("aws_region", "read"),
        change("aws_vpc", "no-op"),
    )
    code, out = run(plan)
    assert code == 0
    assert out.splitlines() == [
        "create aws_iam_role.this (aws_iam_role)",
        "update aws_kms_key.this (aws_kms_key)",
        "read aws_region.this (aws_region)",
    ]
    assert run(document(change("aws_vpc", "no-op"))) == (0, "no change")


@pytest.mark.parametrize("actions", REPLACEMENTS)
@pytest.mark.parametrize("kind", TAINTABLE)
def test_tainted_resource_may_be_replaced(kind: str, actions: list[str]) -> None:
    assert run(tainted(kind, actions=actions))[0] == 0


def test_several_tainted_resources_in_one_plan_pass() -> None:
    assert run(tainted(*TAINTABLE))[0] == 0


@pytest.mark.parametrize("kind", TAINTABLE)
def test_tainted_exception_needs_every_condition(kind: str) -> None:
    replace = REPLACEMENTS[0]
    reason = "replace_because_tainted"
    for plan in (
        document(change(kind, *replace), state=[held(kind, tainted=True)]),
        document(change(kind, *replace, reason="replace_because_cannot_update"), state=[held(kind, tainted=True)]),
        document(change(kind, *replace, reason=reason), state=[held(kind)]),
        document(change(kind, *replace, reason=reason), state=[held(kind, f"{kind}.other", tainted=True)]),
        document(change(kind, *replace, reason=reason), state=[held(kind, tainted=True, deposed_key="0a1b")]),
        document(change(kind, *replace, reason=reason)),
        document(change(kind, "delete", reason=reason), state=[held(kind, tainted=True)]),
    ):
        assert run(plan)[0] == 1


@pytest.mark.parametrize("kind", ["aws_lambda_function", "aws_bedrockagentcore_resource_policy"])
def test_tainted_resource_of_another_type_is_refused(kind: str) -> None:
    assert run(tainted(kind))[0] == 1


@pytest.mark.parametrize("actions", [["delete"], REPLACEMENTS[0], ["forget"]])
def test_tainted_replacement_does_not_cover_another_change(actions: list[str]) -> None:
    plan = tainted(TAINTABLE[0])
    plan["resource_changes"].append(change(OTHER, *actions))
    code, out = run(plan)
    assert code == 1
    assert [line for line in out.splitlines() if line.startswith("REFUSED")][0].endswith(f"({OTHER})")


@pytest.mark.parametrize("kind", NEVER)
def test_never_delete_type_is_refused_even_when_listed(kind: str, tmp_path: Path) -> None:
    for name in ("allowlist.json", "denylist.json"):
        data = json.loads((guard.GUARD_DIR / name).read_text(encoding="utf-8"))
        if name == "allowlist.json":
            data["units"][AGENT].append({"type": kind, "address": f"{kind}.this"})
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
    for plan in (
        document(change(kind, *REPLACEMENTS[0])),
        document(change(kind, *REPLACEMENTS[1])),
        document(change(kind, "delete")),
        document(change(kind, "delete", deposed="0a1b")),
    ):
        assert run(plan, policy=tmp_path)[0] == 1


def test_destroy_deletes_only_what_the_state_holds() -> None:
    state = [held("aws_kms_key"), held("aws_vpc"), held("aws_vpc", deposed_key="0a1b")]
    gone = [change("aws_kms_key", "delete"), change("aws_vpc", "delete"), change("aws_vpc", "delete", deposed="0a1b")]
    assert run(document(*gone, change("aws_region", "read"), state=state), AGENT, "--destroy")[0] == 0
    for extra in (
        change("aws_eip", "delete"),
        change("aws_kms_key", "delete", deposed="ffff"),
        change("aws_subnet", "delete", address="aws_vpc.this"),
        change("aws_vpc", "create"),
        change("aws_vpc", "update"),
        change("aws_vpc", "forget"),
        change("aws_vpc", *REPLACEMENTS[0]),
    ):
        assert run(document(extra, state=state), AGENT, "--destroy")[0] == 1
    assert run(document(change("aws_vpc", "delete")), AGENT, "--destroy")[0] == 1


def _bad(**patch: Any) -> dict[str, Any]:
    return {**document(change(OTHER, "create")), **patch}


@pytest.mark.parametrize(
    "plan",
    [
        b"not json",
        b"\xff",
        b"[" * 100_000,
        [],
        {},
        _bad(format_version="2.0"),
        _bad(errored=True),
        _bad(deferred_changes=[{}]),
        _bad(resource_changes={}),
        _bad(resource_changes=["x"]),
        _bad(resource_changes=[{"type": OTHER, "address": "a.b"}]),
        _bad(resource_changes=[change(OTHER)]),
        _bad(resource_changes=[change(OTHER, "create", address="a.b\n::warning::x")]),
        _bad(resource_changes=[change("Bad Type", "create")]),
        _bad(resource_changes=[change(OTHER, "delete", deposed="")]),
        _bad(resource_changes=[change(OTHER, "create"), change(OTHER, "delete")]),
        _bad(prior_state=[]),
        _bad(prior_state={"values": {"root_module": {"resources": [{"type": OTHER}]}}}),
        _bad(prior_state={"values": {"root_module": {"child_modules": {}}}}),
    ],
)
def test_unreadable_plan_stops(plan: Any) -> None:
    code, out = run(plan)
    assert code == 2
    assert out.startswith("error: ")
    assert "do-not-print" not in out


def test_oversized_plan_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guard, "MAX_PLAN_BYTES", 10)
    assert run(document())[0] == 2


def test_unknown_unit_and_broken_policy_stop(tmp_path: Path) -> None:
    assert run(document(), "services/other")[0] == 2
    assert run(document(), policy=tmp_path)[0] == 2
    (tmp_path / "allowlist.json").write_text('{"units": {"services/agent": [{"type": "x"}]}}', encoding="utf-8")
    assert run(document(), policy=tmp_path)[0] == 2
    (tmp_path / "allowlist.json").write_text('{"units": {"services/agent": []}}', encoding="utf-8")
    (tmp_path / "denylist.json").write_text('{"types": []}', encoding="utf-8")
    assert run(document(), policy=tmp_path)[0] == 2

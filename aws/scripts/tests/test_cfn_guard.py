"""Tests of the change set guard and its allow-list."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import cfn_guard
from cfn_guard import AllowList, GuardRefusedError, load_allowlist, resource_violations


@pytest.fixture(scope="module")
def allowlist() -> AllowList:
    return load_allowlist()


def change(
    action: str, logical: str, kind: str, replacement: str = "False", causes: tuple[str, ...] = ()
) -> dict[str, Any]:
    details = [{"Target": {"Attribute": "Properties", "Name": n, "RequiresRecreation": "Always"}} for n in causes]
    resource = {"Action": action, "LogicalResourceId": logical, "ResourceType": kind, "Details": details}
    if action == "Modify":
        resource["Replacement"] = replacement
    return {"Type": "Resource", "ResourceChange": resource}


DEPLOYMENT = "AWS::ApiGateway::Deployment"
HARNESS = "AWS::BedrockAgentCore::Harness"


def test_unpaired_remove_is_refused_and_named(allowlist: AllowList) -> None:
    changes = [change("Remove", "RestApiDeployment0123456789", DEPLOYMENT)]
    label = "ApiStack/RestApiDeployment0123456789 (AWS::ApiGateway::Deployment)"
    assert resource_violations(changes, "ApiStack", allowlist) == [
        f"Remove without a paired Add of the same kind: {label}"
    ]


def test_paired_deployment_and_guardrail_version_pass(allowlist: AllowList) -> None:
    api = [
        change("Remove", "RestApiDeployment0123456789", DEPLOYMENT),
        change("Add", "RestApiDeploymentabcdef0123", DEPLOYMENT),
    ]
    agent = [
        change("Remove", "GuardrailVersion", "AWS::Bedrock::GuardrailVersion"),
        change("Add", "GuardrailVersionV2", "AWS::Bedrock::GuardrailVersion"),
    ]
    assert resource_violations(api, "ApiStack", allowlist) + resource_violations(agent, "AgentStack", allowlist) == []


def test_pairing_does_not_cross_nested_stacks(allowlist: AllowList) -> None:
    changes = [change("Remove", "GuardrailVersion", "AWS::Bedrock::GuardrailVersion")]
    assert len(resource_violations(changes, "ApiStack", allowlist)) == 1


def test_agentcore_replacement_is_refused_in_prod_with_its_cause(allowlist: AllowList) -> None:
    changes = [change("Modify", "Harness", HARNESS, "True", ("HarnessName",))]
    assert resource_violations(changes, "AgentStack", allowlist, env="prod") == [
        "replacement is refused outside dev: AgentStack/Harness (AWS::BedrockAgentCore::Harness); cause: HarnessName"
    ]


def test_agentcore_replacement_is_allowed_for_the_dev_root(allowlist: AllowList) -> None:
    changes = [change("Modify", "Harness", HARNESS, "True", ("HarnessName",))]
    assert resource_violations(changes, "AgentStack", allowlist, env="dev") == []


def test_web_acl_association_replacement_is_allowed_and_a_table_replacement_is_not(allowlist: AllowList) -> None:
    allowed = change("Modify", "WebAclAssociation", "AWS::WAFv2::WebACLAssociation", "True")
    table = change("Modify", "QuotaTable", "AWS::DynamoDB::Table", "True", ("TableName",))
    assert resource_violations([allowed, table], "ApiStack", allowlist, env="dev") == [
        "Modify with Replacement=True: ApiStack/QuotaTable (AWS::DynamoDB::Table); cause: TableName"
    ]


def test_remove_of_a_protected_kind_and_unknown_entries_are_refused(allowlist: AllowList) -> None:
    changes = [change("Remove", "QuotaTable", "AWS::DynamoDB::Table"), {"Type": "Other"}]
    assert len(resource_violations(changes, "ApiStack", allowlist)) == 2


ENDPOINT = "AWS::BedrockAgentCore::HarnessEndpoint"
LOG_GROUP = "AWS::Logs::LogGroup"
ENDPOINT_CHANGE = change("Modify", "HarnessEndpoint", ENDPOINT, "Conditional", ("HarnessId",))
LOG_GROUP_CHANGE = change("Modify", "HarnessLogGroup", LOG_GROUP, "Conditional", ("LogGroupName",))
PARENT = change("Modify", "Harness", HARNESS)


@pytest.mark.parametrize("env", ["dev", "prod"])
def test_dependents_of_an_updated_harness_pass(allowlist: AllowList, env: str) -> None:
    changes = [PARENT, ENDPOINT_CHANGE, LOG_GROUP_CHANGE]
    assert resource_violations(changes, "AgentStack", allowlist, env) == []


@pytest.mark.parametrize(
    "parent",
    [
        None,
        change("Modify", "Harness", HARNESS, "True"),
        change("Modify", "Harness", HARNESS, "Conditional"),
        change("Remove", "Harness", HARNESS),
        change("Add", "Harness", HARNESS),
        change("Modify", "Harness", "AWS::Lambda::Function"),
    ],
    ids=["absent", "replaced", "conditional", "removed", "added", "other-type"],
)
def test_dependents_are_refused_unless_the_harness_is_updated_in_place(
    allowlist: AllowList, parent: dict[str, Any] | None
) -> None:
    changes = [ENDPOINT_CHANGE, LOG_GROUP_CHANGE, *([parent] if parent else [])]
    refused = "\n".join(resource_violations(changes, "AgentStack", allowlist, env="dev"))
    assert "Conditional: AgentStack/HarnessEndpoint " in refused
    assert "Conditional: AgentStack/HarnessLogGroup " in refused


@pytest.mark.parametrize(
    ("scope", "logical", "kind", "causes"),
    [
        ("AgentStack", "HarnessEndpoint", ENDPOINT, ("EndpointName",)),
        ("AgentStack", "HarnessEndpoint", ENDPOINT, ("HarnessId", "EndpointName")),
        ("AgentStack", "HarnessLogGroup", LOG_GROUP, ()),
        ("ApiStack", "HarnessLogGroup", LOG_GROUP, ("LogGroupName",)),
        ("AgentStack", "OtherLogGroup", LOG_GROUP, ("LogGroupName",)),
    ],
    ids=["other-cause", "extra-cause", "no-cause", "other-scope", "other-resource"],
)
def test_conditional_replacement_outside_the_entry_is_refused(
    allowlist: AllowList, scope: str, logical: str, kind: str, causes: tuple[str, ...]
) -> None:
    changes = [PARENT, change("Modify", logical, kind, "Conditional", causes)]
    violations = resource_violations(changes, scope, allowlist, env="dev")
    assert len(violations) == 1
    assert violations[0].startswith(f"Modify with Replacement=Conditional: {scope}/{logical} ")


@pytest.mark.parametrize(
    ("logical", "kind", "cause", "env"),
    [
        ("HarnessEndpoint", ENDPOINT, "HarnessId", "prod"),
        ("HarnessLogGroup", LOG_GROUP, "LogGroupName", "dev"),
        ("HarnessLogGroup", LOG_GROUP, "LogGroupName", "prod"),
    ],
)
def test_sure_replacement_of_a_dependent_is_refused(
    allowlist: AllowList, logical: str, kind: str, cause: str, env: str
) -> None:
    changes = [PARENT, change("Modify", logical, kind, "True", (cause,))]
    violations = resource_violations(changes, "AgentStack", allowlist, env)
    assert len(violations) == 1
    assert f"AgentStack/{logical} " in violations[0]


class FakeGuardCfn:
    """A root change set with one nested change set; `fail_delete` makes the deletion fail."""

    def __init__(self, nested: list[dict[str, Any]], status: str = "CREATE_COMPLETE") -> None:
        self.nested, self.status = nested, status
        self.deleted: list[str] = []

    def describe_change_set(self, **kwargs: Any) -> dict[str, Any]:
        if kwargs["ChangeSetName"] == "nested-id":
            return {"Status": "CREATE_COMPLETE", "Changes": self.nested}
        stack = {"Action": "Modify", "LogicalResourceId": "ApiStack", "ResourceType": cfn_guard.STACK_TYPE}
        stack |= {"Replacement": "False", "ChangeSetId": "nested-id"}
        return {"Status": self.status, "Changes": [{"Type": "Resource", "ResourceChange": stack}]}

    def delete_change_set(self, **kwargs: Any) -> dict[str, Any]:
        self.deleted.append(kwargs["ChangeSetName"])
        return {}


def test_refused_root_change_set_is_deleted() -> None:
    cfn = FakeGuardCfn([change("Remove", "QuotaTable", "AWS::DynamoDB::Table")])
    with pytest.raises(GuardRefusedError, match="Remove is not allowed"):
        cfn_guard.check_root_change_set(cfn, "root", "cs", lambda _: None)
    assert cfn.deleted == ["cs"]


def test_clean_change_set_is_kept() -> None:
    cfn = FakeGuardCfn([change("Add", "Topic", "AWS::SNS::Topic")])
    assert len(cfn_guard.check_root_change_set(cfn, "root", "cs", lambda _: None, env="dev")) == 1
    assert cfn.deleted == []


def test_change_set_that_never_settles_is_refused() -> None:
    cfn = FakeGuardCfn([], status="FAILED")
    with pytest.raises(GuardRefusedError, match="status is FAILED"):
        cfn_guard.check_root_change_set(cfn, "root", "cs", lambda _: None)


@pytest.mark.parametrize(
    "content",
    [
        "{}",
        '{"pairedRemovals": [], "replacements": [], "devOnlyReplacements": []}',
        '{"pairedRemovals": [], "replacements": [], "devOnlyReplacements": [], "conditionalDependents": {}}',
    ],
    ids=["empty", "section-missing", "section-not-a-list"],
)
def test_unreadable_allowlist_refuses(tmp_path: Path, content: str) -> None:
    broken = tmp_path / "allow.json"
    broken.write_text(content, encoding="utf-8")
    with pytest.raises(GuardRefusedError, match="allow-list cannot be read"):
        load_allowlist(broken)

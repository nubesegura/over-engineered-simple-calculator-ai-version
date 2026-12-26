"""Control tests of ``nested/security.yaml``: key, key policy grants (a)-(d), alerts topic and dead-letter queue.

Each check is a small function that returns a list of violations. Every check is tested twice: on the real template
(no violation) and on a planted defect (a fixture file or a mutated copy: at least one violation). Offline only.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from template_support import as_list, props, resources, statements, sub_text, walk

Template = dict[str, Any]
Loader = Callable[[Path], Template]

ROOT_PRINCIPAL = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
ROLE_ARN = (
    "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/"
    "iamr-${StrippedRegion}-${Context}-${Descriptor}-%s-${EnvironmentType}"
)
NAME = "%s-${StrippedRegion}-${Context}-${Descriptor}-%s${EnvironmentType}"
ADMIN_ACTIONS = frozenset(
    {
        "kms:Describe*",
        "kms:PutKeyPolicy",
        "kms:Create*",
        "kms:Update*",
        "kms:Enable*",
        "kms:RevokeGrant",
        "kms:List*",
        "kms:Disable*",
        "kms:Get*",
        "kms:Delete*",
        "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:RetireGrant",
        "kms:RotateKeyOnDemand",
    }
)
DEPLOY_ROLE_ARN = "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${DeployRoleName}"
LOGS_PRINCIPAL = "logs.${AWS::Region}.amazonaws.com"
ALARM_ARN = (
    "arn:${AWS::Partition}:cloudwatch:${AWS::Region}:${AWS::AccountId}:alarm:"
    "alrm-${StrippedRegion}-${Context}-${Descriptor}-*-${EnvironmentType}"
)
LOG_GROUP_ARN = "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:*"
GATEWAY_ARN = (
    "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:"
    "gateway/agcg-${StrippedRegion}-${Context}-${Descriptor}-*-${EnvironmentType}-*"
)

# Key policy grants: Sid -> (kind, actions, role suffixes, kms:ViaService service).
# kind: "admin" (account root, no condition), "service" (service principal), "role" (account root bounded to roles).
EXPECTED_STATEMENTS: dict[str, tuple[str, frozenset[str], tuple[str, ...], str | None]] = {
    "KeyAdministration": ("admin", ADMIN_ACTIONS, (), None),
    "DeployRoleCreatorUse": ("deploy", frozenset({"kms:Decrypt", "kms:GenerateDataKey"}), (), None),
    "DeployRoleTableCreate": ("deploy", frozenset({"kms:Decrypt"}), (), None),
    "AlarmsPublishToTopic": ("service", frozenset({"kms:GenerateDataKey*", "kms:Decrypt"}), (), None),
    "LogsEncryptLogGroups": (
        "service",
        frozenset({"kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"}),
        (),
        None,
    ),
    "DeadLetterProducers": (
        "role",
        frozenset({"kms:GenerateDataKey", "kms:Decrypt"}),
        ("nat-fnc", "nat-schedules"),
        "sqs",
    ),
    "GuardrailUsers": ("role", frozenset({"kms:Decrypt"}), ("api", "harness"), "bedrock"),
    "GatewayDataKey": ("role", frozenset({"kms:Decrypt", "kms:GenerateDataKey"}), ("gateway",), "bedrock-agentcore"),
    "GatewayDataKeyByArn": (
        "role",
        frozenset({"kms:Decrypt", "kms:GenerateDataKey"}),
        ("gateway",),
        "bedrock-agentcore",
    ),
    "GatewayKeyDescribeAndGrant": ("role", frozenset({"kms:DescribeKey"}), ("gateway",), "bedrock-agentcore"),
    "GatewayKeyGrant": ("role", frozenset({"kms:CreateGrant"}), ("gateway",), "bedrock-agentcore"),
    "QuotaTableUsers": ("role", frozenset({"kms:Decrypt", "kms:GenerateDataKey"}), ("api",), "dynamodb"),
}
# The gateway service calls the key with its role and without kms:ViaService: the value is checked when present.
VIA_IF_EXISTS = ("GatewayDataKey", "GatewayDataKeyByArn", "GatewayKeyDescribeAndGrant", "GatewayKeyGrant")
# Required encryption context of each gateway data key statement: context key and value.
GATEWAY_DATA_CONTEXTS = {
    "GatewayDataKey": (
        "kms:EncryptionContext:gatewayId",
        "agcg-${StrippedRegion}-${Context}-${Descriptor}-*-${EnvironmentType}-*",
    ),
    "GatewayDataKeyByArn": ("kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn", GATEWAY_ARN),
}
# kms:ViaService services of each statement of kind "deploy".
DEPLOY_VIAS = {"DeployRoleCreatorUse": ["bedrock", "bedrock-agentcore"], "DeployRoleTableCreate": ["dynamodb"]}
# The TLS-only deny names the data-plane actions one by one: the team rule SQS-05 forbids "sqs:*" in a queue policy.
QUEUE_DENIED_ACTIONS = (
    "sqs:SendMessage",
    "sqs:ReceiveMessage",
    "sqs:DeleteMessage",
    "sqs:ChangeMessageVisibility",
    "sqs:GetQueueAttributes",
    "sqs:GetQueueUrl",
    "sqs:SetQueueAttributes",
    "sqs:PurgeQueue",
    "sqs:ListDeadLetterSourceQueues",
)
ALLOWED_SERVICE_PRINCIPALS = ("cloudwatch.amazonaws.com", LOGS_PRINCIPAL)


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _keys(template: Template) -> list[tuple[str, dict[str, Any]]]:
    return list(resources(template, "AWS::KMS::Key"))


def _condition_value(statement: dict[str, Any], operator: str, key: str) -> Any:
    return ((statement.get("Condition") or {}).get(operator) or {}).get(key)


def _principal(statement: dict[str, Any]) -> dict[str, Any]:
    """The Principal as a dictionary (a bare "*" becomes {"AWS": "*"})."""
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        return principal
    return {"AWS": principal} if principal is not None else {}


def _principal_arns(statement: dict[str, Any]) -> list[str | None]:
    return [sub_text(v) for v in as_list(_condition_value(statement, "ArnEquals", "aws:PrincipalArn"))]


def _via_operator(statement: dict[str, Any]) -> str:
    return "StringEqualsIfExists" if statement.get("Sid") in VIA_IF_EXISTS else "StringEquals"


def _vias(statement: dict[str, Any]) -> list[str]:
    """Every kms:ViaService of a statement, sorted: the service name, or the raw value when it has another form."""
    values = as_list(_condition_value(statement, _via_operator(statement), "kms:ViaService"))
    pattern = r"([a-z0-9-]+)\.\$\{AWS::Region\}\.amazonaws\.com"
    texts = [sub_text(v) or str(v) for v in values]
    return sorted(m.group(1) if (m := re.fullmatch(pattern, t)) else t for t in texts)


def _via(statement: dict[str, Any]) -> str | None:
    text = sub_text(_condition_value(statement, _via_operator(statement), "kms:ViaService"))
    match = re.fullmatch(r"([a-z0-9-]+)\.\$\{AWS::Region\}\.amazonaws\.com", text or "")
    return match.group(1) if match else None


# --------------------------------------------------------------------------------------------------------------
# Checks (each returns a list of violations)
# --------------------------------------------------------------------------------------------------------------


def key_policy_violations(template: Template) -> list[str]:
    """Least-privilege key policy: administration, the four designed grants and nothing else."""
    keys = _keys(template)
    if not keys:
        return ["no AWS::KMS::Key"]
    problems: list[str] = []
    for logical_id, body in keys:
        policy = props(body).get("KeyPolicy") or {}
        found: dict[str, dict[str, Any]] = {}
        for statement in statements(policy):
            sid = str(statement.get("Sid"))
            found[sid] = statement
            actions = {str(a) for a in as_list(statement.get("Action"))}
            principal = statement.get("Principal")
            if statement.get("Effect") != "Allow":
                problems.append(f"{logical_id}: {sid} is not an Allow statement")
            if any(a == "*" or a == "kms:*" for a in actions):
                problems.append(f"{logical_id}: {sid} uses kms:*")
            if principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS"))):
                problems.append(f"{logical_id}: {sid} has a public principal")
            if statement.get("Resource") != "*":
                problems.append(f"{logical_id}: {sid} Resource is not *")
            aws_principals = as_list(principal.get("AWS")) if isinstance(principal, dict) else []
            services = as_list(principal.get("Service")) if isinstance(principal, dict) else []
            for item in aws_principals:
                if sub_text(item) != ROOT_PRINCIPAL:
                    problems.append(f"{logical_id}: {sid} names a principal other than the account root")
            for item in services:
                if sub_text(item) not in ALLOWED_SERVICE_PRINCIPALS and item not in ALLOWED_SERVICE_PRINCIPALS:
                    problems.append(f"{logical_id}: service principal {item} not allowed")
            if services and not (statement.get("Condition") or {}):
                problems.append(f"{logical_id}: {sid} service statement without a condition")
            if aws_principals and sid != "KeyAdministration":
                if _condition_value(statement, "StringEquals", "kms:CallerAccount") != {"Ref": "AWS::AccountId"}:
                    problems.append(f"{logical_id}: {sid} without kms:CallerAccount")
                if not _vias(statement):
                    problems.append(f"{logical_id}: {sid} without a bounded kms:ViaService")
                if not _principal_arns(statement):
                    problems.append(f"{logical_id}: {sid} without aws:PrincipalArn")
            if "kms:CreateGrant" in actions and not _grant_is_bounded(statement):
                problems.append(f"{logical_id}: {sid} CreateGrant without the grant bounds")
        problems += _expected_statement_problems(logical_id, found)
    return problems


def _grant_is_bounded(statement: dict[str, Any]) -> bool:
    """Encryption context constraint, only the two data operations, and the context of the gateway of this stack."""
    context = _condition_value(statement, "StringLike", "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn")
    operations = _condition_value(statement, "ForAllValues:StringEquals", "kms:GrantOperations")
    return (
        _condition_value(statement, "StringEquals", "kms:GrantConstraintType") == "EncryptionContextSubset"
        and sorted(as_list(operations)) == ["Decrypt", "GenerateDataKey"]
        and sub_text(context) == GATEWAY_ARN
    )


def _expected_statement_problems(logical_id: str, found: dict[str, dict[str, Any]]) -> list[str]:
    problems = [f"{logical_id}: missing statement {sid}" for sid in EXPECTED_STATEMENTS if sid not in found]
    problems += [f"{logical_id}: unexpected statement {sid}" for sid in found if sid not in EXPECTED_STATEMENTS]
    for sid, (kind, actions, suffixes, via) in EXPECTED_STATEMENTS.items():
        statement = found.get(sid)
        if statement is None:
            continue
        if {str(a) for a in as_list(statement.get("Action"))} != actions:
            problems.append(f"{logical_id}: {sid} actions differ from the design")
        if kind == "admin" and statement.get("Condition"):
            problems.append(f"{logical_id}: {sid} must have no condition")
        if kind == "deploy":
            if [sub_text(x) for x in as_list(_condition_value(statement, "ArnEquals", "aws:PrincipalArn"))] != [
                DEPLOY_ROLE_ARN
            ]:
                problems.append(f"{logical_id}: {sid} is not bounded to the baseline deploy role")
            if _vias(statement) != DEPLOY_VIAS[sid]:
                wanted_vias = " and ".join(DEPLOY_VIAS[sid])
                problems.append(f"{logical_id}: {sid} kms:ViaService is not {wanted_vias}")
        if kind == "role":
            wanted = sorted(ROLE_ARN % suffix for suffix in suffixes)
            if sorted(str(x) for x in _principal_arns(statement)) != wanted:
                problems.append(f"{logical_id}: {sid} is not bounded to the roles {list(suffixes)}")
            if _via(statement) != via:
                problems.append(f"{logical_id}: {sid} kms:ViaService is not {via}")
    return problems + _service_statement_problems(logical_id, found) + _gateway_context_problems(logical_id, found)


def _service_statement_problems(logical_id: str, found: dict[str, dict[str, Any]]) -> list[str]:
    problems: list[str] = []
    alarms = found.get("AlarmsPublishToTopic")
    if alarms is not None:
        if as_list(_principal(alarms).get("Service")) != ["cloudwatch.amazonaws.com"]:
            problems.append(f"{logical_id}: AlarmsPublishToTopic is not cloudwatch.amazonaws.com")
        if _condition_value(alarms, "StringEquals", "aws:SourceAccount") != {"Ref": "AWS::AccountId"}:
            problems.append(f"{logical_id}: AlarmsPublishToTopic without aws:SourceAccount")
        if sub_text(_condition_value(alarms, "ArnLike", "aws:SourceArn")) != ALARM_ARN:
            problems.append(f"{logical_id}: AlarmsPublishToTopic aws:SourceArn is not the alarms of this stack")
    logs = found.get("LogsEncryptLogGroups")
    if logs is not None:
        principals = [sub_text(p) for p in as_list(_principal(logs).get("Service"))]
        if principals != [LOGS_PRINCIPAL]:
            problems.append(f"{logical_id}: LogsEncryptLogGroups is not the Regional logs principal")
        if sub_text(_condition_value(logs, "ArnLike", "kms:EncryptionContext:aws:logs:arn")) != LOG_GROUP_ARN:
            problems.append(f"{logical_id}: LogsEncryptLogGroups is not bounded to the log groups of this account")
    return problems


def _gateway_context_problems(logical_id: str, found: dict[str, dict[str, Any]]) -> list[str]:
    problems: list[str] = []
    for sid, (key, value) in GATEWAY_DATA_CONTEXTS.items():
        statement = found.get(sid)
        if statement is not None and sub_text(_condition_value(statement, "StringLike", key)) != value:
            problems.append(f"{logical_id}: {sid} is not bounded to the gateway of this stack by encryption context")
    return problems


def key_resource_violations(template: Template) -> list[str]:
    """Rotation, enabled, deletion window parameter, retention per environment, alias, identical policies."""
    problems: list[str] = []
    found = dict(_keys(template))
    if sorted(found) != ["KeyDev", "KeyProd"]:
        return [f"keys are {sorted(found)}, expected KeyDev and KeyProd"]
    for logical_id, condition, policy in (("KeyDev", "IsDev", "Delete"), ("KeyProd", "IsProd", "Retain")):
        body = found[logical_id]
        properties = props(body)
        if body.get("Condition") != condition:
            problems.append(f"{logical_id}: Condition is not {condition}")
        if body.get("DeletionPolicy") != policy or body.get("UpdateReplacePolicy") != policy:
            problems.append(f"{logical_id}: DeletionPolicy and UpdateReplacePolicy are not {policy}")
        if properties.get("EnableKeyRotation") is not True:
            problems.append(f"{logical_id}: EnableKeyRotation is not true")
        if properties.get("Enabled") is not True:
            problems.append(f"{logical_id}: Enabled is not true")
        if properties.get("PendingWindowInDays") != {"Ref": "KmsDeletionWindowDays"}:
            problems.append(f"{logical_id}: PendingWindowInDays is not the KmsDeletionWindowDays parameter")
        if not properties.get("Description"):
            problems.append(f"{logical_id}: no description")
        alias_id = logical_id.replace("Key", "KeyAlias", 1)
        alias = (template.get("Resources") or {}).get(alias_id) or {}
        if alias.get("Type") != "AWS::KMS::Alias" or props(alias).get("TargetKeyId") != {"Ref": logical_id}:
            problems.append(f"{alias_id}: is not an alias of {logical_id}")
        if (
            sub_text(props(alias).get("AliasName"))
            != "alias/kms-${StrippedRegion}-${Context}-${Descriptor}-${EnvironmentType}"
        ):
            problems.append(f"{alias_id}: AliasName does not follow the naming convention")
        if alias.get("Condition") != condition or alias.get("DeletionPolicy") != policy:
            problems.append(f"{alias_id}: Condition or DeletionPolicy differs from its key")
    if props(found["KeyDev"]) != props(found["KeyProd"]):
        problems.append("KeyDev and KeyProd properties differ")
    return problems


def topic_violations(template: Template) -> list[str]:
    """The alerts topic is encrypted with the key, named by convention, TLS-only and not public."""
    topics = dict(resources(template, "AWS::SNS::Topic"))
    if list(topics) != ["AlertsTopic"]:
        return [f"topics are {sorted(topics)}, expected only AlertsTopic"]
    topic = props(topics["AlertsTopic"])
    problems: list[str] = []
    key = topic.get("KmsMasterKeyId")
    if key != {"Fn::If": ["IsProd", {"Fn::GetAtt": ["KeyProd", "Arn"]}, {"Fn::GetAtt": ["KeyDev", "Arn"]}]}:
        problems.append("AlertsTopic: not encrypted with the environment key")
    if sub_text(topic.get("TopicName")) != NAME % ("sns", "alerts-"):
        problems.append("AlertsTopic: TopicName does not follow the naming convention")
    policies = dict(resources(template, "AWS::SNS::TopicPolicy"))
    if list(policies) != ["AlertsTopicPolicy"]:
        return [*problems, "AlertsTopicPolicy is missing"]
    problems += _resource_policy_problems(
        "AlertsTopicPolicy", props(policies["AlertsTopicPolicy"]), "sns:Publish", "sns:Subscribe"
    )
    if props(policies["AlertsTopicPolicy"]).get("Topics") != [{"Ref": "AlertsTopic"}]:
        problems.append("AlertsTopicPolicy: does not attach to AlertsTopic")
    allows = [
        s for s in statements(props(policies["AlertsTopicPolicy"])["PolicyDocument"]) if s.get("Effect") == "Allow"
    ]
    if [as_list(_principal(s).get("Service")) for s in allows] != [["cloudwatch.amazonaws.com"]]:
        problems.append("AlertsTopicPolicy: the only publisher is not cloudwatch.amazonaws.com")
    if any(sub_text(_condition_value(s, "ArnLike", "aws:SourceArn")) != ALARM_ARN for s in allows):
        problems.append("AlertsTopicPolicy: aws:SourceArn is not the alarms of this stack")
    return problems


def queue_violations(template: Template) -> list[str]:
    """The dead-letter queue is encrypted with the key, 14 days, named by convention, TLS-only and not public."""
    queues = dict(resources(template, "AWS::SQS::Queue"))
    if list(queues) != ["DeadLetterQueue"]:
        return [f"queues are {sorted(queues)}, expected only DeadLetterQueue"]
    queue = props(queues["DeadLetterQueue"])
    problems: list[str] = []
    key = queue.get("KmsMasterKeyId")
    if key != {"Fn::If": ["IsProd", {"Fn::GetAtt": ["KeyProd", "Arn"]}, {"Fn::GetAtt": ["KeyDev", "Arn"]}]}:
        problems.append("DeadLetterQueue: not encrypted with the environment key")
    if queue.get("SqsManagedSseEnabled") is False:
        problems.append("DeadLetterQueue: SqsManagedSseEnabled is false")
    if queue.get("MessageRetentionPeriod") != 1209600:
        problems.append("DeadLetterQueue: retention is not 14 days")
    if sub_text(queue.get("QueueName")) != NAME % ("sqs", "dlq-"):
        problems.append("DeadLetterQueue: QueueName does not follow the naming convention")
    policies = dict(resources(template, "AWS::SQS::QueuePolicy"))
    if list(policies) != ["DeadLetterQueuePolicy"]:
        return [*problems, "DeadLetterQueuePolicy is missing"]
    problems += _resource_policy_problems(
        "DeadLetterQueuePolicy", props(policies["DeadLetterQueuePolicy"]), *QUEUE_DENIED_ACTIONS
    )
    if props(policies["DeadLetterQueuePolicy"]).get("Queues") != [{"Ref": "DeadLetterQueue"}]:
        problems.append("DeadLetterQueuePolicy: does not attach to DeadLetterQueue")
    document = props(policies["DeadLetterQueuePolicy"]).get("PolicyDocument") or {}
    if any(len(as_list(s.get("Action"))) > 7 for s in statements(document)):
        problems.append("DeadLetterQueuePolicy: a statement holds more than 7 actions (SQS limit)")
    return problems


def _resource_policy_problems(label: str, properties: dict[str, Any], *denied_actions: str) -> list[str]:
    """TLS deny with the expected actions, no public principal, no wildcard action, scoped service principals."""
    problems: list[str] = []
    found = statements(properties.get("PolicyDocument") or {})
    denies = [s for s in found if s.get("Effect") == "Deny"]
    covered = {
        action
        for s in denies
        if _condition_value(s, "Bool", "aws:SecureTransport") == "false" and _principal(s).get("AWS") == "*"
        for action in as_list(s.get("Action"))
    }
    if covered != set(denied_actions):
        problems.append(f"{label}: no TLS-only deny statement for {list(denied_actions)}")
    for statement in found:
        if statement.get("Effect") != "Allow":
            continue
        if statement.get("Principal") == "*" or _principal(statement).get("AWS") == "*":
            problems.append(f"{label}: allow statement with a public principal")
        if any(str(a) in {"*", "sns:*", "sqs:*"} for a in as_list(statement.get("Action"))):
            problems.append(f"{label}: allow statement with a wildcard action")
        condition = json.dumps(statement.get("Condition") or {})
        if "aws:SourceAccount" not in condition or "aws:SourceArn" not in condition:
            problems.append(f"{label}: service statement without aws:SourceAccount and aws:SourceArn")
    return problems


def subscription_violations(template: Template) -> list[str]:
    """The only subscription is an e-mail one, created only when an address exists, never with a literal address."""
    subscriptions = dict(resources(template, "AWS::SNS::Subscription"))
    if list(subscriptions) != ["AlertsEmailSubscription"]:
        return [f"subscriptions are {sorted(subscriptions)}, expected only AlertsEmailSubscription"]
    body = subscriptions["AlertsEmailSubscription"]
    problems: list[str] = []
    if body.get("Condition") != "HasSupportEmail":
        problems.append("AlertsEmailSubscription: not conditional on HasSupportEmail")
    properties = props(body)
    if properties.get("Protocol") != "email":
        problems.append("AlertsEmailSubscription: protocol is not email")
    if properties.get("Endpoint") != {"Ref": "SupportEmail"}:
        problems.append("AlertsEmailSubscription: Endpoint is not the SupportEmail parameter")
    if template.get("Conditions", {}).get("HasSupportEmail") != {
        "Fn::Not": [{"Fn::Equals": [{"Ref": "SupportEmail"}, ""]}]
    }:
        problems.append("HasSupportEmail: is not 'SupportEmail is not empty'")
    return problems


def outputs_violations(template: Template) -> list[str]:
    outputs = template.get("Outputs") or {}
    expected = {
        "KmsKeyArn": {"Fn::If": ["IsProd", {"Fn::GetAtt": ["KeyProd", "Arn"]}, {"Fn::GetAtt": ["KeyDev", "Arn"]}]},
        "AlertTopicArn": {"Ref": "AlertsTopic"},
        "DeadLetterQueueArn": {"Fn::GetAtt": ["DeadLetterQueue", "Arn"]},
        "DeadLetterQueueName": {"Fn::GetAtt": ["DeadLetterQueue", "QueueName"]},
    }
    problems = [
        f"output {name} is missing or wrong"
        for name, value in expected.items()
        if (outputs.get(name) or {}).get("Value") != value
    ]
    problems += [f"output {name} is not part of the contract" for name in outputs if name not in expected]
    problems += [f"output {name} has an Export" for name, out in outputs.items() if "Export" in out]
    return problems


def contents_violations(template: Template) -> list[str]:
    """Nothing else is created; no literal address, account or Region; no IAM role or function here."""
    allowed = {
        "AWS::KMS::Key",
        "AWS::KMS::Alias",
        "AWS::SNS::Topic",
        "AWS::SNS::TopicPolicy",
        "AWS::SNS::Subscription",
        "AWS::SQS::Queue",
        "AWS::SQS::QueuePolicy",
    }
    problems = [
        f"{lid}: type {body.get('Type')} does not belong in the security stack"
        for lid, body in resources(template)
        if body.get("Type") not in allowed
    ]
    text = json.dumps({"Resources": template.get("Resources"), "Outputs": template.get("Outputs")})
    problems += [f"template holds {word}" for word in ("us-east-2", "useast2", "@") if word in text.replace("\\s", "")]
    problems += [
        f"template holds the literal account id {m}" for m in re.findall(r"(?<![0-9a-f])[0-9]{12}(?![0-9a-f])", text)
    ]
    return problems


# --------------------------------------------------------------------------------------------------------------
# Tests on the real template and on planted defects
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def security(nested_templates: dict[str, Template]) -> Template:
    return nested_templates["security"]


@pytest.fixture(scope="module")
def controls(fixtures_dir: Path) -> Path:
    return fixtures_dir / "controls"


CHECKS: dict[str, Callable[[Template], list[str]]] = {
    "key_policy": key_policy_violations,
    "key_resource": key_resource_violations,
    "topic": topic_violations,
    "queue": queue_violations,
    "subscription": subscription_violations,
    "outputs": outputs_violations,
    "contents": contents_violations,
}


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_security_template_on_tree(security: Template, check: str) -> None:
    assert CHECKS[check](security) == []


def test_the_key_policy_holds_the_four_grants_of_the_design(security: Template) -> None:
    for _, body in _keys(security):
        sids = [s["Sid"] for s in statements(props(body)["KeyPolicy"])]
        assert sids == list(EXPECTED_STATEMENTS)


def test_kms_03_and_06_regexes_of_the_audit_hold(security: Template) -> None:
    for _, body in _keys(security):
        text = json.dumps(props(body)["KeyPolicy"])
        assert re.search(r"(?s)PutKeyPolicy.*ScheduleKeyDeletion", text)
        assert not re.search(r'(?s)Effect": "Allow"[^{}]*?Principal": "\*"', text)


def test_dependencies_between_resources(security: Template) -> None:
    """The topic, the queue and their policies reference the key and each other by Ref and GetAtt only."""
    refs = {n["Ref"] for n in walk(security.get("Resources")) if isinstance(n, dict) and "Ref" in n}
    assert {"SupportEmail", "AlertsTopic", "DeadLetterQueue", "KeyDev", "KeyProd"} <= refs


def test_no_template_function_is_a_secret_holder(security: Template) -> None:
    assert security["Parameters"]["SupportEmail"]["NoEcho"] is True
    assert "Export" not in json.dumps(security)


def test_the_security_stack_declares_the_contract_parameters(security: Template) -> None:
    assert set(security["Parameters"]) == {
        "EnvironmentType",
        "Context",
        "Descriptor",
        "StrippedRegion",
        "DeployRoleName",
        "KmsDeletionWindowDays",
        "SupportEmail",
    }
    assert security["Parameters"]["KmsDeletionWindowDays"]["MinValue"] == 7
    assert security["Parameters"]["KmsDeletionWindowDays"]["MaxValue"] == 30


def test_parameter_files_give_dev_7_and_prod_30_days(parameter_files: dict[str, Any]) -> None:
    assert parameter_files["dev"]["Parameters"]["KmsDeletionWindowDays"] == "7"
    assert parameter_files["prod"]["Parameters"]["KmsDeletionWindowDays"] == "30"


def test_planted_weak_key_policy(cfn_load: Loader, controls: Path) -> None:
    problems = key_policy_violations(cfn_load(controls / "key_policy_weak.yaml"))
    for text in (
        "AlarmsPublishToTopic service statement without a condition",
        "LogsEncryptLogGroups service statement without a condition",
        "service principal events.amazonaws.com not allowed",
        "KeyAdministration uses kms:*",
        "UsageForEveryone has a public principal",
        "UsageForEveryone Resource is not *",
        "DeadLetterProducers without kms:CallerAccount",
        "DeadLetterProducers without a bounded kms:ViaService",
        "DeadLetterProducers without aws:PrincipalArn",
        "GatewayKeyGrant CreateGrant without the grant bounds",
        "missing statement GuardrailUsers",
        "missing statement QuotaTableUsers",
        "unexpected statement UsageForEveryone",
        "KeyAdministration actions differ from the design",
        "names a principal other than the account root",
    ):
        assert any(text in p for p in problems), text


def test_planted_key_policy_without_any_key(cfn_load: Loader, controls: Path) -> None:
    assert key_policy_violations(cfn_load(controls / "topic_queue_unencrypted.yaml")) == ["no AWS::KMS::Key"]


def _mutate(template: Template, logical_id: str, change: Callable[[dict[str, Any]], None]) -> Template:
    bad = copy.deepcopy(template)
    change(bad["Resources"][logical_id])
    return bad


def _statement(body: dict[str, Any], sid: str) -> dict[str, Any]:
    return next(s for s in body["Properties"]["KeyPolicy"]["Statement"] if s["Sid"] == sid)


KEY_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
    (
        "drop the alarms condition",
        lambda b: _statement(b, "AlarmsPublishToTopic").pop("Condition"),
        "service statement without a condition",
    ),
    (
        "alarm source arn wildcard",
        lambda b: _statement(b, "AlarmsPublishToTopic")["Condition"]["ArnLike"].update({"aws:SourceArn": "*"}),
        "AlarmsPublishToTopic aws:SourceArn is not the alarms",
    ),
    (
        "alarms without source account",
        lambda b: _statement(b, "AlarmsPublishToTopic")["Condition"].pop("StringEquals"),
        "AlarmsPublishToTopic without aws:SourceAccount",
    ),
    (
        "logs without encryption context",
        lambda b: _statement(b, "LogsEncryptLogGroups")["Condition"].pop("ArnLike"),
        "LogsEncryptLogGroups is not bounded to the log groups",
    ),
    (
        "logs principal literal region",
        lambda b: _statement(b, "LogsEncryptLogGroups")["Principal"].update(
            {"Service": "logs.us-east-2.amazonaws.com"}
        ),
        "LogsEncryptLogGroups is not the Regional logs principal",
    ),
    (
        "dead letter producers without roles",
        lambda b: _statement(b, "DeadLetterProducers")["Condition"].pop("ArnEquals"),
        "DeadLetterProducers without aws:PrincipalArn",
    ),
    (
        "dead letter producers one role only",
        lambda b: _statement(b, "DeadLetterProducers")["Condition"]["ArnEquals"].update(
            {
                "aws:PrincipalArn": [
                    _statement(b, "DeadLetterProducers")["Condition"]["ArnEquals"]["aws:PrincipalArn"][0]
                ]
            }
        ),
        "DeadLetterProducers is not bounded to the roles",
    ),
    (
        "guardrail users via the wrong service",
        lambda b: _statement(b, "GuardrailUsers")["Condition"]["StringEquals"].update(
            {"kms:ViaService": {"Fn::Sub": "s3.${AWS::Region}.amazonaws.com"}}
        ),
        "GuardrailUsers kms:ViaService is not bedrock",
    ),
    (
        "guardrail users encrypt too",
        lambda b: _statement(b, "GuardrailUsers").update({"Action": ["kms:Decrypt", "kms:Encrypt"]}),
        "GuardrailUsers actions differ from the design",
    ),
    (
        "gateway grant without the constraint type",
        lambda b: _statement(b, "GatewayKeyGrant")["Condition"]["StringEquals"].pop("kms:GrantConstraintType"),
        "GatewayKeyGrant CreateGrant without the grant bounds",
    ),
    (
        "gateway grant with any operation",
        lambda b: _statement(b, "GatewayKeyGrant")["Condition"].pop("ForAllValues:StringEquals"),
        "GatewayKeyGrant CreateGrant without the grant bounds",
    ),
    (
        "gateway grant without the gateway context",
        lambda b: _statement(b, "GatewayKeyGrant")["Condition"].pop("StringLike"),
        "GatewayKeyGrant CreateGrant without the grant bounds",
    ),
    *[
        (
            f"{sid} without the gateway context",
            lambda b, sid=sid: _statement(b, sid)["Condition"].pop("StringLike"),
            f"{sid} is not bounded to the gateway of this stack",
        )
        for sid in GATEWAY_DATA_CONTEXTS
    ],
    *[
        (
            f"{sid} with an optional gateway context",
            lambda b, sid=sid: _statement(b, sid)["Condition"].update(
                {"StringLikeIfExists": _statement(b, sid)["Condition"].pop("StringLike")}
            ),
            f"{sid} is not bounded to the gateway of this stack",
        )
        for sid in GATEWAY_DATA_CONTEXTS
    ],
    *[
        (
            f"{sid} without the service condition",
            lambda b, sid=sid: _statement(b, sid)["Condition"].pop("StringEqualsIfExists"),
            f"{sid} kms:ViaService is not bedrock-agentcore",
        )
        for sid in VIA_IF_EXISTS
    ],
    *[
        (
            f"{sid} without the principal",
            lambda b, sid=sid: _statement(b, sid)["Condition"].pop("ArnEquals"),
            f"{sid} without aws:PrincipalArn",
        )
        for sid in VIA_IF_EXISTS
    ],
    (
        "quota table users on the wrong role",
        lambda b: _statement(b, "QuotaTableUsers")["Condition"]["ArnEquals"].update(
            {"aws:PrincipalArn": {"Fn::Sub": ROLE_ARN % "harness"}}
        ),
        "QuotaTableUsers is not bounded to the roles ['api']",
    ),
    (
        "deploy role statement open to any role",
        lambda b: _statement(b, "DeployRoleCreatorUse")["Condition"].pop("ArnEquals"),
        "DeployRoleCreatorUse is not bounded to the baseline deploy role",
    ),
    (
        "deploy role statement without the service condition",
        lambda b: _statement(b, "DeployRoleCreatorUse")["Condition"]["StringEquals"].pop("kms:ViaService"),
        "DeployRoleCreatorUse kms:ViaService is not bedrock and bedrock-agentcore",
    ),
    (
        "deploy role table creation through another service",
        lambda b: _statement(b, "DeployRoleTableCreate")["Condition"]["StringEquals"].update(
            {"kms:ViaService": {"Fn::Sub": "s3.${AWS::Region}.amazonaws.com"}}
        ),
        "DeployRoleTableCreate kms:ViaService is not dynamodb",
    ),
    (
        "deploy role table creation with an extra service in another form",
        lambda b: _statement(b, "DeployRoleTableCreate")["Condition"]["StringEquals"].update(
            {
                "kms:ViaService": [
                    {"Fn::Sub": "dynamodb.${AWS::Region}.amazonaws.com"},
                    {"Fn::Sub": "s3.${AWS::Region}.${AWS::URLSuffix}"},
                ]
            }
        ),
        "DeployRoleTableCreate kms:ViaService is not dynamodb",
    ),
    (
        "administration with kms star",
        lambda b: _statement(b, "KeyAdministration").update({"Action": "kms:*"}),
        "KeyAdministration uses kms:*",
    ),
    (
        "administration with a condition",
        lambda b: _statement(b, "KeyAdministration").update({"Condition": {"Bool": {"aws:SecureTransport": "true"}}}),
        "KeyAdministration must have no condition",
    ),
    (
        "usage without account condition",
        lambda b: _statement(b, "QuotaTableUsers")["Condition"].pop("StringEquals"),
        "QuotaTableUsers without kms:CallerAccount",
    ),
    (
        "statement becomes a deny",
        lambda b: _statement(b, "GuardrailUsers").update({"Effect": "Deny"}),
        "GuardrailUsers is not an Allow statement",
    ),
]


@pytest.mark.parametrize("key_id", ["KeyDev", "KeyProd"])
@pytest.mark.parametrize(("label", "change", "expected"), KEY_MUTATIONS, ids=[m[0] for m in KEY_MUTATIONS])
def test_key_policy_mutations_are_caught(
    security: Template, key_id: str, label: str, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    bad = _mutate(security, key_id, change)
    assert any(expected in p and key_id in p for p in key_policy_violations(bad)), label


def test_extra_statement_and_public_principal_are_caught(security: Template) -> None:
    bad = copy.deepcopy(security)
    bad["Resources"]["KeyProd"]["Properties"]["KeyPolicy"]["Statement"].append(
        {"Sid": "Anyone", "Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*"}
    )
    problems = key_policy_violations(bad)
    assert any("Anyone has a public principal" in p for p in problems)
    assert any("unexpected statement Anyone" in p for p in problems)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda b: b["Properties"].update({"EnableKeyRotation": False}), "EnableKeyRotation is not true"),
        (lambda b: b["Properties"].update({"Enabled": False}), "Enabled is not true"),
        (
            lambda b: b["Properties"].update({"PendingWindowInDays": 7}),
            "PendingWindowInDays is not the KmsDeletionWindowDays",
        ),
        (lambda b: b.update({"DeletionPolicy": "Delete"}), "DeletionPolicy and UpdateReplacePolicy are not Retain"),
        (
            lambda b: b.update({"UpdateReplacePolicy": "Delete"}),
            "DeletionPolicy and UpdateReplacePolicy are not Retain",
        ),
        (lambda b: b.update({"Condition": "IsDev"}), "Condition is not IsProd"),
        (lambda b: b["Properties"].pop("Description"), "no description"),
        (
            lambda b: b["Properties"]["KeyPolicy"].update({"Version": "2008-10-17"}),
            "KeyDev and KeyProd properties differ",
        ),
    ],
)
def test_prod_key_mutations_are_caught(
    security: Template, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    bad = _mutate(security, "KeyProd", change)
    assert any(expected in p for p in key_resource_violations(bad)), expected


def test_dev_key_must_be_deleted_with_the_stack(security: Template) -> None:
    bad = _mutate(security, "KeyDev", lambda b: b.update({"DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain"}))
    assert any(
        "KeyDev: DeletionPolicy and UpdateReplacePolicy are not Delete" in p for p in key_resource_violations(bad)
    )


def test_alias_mutations_are_caught(security: Template) -> None:
    bad = _mutate(security, "KeyAliasProd", lambda b: b["Properties"].update({"AliasName": "alias/kms-prod"}))
    assert any("AliasName does not follow the naming convention" in p for p in key_resource_violations(bad))
    bad = _mutate(security, "KeyAliasDev", lambda b: b["Properties"].update({"TargetKeyId": {"Ref": "KeyProd"}}))
    assert any("KeyAliasDev: is not an alias of KeyDev" in p for p in key_resource_violations(bad))
    bad = _mutate(security, "KeyAliasProd", lambda b: b.update({"DeletionPolicy": "Delete"}))
    assert any("KeyAliasProd: Condition or DeletionPolicy differs" in p for p in key_resource_violations(bad))
    bad = copy.deepcopy(security)
    del bad["Resources"]["KeyAliasDev"]
    assert any("KeyAliasDev: is not an alias" in p for p in key_resource_violations(bad))


def test_a_single_key_is_not_accepted(security: Template) -> None:
    bad = copy.deepcopy(security)
    del bad["Resources"]["KeyProd"]
    assert key_resource_violations(bad) == ["keys are ['KeyDev'], expected KeyDev and KeyProd"]


def test_planted_unencrypted_topic_and_queue(cfn_load: Loader, controls: Path) -> None:
    bad = cfn_load(controls / "topic_queue_unencrypted.yaml")
    topic = topic_violations(bad)
    queue = queue_violations(bad)
    assert "AlertsTopic: not encrypted with the environment key" in topic
    assert any("AlertsTopicPolicy: no TLS-only deny statement" in p for p in topic)
    assert any("allow statement with a public principal" in p for p in topic)
    assert any("allow statement with a wildcard action" in p for p in topic)
    assert any("service statement without aws:SourceAccount and aws:SourceArn" in p for p in topic)
    assert "DeadLetterQueue: not encrypted with the environment key" in queue
    assert "DeadLetterQueue: SqsManagedSseEnabled is false" in queue
    assert "DeadLetterQueue: retention is not 14 days" in queue
    assert any("DeadLetterQueuePolicy: no TLS-only deny statement" in p for p in queue)
    assert any("allow statement with a public principal" in p for p in queue)


@pytest.mark.parametrize(
    ("resource", "change", "check", "expected"),
    [
        (
            "AlertsTopic",
            lambda b: b["Properties"].pop("KmsMasterKeyId"),
            topic_violations,
            "AlertsTopic: not encrypted",
        ),
        (
            "AlertsTopic",
            lambda b: b["Properties"].update({"TopicName": "alerts"}),
            topic_violations,
            "TopicName does not follow",
        ),
        (
            "AlertsTopic",
            lambda b: b["Properties"].update({"KmsMasterKeyId": {"Fn::GetAtt": ["KeyDev", "Arn"]}}),
            topic_violations,
            "AlertsTopic: not encrypted with the environment key",
        ),
        (
            "AlertsTopicPolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"].pop(),
            topic_violations,
            "no TLS-only deny statement",
        ),
        (
            "AlertsTopicPolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"][1]["Action"].pop(),
            topic_violations,
            "no TLS-only deny statement",
        ),
        (
            "AlertsTopicPolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"][0]["Principal"].update(
                {"Service": "events.amazonaws.com"}
            ),
            topic_violations,
            "the only publisher is not cloudwatch.amazonaws.com",
        ),
        (
            "AlertsTopicPolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"][0]["Condition"].pop("ArnLike"),
            topic_violations,
            "aws:SourceArn",
        ),
        (
            "DeadLetterQueue",
            lambda b: b["Properties"].pop("KmsMasterKeyId"),
            queue_violations,
            "DeadLetterQueue: not encrypted",
        ),
        (
            "DeadLetterQueue",
            lambda b: b["Properties"].update({"MessageRetentionPeriod": 345600}),
            queue_violations,
            "retention is not 14 days",
        ),
        (
            "DeadLetterQueue",
            lambda b: b["Properties"].update({"QueueName": "dlq"}),
            queue_violations,
            "QueueName does not follow",
        ),
        (
            "DeadLetterQueuePolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"][0]["Condition"]["Bool"].update(
                {"aws:SecureTransport": "true"}
            ),
            queue_violations,
            "no TLS-only deny statement",
        ),
        (
            "DeadLetterQueuePolicy",
            lambda b: b["Properties"]["PolicyDocument"]["Statement"].append(
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "scheduler.amazonaws.com"},
                    "Action": "sqs:*",
                    "Resource": "*",
                }
            ),
            queue_violations,
            "allow statement with a wildcard action",
        ),
        (
            "AlertsEmailSubscription",
            lambda b: b["Properties"].update({"Protocol": "http"}),
            subscription_violations,
            "protocol is not email",
        ),
        (
            "AlertsEmailSubscription",
            lambda b: b["Properties"].update({"Endpoint": "someone@example.com"}),
            subscription_violations,
            "Endpoint is not the SupportEmail parameter",
        ),
        (
            "AlertsEmailSubscription",
            lambda b: b.pop("Condition"),
            subscription_violations,
            "not conditional on HasSupportEmail",
        ),
    ],
)
def test_topic_queue_and_subscription_mutations_are_caught(
    security: Template,
    resource: str,
    change: Callable[[dict[str, Any]], None],
    check: Callable[[Template], list[str]],
    expected: str,
) -> None:
    bad = _mutate(security, resource, change)
    assert any(expected in p for p in check(bad)), expected


def test_subscription_condition_and_extra_resources_are_caught(security: Template) -> None:
    bad = copy.deepcopy(security)
    bad["Conditions"]["HasSupportEmail"] = {"Fn::Equals": [{"Ref": "SupportEmail"}, ""]}
    assert any("HasSupportEmail" in p for p in subscription_violations(bad))
    bad = copy.deepcopy(security)
    bad["Resources"]["Role"] = {"Type": "AWS::IAM::Role", "Properties": {}}
    bad["Resources"]["Topic2"] = {"Type": "AWS::SNS::Topic", "Properties": {}}
    assert any("type AWS::IAM::Role does not belong" in p for p in contents_violations(bad))
    assert any("topics are" in p for p in topic_violations(bad))
    bad["Resources"]["Queue2"] = {"Type": "AWS::SQS::Queue", "Properties": {}}
    assert any("queues are" in p for p in queue_violations(bad))
    bad["Resources"]["Sub2"] = {"Type": "AWS::SNS::Subscription", "Properties": {}}
    assert any("subscriptions are" in p for p in subscription_violations(bad))


def test_literal_values_are_caught(security: Template) -> None:
    bad = copy.deepcopy(security)
    bad["Resources"]["AlertsTopic"]["Properties"]["DisplayName"] = "alerts@example.com"
    bad["Resources"]["DeadLetterQueue"]["Properties"]["Note"] = "123456789012 in us-east-2"
    problems = contents_violations(bad)
    assert any("holds @" in p for p in problems)
    assert any("holds us-east-2" in p for p in problems)
    assert any("literal account id 123456789012" in p for p in problems)


def test_outputs_are_the_contract(security: Template) -> None:
    bad = copy.deepcopy(security)
    del bad["Outputs"]["DeadLetterQueueName"]
    bad["Outputs"]["KmsKeyArn"]["Export"] = {"Name": "x"}
    bad["Outputs"]["Extra"] = {"Value": "x"}
    problems = outputs_violations(bad)
    assert "output DeadLetterQueueName is missing or wrong" in problems
    assert "output KmsKeyArn has an Export" in problems
    assert "output Extra is not part of the contract" in problems

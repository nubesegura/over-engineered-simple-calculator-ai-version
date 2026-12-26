"""Control tests of ``nested/scheduler.yaml``: the NAT function role, function, schedules and alarms.

Each check is a small function that returns a list of violations. Every check is tested twice: on the real template
(no violation) and on a planted defect (a fixture file or a mutated copy: at least one violation). Offline only.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from template_support import as_list, getatt, props, resources, statements, sub_text, walk

Template = dict[str, Any]
Loader = Callable[[Path], Template]

NAME = "%s-${StrippedRegion}-${Context}-${Descriptor}-%s${EnvironmentType}"
EC2_ARN = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:"
SUBNET_ARN = EC2_ARN + "subnet/${NatPublicSubnetId}"
EIP_ARN = EC2_ARN + "elastic-ip/${NatEipAllocationId}"
NAT_GATEWAYS_ARN = EC2_ARN + "natgateway/*"
ROUTE_TABLE_ARN = EC2_ARN + "route-table/${PrivateRouteTableId}"
LOG_GROUP_NAME = "/aws/lambda/" + NAME % ("fnc", "nat-scheduler-")
LOG_ARN = "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:" + LOG_GROUP_NAME + ":*"
BOUNDARY_ARN = "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${PermissionsBoundaryName}"
SCHEDULE_GROUP_ARN = "arn:${AWS::Partition}:scheduler:${AWS::Region}:${AWS::AccountId}:schedule-group/default"
FUNCTION_ARN = "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:" + NAME % (
    "fnc",
    "nat-scheduler-",
)
NAT_NAME = NAME % ("nat", "")

DESCRIBE_ACTIONS = {"ec2:DescribeNatGateways", "ec2:DescribeRouteTables"}
XRAY_ACTIONS = {"xray:PutTraceSegments", "xray:PutTelemetryRecords"}
ROUTE_ACTIONS = {"ec2:CreateRoute", "ec2:ReplaceRoute", "ec2:DeleteRoute"}
ALLOWED_ACTIONS = (
    DESCRIBE_ACTIONS
    | ROUTE_ACTIONS
    | {
        "ec2:CreateNatGateway",
        "ec2:CreateTags",
        "ec2:DeleteNatGateway",
        "sqs:SendMessage",
        "kms:GenerateDataKey",
        "kms:Decrypt",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        *XRAY_ACTIONS,
    }
)
ALLOWED_TYPES = {
    "AWS::Logs::LogGroup",
    "AWS::IAM::Role",
    "AWS::Serverless::Function",
    "AWS::Lambda::EventInvokeConfig",
    "AWS::Scheduler::Schedule",
    "AWS::CloudWatch::Alarm",
}
FUNCTION_ENVIRONMENT = {
    "PUBLIC_SUBNET_ID": {"Ref": "NatPublicSubnetId"},
    "NAT_EIP_ALLOCATION_ID": {"Ref": "NatEipAllocationId"},
    "PRIVATE_ROUTE_TABLE_ID": {"Ref": "PrivateRouteTableId"},
    "REPO_NAME": {"Ref": "TagRepoName"},
    "TEAM_OWNER": {"Ref": "TagTeamOwner"},
    "PROJECT_NAME": {"Ref": "TagProjectName"},
    "APP_NAME": {"Ref": "TagAppName"},
    "ENV_TYPE": {"Ref": "EnvironmentType"},
    "NAT_SCHEDULE_ENABLED": {"Ref": "NatScheduleEnabled"},
}
SCHEDULES = {
    "OffSchedule": ("off", "NatOffSchedule"),
    "OnSchedule": ("on", "NatOnSchedule"),
}


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _role_statements(template: Template, role: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    body = (template.get("Resources") or {}).get(role) or {}
    for policy in as_list(props(body).get("Policies")):
        for item in statements((policy or {}).get("PolicyDocument") or {}):
            # A conditional statement (Fn::If) is checked as its present branch.
            found.append(item["Fn::If"][1] if "Fn::If" in item else item)
    return found


def _with_action(stmts: list[dict[str, Any]], action: str) -> list[dict[str, Any]]:
    return [s for s in stmts if action in as_list(s.get("Action"))]


def _resources_of(statement: dict[str, Any]) -> list[str | None]:
    """Resource entries as comparable text: the Sub text, the Ref name with a marker, or the literal."""
    result: list[str | None] = []
    for entry in as_list(statement.get("Resource")):
        if isinstance(entry, dict) and "Ref" in entry:
            result.append(f"Ref:{entry['Ref']}")
        elif isinstance(entry, dict):
            result.append(sub_text(entry))
        else:
            result.append(entry)
    return result


def _condition(statement: dict[str, Any], operator: str) -> dict[str, Any]:
    return (statement.get("Condition") or {}).get(operator) or {}


def _tag_condition(prefix: str, name_value: Any, keys: dict[str, str]) -> dict[str, Any]:
    expected: dict[str, Any] = {f"{prefix}/Name": name_value}
    expected.update({f"{prefix}/{tag}": {"Ref": parameter} for tag, parameter in keys.items()})
    return expected


def _comparable(condition: dict[str, Any]) -> dict[str, Any]:
    return {
        key: (sub_text(value) if isinstance(value, dict) and "Fn::Sub" in value else value)
        for key, value in condition.items()
    }


# --------------------------------------------------------------------------------------------------------------
# Checks (each returns a list of violations)
# --------------------------------------------------------------------------------------------------------------


def nat_role_violations(template: Template) -> list[str]:
    """The NAT function role can only build, tag and remove its own gateway and manage its own route."""
    body = (template.get("Resources") or {}).get("NatSchedulerRole")
    if body is None:
        return ["NatSchedulerRole is missing"]
    stmts = _role_statements(template, "NatSchedulerRole")
    problems: list[str] = []
    actions = [a for s in stmts for a in as_list(s.get("Action"))]
    problems += [
        f"NatSchedulerRole: action {a} is outside the allowed set" for a in sorted(set(actions) - ALLOWED_ACTIONS)
    ]
    for statement in stmts:
        sid = statement.get("Sid")
        if statement.get("Effect") != "Allow":
            problems.append(f"NatSchedulerRole: statement {sid} is not an Allow")
        if "*" in as_list(statement.get("Resource")) and not set(as_list(statement.get("Action"))) <= (
            DESCRIBE_ACTIONS | XRAY_ACTIONS
        ):
            problems.append(f"NatSchedulerRole: statement {sid} allows a non-describe action on every resource")
    if any(getatt(node) for node in walk(body.get("Properties", {}).get("Policies"))):
        problems.append("NatSchedulerRole: a policy ARN is built with GetAtt instead of Sub")

    describe = [s for s in stmts if set(as_list(s.get("Action"))) <= DESCRIBE_ACTIONS and as_list(s.get("Action"))]
    if len(describe) != 1 or set(as_list(describe[0].get("Action"))) != DESCRIBE_ACTIONS:
        problems.append(
            "NatSchedulerRole: the describe statement is not exactly DescribeNatGateways and DescribeRouteTables"
        )

    create = _with_action(stmts, "ec2:CreateNatGateway")
    own = [s for s in create if sorted(map(str, _resources_of(s))) == sorted([SUBNET_ARN, EIP_ARN])]
    tagged = [s for s in create if _resources_of(s) == [NAT_GATEWAYS_ARN]]
    if len(create) != 2 or len(own) != 1 or len(tagged) != 1:
        problems.append(
            "NatSchedulerRole: CreateNatGateway is not limited to the own subnet, Elastic IP and tagged gateways"
        )
    if own and own[0].get("Condition"):
        problems.append("NatSchedulerRole: the own subnet and Elastic IP statement carries a condition")
    if tagged:
        want = _tag_condition(
            "aws:RequestTag",
            NAT_NAME,
            {
                "team-owner": "TagTeamOwner",
                "project-name": "TagProjectName",
                "app-name": "TagAppName",
                "repo-name": "TagRepoName",
                "env-type": "EnvironmentType",
            },
        )
        if _comparable(_condition(tagged[0], "StringEquals")) != want or list(tagged[0]["Condition"]) != [
            "StringEquals"
        ]:
            problems.append("NatSchedulerRole: CreateNatGateway does not require the Name and the five mandatory tags")

    tag_stmts = _with_action(stmts, "ec2:CreateTags")
    if (
        len(tag_stmts) != 1
        or as_list(tag_stmts[0].get("Action")) != ["ec2:CreateTags"]
        or _resources_of(tag_stmts[0]) != [NAT_GATEWAYS_ARN]
        or _condition(tag_stmts[0], "StringEquals") != {"ec2:CreateAction": "CreateNatGateway"}
    ):
        problems.append(
            "NatSchedulerRole: CreateTags is not limited to natgateway/* with ec2:CreateAction CreateNatGateway"
        )

    delete = _with_action(stmts, "ec2:DeleteNatGateway")
    want_delete = {
        "aws:ResourceTag/Name": NAT_NAME,
        "aws:ResourceTag/env-type": {"Ref": "EnvironmentType"},
        "aws:ResourceTag/repo-name": {"Ref": "TagRepoName"},
    }
    if (
        len(delete) != 1
        or as_list(delete[0].get("Action")) != ["ec2:DeleteNatGateway"]
        or _resources_of(delete[0]) != [NAT_GATEWAYS_ARN]
        or _comparable(_condition(delete[0], "StringEquals")) != want_delete
    ):
        problems.append("NatSchedulerRole: DeleteNatGateway does not require the Name, env-type and repo-name tags")

    routes = _with_action(stmts, "ec2:CreateRoute")
    if (
        len(routes) != 1
        or set(as_list(routes[0].get("Action"))) != ROUTE_ACTIONS
        or _resources_of(routes[0]) != [ROUTE_TABLE_ARN]
    ):
        problems.append("NatSchedulerRole: the route actions are not limited to the private route table")

    queue = _with_action(stmts, "sqs:SendMessage")
    if (
        len(queue) != 1
        or as_list(queue[0].get("Action")) != ["sqs:SendMessage"]
        or _resources_of(queue[0]) != ["Ref:DeadLetterQueueArn"]
    ):
        problems.append("NatSchedulerRole: sqs:SendMessage is not limited to the dead-letter queue (identity policy)")
    keys = _with_action(stmts, "kms:Decrypt")
    if (
        len(keys) != 1
        or set(as_list(keys[0].get("Action"))) != {"kms:GenerateDataKey", "kms:Decrypt"}
        or _resources_of(keys[0]) != ["Ref:KmsKeyArn"]
        or sub_text(_condition(keys[0], "StringEquals").get("kms:ViaService")) != "sqs.${AWS::Region}.amazonaws.com"
    ):
        problems.append("NatSchedulerRole: the key rights are not GenerateDataKey and Decrypt through SQS only")
    logs = _with_action(stmts, "logs:PutLogEvents")
    if (
        len(logs) != 1
        or set(as_list(logs[0].get("Action"))) != {"logs:CreateLogStream", "logs:PutLogEvents"}
        or _resources_of(logs[0]) != [LOG_ARN]
    ):
        problems.append("NatSchedulerRole: the log rights are not limited to the own log group")
    return problems + _role_frame_violations(
        body, "NatSchedulerRole", "lambda.amazonaws.com", "nat-fnc-", {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}
    )


def _role_frame_violations(
    body: dict[str, Any], label: str, service: str, suffix: str, trust_condition: dict[str, Any]
) -> list[str]:
    """Name, boundary, session length, trust policy and policy name of a role."""
    properties = props(body)
    problems: list[str] = []
    if sub_text(properties.get("RoleName")) != NAME % ("iamr", suffix):
        problems.append(f"{label}: RoleName does not follow the naming convention")
    if sub_text(properties.get("PermissionsBoundary")) != BOUNDARY_ARN:
        problems.append(f"{label}: no permissions boundary built from the parameter")
    if properties.get("MaxSessionDuration") != 3600:
        problems.append(f"{label}: MaxSessionDuration is not 3600")
    trust = statements(properties.get("AssumeRolePolicyDocument") or {})
    if (
        len(trust) != 1
        or trust[0].get("Principal") != {"Service": service}
        or trust[0].get("Action") != "sts:AssumeRole"
    ):
        problems.append(f"{label}: the trust policy is not {service} only")
    elif _comparable(_condition(trust[0], "StringEquals")) != _comparable(trust_condition):
        problems.append(f"{label}: the trust policy does not carry its source conditions")
    policies = as_list(properties.get("Policies"))
    if len(policies) != 1 or sub_text(policies[0].get("PolicyName")) != NAME % ("iamp", suffix):
        problems.append(f"{label}: the inline policy name does not follow the naming convention")
    return problems


def schedules_role_violations(template: Template) -> list[str]:
    body = (template.get("Resources") or {}).get("SchedulesRole")
    if body is None:
        return ["SchedulesRole is missing"]
    stmts = _role_statements(template, "SchedulesRole")
    problems: list[str] = []
    invoke = _with_action(stmts, "lambda:InvokeFunction")
    if (
        len(invoke) != 1
        or as_list(invoke[0].get("Action")) != ["lambda:InvokeFunction"]
        or _resources_of(invoke[0]) != [FUNCTION_ARN]
    ):
        problems.append("SchedulesRole: lambda:InvokeFunction is not limited to the NAT function")
    queue = _with_action(stmts, "sqs:SendMessage")
    if len(queue) != 1 or _resources_of(queue[0]) != ["Ref:DeadLetterQueueArn"]:
        problems.append("SchedulesRole: sqs:SendMessage is not limited to the dead-letter queue (identity policy)")
    keys = _with_action(stmts, "kms:Decrypt")
    if (
        len(keys) != 1
        or set(as_list(keys[0].get("Action"))) != {"kms:GenerateDataKey", "kms:Decrypt"}
        or _resources_of(keys[0]) != ["Ref:KmsKeyArn"]
    ):
        problems.append("SchedulesRole: the key rights are not GenerateDataKey and Decrypt on the environment key")
    others = {a for s in stmts for a in as_list(s.get("Action"))} - {
        "lambda:InvokeFunction",
        "sqs:SendMessage",
        "kms:Decrypt",
        "kms:GenerateDataKey",
    }
    problems += [f"SchedulesRole: action {a} is not designed" for a in sorted(others)]
    problems += _role_frame_violations(
        body,
        "SchedulesRole",
        "scheduler.amazonaws.com",
        "nat-schedules-",
        {"aws:SourceAccount": {"Ref": "AWS::AccountId"}, "aws:SourceArn": SCHEDULE_GROUP_ARN},
    )
    return problems


def schedule_violations(template: Template) -> list[str]:
    """Two schedules, ENABLED only when NatScheduleEnabled is true, retry 2, dead-letter queue, the NAT function."""
    problems: list[str] = []
    found = dict(resources(template, "AWS::Scheduler::Schedule"))
    if sorted(found) != sorted(SCHEDULES):
        return [f"schedules are {sorted(found)}, expected {sorted(SCHEDULES)}"]
    if template.get("Conditions", {}).get("ScheduleEnabled") != {"Fn::Equals": [{"Ref": "NatScheduleEnabled"}, "true"]}:
        problems.append("ScheduleEnabled: is not 'NatScheduleEnabled is true'")
    if (template.get("Parameters") or {}).get("NatScheduleEnabled", {}).get("AllowedValues") != ["true", "false"]:
        problems.append("NatScheduleEnabled: allowed values are not true and false")
    for logical_id, (action, parameter) in SCHEDULES.items():
        properties = props(found[logical_id])
        if sub_text(properties.get("Name")) != NAME % ("evs", f"nat-{action}-"):
            problems.append(f"{logical_id}: Name does not follow the naming convention")
        if properties.get("State") != {"Fn::If": ["ScheduleEnabled", "ENABLED", "DISABLED"]}:
            problems.append(f"{logical_id}: State is not ENABLED only when ScheduleEnabled")
        if properties.get("ScheduleExpression") != {"Ref": parameter}:
            problems.append(f"{logical_id}: ScheduleExpression is not the {parameter} parameter")
        if properties.get("ScheduleExpressionTimezone") != {"Ref": "NatTimeZone"}:
            problems.append(f"{logical_id}: the time zone is not the NatTimeZone parameter")
        if properties.get("FlexibleTimeWindow") != {"Mode": "OFF"}:
            problems.append(f"{logical_id}: the flexible time window is not off")
        target = properties.get("Target") or {}
        if target.get("Arn") != {"Fn::GetAtt": ["NatSchedulerFunction", "Arn"]}:
            problems.append(f"{logical_id}: the target is not the NAT function")
        if target.get("RoleArn") != {"Fn::GetAtt": ["SchedulesRole", "Arn"]}:
            problems.append(f"{logical_id}: the target role is not SchedulesRole")
        if json.loads(target.get("Input", "{}")) != {"action": action}:
            problems.append(f"{logical_id}: the input is not the {action} action")
        if (target.get("RetryPolicy") or {}).get("MaximumRetryAttempts") != 2:
            problems.append(f"{logical_id}: the retry count is not 2")
        if target.get("DeadLetterConfig") != {"Arn": {"Ref": "DeadLetterQueueArn"}}:
            problems.append(f"{logical_id}: the dead-letter queue is missing")
    return problems


def function_violations(template: Template) -> list[str]:
    problems: list[str] = []
    functions = dict(resources(template, "AWS::Serverless::Function"))
    if list(functions) != ["NatSchedulerFunction"]:
        return [f"functions are {sorted(functions)}, expected only NatSchedulerFunction"]
    properties = props(functions["NatSchedulerFunction"])
    if sub_text(properties.get("FunctionName")) != NAME % ("fnc", "nat-scheduler-"):
        problems.append("NatSchedulerFunction: FunctionName does not follow the naming convention")
    if properties.get("Role") != {"Fn::GetAtt": ["NatSchedulerRole", "Arn"]}:
        problems.append("NatSchedulerFunction: the role is not NatSchedulerRole")
    if properties.get("Runtime") != "python3.14" or properties.get("Architectures") != ["arm64"]:
        problems.append("NatSchedulerFunction: not python3.14 on arm64")
    if "VpcConfig" in properties:
        problems.append("NatSchedulerFunction: inside the VPC (it builds the egress the VPC depends on)")
    if properties.get("DeadLetterQueue") != {"Type": "SQS", "TargetArn": {"Ref": "DeadLetterQueueArn"}}:
        problems.append("NatSchedulerFunction: no dead-letter queue")
    if properties.get("LoggingConfig") != {"LogFormat": "JSON", "LogGroup": {"Ref": "NatSchedulerLogGroup"}}:
        problems.append("NatSchedulerFunction: logs are not JSON in NatSchedulerLogGroup")
    if "ReservedConcurrentExecutions" in properties:
        problems.append("NatSchedulerFunction: reserved concurrency is not allowed")
    if not isinstance(properties.get("Timeout"), int) or properties["Timeout"] < 600:
        problems.append("NatSchedulerFunction: the timeout does not cover the NAT gateway wait")
    variables = dict((properties.get("Environment") or {}).get("Variables") or {})
    nat_name = variables.pop("NAT_NAME", None)
    if sub_text(nat_name) != NAT_NAME:
        problems.append("NatSchedulerFunction: NAT_NAME is not the NAT gateway name of the convention")
    if variables != FUNCTION_ENVIRONMENT:
        problems.append(
            "NatSchedulerFunction: the environment is not the ten required variables, each from its parameter"
        )
    return problems


def log_group_and_invoke_config_violations(template: Template) -> list[str]:
    problems: list[str] = []
    groups = dict(resources(template, "AWS::Logs::LogGroup"))
    if list(groups) != ["NatSchedulerLogGroup"]:
        return [f"log groups are {sorted(groups)}, expected only NatSchedulerLogGroup"]
    properties = props(groups["NatSchedulerLogGroup"])
    if sub_text(properties.get("LogGroupName")) != LOG_GROUP_NAME:
        problems.append("NatSchedulerLogGroup: the name is not /aws/lambda/<function name>")
    if properties.get("RetentionInDays") != {"Ref": "LogRetentionDays"}:
        problems.append("NatSchedulerLogGroup: no retention from the parameter")
    if properties.get("KmsKeyId") != {"Ref": "KmsKeyArn"}:
        problems.append("NatSchedulerLogGroup: not encrypted with the environment key")
    configs = dict(resources(template, "AWS::Lambda::EventInvokeConfig"))
    if list(configs) != ["NatSchedulerEventInvokeConfig"]:
        return [*problems, f"event invoke configs are {sorted(configs)}"]
    config = props(configs["NatSchedulerEventInvokeConfig"])
    if config.get("FunctionName") != {"Ref": "NatSchedulerFunction"} or config.get("Qualifier") != "$LATEST":
        problems.append("NatSchedulerEventInvokeConfig: not the NAT function ($LATEST)")
    if config.get("MaximumRetryAttempts") != 2:
        problems.append("NatSchedulerEventInvokeConfig: the retry count is not 2")
    return problems


def alarm_violations(template: Template) -> list[str]:
    problems: list[str] = []
    alarms = dict(resources(template, "AWS::CloudWatch::Alarm"))
    expected = {
        "NatSchedulerErrorsAlarm": (
            "nat-scheduler-errors-",
            "AWS/Lambda",
            "Errors",
            "FunctionName",
            {"Ref": "NatSchedulerFunction"},
        ),
        "DlqNotEmptyAlarm": (
            "dlq-not-empty-",
            "AWS/SQS",
            "ApproximateNumberOfMessagesVisible",
            "QueueName",
            {"Ref": "DeadLetterQueueName"},
        ),
    }
    if sorted(alarms) != sorted(expected):
        return [f"alarms are {sorted(alarms)}, expected {sorted(expected)}"]
    for logical_id, (suffix, namespace, metric, dimension, value) in expected.items():
        properties = props(alarms[logical_id])
        if sub_text(properties.get("AlarmName")) != NAME % ("alrm", suffix):
            problems.append(f"{logical_id}: AlarmName does not follow the naming convention")
        if (properties.get("Namespace"), properties.get("MetricName")) != (namespace, metric):
            problems.append(f"{logical_id}: not the {namespace} {metric} metric")
        if properties.get("Dimensions") != [{"Name": dimension, "Value": value}]:
            problems.append(f"{logical_id}: the dimension is not {dimension}")
        if properties.get("AlarmActions") != [{"Ref": "AlertTopicArn"}] or properties.get("OKActions") != [
            {"Ref": "AlertTopicArn"}
        ]:
            problems.append(f"{logical_id}: alarm and OK actions are not the alerts topic")
        if properties.get("TreatMissingData") != "notBreaching" or properties.get("Period") != 300:
            problems.append(f"{logical_id}: missing data is not notBreaching over 5 minutes")
        if properties.get("ComparisonOperator") != "GreaterThanOrEqualToThreshold" or properties.get("Threshold") != 1:
            problems.append(f"{logical_id}: the threshold is not one or more")
    return problems


def contents_violations(template: Template) -> list[str]:
    """Nothing else is created (never a NAT gateway or an Elastic IP); outputs are the contract; no literals."""
    problems = [
        f"{lid}: type {body.get('Type')} does not belong in the scheduler stack"
        for lid, body in resources(template)
        if body.get("Type") not in ALLOWED_TYPES
    ]
    outputs = template.get("Outputs") or {}
    if list(outputs) != ["NatFunctionName"] or outputs["NatFunctionName"].get("Value") != {
        "Ref": "NatSchedulerFunction"
    }:
        problems.append("outputs are not exactly NatFunctionName (the function name)")
    if any("Export" in out for out in outputs.values()):
        problems.append("an output has an Export")
    text = json.dumps({"Resources": template.get("Resources"), "Outputs": outputs})
    problems += [f"template holds {word}" for word in ("us-east-2", "useast2", "oecalc", "@") if word in text]
    return problems


CHECKS: dict[str, Callable[[Template], list[str]]] = {
    "nat_role": nat_role_violations,
    "schedules_role": schedules_role_violations,
    "schedules": schedule_violations,
    "function": function_violations,
    "log_group_and_invoke_config": log_group_and_invoke_config_violations,
    "alarms": alarm_violations,
    "contents": contents_violations,
}


# --------------------------------------------------------------------------------------------------------------
# Tests on the real template
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def scheduler(nested_templates: dict[str, Template]) -> Template:
    return nested_templates["scheduler"]


@pytest.fixture(scope="module")
def controls(fixtures_dir: Path) -> Path:
    return fixtures_dir / "controls"


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_scheduler_template_on_tree(scheduler: Template, check: str) -> None:
    assert CHECKS[check](scheduler) == []


def test_the_scheduler_stack_declares_the_contract_parameters(scheduler: Template) -> None:
    assert set(scheduler["Parameters"]) == {
        "EnvironmentType",
        "Context",
        "Descriptor",
        "StrippedRegion",
        "PermissionsBoundaryName",
        "TagTeamOwner",
        "TagProjectName",
        "TagAppName",
        "TagRepoName",
        "LogRetentionDays",
        "EnableXRay",
        "NatScheduleEnabled",
        "NatOffSchedule",
        "NatOnSchedule",
        "NatTimeZone",
        "KmsKeyArn",
        "AlertTopicArn",
        "DeadLetterQueueArn",
        "DeadLetterQueueName",
        "NatPublicSubnetId",
        "PrivateRouteTableId",
        "NatEipAllocationId",
    }


def test_the_function_is_traced_when_enable_xray_is_true(scheduler: Template, parameter_files: dict[str, Any]) -> None:
    properties = props(scheduler["Resources"]["NatSchedulerFunction"])
    assert properties["Tracing"] == {"Fn::If": ["XrayEnabled", "Active", "PassThrough"]}
    assert scheduler["Conditions"]["XrayEnabled"] == {"Fn::Equals": [{"Ref": "EnableXRay"}, "true"]}
    assert parameter_files["prod"]["Parameters"]["EnableXRay"] == "true"
    assert any(s.get("Sid") == "XRayTracing" for s in _role_statements(scheduler, "NatSchedulerRole"))


def test_no_nat_gateway_and_no_elastic_ip_in_the_template(scheduler: Template) -> None:
    assert [
        lid
        for lid, body in resources(scheduler)
        if str(body.get("Type")).startswith(("AWS::EC2::", "AWS::SNS::", "AWS::SQS::", "AWS::KMS::"))
    ] == []


def _evaluate_state(template: Template, enabled: str) -> dict[str, str]:
    """State of each schedule for a value of NatScheduleEnabled, evaluating the condition by hand."""
    condition = template["Conditions"]["ScheduleEnabled"]
    assert condition == {"Fn::Equals": [{"Ref": "NatScheduleEnabled"}, "true"]}
    holds = enabled == "true"
    result: dict[str, str] = {}
    for logical_id in SCHEDULES:
        state = props(template["Resources"][logical_id])["State"]
        assert state["Fn::If"][0] == "ScheduleEnabled"
        result[logical_id] = state["Fn::If"][1] if holds else state["Fn::If"][2]
    return result


def test_both_schedules_are_disabled_when_the_parameter_is_false(scheduler: Template) -> None:
    assert _evaluate_state(scheduler, "false") == {"OffSchedule": "DISABLED", "OnSchedule": "DISABLED"}
    assert _evaluate_state(scheduler, "true") == {"OffSchedule": "ENABLED", "OnSchedule": "ENABLED"}


def test_the_function_receives_the_schedule_flag_so_it_refuses_the_off_action(scheduler: Template) -> None:
    variables = props(scheduler["Resources"]["NatSchedulerFunction"])["Environment"]["Variables"]
    assert variables["NAT_SCHEDULE_ENABLED"] == {"Ref": "NatScheduleEnabled"}


def test_parameter_files_enable_the_schedules_in_dev_and_disable_them_in_prod(parameter_files: dict[str, Any]) -> None:
    assert parameter_files["dev"]["Parameters"]["NatScheduleEnabled"] == "true"
    assert parameter_files["prod"]["Parameters"]["NatScheduleEnabled"] == "false"


def test_the_nat_name_and_the_tag_values_come_from_the_same_parameters_as_the_role(scheduler: Template) -> None:
    variables = props(scheduler["Resources"]["NatSchedulerFunction"])["Environment"]["Variables"]
    assert sub_text(variables["NAT_NAME"]) == NAT_NAME


# --------------------------------------------------------------------------------------------------------------
# Planted defects
# --------------------------------------------------------------------------------------------------------------


def test_planted_weak_nat_role_fixture(cfn_load: Loader, controls: Path) -> None:
    problems = nat_role_violations(cfn_load(controls / "scheduler_nat_role_weak.yaml"))
    for text in (
        "action ec2:* is outside the allowed set",
        "action logs:* is outside the allowed set",
        "statement Everything allows a non-describe action on every resource",
        "statement CreateAnyNatGateway allows a non-describe action on every resource",
        "CreateNatGateway is not limited to the own subnet, Elastic IP and tagged gateways",
        "CreateTags is not limited to natgateway/* with ec2:CreateAction CreateNatGateway",
        "DeleteNatGateway does not require the Name, env-type and repo-name tags",
        "the route actions are not limited to the private route table",
        "sqs:SendMessage is not limited to the dead-letter queue",
        "the key rights are not GenerateDataKey and Decrypt",
        "the log rights are not limited to the own log group",
        "no permissions boundary built from the parameter",
        "RoleName does not follow the naming convention",
        "the trust policy does not carry its source conditions",
    ):
        assert any(text in p for p in problems), text


def _statement(template: Template, role: str, sid: str) -> dict[str, Any]:
    return next(s for s in _role_statements(template, role) if s.get("Sid") == sid)


def _mutated(scheduler: Template, change: Callable[[Template], None]) -> Template:
    bad = copy.deepcopy(scheduler)
    change(bad)
    return bad


def _drop_statement(role: str, sid: str) -> Callable[[Template], None]:
    def change(t: Template) -> None:
        for policy in t["Resources"][role]["Properties"]["Policies"]:
            policy["PolicyDocument"]["Statement"] = [
                s for s in policy["PolicyDocument"]["Statement"] if s.get("Sid") != sid
            ]

    return change


def _set(role: str, sid: str, key: str, value: Any) -> Callable[[Template], None]:
    def change(t: Template) -> None:
        _statement(t, role, sid)[key] = value

    return change


def _drop_condition_key(role: str, sid: str, operator: str, key: str) -> Callable[[Template], None]:
    def change(t: Template) -> None:
        del _statement(t, role, sid)["Condition"][operator][key]

    return change


NAT_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "create without the own subnet",
        _drop_statement("NatSchedulerRole", "UseOwnSubnetAndEipForNatGateway"),
        "CreateNatGateway is not limited",
    ),
    (
        "create on every resource",
        _set("NatSchedulerRole", "CreateTaggedNatGateway", "Resource", "*"),
        "allows a non-describe action on every resource",
    ),
    (
        "create without the request tags",
        _set("NatSchedulerRole", "CreateTaggedNatGateway", "Condition", {}),
        "does not require the Name and the five mandatory tags",
    ),
    (
        "create without one request tag",
        _drop_condition_key("NatSchedulerRole", "CreateTaggedNatGateway", "StringEquals", "aws:RequestTag/repo-name"),
        "does not require the Name and the five mandatory tags",
    ),
    (
        "create without the name tag",
        _drop_condition_key("NatSchedulerRole", "CreateTaggedNatGateway", "StringEquals", "aws:RequestTag/Name"),
        "does not require the Name and the five mandatory tags",
    ),
    (
        "tags without the create action",
        _drop_condition_key("NatSchedulerRole", "TagNatGatewayOnCreate", "StringEquals", "ec2:CreateAction"),
        "CreateTags is not limited",
    ),
    (
        "tags on every resource",
        _set("NatSchedulerRole", "TagNatGatewayOnCreate", "Resource", "*"),
        "CreateTags is not limited",
    ),
    (
        "delete without the tag condition",
        _set("NatSchedulerRole", "DeleteOwnNatGateway", "Condition", {}),
        "DeleteNatGateway does not require",
    ),
    (
        "delete without the repo tag",
        _drop_condition_key("NatSchedulerRole", "DeleteOwnNatGateway", "StringEquals", "aws:ResourceTag/repo-name"),
        "DeleteNatGateway does not require",
    ),
    (
        "routes on every table",
        _set("NatSchedulerRole", "ManagePrivateDefaultRoute", "Resource", "*"),
        "the route actions are not limited",
    ),
    (
        "no dead-letter queue right",
        _drop_statement("NatSchedulerRole", "SendFailedInvocationsToDeadLetterQueue"),
        "sqs:SendMessage is not limited",
    ),
    (
        "dead-letter queue on every queue",
        _set("NatSchedulerRole", "SendFailedInvocationsToDeadLetterQueue", "Resource", "*"),
        "sqs:SendMessage is not limited",
    ),
    ("no key right", _drop_statement("NatSchedulerRole", "UseEnvironmentKeyForQueue"), "the key rights are not"),
    (
        "key without the service condition",
        _set("NatSchedulerRole", "UseEnvironmentKeyForQueue", "Condition", {}),
        "the key rights are not",
    ),
    (
        "logs on every group",
        _set("NatSchedulerRole", "WriteOwnLogs", "Resource", "*"),
        "the log rights are not limited",
    ),
    (
        "an extra action",
        _set(
            "NatSchedulerRole",
            "ReadNetworkState",
            "Action",
            ["ec2:DescribeNatGateways", "ec2:DescribeRouteTables", "ec2:DescribeInstances"],
        ),
        "outside the allowed set",
    ),
    (
        "a wildcard action",
        _set("NatSchedulerRole", "ReadNetworkState", "Action", ["ec2:Describe*"]),
        "outside the allowed set",
    ),
    ("a deny statement", _set("NatSchedulerRole", "ReadNetworkState", "Effect", "Deny"), "is not an Allow"),
    (
        "an ARN built with GetAtt",
        _set(
            "NatSchedulerRole", "SendFailedInvocationsToDeadLetterQueue", "Resource", {"Fn::GetAtt": ["Queue", "Arn"]}
        ),
        "built with GetAtt",
    ),
    (
        "no boundary",
        lambda t: t["Resources"]["NatSchedulerRole"]["Properties"].pop("PermissionsBoundary"),
        "no permissions boundary",
    ),
    (
        "trust without the account condition",
        lambda t: t["Resources"]["NatSchedulerRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].pop(
            "Condition"
        ),
        "does not carry its source conditions",
    ),
    (
        "trust for another service",
        lambda t: t["Resources"]["NatSchedulerRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].update(
            {"Principal": {"Service": "ec2.amazonaws.com"}}
        ),
        "the trust policy is not lambda.amazonaws.com only",
    ),
    (
        "hardcoded role name",
        lambda t: t["Resources"]["NatSchedulerRole"]["Properties"].update(
            {"RoleName": "iamr-useast2-oecalc-ai-nat-fnc-dev"}
        ),
        "RoleName does not follow",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), NAT_MUTATIONS, ids=[m[0] for m in NAT_MUTATIONS])
def test_nat_role_mutations_are_caught(
    scheduler: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = nat_role_violations(_mutated(scheduler, change))
    assert any(expected in p for p in problems), (label, problems)


def test_the_nat_role_cannot_be_missing(scheduler: Template) -> None:
    bad = copy.deepcopy(scheduler)
    del bad["Resources"]["NatSchedulerRole"]
    assert nat_role_violations(bad) == ["NatSchedulerRole is missing"]


SCHEDULE_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "schedule always enabled",
        lambda t: t["Resources"]["OffSchedule"]["Properties"].update({"State": "ENABLED"}),
        "State is not ENABLED only when ScheduleEnabled",
    ),
    (
        "on schedule always enabled",
        lambda t: t["Resources"]["OnSchedule"]["Properties"].update({"State": "ENABLED"}),
        "State is not ENABLED only when ScheduleEnabled",
    ),
    (
        "condition on the wrong value",
        lambda t: t["Conditions"].update({"ScheduleEnabled": {"Fn::Equals": [{"Ref": "NatScheduleEnabled"}, "false"]}}),
        "ScheduleEnabled: is not",
    ),
    (
        "flag with a third value",
        lambda t: t["Parameters"]["NatScheduleEnabled"].update({"AllowedValues": ["true", "false", "maybe"]}),
        "allowed values are not true and false",
    ),
    (
        "a third schedule",
        lambda t: t["Resources"].update({"Extra": copy.deepcopy(t["Resources"]["OffSchedule"])}),
        "schedules are",
    ),
    (
        "hardcoded expression",
        lambda t: t["Resources"]["OffSchedule"]["Properties"].update({"ScheduleExpression": "cron(0 22 * * ? *)"}),
        "not the NatOffSchedule parameter",
    ),
    (
        "wrong input",
        lambda t: t["Resources"]["OffSchedule"]["Properties"]["Target"].update({"Input": '{"action":"on"}'}),
        "the input is not the off action",
    ),
    (
        "no dead-letter queue",
        lambda t: t["Resources"]["OnSchedule"]["Properties"]["Target"].pop("DeadLetterConfig"),
        "the dead-letter queue is missing",
    ),
    (
        "no retry",
        lambda t: t["Resources"]["OnSchedule"]["Properties"]["Target"].update(
            {"RetryPolicy": {"MaximumRetryAttempts": 0}}
        ),
        "the retry count is not 2",
    ),
    (
        "hardcoded schedule name",
        lambda t: t["Resources"]["OnSchedule"]["Properties"].update({"Name": "evs-nat-on"}),
        "Name does not follow",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), SCHEDULE_MUTATIONS, ids=[m[0] for m in SCHEDULE_MUTATIONS])
def test_schedule_mutations_are_caught(
    scheduler: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = schedule_violations(_mutated(scheduler, change))
    assert any(expected in p for p in problems), (label, problems)


SCHEDULES_ROLE_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "invoke on every function",
        _set("SchedulesRole", "InvokeOnlyTheNatFunction", "Resource", "*"),
        "lambda:InvokeFunction is not limited",
    ),
    (
        "an extra action",
        _set("SchedulesRole", "InvokeOnlyTheNatFunction", "Action", ["lambda:InvokeFunction", "lambda:*"]),
        "is not designed",
    ),
    (
        "no dead-letter right",
        _drop_statement("SchedulesRole", "SendFailedSchedulesToDeadLetterQueue"),
        "sqs:SendMessage is not limited",
    ),
    ("no key right", _drop_statement("SchedulesRole", "UseEnvironmentKeyForQueue"), "the key rights are not"),
    (
        "trust without the schedule group",
        lambda t: t["Resources"]["SchedulesRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0][
            "Condition"
        ]["StringEquals"].pop("aws:SourceArn"),
        "does not carry its source conditions",
    ),
]


@pytest.mark.parametrize(
    ("label", "change", "expected"), SCHEDULES_ROLE_MUTATIONS, ids=[m[0] for m in SCHEDULES_ROLE_MUTATIONS]
)
def test_schedules_role_mutations_are_caught(
    scheduler: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = schedules_role_violations(_mutated(scheduler, change))
    assert any(expected in p for p in problems), (label, problems)


FUNCTION_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "in the VPC",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].update(
            {"VpcConfig": {"SubnetIds": ["x"], "SecurityGroupIds": ["y"]}}
        ),
        "inside the VPC",
    ),
    (
        "no dead-letter queue",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].pop("DeadLetterQueue"),
        "no dead-letter queue",
    ),
    (
        "reserved concurrency",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].update({"ReservedConcurrentExecutions": 1}),
        "reserved concurrency is not allowed",
    ),
    (
        "a missing variable",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"]["Environment"]["Variables"].pop("REPO_NAME"),
        "ten required variables",
    ),
    (
        "a literal flag",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"]["Environment"]["Variables"].update(
            {"NAT_SCHEDULE_ENABLED": "true"}
        ),
        "ten required variables",
    ),
    (
        "a secret-like variable",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"]["Environment"]["Variables"].update(
            {"API_TOKEN": "x"}
        ),
        "ten required variables",
    ),
    (
        "short timeout",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].update({"Timeout": 60}),
        "timeout does not cover",
    ),
    (
        "x86",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].update({"Architectures": ["x86_64"]}),
        "not python3.14 on arm64",
    ),
    (
        "text logs",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"].update({"LoggingConfig": {"LogFormat": "Text"}}),
        "logs are not JSON",
    ),
    (
        "another NAT name",
        lambda t: t["Resources"]["NatSchedulerFunction"]["Properties"]["Environment"]["Variables"].update(
            {"NAT_NAME": "nat"}
        ),
        "NAT_NAME is not",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), FUNCTION_MUTATIONS, ids=[m[0] for m in FUNCTION_MUTATIONS])
def test_function_mutations_are_caught(
    scheduler: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = function_violations(_mutated(scheduler, change))
    assert any(expected in p for p in problems), (label, problems)


OTHER_MUTATIONS: list[tuple[str, Callable[[Template], list[str]], Callable[[Template], None], str]] = [
    (
        "log group without key",
        log_group_and_invoke_config_violations,
        lambda t: t["Resources"]["NatSchedulerLogGroup"]["Properties"].pop("KmsKeyId"),
        "not encrypted",
    ),
    (
        "log group without retention",
        log_group_and_invoke_config_violations,
        lambda t: t["Resources"]["NatSchedulerLogGroup"]["Properties"].pop("RetentionInDays"),
        "no retention",
    ),
    (
        "invoke config on a version",
        log_group_and_invoke_config_violations,
        lambda t: t["Resources"]["NatSchedulerEventInvokeConfig"]["Properties"].update({"Qualifier": "1"}),
        "not the NAT function",
    ),
    (
        "alarm without OK action",
        alarm_violations,
        lambda t: t["Resources"]["DlqNotEmptyAlarm"]["Properties"].pop("OKActions"),
        "alarm and OK actions",
    ),
    (
        "alarm on the wrong queue",
        alarm_violations,
        lambda t: t["Resources"]["DlqNotEmptyAlarm"]["Properties"].update(
            {"Dimensions": [{"Name": "QueueName", "Value": "q"}]}
        ),
        "the dimension is not QueueName",
    ),
    (
        "alarm treating missing data as breaching",
        alarm_violations,
        lambda t: t["Resources"]["NatSchedulerErrorsAlarm"]["Properties"].update({"TreatMissingData": "breaching"}),
        "missing data is not notBreaching",
    ),
    (
        "a NAT gateway",
        contents_violations,
        lambda t: t["Resources"].update({"Nat": {"Type": "AWS::EC2::NatGateway", "Properties": {}}}),
        "does not belong in the scheduler stack",
    ),
    (
        "an Elastic IP",
        contents_violations,
        lambda t: t["Resources"].update({"Eip": {"Type": "AWS::EC2::EIP", "Properties": {}}}),
        "does not belong in the scheduler stack",
    ),
    (
        "an extra output",
        contents_violations,
        lambda t: t["Outputs"].update({"Other": {"Value": "x"}}),
        "outputs are not exactly",
    ),
    (
        "an export",
        contents_violations,
        lambda t: t["Outputs"]["NatFunctionName"].update({"Export": {"Name": "x"}}),
        "has an Export",
    ),
    (
        "a literal Region",
        contents_violations,
        lambda t: t["Resources"]["OffSchedule"]["Properties"].update({"Description": "us-east-2"}),
        "template holds us-east-2",
    ),
]


@pytest.mark.parametrize(("label", "check", "change", "expected"), OTHER_MUTATIONS, ids=[m[0] for m in OTHER_MUTATIONS])
def test_other_mutations_are_caught(
    scheduler: Template,
    label: str,
    check: Callable[[Template], list[str]],
    change: Callable[[Template], None],
    expected: str,
) -> None:
    problems = check(_mutated(scheduler, change))
    assert any(expected in p for p in problems), (label, problems)


def test_the_key_policy_and_both_roles_agree_on_the_queue_key_rights(
    scheduler: Template, nested_templates: dict[str, Template]
) -> None:
    """The identity policies grant what the key policy bounds: both roles, through SQS only."""
    key_statements = [
        s
        for _, body in resources(nested_templates["security"], "AWS::KMS::Key")
        for s in statements(props(body).get("KeyPolicy") or {})
    ]
    for role, suffix in (("NatSchedulerRole", "nat-fnc-"), ("SchedulesRole", "nat-schedules-")):
        role_arn = "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/" + NAME % ("iamr", suffix)
        granted = _with_action(_role_statements(scheduler, role), "kms:Decrypt")
        assert len(granted) == 1
        via = sub_text(_condition(granted[0], "StringEquals").get("kms:ViaService"))
        matching = [
            s
            for s in key_statements
            if role_arn in [sub_text(a) for a in as_list(_condition(s, "ArnEquals").get("aws:PrincipalArn"))]
            and sub_text(_condition(s, "StringEquals").get("kms:ViaService")) == via
            and set(as_list(granted[0].get("Action"))) <= set(as_list(s.get("Action")))
        ]
        assert matching, role

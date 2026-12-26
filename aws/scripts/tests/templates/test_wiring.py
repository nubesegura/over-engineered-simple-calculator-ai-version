"""Cross-stack wiring tests of the root and the nested templates (YAML only, no AWS).

The root passes every value between the nested stacks as a parameter (no Export, no ImportValue). This file locks
the contract between the root and the five nested templates: which parameters each child receives, which outputs
feed which parameter, the creation order without cycles, that no create-only property is fed by a nested output,
that the permissions boundary is built from the parameter and that packageable properties are local paths.

The child side of each rule is checked for the nested templates that exist, the root side for all five stacks.

Each rule returns a list of violations. The real templates must give an empty list; a planted defect (a mutated copy
of the real templates) must give the expected violation.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from template_support import getatt, props, references, resources, sub_text, walk

Template = dict[str, Any]
Templates = dict[str, Template]

ROOT = "root"
STACK_OF = {
    "SecurityStack": "security",
    "NetworkStack": "network",
    "SchedulerStack": "scheduler",
    "AgentStack": "agent",
    "ApiStack": "api",
}
DESIGN_ORDER = tuple(STACK_OF)
PSEUDO_PREFIX = "AWS::"
BOUNDARY_ARN = "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${PermissionsBoundaryName}"

COMMON = frozenset({"EnvironmentType", "Context", "Descriptor", "StrippedRegion"})

# What the root passes to each child: this is the contract the scheduler, agent and api templates must declare.
CONTRACT: dict[str, frozenset[str]] = {
    "SecurityStack": COMMON | {"DeployRoleName", "KmsDeletionWindowDays", "SupportEmail"},
    "NetworkStack": COMMON
    | {
        "PermissionsBoundaryName",
        "VpcCidr",
        "EndpointAzCount",
        "EnableFlowLogs",
        "S3PrefixListId",
        "LogRetentionDays",
        "KmsKeyArn",
    },
    "SchedulerStack": COMMON
    | {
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
    },
    "AgentStack": COMMON
    | {
        "PermissionsBoundaryName",
        "LogRetentionDays",
        "EnableXRay",
        "ModelId",
        "InferenceProfileId",
        "HarnessMaxTokensPerCall",
        "HarnessMaxTokensPerInvocation",
        "KmsKeyArn",
        "AlertTopicArn",
        "PrivateSubnetIds",
        "HarnessSecurityGroupId",
        "ToolSecurityGroupId",
    },
    "ApiStack": COMMON
    | {
        "PermissionsBoundaryName",
        "LogRetentionDays",
        "EnableXRay",
        "ApiThrottlingRateLimit",
        "ApiThrottlingBurstLimit",
        "QuotaBurstLimit",
        "QuotaDailyLimit",
        "TablePointInTimeRecovery",
        "TableDeletionProtection",
        "TableContributorInsights",
        "CustomDomainEnabled",
        "WebOrigin",
        "ApiDomainName",
        "CertificateArn",
        "CognitoUserPoolId",
        "CognitoAppClientId",
        "WebAclArn",
        "KmsKeyArn",
        "AlertTopicArn",
        "PrivateSubnetIds",
        "ApiSecurityGroupId",
        "HarnessArn",
        "HarnessEndpointArn",
        "GuardrailId",
        "GuardrailArn",
        "GuardrailVersion",
        "GatewayUrl",
    },
}

# Consumer stack -> parameter -> producer output (the data flow of the design, "Values between nested stacks").
DESIGN_WIRING: dict[tuple[str, str], str] = {
    ("NetworkStack", "KmsKeyArn"): "SecurityStack.Outputs.KmsKeyArn",
    ("SchedulerStack", "KmsKeyArn"): "SecurityStack.Outputs.KmsKeyArn",
    ("SchedulerStack", "AlertTopicArn"): "SecurityStack.Outputs.AlertTopicArn",
    ("SchedulerStack", "DeadLetterQueueArn"): "SecurityStack.Outputs.DeadLetterQueueArn",
    ("SchedulerStack", "DeadLetterQueueName"): "SecurityStack.Outputs.DeadLetterQueueName",
    ("SchedulerStack", "NatPublicSubnetId"): "NetworkStack.Outputs.NatPublicSubnetId",
    ("SchedulerStack", "PrivateRouteTableId"): "NetworkStack.Outputs.PrivateRouteTableId",
    ("SchedulerStack", "NatEipAllocationId"): "NetworkStack.Outputs.NatEipAllocationId",
    ("AgentStack", "KmsKeyArn"): "SecurityStack.Outputs.KmsKeyArn",
    ("AgentStack", "AlertTopicArn"): "SecurityStack.Outputs.AlertTopicArn",
    ("AgentStack", "PrivateSubnetIds"): "NetworkStack.Outputs.PrivateSubnetIds",
    ("AgentStack", "HarnessSecurityGroupId"): "NetworkStack.Outputs.HarnessSecurityGroupId",
    ("AgentStack", "ToolSecurityGroupId"): "NetworkStack.Outputs.ToolSecurityGroupId",
    ("ApiStack", "KmsKeyArn"): "SecurityStack.Outputs.KmsKeyArn",
    ("ApiStack", "AlertTopicArn"): "SecurityStack.Outputs.AlertTopicArn",
    ("ApiStack", "PrivateSubnetIds"): "NetworkStack.Outputs.PrivateSubnetIds",
    ("ApiStack", "ApiSecurityGroupId"): "NetworkStack.Outputs.ApiSecurityGroupId",
    ("ApiStack", "HarnessArn"): "AgentStack.Outputs.HarnessArn",
    ("ApiStack", "HarnessEndpointArn"): "AgentStack.Outputs.HarnessEndpointArn",
    ("ApiStack", "GuardrailId"): "AgentStack.Outputs.GuardrailId",
    ("ApiStack", "GuardrailArn"): "AgentStack.Outputs.GuardrailArn",
    ("ApiStack", "GuardrailVersion"): "AgentStack.Outputs.GuardrailVersion",
    ("ApiStack", "GatewayUrl"): "AgentStack.Outputs.GatewayUrl",
}

# Root outputs the deploy scripts read (smoke test, NAT step, default security group lock, verifier).
ROOT_OUTPUTS = {
    "ApiBaseUrl": "ApiStack.Outputs.ApiBaseUrl",
    "ApiRegionalDomainName": "ApiStack.Outputs.ApiRegionalDomainName",
    "ApiId": "ApiStack.Outputs.ApiId",
    "KmsKeyArn": "SecurityStack.Outputs.KmsKeyArn",
    "AlertTopicArn": "SecurityStack.Outputs.AlertTopicArn",
    "VpcId": "NetworkStack.Outputs.VpcId",
    "DefaultSecurityGroupId": "NetworkStack.Outputs.DefaultSecurityGroupId",
    "NatFunctionName": "SchedulerStack.Outputs.NatFunctionName",
    "HarnessArn": "AgentStack.Outputs.HarnessArn",
    "GatewayArn": "AgentStack.Outputs.GatewayArn",
}

# Stacks that own an IAM role, and so receive the boundary name (the others must not).
BOUNDARY_STACKS = frozenset({"NetworkStack", "SchedulerStack", "AgentStack", "ApiStack"})

# createOnlyProperties (first path segment) of every resource type the five templates may use, taken from the
# cfn-lint schemas (us-east-2; HarnessEndpoint since cfn-lint 1.55, pinned 1.58.0). SAM types map to what they
# generate; AWS::Serverless::Function adds the SQS event source. The agent types are those of the agent template.
CREATE_ONLY: dict[str, set[str]] = {
    "AWS::KMS::Key": set(),
    "AWS::KMS::Alias": {"AliasName"},
    "AWS::SNS::Topic": {"FifoTopic", "TopicName"},
    "AWS::SNS::TopicPolicy": set(),
    "AWS::SNS::Subscription": {"Endpoint", "Protocol", "TopicArn"},
    "AWS::SQS::Queue": {"FifoQueue", "QueueName"},
    "AWS::SQS::QueuePolicy": set(),
    "AWS::EC2::VPC": {"CidrBlock", "Ipv4IpamPoolId", "Ipv4NetmaskLength", "VpcEncryptionControl"},
    "AWS::EC2::Subnet": {"AvailabilityZone", "AvailabilityZoneId", "CidrBlock", "OutpostArn", "VpcId"},
    "AWS::EC2::InternetGateway": set(),
    "AWS::EC2::VPCGatewayAttachment": {"VpcId"},
    "AWS::EC2::RouteTable": {"VpcId"},
    "AWS::EC2::Route": {"DestinationCidrBlock", "DestinationIpv6CidrBlock", "DestinationPrefixListId", "RouteTableId"},
    "AWS::EC2::SubnetRouteTableAssociation": {"RouteTableId", "SubnetId"},
    "AWS::EC2::EIP": {"Address", "IpamPoolId", "NetworkBorderGroup", "TransferAddress"},
    "AWS::EC2::VPCEndpoint": {"DnsOptions", "ServiceName", "VpcEndpointType", "VpcId"},
    "AWS::EC2::SecurityGroup": {"GroupDescription", "GroupName", "VpcId"},
    "AWS::EC2::SecurityGroupIngress": {
        "CidrIp",
        "CidrIpv6",
        "FromPort",
        "GroupId",
        "IpProtocol",
        "SourcePrefixListId",
        "SourceSecurityGroupId",
        "ToPort",
    },
    "AWS::EC2::SecurityGroupEgress": {
        "CidrIp",
        "CidrIpv6",
        "DestinationPrefixListId",
        "DestinationSecurityGroupId",
        "FromPort",
        "GroupId",
        "IpProtocol",
        "ToPort",
    },
    "AWS::EC2::FlowLog": {
        "DeliverLogsPermissionArn",
        "LogDestination",
        "LogDestinationType",
        "LogFormat",
        "LogGroupName",
        "ResourceId",
        "ResourceType",
        "TrafficType",
    },
    "AWS::Logs::LogGroup": {"LogGroupName"},
    "AWS::Logs::QueryDefinition": set(),
    "AWS::IAM::Role": {"Path", "RoleName"},
    "AWS::IAM::Policy": {"PolicyName"},
    "AWS::CloudWatch::Alarm": {"AlarmName"},
    "AWS::Lambda::EventInvokeConfig": {"FunctionName", "Qualifier"},
    "AWS::Lambda::Permission": {"Action", "FunctionName", "Principal", "SourceAccount", "SourceArn"},
    "AWS::Scheduler::Schedule": {"Name"},
    "AWS::Scheduler::ScheduleGroup": {"Name"},
    "AWS::Bedrock::Guardrail": set(),
    "AWS::Bedrock::GuardrailVersion": {"Description", "GuardrailIdentifier"},
    "AWS::BedrockAgentCore::Gateway": set(),
    "AWS::BedrockAgentCore::GatewayTarget": {"GatewayIdentifier"},
    "AWS::BedrockAgentCore::ResourcePolicy": {"ResourceArn"},
    "AWS::BedrockAgentCore::Harness": {"HarnessName", "Memory"},
    "AWS::BedrockAgentCore::HarnessEndpoint": {"EndpointName", "HarnessId"},
    "AWS::DynamoDB::Table": {"ImportSourceSpecification", "TableName"},
    "AWS::ApiGateway::DomainName": {"DomainName"},
    "AWS::ApiGateway::BasePathMapping": {"BasePath", "DomainName"},
    "AWS::SSM::Parameter": {"Name"},
    "AWS::WAFv2::WebACLAssociation": {"ResourceArn", "WebACLArn"},
    # AWS::Lambda::Function; the SQS event adds EventSourceArn of AWS::Lambda::EventSourceMapping
    "AWS::Serverless::Function": {"FunctionName", "PackageType", "TenancyConfig", "EventSourceArn"},
    # AWS::ApiGateway::RestApi has none; the generated stage has StageName
    "AWS::Serverless::Api": {"StageName"},
}

# Properties that `sam package` uploads and rewrites (type -> property), the ones a child may hold.
PACKAGEABLE = {
    "AWS::Serverless::Function": "CodeUri",
    "AWS::Serverless::LayerVersion": "ContentUri",
    "AWS::Serverless::Api": "DefinitionUri",
    "AWS::Serverless::Application": "Location",
    "AWS::Lambda::Function": "Code",
    "AWS::Lambda::LayerVersion": "Content",
    "AWS::CloudFormation::Stack": "TemplateURL",
}


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _stacks(root: Template) -> dict[str, dict[str, Any]]:
    return {lid: res for lid, res in resources(root, "AWS::CloudFormation::Stack")}


def _passed(root: Template, stack: str) -> dict[str, Any]:
    return props(root["Resources"][stack]).get("Parameters") or {}


def _output_target(value: Any) -> str | None:
    att = getatt(value)
    return ".".join(att) if att else None


def _tainted(root: Template, stack: str) -> set[str]:
    """Child parameters whose value in the root comes from another nested stack's outputs."""
    return {
        name
        for name, value in _passed(root, stack).items()
        if any((att := getatt(n)) is not None and att[1].startswith("Outputs.") for n in walk(value))
    }


def _global_function(template: Template) -> dict[str, Any]:
    return ((template.get("Globals") or {}).get("Function")) or {}


# --------------------------------------------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------------------------------------------


def check_contract(templates: Templates) -> list[str]:
    """The root passes exactly the parameters of the contract to each child (no more, no less)."""
    root = templates[ROOT]
    problems: list[str] = []
    for stack, expected in CONTRACT.items():
        if stack not in _stacks(root):
            problems.append(f"root: stack {stack} is missing")
            continue
        passed = set(_passed(root, stack))
        problems += [f"{stack}: contract parameter {name} is not passed" for name in sorted(expected - passed)]
        problems += [f"{stack}: {name} is passed but not in the contract" for name in sorted(passed - expected)]
    return problems


def check_root_references(templates: Templates) -> list[str]:
    """Names used by the root (stack parameters, outputs) are root parameters, pseudo parameters or stacks."""
    root = templates[ROOT]
    known = set(root.get("Parameters") or {}) | set(_stacks(root))
    problems: list[str] = []
    sections = {
        f"{lid} {name}": value
        for lid, res in _stacks(root).items()
        for name, value in (props(res).get("Parameters") or {}).items()
    }
    sections.update({f"output {name}": out.get("Value") for name, out in (root.get("Outputs") or {}).items()})
    for label, value in sections.items():
        problems += [
            f"root: {label} uses undefined name {name}"
            for name in sorted(references(value))
            if name not in known and not name.startswith(PSEUDO_PREFIX)
        ]
    for node in walk(root):
        att = getatt(node)
        if att is not None and att[0] not in _stacks(root):
            problems.append(f"root: GetAtt {'.'.join(att)} is not a nested stack")
    return problems


def check_dependencies(templates: Templates) -> list[str]:
    """Wiring equals the design table; no cycle; each stack reads only from stacks created before it."""
    root = templates[ROOT]
    problems: list[str] = []
    edges: dict[str, set[str]] = {lid: set() for lid in _stacks(root)}
    for consumer in _stacks(root):
        for value in _passed(root, consumer).values():
            for node in walk(value):
                att = getatt(node)
                if att is not None and att[0] in edges:
                    edges[consumer].add(att[0])
    for (consumer, name), target in DESIGN_WIRING.items():
        if consumer not in _stacks(root):
            continue
        actual = _output_target(_passed(root, consumer).get(name))
        if actual != target:
            problems.append(f"{consumer}: {name} is {actual!r}, design says {target}")
    done: set[str] = set()
    pending = dict(edges)
    while pending:
        ready = [lid for lid, deps in pending.items() if deps <= done]
        if not ready:
            problems.append(f"cycle between nested stacks: {sorted(pending)}")
            break
        for lid in ready:
            done.add(lid)
            del pending[lid]
    position = {lid: i for i, lid in enumerate(DESIGN_ORDER)}
    for consumer, deps in edges.items():
        problems += [
            f"{consumer} depends on {dep}, which the design creates later"
            for dep in sorted(deps)
            if position.get(dep, 0) >= position.get(consumer, 0)
        ]
    return problems


def check_root_outputs(templates: Templates) -> list[str]:
    """The root exposes the outputs the deploy scripts read, each from the stack that owns it."""
    outputs = templates[ROOT].get("Outputs") or {}
    problems = [f"root: output {name} is missing" for name in ROOT_OUTPUTS if name not in outputs]
    problems += [
        f"root: output {name} is {_output_target(outputs[name].get('Value'))!r}, expected {target}"
        for name, target in ROOT_OUTPUTS.items()
        if name in outputs and _output_target(outputs[name].get("Value")) != target
    ]
    return problems


def check_nested_stack_policies(templates: Templates) -> list[str]:
    """Every nested stack carries explicit DeletionPolicy and UpdateReplacePolicy Delete."""
    return [
        f"{lid}: {key} is {res.get(key)!r}, expected Delete"
        for lid, res in _stacks(templates[ROOT]).items()
        for key in ("DeletionPolicy", "UpdateReplacePolicy")
        if res.get(key) != "Delete"
    ]


def _create_only_inputs(res: dict[str, Any]) -> list[tuple[str, Any]]:
    """(property, value) of the create-only properties of one child resource."""
    properties = props(res)
    found = [(prop, properties[prop]) for prop in sorted(CREATE_ONLY.get(res["Type"], set()) & set(properties))]
    if res["Type"] == "AWS::Serverless::Function":
        found += [
            ("EventSourceArn", props(event).get("Queue"))
            for event in (properties.get("Events") or {}).values()
            if event.get("Type") == "SQS"
        ]
    return found


def check_create_only(templates: Templates) -> list[str]:
    """No create-only property of a child is fed by a nested stack output (a change upstream would replace it)."""
    root = templates[ROOT]
    problems: list[str] = []
    for stack, child_name in STACK_OF.items():
        child = templates.get(child_name)
        if child is None:
            continue
        tainted = _tainted(root, stack)
        for rid, res in resources(child):
            if res["Type"] not in CREATE_ONLY:
                problems.append(f"{child_name}:{rid}: type {res['Type']} has no create-only data in CREATE_ONLY")
                continue
            for prop, value in _create_only_inputs(res):
                used = references(value) & tainted
                if used:
                    problems.append(
                        f"{child_name}:{rid}.{prop} is create-only and fed by a nested output via {sorted(used)}"
                    )
    return problems


def _roles(template: Template) -> list[tuple[str, dict[str, Any], Any]]:
    """(logical id, resource, effective boundary) of every IAM role and every SAM function without a Role."""
    found: list[tuple[str, dict[str, Any], Any]] = []
    for lid, res in resources(template):
        properties = props(res)
        if res["Type"] == "AWS::IAM::Role":
            found.append((lid, res, properties.get("PermissionsBoundary")))
        elif res["Type"] == "AWS::Serverless::Function" and "Role" not in properties:
            boundary = properties.get("PermissionsBoundary", _global_function(template).get("PermissionsBoundary"))
            found.append((lid, res, boundary))
    return found


def check_boundary_wiring(templates: Templates) -> list[str]:
    """The boundary is built from the parameter in every role, declared in its template and passed by the root."""
    root = templates[ROOT]
    problems: list[str] = []
    for stack, child_name in STACK_OF.items():
        child = templates.get(child_name)
        passed = "PermissionsBoundaryName" in _passed(root, stack)
        if passed and stack not in BOUNDARY_STACKS:
            problems.append(f"{stack}: receives PermissionsBoundaryName but owns no role by design")
        if not passed and stack in BOUNDARY_STACKS:
            problems.append(f"{stack}: PermissionsBoundaryName is not passed from the root parameter")
        if passed and _passed(root, stack)["PermissionsBoundaryName"] != {"Ref": "PermissionsBoundaryName"}:
            problems.append(f"{stack}: PermissionsBoundaryName is not passed from the root parameter")
        if child is None:
            continue
        roles = _roles(child)
        for lid, _res, boundary in roles:
            if boundary is None:
                problems.append(f"{child_name}:{lid}: no PermissionsBoundary")
            elif sub_text(boundary) != BOUNDARY_ARN:
                problems.append(f"{child_name}:{lid}: PermissionsBoundary is not built from the parameter")
        if roles and "PermissionsBoundaryName" not in (child.get("Parameters") or {}):
            problems.append(f"{child_name}: parameter PermissionsBoundaryName is not declared")
    if "PermissionsBoundaryName" not in (root.get("Parameters") or {}):
        problems.append("root: parameter PermissionsBoundaryName is not declared")
    return problems


def check_packageable_local(templates: Templates) -> list[str]:
    """Every packageable property of a child is a relative local path that sam package can upload."""
    problems: list[str] = []
    for child_name in STACK_OF.values():
        template = templates.get(child_name)
        if template is None:
            continue
        for lid, res in resources(template):
            prop = PACKAGEABLE.get(res["Type"])
            if prop is None:
                continue
            value = props(res).get(prop)
            if value is None and res["Type"] == "AWS::Serverless::Function":
                value = _global_function(template).get(prop)
            if value is None and res["Type"] != "AWS::Serverless::Function":
                continue  # optional (an API may carry an inline body instead)
            if not isinstance(value, str) or "://" in value or value.startswith("/"):
                problems.append(f"{child_name}:{lid}: {prop} {value!r} is not a relative local path")
        if "CodeUri" in _global_function(template):
            problems.append(f"{child_name}: Globals Function holds CodeUri")
    return problems


def check_naming_parameters_are_used(templates: Templates) -> list[str]:
    """A child never hardcodes the Region, the context, the descriptor or the environment in a resource name."""
    problems: list[str] = []
    forbidden = ("useast2", "oecalc", "-ai-", "us-east-2")
    for child_name in STACK_OF.values():
        template = templates.get(child_name)
        if template is None:
            continue
        for node in walk(template.get("Resources") or {}):
            text = node.get("Fn::Sub") if isinstance(node, dict) else None
            text = text[0] if isinstance(text, list) and text else text
            if isinstance(text, str):
                problems += [f"{child_name}: Sub {text!r} hardcodes {word}" for word in forbidden if word in text]
    return problems


RULES: dict[str, Callable[[Templates], list[str]]] = {
    "contract": check_contract,
    "root_references": check_root_references,
    "dependencies": check_dependencies,
    "root_outputs": check_root_outputs,
    "nested_stack_policies": check_nested_stack_policies,
    "create_only": check_create_only,
    "boundary_wiring": check_boundary_wiring,
    "packageable_local": check_packageable_local,
    "naming_parameters": check_naming_parameters_are_used,
}


# --------------------------------------------------------------------------------------------------------------
# Real templates
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def real(root_template: Template, nested_templates: Templates) -> Templates:
    return {ROOT: root_template, **nested_templates}


@pytest.mark.parametrize("rule", sorted(RULES))
def test_real_templates_satisfy_rule(real: Templates, rule: str) -> None:
    assert RULES[rule](real) == []


def test_the_first_slice_templates_exist_so_the_child_checks_are_not_vacuous(real: Templates) -> None:
    assert {"security", "network"} <= set(real)
    assert any(res["Type"] == "AWS::IAM::Role" for _, res in resources(real["network"]))


def test_every_child_resource_type_has_create_only_data(real: Templates) -> None:
    types = {res["Type"] for name, template in real.items() if name != ROOT for _, res in resources(template)}
    assert types - set(CREATE_ONLY) == set()


def test_only_the_boundary_stacks_receive_the_boundary_name(real: Templates) -> None:
    receivers = {lid for lid in _stacks(real[ROOT]) if "PermissionsBoundaryName" in _passed(real[ROOT], lid)}
    assert receivers == BOUNDARY_STACKS


def test_the_design_wiring_covers_every_output_fed_parameter(real: Templates) -> None:
    root = real[ROOT]
    fed = {(lid, name) for lid in _stacks(root) for name in _tainted(root, lid)}
    assert fed == set(DESIGN_WIRING)


def test_the_support_address_reaches_only_the_security_stack(real: Templates) -> None:
    root = real[ROOT]
    receivers = {lid for lid in _stacks(root) if "SupportEmail" in references(_passed(root, lid))}
    assert receivers == {"SecurityStack"}


def test_run_time_values_reach_only_their_consumer(real: Templates) -> None:
    root = real[ROOT]
    for name, stacks in {
        "S3PrefixListId": {"NetworkStack"},
        "CertificateArn": {"ApiStack"},
        "WebOrigin": {"ApiStack"},
        "CognitoUserPoolId": {"ApiStack"},
        "CognitoAppClientId": {"ApiStack"},
    }.items():
        assert {lid for lid in _stacks(root) if name in references(_passed(root, lid))} == stacks, name


# --------------------------------------------------------------------------------------------------------------
# Planted defects: one mutation of a deep copy of the real templates per branch
# --------------------------------------------------------------------------------------------------------------


def _plant_unknown_root_name(t: Templates) -> None:
    t[ROOT]["Resources"]["NetworkStack"]["Properties"]["Parameters"]["VpcCidr"] = {"Ref": "NoSuchParameter"}


def _plant_getatt_of_non_stack(t: Templates) -> None:
    t[ROOT]["Outputs"]["VpcId"]["Value"] = {"Fn::GetAtt": ["Vpc", "VpcId"]}


def _plant_wrong_wiring(t: Templates) -> None:
    t[ROOT]["Resources"]["NetworkStack"]["Properties"]["Parameters"]["KmsKeyArn"] = {
        "Fn::GetAtt": ["SecurityStack", "Outputs.AlertTopicArn"]
    }


def _plant_read_from_later_stack(t: Templates) -> None:
    t[ROOT]["Resources"]["SecurityStack"]["Properties"]["Parameters"]["KmsDeletionWindowDays"] = {
        "Fn::GetAtt": ["ApiStack", "Outputs.ApiId"]
    }


def _plant_cycle(t: Templates) -> None:
    t[ROOT]["Resources"]["SecurityStack"]["Properties"]["Parameters"]["Context"] = {
        "Fn::GetAtt": ["NetworkStack", "Outputs.VpcId"]
    }


def _plant_missing_contract_parameter(t: Templates) -> None:
    del t[ROOT]["Resources"]["AgentStack"]["Properties"]["Parameters"]["ModelId"]


def _plant_extra_parameter(t: Templates) -> None:
    t[ROOT]["Resources"]["SchedulerStack"]["Properties"]["Parameters"]["Ghost"] = "x"


def _plant_missing_root_output(t: Templates) -> None:
    del t[ROOT]["Outputs"]["DefaultSecurityGroupId"]


def _plant_wrong_root_output(t: Templates) -> None:
    t[ROOT]["Outputs"]["VpcId"]["Value"] = {"Fn::GetAtt": ["NetworkStack", "Outputs.DefaultSecurityGroupId"]}


def _plant_nested_stack_retained(t: Templates) -> None:
    t[ROOT]["Resources"]["ApiStack"]["DeletionPolicy"] = "Retain"


def _plant_nested_stack_without_replace_policy(t: Templates) -> None:
    del t[ROOT]["Resources"]["AgentStack"]["UpdateReplacePolicy"]


def _plant_create_only_from_output(t: Templates) -> None:
    # KmsKeyArn is fed by a SecurityStack output; a VPC CIDR is create-only
    t["network"]["Resources"]["Vpc"]["Properties"]["CidrBlock"] = {"Ref": "KmsKeyArn"}


def _plant_create_only_from_output_in_sub(t: Templates) -> None:
    t["network"]["Resources"]["ApiSecurityGroup"]["Properties"]["GroupName"] = {"Fn::Sub": "sgp-${KmsKeyArn}"}


def _plant_unknown_type_in_child(t: Templates) -> None:
    t["network"]["Resources"]["Mystery"] = {"Type": "AWS::Mystery::Thing", "Properties": {}}


def _plant_role_without_boundary(t: Templates) -> None:
    del t["network"]["Resources"]["FlowLogRole"]["Properties"]["PermissionsBoundary"]


def _plant_hardcoded_boundary(t: Templates) -> None:
    t["network"]["Resources"]["FlowLogRole"]["Properties"]["PermissionsBoundary"] = (
        "arn:aws:iam::123456789012:policy/iamp-useast2-baseline-boundary-org"
    )


def _plant_boundary_ignoring_parameter(t: Templates) -> None:
    t["network"]["Resources"]["FlowLogRole"]["Properties"]["PermissionsBoundary"] = {
        "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/iamp-useast2-baseline-boundary-org"
    }


def _plant_boundary_name_not_passed(t: Templates) -> None:
    del t[ROOT]["Resources"]["NetworkStack"]["Properties"]["Parameters"]["PermissionsBoundaryName"]


def _plant_boundary_name_passed_to_security(t: Templates) -> None:
    t[ROOT]["Resources"]["SecurityStack"]["Properties"]["Parameters"]["PermissionsBoundaryName"] = {
        "Ref": "PermissionsBoundaryName"
    }


def _plant_boundary_parameter_undeclared(t: Templates) -> None:
    del t["network"]["Parameters"]["PermissionsBoundaryName"]


def _plant_remote_code_uri(t: Templates) -> None:
    t["network"]["Resources"]["Fn"] = {
        "Type": "AWS::Serverless::Function",
        "Properties": {"CodeUri": "s3://bucket/key.zip", "Role": "x"},
    }


def _plant_code_uri_in_globals(t: Templates) -> None:
    t["network"]["Globals"] = {"Function": {"CodeUri": "src/"}}


def _plant_hardcoded_name(t: Templates) -> None:
    t["network"]["Resources"]["Vpc"]["Properties"]["Tags"] = [{"Key": "Name", "Value": {"Fn::Sub": "vpc-useast2-x"}}]


PLANTS: list[tuple[str, Callable[[Templates], None], str, str]] = [
    ("root_references", _plant_unknown_root_name, "undefined name NoSuchParameter", "NetworkStack"),
    ("root_references", _plant_getatt_of_non_stack, "is not a nested stack", "root"),
    ("dependencies", _plant_wrong_wiring, "design says SecurityStack.Outputs.KmsKeyArn", "NetworkStack"),
    ("dependencies", _plant_read_from_later_stack, "which the design creates later", "SecurityStack"),
    ("dependencies", _plant_cycle, "cycle between nested stacks", "SecurityStack"),
    ("contract", _plant_missing_contract_parameter, "contract parameter ModelId is not passed", "AgentStack"),
    ("contract", _plant_extra_parameter, "Ghost is passed but not in the contract", "SchedulerStack"),
    ("root_outputs", _plant_missing_root_output, "output DefaultSecurityGroupId is missing", "root"),
    ("root_outputs", _plant_wrong_root_output, "output VpcId is", "root"),
    ("nested_stack_policies", _plant_nested_stack_retained, "DeletionPolicy is 'Retain'", "ApiStack"),
    ("nested_stack_policies", _plant_nested_stack_without_replace_policy, "UpdateReplacePolicy is None", "AgentStack"),
    (
        "create_only",
        _plant_create_only_from_output,
        "Vpc.CidrBlock is create-only and fed by a nested output",
        "network",
    ),
    (
        "create_only",
        _plant_create_only_from_output_in_sub,
        "ApiSecurityGroup.GroupName is create-only and fed by a nested output",
        "network",
    ),
    ("create_only", _plant_unknown_type_in_child, "has no create-only data", "network"),
    ("boundary_wiring", _plant_role_without_boundary, "FlowLogRole: no PermissionsBoundary", "network"),
    ("boundary_wiring", _plant_hardcoded_boundary, "not built from the parameter", "network"),
    ("boundary_wiring", _plant_boundary_ignoring_parameter, "not built from the parameter", "network"),
    ("boundary_wiring", _plant_boundary_name_not_passed, "PermissionsBoundaryName is not passed", "NetworkStack"),
    ("boundary_wiring", _plant_boundary_name_passed_to_security, "owns no role by design", "SecurityStack"),
    ("boundary_wiring", _plant_boundary_parameter_undeclared, "PermissionsBoundaryName is not declared", "network"),
    ("packageable_local", _plant_remote_code_uri, "is not a relative local path", "network"),
    ("packageable_local", _plant_code_uri_in_globals, "Globals Function holds CodeUri", "network"),
    ("naming_parameters", _plant_hardcoded_name, "hardcodes useast2", "network"),
]


@pytest.mark.parametrize(
    ("rule", "plant", "expected", "where"),
    PLANTS,
    ids=[f"{r}-{p.__name__.removeprefix('_plant_')}" for r, p, _, _ in PLANTS],
)
def test_planted_defect_is_caught(
    real: Templates, rule: str, plant: Callable[[Templates], None], expected: str, where: str
) -> None:
    bad = copy.deepcopy(real)
    plant(bad)
    violations = RULES[rule](bad)
    assert any(expected in v and where in v for v in violations), violations


def test_every_rule_has_a_planted_defect() -> None:
    assert {rule for rule, _, _, _ in PLANTS} == set(RULES)

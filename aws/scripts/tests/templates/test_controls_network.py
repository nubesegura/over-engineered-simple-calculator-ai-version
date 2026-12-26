"""Control tests of ``nested/network.yaml``: no NAT gateway, security groups, endpoints and their policies, flow logs.

Each check is a small function that returns a list of violations. Every check is tested twice: on the real template
(no violation) and on a planted defect (a fixture file or a mutated copy: at least one violation). Offline only.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from template_support import as_list, props, resources, statements, sub_text

Template = dict[str, Any]
Loader = Callable[[Path], Template]

NAME = "%s-${StrippedRegion}-${Context}-${Descriptor}-%s${EnvironmentType}"
LOOPBACK = {"IpProtocol": "-1", "CidrIp": "127.0.0.1/32"}
FORBIDDEN_INGRESS_PORTS = {20, 21, 22, 23, 25, 3389}
WORKLOAD_GROUPS = ("ApiSecurityGroup", "HarnessSecurityGroup", "ToolSecurityGroup")
ALL_GROUPS = (*WORKLOAD_GROUPS, "EndpointSecurityGroup")
GROUP_SUFFIX = {
    "ApiSecurityGroup": "api-fnc",
    "HarnessSecurityGroup": "harness",
    "ToolSecurityGroup": "tool-fnc",
    "EndpointSecurityGroup": "vpce",
}
INTERFACE_ENDPOINTS = {
    "EcrApiEndpoint": ("ecr.api", "ecr-api"),
    "EcrDkrEndpoint": ("ecr.dkr", "ecr-dkr"),
    "BedrockRuntimeEndpoint": ("bedrock-runtime", "bedrock-runtime"),
    "LogsEndpoint": ("logs", "logs"),
}
ENDPOINT_SUBNETS = {
    "Fn::If": ["TwoEndpointZones", [{"Ref": "PrivateSubnetA"}, {"Ref": "PrivateSubnetB"}], [{"Ref": "PrivateSubnetA"}]]
}
ALLOWED_TYPES = {
    "AWS::EC2::VPC",
    "AWS::EC2::Subnet",
    "AWS::EC2::InternetGateway",
    "AWS::EC2::VPCGatewayAttachment",
    "AWS::EC2::RouteTable",
    "AWS::EC2::Route",
    "AWS::EC2::SubnetRouteTableAssociation",
    "AWS::EC2::EIP",
    "AWS::EC2::VPCEndpoint",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::SecurityGroupIngress",
    "AWS::EC2::SecurityGroupEgress",
    "AWS::EC2::FlowLog",
    "AWS::Logs::LogGroup",
    "AWS::IAM::Role",
}
FLOW_LOG_RESOURCES = ("FlowLogGroup", "FlowLogRole", "FlowLog")


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _group_rules(template: Template, group: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(egress, ingress) rules of one group: the embedded ones and the standalone resources that point to it."""
    egress = list(as_list(props(template["Resources"][group]).get("SecurityGroupEgress")))
    ingress = list(as_list(props(template["Resources"][group]).get("SecurityGroupIngress")))
    for _, body in resources(template, "AWS::EC2::SecurityGroupEgress"):
        if props(body).get("GroupId") == {"Ref": group}:
            egress.append(props(body))
    for _, body in resources(template, "AWS::EC2::SecurityGroupIngress"):
        if props(body).get("GroupId") == {"Ref": group}:
            ingress.append(props(body))
    return egress, ingress


def _tcp_443(rule: dict[str, Any]) -> bool:
    return rule.get("IpProtocol") == "tcp" and rule.get("FromPort") == 443 and rule.get("ToPort") == 443


# --------------------------------------------------------------------------------------------------------------
# Checks (each returns a list of violations)
# --------------------------------------------------------------------------------------------------------------


def nat_violations(template: Template) -> list[str]:
    """There is no NAT gateway, no route to one and no default route on the private table (the function owns it)."""
    problems = [f"{lid}: is a NAT gateway" for lid, _ in resources(template, "AWS::EC2::NatGateway")]
    problems += [f"{lid}: associates an Elastic IP" for lid, _ in resources(template, "AWS::EC2::EIPAssociation")]
    for logical_id, body in resources(template, "AWS::EC2::Route"):
        properties = props(body)
        if "NatGatewayId" in properties:
            problems.append(f"{logical_id}: routes to a NAT gateway")
        if properties.get("RouteTableId") != {"Ref": "PublicRouteTable"}:
            problems.append(
                f"{logical_id}: a route outside the public table (the NAT function owns the private default route)"
            )
        elif (
            properties.get("GatewayId") != {"Ref": "InternetGateway"}
            or properties.get("DestinationCidrBlock") != "0.0.0.0/0"
        ):
            problems.append(f"{logical_id}: the public route is not 0.0.0.0/0 to the internet gateway")
    eips = dict(resources(template, "AWS::EC2::EIP"))
    if list(eips) != ["NatEip"] or props(eips["NatEip"]).get("Domain") != "vpc":
        problems.append("the only Elastic IP is not NatEip (domain vpc)")
    return problems


def security_group_violations(template: Template) -> list[str]:
    """No ingress on workload groups; the harness group has no internet egress; rules by reference and described."""
    groups = dict(resources(template, "AWS::EC2::SecurityGroup"))
    if sorted(groups) != sorted(ALL_GROUPS):
        return [f"security groups are {sorted(groups)}, expected {sorted(ALL_GROUPS)}"]
    problems: list[str] = []
    for group in ALL_GROUPS:
        properties = props(groups[group])
        if sub_text(properties.get("GroupName")) != NAME % ("sgp", f"{GROUP_SUFFIX[group]}-"):
            problems.append(f"{group}: GroupName does not follow the naming convention")
        if len(str(properties.get("GroupDescription", ""))) < 20:
            problems.append(f"{group}: GroupDescription is missing or too short")
        if properties.get("VpcId") != {"Ref": "Vpc"}:
            problems.append(f"{group}: not in the VPC of this stack")
        egress, ingress = _group_rules(template, group)
        for rule in (*egress, *ingress):
            if not str(rule.get("Description", "")).strip():
                problems.append(f"{group}: a rule has no description")
        for rule in ingress:
            if rule.get("CidrIp") in {"0.0.0.0/0"} or rule.get("CidrIpv6") == "::/0":
                problems.append(f"{group}: ingress from anywhere")
            if str(rule.get("IpProtocol")) in {"-1", "all"}:
                problems.append(f"{group}: all-protocol ingress")
            low, high = rule.get("FromPort"), rule.get("ToPort")
            if (
                isinstance(low, int)
                and isinstance(high, int)
                and any(low <= p <= high for p in FORBIDDEN_INGRESS_PORTS)
            ):
                problems.append(f"{group}: ingress on an administration or legacy port")
        if group in WORKLOAD_GROUPS and ingress:
            problems.append(f"{group}: workload group with an ingress rule")
        for rule in egress:
            if (
                str(rule.get("IpProtocol")) in {"-1", "all"}
                and {k: rule[k] for k in ("IpProtocol", "CidrIp") if k in rule} != LOOPBACK
            ):
                problems.append(f"{group}: all-protocol egress")
    problems += _group_specific_problems(template)
    return problems


def _group_specific_problems(template: Template) -> list[str]:
    problems: list[str] = []
    endpoints = {"Ref": "EndpointSecurityGroup"}

    egress, _ = _group_rules(template, "ApiSecurityGroup")
    internet = [r for r in egress if r.get("CidrIp") == "0.0.0.0/0"]
    to_endpoints = [r for r in egress if r.get("DestinationSecurityGroupId") == endpoints]
    if len(internet) != 1 or not _tcp_443(internet[0]):
        problems.append("ApiSecurityGroup: egress to the internet is not exactly tcp 443")
    if len(to_endpoints) != 1 or not _tcp_443(to_endpoints[0]):
        problems.append("ApiSecurityGroup: egress to the endpoint group is not exactly tcp 443")
    if len(egress) != 2:
        problems.append("ApiSecurityGroup: egress is not the internet 443 and the endpoint group")

    egress, _ = _group_rules(template, "HarnessSecurityGroup")
    prefix = [r for r in egress if r.get("DestinationPrefixListId") == {"Ref": "S3PrefixListId"}]
    to_endpoints = [r for r in egress if r.get("DestinationSecurityGroupId") == endpoints]
    if len(prefix) != 1 or not _tcp_443(prefix[0]) or len(to_endpoints) != 1 or not _tcp_443(to_endpoints[0]):
        problems.append("HarnessSecurityGroup: egress is not exactly 443 to the endpoint group and the S3 prefix list")
    if len(egress) != 2:
        problems.append(
            "HarnessSecurityGroup: egress holds a rule other than the endpoint group and the S3 prefix list"
        )
    if any("CidrIp" in r or "CidrIpv6" in r for r in egress):
        problems.append("HarnessSecurityGroup: internet egress (a CIDR destination)")

    for group in ("ToolSecurityGroup", "EndpointSecurityGroup"):
        egress, _ = _group_rules(template, group)
        if [{k: r[k] for k in ("IpProtocol", "CidrIp") if k in r} for r in egress] != [LOOPBACK]:
            problems.append(f"{group}: has egress other than the loopback placeholder")

    _, ingress = _group_rules(template, "EndpointSecurityGroup")
    sources = sorted(json.dumps(r.get("SourceSecurityGroupId")) for r in ingress)
    if sources != sorted(json.dumps({"Ref": g}) for g in ("ApiSecurityGroup", "HarnessSecurityGroup")) or not all(
        _tcp_443(r) for r in ingress
    ):
        problems.append("EndpointSecurityGroup: ingress is not 443 from the api and harness groups only")
    return problems


def network_violations(template: Template) -> list[str]:
    """VPC and subnets: DNS on, range from the parameter, two zones per tier, no public IP, no peering."""
    problems: list[str] = []
    vpcs = dict(resources(template, "AWS::EC2::VPC"))
    if list(vpcs) != ["Vpc"]:
        return [f"VPCs are {sorted(vpcs)}, expected only Vpc"]
    vpc = props(vpcs["Vpc"])
    if vpc.get("CidrBlock") != {"Ref": "VpcCidr"}:
        problems.append("Vpc: CidrBlock is not the VpcCidr parameter")
    if vpc.get("EnableDnsSupport") is not True or vpc.get("EnableDnsHostnames") is not True:
        problems.append("Vpc: DNS support and hostnames are not both enabled")
    if sub_text(next(t["Value"] for t in vpc["Tags"] if t["Key"] == "Name")) != NAME % ("vpc", ""):
        problems.append("Vpc: Name tag does not follow the naming convention")
    cidr = {"Fn::Cidr": [{"Ref": "VpcCidr"}, 4, 6]}
    expected = {
        "PrivateSubnetA": (0, {"Fn::Select": [0, cidr]}),
        "PrivateSubnetB": (1, {"Fn::Select": [1, cidr]}),
        "PublicSubnetA": (0, {"Fn::Select": [0, {"Fn::Cidr": [{"Fn::Select": [2, cidr]}, 2, 5]}]}),
        "PublicSubnetB": (1, {"Fn::Select": [1, {"Fn::Cidr": [{"Fn::Select": [2, cidr]}, 2, 5]}]}),
    }
    subnets = dict(resources(template, "AWS::EC2::Subnet"))
    if sorted(subnets) != sorted(expected):
        return [*problems, f"subnets are {sorted(subnets)}, expected {sorted(expected)}"]
    for logical_id, (zone, block) in expected.items():
        properties = props(subnets[logical_id])
        if properties.get("MapPublicIpOnLaunch") is not False:
            problems.append(f"{logical_id}: MapPublicIpOnLaunch is not false")
        if properties.get("AvailabilityZone") != {"Fn::Select": [zone, {"Fn::GetAZs": ""}]}:
            problems.append(f"{logical_id}: not in zone {zone}")
        if properties.get("CidrBlock") != block:
            problems.append(f"{logical_id}: CidrBlock is not carved from VpcCidr as designed")
        if properties.get("VpcId") != {"Ref": "Vpc"}:
            problems.append(f"{logical_id}: not in the VPC of this stack")
    associations = {
        props(body).get("SubnetId", {}).get("Ref"): props(body).get("RouteTableId", {}).get("Ref")
        for _, body in resources(template, "AWS::EC2::SubnetRouteTableAssociation")
    }
    for subnet, table in (
        ("PublicSubnetA", "PublicRouteTable"),
        ("PublicSubnetB", "PublicRouteTable"),
        ("PrivateSubnetA", "PrivateRouteTable"),
        ("PrivateSubnetB", "PrivateRouteTable"),
    ):
        if associations.get(subnet) != table:
            problems.append(f"{subnet}: is not associated with {table}")
    problems += [f"{lid}: VPC peering is forbidden" for lid, _ in resources(template, "AWS::EC2::VPCPeeringConnection")]
    return problems


def _policy(body: dict[str, Any]) -> list[dict[str, Any]]:
    return statements(props(body).get("PolicyDocument") or {})


def gateway_endpoint_violations(template: Template) -> list[str]:
    """S3 gives GetObject on the Region layer bucket only; DynamoDB gives three item actions on the quota table only."""
    problems: list[str] = []
    endpoints = {
        lid: body
        for lid, body in resources(template, "AWS::EC2::VPCEndpoint")
        if props(body).get("VpcEndpointType") == "Gateway"
    }
    if sorted(endpoints) != ["DynamoDbEndpoint", "S3Endpoint"]:
        return [f"gateway endpoints are {sorted(endpoints)}, expected DynamoDbEndpoint and S3Endpoint"]
    for logical_id, service in (("S3Endpoint", "s3"), ("DynamoDbEndpoint", "dynamodb")):
        properties = props(endpoints[logical_id])
        if sub_text(properties.get("ServiceName")) != f"com.amazonaws.${{AWS::Region}}.{service}":
            problems.append(f"{logical_id}: ServiceName is not the Regional {service} service")
        if properties.get("RouteTableIds") != [{"Ref": "PrivateRouteTable"}]:
            problems.append(f"{logical_id}: not attached to the private route table only")
        if len(_policy(endpoints[logical_id])) != 1:
            problems.append(f"{logical_id}: the policy does not hold exactly one statement")
    s3 = _policy(endpoints["S3Endpoint"])
    if s3:
        statement = s3[0]
        resource = statement.get("Resource")
        if statement.get("Effect") != "Allow" or as_list(statement.get("Action")) != ["s3:GetObject"]:
            problems.append("S3Endpoint: the policy is not s3:GetObject only")
        want_sub = [
            "arn:${AWS::Partition}:s3:::${LayerBucket}/*",
            {"LayerBucket": {"Fn::Sub": "prod-${AWS::Region}-starport-layer-bucket"}},
        ]
        if not (isinstance(resource, dict) and resource.get("Fn::Sub") == want_sub):
            problems.append("S3Endpoint: the resource is not the Region layer bucket objects")
    table = _policy(endpoints["DynamoDbEndpoint"])
    if table:
        statement = table[0]
        want_table = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/" + (
            NAME % ("tb", "quota-")
        )
        if sorted(as_list(statement.get("Action"))) != ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]:
            problems.append("DynamoDbEndpoint: the actions are not GetItem, PutItem and UpdateItem")
        if sub_text(statement.get("Resource")) != want_table:
            problems.append("DynamoDbEndpoint: the resource is not the quota table")
    for statement in (*s3, *table):
        if statement.get("Principal") != "*":
            problems.append("an endpoint policy statement has an unexpected principal")
    return problems


def interface_endpoint_violations(template: Template) -> list[str]:
    """Exactly the four interface endpoints, private DNS, endpoint group, one zone unless EndpointAzCount is 2."""
    problems: list[str] = []
    found = {
        lid: body
        for lid, body in resources(template, "AWS::EC2::VPCEndpoint")
        if props(body).get("VpcEndpointType") == "Interface"
    }
    if sorted(found) != sorted(INTERFACE_ENDPOINTS):
        return [f"interface endpoints are {sorted(found)}, expected {sorted(INTERFACE_ENDPOINTS)}"]
    for logical_id, (service, tag) in INTERFACE_ENDPOINTS.items():
        properties = props(found[logical_id])
        if sub_text(properties.get("ServiceName")) != f"com.amazonaws.${{AWS::Region}}.{service}":
            problems.append(f"{logical_id}: ServiceName is not the Regional {service} service")
        if properties.get("PrivateDnsEnabled") is not True:
            problems.append(f"{logical_id}: private DNS is not enabled")
        if properties.get("SecurityGroupIds") != [{"Ref": "EndpointSecurityGroup"}]:
            problems.append(f"{logical_id}: not behind the endpoint security group only")
        if properties.get("SubnetIds") != ENDPOINT_SUBNETS:
            problems.append(f"{logical_id}: SubnetIds are not the first private subnet, plus the second when two zones")
        if "PolicyDocument" in properties:
            problems.append(f"{logical_id}: has a policy that was not designed")
        if sub_text(properties["Tags"][0]["Value"]) != NAME % ("vpce", f"{tag}-"):
            problems.append(f"{logical_id}: Name tag does not follow the naming convention")
    if template.get("Conditions", {}).get("TwoEndpointZones") != {"Fn::Equals": [{"Ref": "EndpointAzCount"}, "2"]}:
        problems.append("TwoEndpointZones: is not 'EndpointAzCount is 2'")
    if (template.get("Parameters") or {}).get("EndpointAzCount", {}).get("AllowedValues") != ["1", "2"]:
        problems.append("EndpointAzCount: allowed values are not 1 and 2")
    return problems


def flow_log_violations(template: Template) -> list[str]:
    """Flow logs exist only when the parameter says so (prod), encrypted, with a bounded role and a boundary."""
    problems: list[str] = []
    if template.get("Conditions", {}).get("CreateFlowLogs") != {"Fn::Equals": [{"Ref": "EnableFlowLogs"}, "true"]}:
        problems.append("CreateFlowLogs: is not 'EnableFlowLogs is true'")
    found = template.get("Resources") or {}
    for logical_id in FLOW_LOG_RESOURCES:
        if logical_id not in found:
            problems.append(f"{logical_id}: missing")
        elif found[logical_id].get("Condition") != "CreateFlowLogs":
            problems.append(f"{logical_id}: not conditional on CreateFlowLogs")
    if problems:
        return problems
    group, role, log = props(found["FlowLogGroup"]), props(found["FlowLogRole"]), props(found["FlowLog"])
    if group.get("KmsKeyId") != {"Ref": "KmsKeyArn"}:
        problems.append("FlowLogGroup: not encrypted with the environment key")
    if group.get("RetentionInDays") != {"Ref": "LogRetentionDays"}:
        problems.append("FlowLogGroup: retention is not the LogRetentionDays parameter")
    if sub_text(group.get("LogGroupName")) != NAME % ("lg", "vpc-flow-"):
        problems.append("FlowLogGroup: LogGroupName does not follow the naming convention")
    if sub_text(role.get("RoleName")) != NAME % ("iamr", "flowlog-"):
        problems.append("FlowLogRole: RoleName does not follow the naming convention")
    if (
        sub_text(role.get("PermissionsBoundary"))
        != "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${PermissionsBoundaryName}"
    ):
        problems.append("FlowLogRole: no permissions boundary from the parameter")
    if role.get("MaxSessionDuration") != 3600:
        problems.append("FlowLogRole: MaxSessionDuration is not 3600")
    trust = statements(role.get("AssumeRolePolicyDocument") or {})
    if len(trust) != 1 or trust[0].get("Principal") != {"Service": "vpc-flow-logs.amazonaws.com"}:
        problems.append("FlowLogRole: trust is not only vpc-flow-logs.amazonaws.com")
    elif "aws:SourceAccount" not in json.dumps(trust[0].get("Condition")) or "aws:SourceArn" not in json.dumps(
        trust[0].get("Condition")
    ):
        problems.append("FlowLogRole: trust without aws:SourceAccount and aws:SourceArn")
    policies = as_list(role.get("Policies"))
    allowed = {"logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"}
    if (
        len(policies) != 1
        or {a for s in statements(policies[0]["PolicyDocument"]) for a in as_list(s.get("Action"))} != allowed
    ):
        problems.append("FlowLogRole: policy is not the three log actions")
    else:
        resources_used = json.dumps([s.get("Resource") for s in statements(policies[0]["PolicyDocument"])])
        if '"*"' in resources_used or "FlowLogGroup" not in resources_used:
            problems.append("FlowLogRole: policy is not limited to the flow log group")
    if log.get("ResourceId") != {"Ref": "Vpc"} or log.get("ResourceType") != "VPC" or log.get("TrafficType") != "ALL":
        problems.append("FlowLog: is not ALL traffic of the VPC")
    if log.get("LogDestinationType") != "cloud-watch-logs":
        problems.append("FlowLog: destination is not CloudWatch Logs")
    return problems


def outputs_violations(template: Template) -> list[str]:
    outputs = template.get("Outputs") or {}
    expected = {
        "VpcId": {"Ref": "Vpc"},
        "DefaultSecurityGroupId": {"Fn::GetAtt": ["Vpc", "DefaultSecurityGroup"]},
        "PrivateSubnetIds": {"Fn::Join": [",", [{"Ref": "PrivateSubnetA"}, {"Ref": "PrivateSubnetB"}]]},
        "NatPublicSubnetId": {"Ref": "PublicSubnetA"},
        "PrivateRouteTableId": {"Ref": "PrivateRouteTable"},
        "NatEipAllocationId": {"Fn::GetAtt": ["NatEip", "AllocationId"]},
        "ApiSecurityGroupId": {"Ref": "ApiSecurityGroup"},
        "HarnessSecurityGroupId": {"Ref": "HarnessSecurityGroup"},
        "ToolSecurityGroupId": {"Ref": "ToolSecurityGroup"},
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
    """Only network types; no literal account, Region or address in the resources."""
    problems = [
        f"{lid}: type {body.get('Type')} does not belong in the network stack"
        for lid, body in resources(template)
        if body.get("Type") not in ALLOWED_TYPES
    ]
    text = json.dumps(template.get("Resources"))
    problems += [
        f"resources hold the literal account id {m}" for m in re.findall(r"(?<![0-9a-f])[0-9]{12}(?![0-9a-f])", text)
    ]
    problems += [f"resources hold {word}" for word in ("us-east-2", "useast2", "@") if word in text]
    return problems


# --------------------------------------------------------------------------------------------------------------
# Tests on the real template
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def network(nested_templates: dict[str, Template]) -> Template:
    return nested_templates["network"]


@pytest.fixture(scope="module")
def controls(fixtures_dir: Path) -> Path:
    return fixtures_dir / "controls"


CHECKS: dict[str, Callable[[Template], list[str]]] = {
    "nat": nat_violations,
    "security_groups": security_group_violations,
    "network": network_violations,
    "gateway_endpoints": gateway_endpoint_violations,
    "interface_endpoints": interface_endpoint_violations,
    "flow_logs": flow_log_violations,
    "outputs": outputs_violations,
    "contents": contents_violations,
}


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_network_template_on_tree(network: Template, check: str) -> None:
    assert CHECKS[check](network) == []


def test_no_nat_gateway_resource(network: Template) -> None:
    assert [lid for lid, _ in resources(network, "AWS::EC2::NatGateway")] == []
    assert "AWS::EC2::NatGateway" not in json.dumps(network)


def test_no_workload_group_has_ingress(network: Template) -> None:
    for group in WORKLOAD_GROUPS:
        assert _group_rules(network, group)[1] == []
    assert "SecurityGroupIngress" not in json.dumps(
        {k: v for k, v in network["Resources"].items() if k in WORKLOAD_GROUPS}
    )


def test_harness_group_has_no_internet_egress(network: Template) -> None:
    egress, _ = _group_rules(network, "HarnessSecurityGroup")
    assert len(egress) == 2
    assert all("CidrIp" not in rule and "CidrIpv6" not in rule for rule in egress)
    assert {"DestinationPrefixListId", "DestinationSecurityGroupId"} == {
        k for r in egress for k in r if k.startswith("Destination")
    }


def test_no_group_has_an_ingress_from_a_cidr(network: Template) -> None:
    for group in ALL_GROUPS:
        for rule in _group_rules(network, group)[1]:
            assert "CidrIp" not in rule and "CidrIpv6" not in rule


def test_four_interface_endpoints_and_two_gateway_endpoints_only(network: Template) -> None:
    endpoints = [str(props(b).get("VpcEndpointType")) for _, b in resources(network, "AWS::EC2::VPCEndpoint")]
    assert sorted(endpoints) == ["Gateway", "Gateway", "Interface", "Interface", "Interface", "Interface"]


def test_endpoint_az_count_is_one_in_both_parameter_files(parameter_files: dict[str, dict[str, Any]]) -> None:
    for env in ("dev", "prod"):
        assert parameter_files[env]["Parameters"]["EndpointAzCount"] == "1", env


def test_flow_logs_only_in_prod(network: Template, parameter_files: dict[str, dict[str, Any]]) -> None:
    assert parameter_files["dev"]["Parameters"]["EnableFlowLogs"] == "false"
    assert parameter_files["prod"]["Parameters"]["EnableFlowLogs"] == "true"
    assert all(network["Resources"][lid].get("Condition") == "CreateFlowLogs" for lid in FLOW_LOG_RESOURCES)
    assert {lid for lid, b in resources(network) if b.get("Condition") == "CreateFlowLogs"} == set(FLOW_LOG_RESOURCES)


def test_vpc_ranges_are_slash_24_of_the_designed_blocks(parameter_files: dict[str, dict[str, Any]]) -> None:
    # One fixed range per environment.
    assert parameter_files["dev"]["Parameters"]["VpcCidr"] == "10.22.0.0/24"
    assert parameter_files["prod"]["Parameters"]["VpcCidr"] == "10.23.0.0/24"


def test_the_network_stack_declares_the_contract_parameters(network: Template) -> None:
    assert set(network["Parameters"]) == {
        "EnvironmentType",
        "Context",
        "Descriptor",
        "StrippedRegion",
        "PermissionsBoundaryName",
        "VpcCidr",
        "EndpointAzCount",
        "EnableFlowLogs",
        "S3PrefixListId",
        "LogRetentionDays",
        "KmsKeyArn",
    }


def test_the_subnet_sizes_follow_the_design() -> None:
    """Private /26 x 2 and public /27 x 2 carved from a /24: sizes and non-overlap, computed with the stdlib."""
    vpc = ipaddress.IPv4Network("10.22.0.0/24")
    blocks = list(vpc.subnets(new_prefix=26))
    private = blocks[:2]
    public = list(blocks[2].subnets(new_prefix=27))
    every = [*private, *public]
    assert [n.prefixlen for n in every] == [26, 26, 27, 27]
    assert not any(a.overlaps(b) for i, a in enumerate(every) for b in every[i + 1 :])
    assert all(n.subnet_of(vpc) for n in every)


# --------------------------------------------------------------------------------------------------------------
# Planted defects
# --------------------------------------------------------------------------------------------------------------


def test_planted_nat_gateway(cfn_load: Loader, controls: Path) -> None:
    problems = nat_violations(cfn_load(controls / "network_nat_gateway.yaml"))
    assert any("NatGateway: is a NAT gateway" in p for p in problems)
    assert any("PrivateDefaultRoute: routes to a NAT gateway" in p for p in problems)
    assert any("PrivateDefaultRoute: a route outside the public table" in p for p in problems)
    assert any("associates an Elastic IP" in p for p in problems)


def test_planted_security_group_defects(cfn_load: Loader, controls: Path) -> None:
    problems = security_group_violations(cfn_load(controls / "network_sg_defects.yaml"))
    for text in (
        "ApiSecurityGroup: ingress from anywhere",
        "ApiSecurityGroup: workload group with an ingress rule",
        "ApiSecurityGroup: ingress on an administration or legacy port",
        "ApiSecurityGroup: a rule has no description",
        "ApiSecurityGroup: GroupName does not follow the naming convention",
        "HarnessSecurityGroup: internet egress",
        "HarnessSecurityGroup: all-protocol egress",
        "ToolSecurityGroup: has egress other than the loopback placeholder",
        "EndpointSecurityGroup: all-protocol ingress",
        "EndpointSecurityGroup: ingress is not 443 from the api and harness groups only",
    ):
        assert any(text in p for p in problems), text


def test_planted_group_set(cfn_load: Loader, controls: Path) -> None:
    template = cfn_load(controls / "network_sg_defects.yaml")
    del template["Resources"]["ToolSecurityGroup"]
    assert any("security groups are" in p for p in security_group_violations(template))


def _mutate(template: Template, change: Callable[[dict[str, Any]], None]) -> Template:
    bad = copy.deepcopy(template)
    change(bad["Resources"])
    return bad


SG_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
    (
        "ingress on a workload group",
        lambda r: r["ApiSecurityGroup"]["Properties"].update(
            {
                "SecurityGroupIngress": [
                    {
                        "Description": "x",
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "SourceSecurityGroupId": "sg-1",
                    }
                ]
            }
        ),
        "ApiSecurityGroup: workload group with an ingress rule",
    ),
    (
        "ingress from anywhere on the endpoint group",
        lambda r: r["EndpointsFromApiIngress"]["Properties"].update({"CidrIp": "0.0.0.0/0"}),
        "EndpointSecurityGroup: ingress from anywhere",
    ),
    (
        "ssh on the endpoint group",
        lambda r: r["EndpointsFromApiIngress"]["Properties"].update({"FromPort": 22, "ToPort": 22}),
        "ingress on an administration or legacy port",
    ),
    (
        "range that contains ssh",
        lambda r: r["EndpointsFromHarnessIngress"]["Properties"].update({"FromPort": 0, "ToPort": 1024}),
        "ingress on an administration or legacy port",
    ),
    (
        "all-protocol ingress",
        lambda r: r["EndpointsFromHarnessIngress"]["Properties"].update({"IpProtocol": "-1"}),
        "EndpointSecurityGroup: all-protocol ingress",
    ),
    (
        "harness internet egress",
        lambda r: r["HarnessSecurityGroup"]["Properties"]["SecurityGroupEgress"].append(
            {"Description": "x", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0"}
        ),
        "HarnessSecurityGroup: internet egress",
    ),
    (
        "harness without the prefix list",
        lambda r: r["HarnessSecurityGroup"]["Properties"].update(
            {"SecurityGroupEgress": [dict(LOOPBACK, Description="x")]}
        ),
        "HarnessSecurityGroup: egress is not exactly 443 to the endpoint group and the S3 prefix list",
    ),
    (
        "harness all traffic egress",
        lambda r: r["HarnessSecurityGroup"]["Properties"]["SecurityGroupEgress"].append(
            {"Description": "x", "IpProtocol": "-1", "CidrIp": "0.0.0.0/0"}
        ),
        "HarnessSecurityGroup: all-protocol egress",
    ),
    (
        "harness other port",
        lambda r: r["HarnessToEndpointsEgress"]["Properties"].update({"FromPort": 80, "ToPort": 80}),
        "HarnessSecurityGroup: egress is not exactly 443",
    ),
    (
        "tool group with egress",
        lambda r: r["ToolSecurityGroup"]["Properties"].update(
            {
                "SecurityGroupEgress": [
                    {"Description": "x", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0"}
                ]
            }
        ),
        "ToolSecurityGroup: has egress other than the loopback placeholder",
    ),
    (
        "endpoint group with egress",
        lambda r: r["EndpointSecurityGroup"]["Properties"]["SecurityGroupEgress"].append(
            {"Description": "x", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "10.0.0.0/8"}
        ),
        "EndpointSecurityGroup: has egress other than the loopback placeholder",
    ),
    (
        "api group without the internet rule",
        lambda r: r["ApiSecurityGroup"]["Properties"].update(
            {"SecurityGroupEgress": [dict(LOOPBACK, Description="x")]}
        ),
        "ApiSecurityGroup: egress to the internet is not exactly tcp 443",
    ),
    (
        "api group with a wide port",
        lambda r: r["ApiSecurityGroup"]["Properties"]["SecurityGroupEgress"][0].update(
            {"FromPort": 0, "ToPort": 65535}
        ),
        "ApiSecurityGroup: egress to the internet is not exactly tcp 443",
    ),
    (
        "endpoint ingress from a third group",
        lambda r: r["EndpointsFromApiIngress"]["Properties"].update(
            {"SourceSecurityGroupId": {"Ref": "ToolSecurityGroup"}}
        ),
        "EndpointSecurityGroup: ingress is not 443 from the api and harness groups only",
    ),
    (
        "rule without description",
        lambda r: r["EndpointsFromApiIngress"]["Properties"].pop("Description"),
        "EndpointSecurityGroup: a rule has no description",
    ),
    (
        "group description too short",
        lambda r: r["ToolSecurityGroup"]["Properties"].update({"GroupDescription": "tool"}),
        "ToolSecurityGroup: GroupDescription is missing or too short",
    ),
    (
        "group name off convention",
        lambda r: r["HarnessSecurityGroup"]["Properties"].update({"GroupName": "harness"}),
        "HarnessSecurityGroup: GroupName does not follow the naming convention",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), SG_MUTATIONS, ids=[m[0] for m in SG_MUTATIONS])
def test_security_group_mutations_are_caught(
    network: Template, label: str, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    assert any(expected in p for p in security_group_violations(_mutate(network, change))), label


def test_a_missing_or_extra_group_is_caught(network: Template) -> None:
    bad = copy.deepcopy(network)
    del bad["Resources"]["ToolSecurityGroup"]
    assert any("security groups are" in p for p in security_group_violations(bad))
    bad = copy.deepcopy(network)
    bad["Resources"]["Extra"] = {"Type": "AWS::EC2::SecurityGroup", "Properties": {}}
    assert any("security groups are" in p for p in security_group_violations(bad))


NAT_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
    (
        "nat gateway resource",
        lambda r: r.update({"Nat": {"Type": "AWS::EC2::NatGateway", "Properties": {}}}),
        "Nat: is a NAT gateway",
    ),
    (
        "private default route",
        lambda r: r.update(
            {
                "R": {
                    "Type": "AWS::EC2::Route",
                    "Properties": {
                        "RouteTableId": {"Ref": "PrivateRouteTable"},
                        "DestinationCidrBlock": "0.0.0.0/0",
                        "GatewayId": {"Ref": "InternetGateway"},
                    },
                }
            }
        ),
        "R: a route outside the public table",
    ),
    (
        "public route to the wrong gateway",
        lambda r: r["PublicInternetRoute"]["Properties"].update({"GatewayId": {"Ref": "Vpc"}}),
        "the public route is not 0.0.0.0/0 to the internet gateway",
    ),
    (
        "second elastic ip",
        lambda r: r.update({"Eip2": {"Type": "AWS::EC2::EIP", "Properties": {"Domain": "vpc"}}}),
        "the only Elastic IP is not NatEip",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), NAT_MUTATIONS, ids=[m[0] for m in NAT_MUTATIONS])
def test_nat_mutations_are_caught(
    network: Template, label: str, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    assert any(expected in p for p in nat_violations(_mutate(network, change))), label


NETWORK_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
    (
        "dns hostnames off",
        lambda r: r["Vpc"]["Properties"].update({"EnableDnsHostnames": False}),
        "DNS support and hostnames",
    ),
    (
        "dns support off",
        lambda r: r["Vpc"]["Properties"].update({"EnableDnsSupport": False}),
        "DNS support and hostnames",
    ),
    (
        "cidr literal",
        lambda r: r["Vpc"]["Properties"].update({"CidrBlock": "10.0.0.0/16"}),
        "CidrBlock is not the VpcCidr parameter",
    ),
    (
        "public ip on launch",
        lambda r: r["PublicSubnetA"]["Properties"].update({"MapPublicIpOnLaunch": True}),
        "PublicSubnetA: MapPublicIpOnLaunch is not false",
    ),
    (
        "public ip on private",
        lambda r: r["PrivateSubnetB"]["Properties"].pop("MapPublicIpOnLaunch"),
        "PrivateSubnetB: MapPublicIpOnLaunch is not false",
    ),
    (
        "both private subnets in one zone",
        lambda r: r["PrivateSubnetB"]["Properties"].update(
            {"AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}
        ),
        "PrivateSubnetB: not in zone 1",
    ),
    (
        "subnet literal cidr",
        lambda r: r["PrivateSubnetA"]["Properties"].update({"CidrBlock": "10.22.0.0/26"}),
        "PrivateSubnetA: CidrBlock is not carved",
    ),
    (
        "private subnet on the public table",
        lambda r: r["PrivateSubnetARouteTableAssociation"]["Properties"].update(
            {"RouteTableId": {"Ref": "PublicRouteTable"}}
        ),
        "PrivateSubnetA: is not associated with PrivateRouteTable",
    ),
    (
        "peering",
        lambda r: r.update({"Pcx": {"Type": "AWS::EC2::VPCPeeringConnection", "Properties": {}}}),
        "Pcx: VPC peering is forbidden",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), NETWORK_MUTATIONS, ids=[m[0] for m in NETWORK_MUTATIONS])
def test_network_mutations_are_caught(
    network: Template, label: str, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    assert any(expected in p for p in network_violations(_mutate(network, change))), label


ENDPOINT_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], Callable[[Template], list[str]], str]] = [
    (
        "s3 policy wildcard action",
        lambda r: r["S3Endpoint"]["Properties"]["PolicyDocument"]["Statement"][0].update({"Action": "s3:*"}),
        gateway_endpoint_violations,
        "S3Endpoint: the policy is not s3:GetObject only",
    ),
    (
        "s3 policy every bucket",
        lambda r: r["S3Endpoint"]["Properties"]["PolicyDocument"]["Statement"][0].update({"Resource": "*"}),
        gateway_endpoint_violations,
        "S3Endpoint: the resource is not the Region layer bucket objects",
    ),
    (
        "s3 policy two statements",
        lambda r: r["S3Endpoint"]["Properties"]["PolicyDocument"]["Statement"].append(
            {"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Resource": "*"}
        ),
        gateway_endpoint_violations,
        "S3Endpoint: the policy does not hold exactly one statement",
    ),
    (
        "s3 no policy",
        lambda r: r["S3Endpoint"]["Properties"].pop("PolicyDocument"),
        gateway_endpoint_violations,
        "S3Endpoint: the policy does not hold exactly one statement",
    ),
    (
        "dynamodb wildcard action",
        lambda r: r["DynamoDbEndpoint"]["Properties"]["PolicyDocument"]["Statement"][0].update(
            {"Action": "dynamodb:*"}
        ),
        gateway_endpoint_violations,
        "DynamoDbEndpoint: the actions are not GetItem, PutItem and UpdateItem",
    ),
    (
        "dynamodb every table",
        lambda r: r["DynamoDbEndpoint"]["Properties"]["PolicyDocument"]["Statement"][0].update({"Resource": "*"}),
        gateway_endpoint_violations,
        "DynamoDbEndpoint: the resource is not the quota table",
    ),
    (
        "gateway endpoint on the public table",
        lambda r: r["S3Endpoint"]["Properties"].update({"RouteTableIds": [{"Ref": "PublicRouteTable"}]}),
        gateway_endpoint_violations,
        "S3Endpoint: not attached to the private route table only",
    ),
    (
        "interface endpoint without private dns",
        lambda r: r["LogsEndpoint"]["Properties"].update({"PrivateDnsEnabled": False}),
        interface_endpoint_violations,
        "LogsEndpoint: private DNS is not enabled",
    ),
    (
        "interface endpoint in both zones always",
        lambda r: r["EcrApiEndpoint"]["Properties"].update(
            {"SubnetIds": [{"Ref": "PrivateSubnetA"}, {"Ref": "PrivateSubnetB"}]}
        ),
        interface_endpoint_violations,
        "EcrApiEndpoint: SubnetIds are not the first private subnet",
    ),
    (
        "interface endpoint in a public subnet",
        lambda r: r["EcrDkrEndpoint"]["Properties"].update({"SubnetIds": [{"Ref": "PublicSubnetA"}]}),
        interface_endpoint_violations,
        "EcrDkrEndpoint: SubnetIds are not the first private subnet",
    ),
    (
        "interface endpoint behind the harness group",
        lambda r: r["BedrockRuntimeEndpoint"]["Properties"].update(
            {"SecurityGroupIds": [{"Ref": "HarnessSecurityGroup"}]}
        ),
        interface_endpoint_violations,
        "BedrockRuntimeEndpoint: not behind the endpoint security group only",
    ),
    (
        "interface endpoint with a policy",
        lambda r: r["LogsEndpoint"]["Properties"].update({"PolicyDocument": {"Statement": []}}),
        interface_endpoint_violations,
        "LogsEndpoint: has a policy that was not designed",
    ),
    (
        "wrong service",
        lambda r: r["LogsEndpoint"]["Properties"].update(
            {"ServiceName": {"Fn::Sub": "com.amazonaws.${AWS::Region}.monitoring"}}
        ),
        interface_endpoint_violations,
        "LogsEndpoint: ServiceName is not the Regional logs service",
    ),
    (
        "fifth interface endpoint",
        lambda r: r.update(
            {"Extra": {"Type": "AWS::EC2::VPCEndpoint", "Properties": {"VpcEndpointType": "Interface"}}}
        ),
        interface_endpoint_violations,
        "interface endpoints are",
    ),
    (
        "third gateway endpoint",
        lambda r: r.update({"Extra": {"Type": "AWS::EC2::VPCEndpoint", "Properties": {"VpcEndpointType": "Gateway"}}}),
        gateway_endpoint_violations,
        "gateway endpoints are",
    ),
]


@pytest.mark.parametrize(
    ("label", "change", "check", "expected"), ENDPOINT_MUTATIONS, ids=[m[0] for m in ENDPOINT_MUTATIONS]
)
def test_endpoint_mutations_are_caught(
    network: Template,
    label: str,
    change: Callable[[dict[str, Any]], None],
    check: Callable[[Template], list[str]],
    expected: str,
) -> None:
    assert any(expected in p for p in check(_mutate(network, change))), label


def test_endpoint_zone_condition_and_values_are_caught(network: Template) -> None:
    bad = copy.deepcopy(network)
    bad["Conditions"]["TwoEndpointZones"] = {"Fn::Equals": [{"Ref": "EndpointAzCount"}, "1"]}
    bad["Parameters"]["EndpointAzCount"]["AllowedValues"] = ["1", "2", "3"]
    problems = interface_endpoint_violations(bad)
    assert any("TwoEndpointZones" in p for p in problems)
    assert any("allowed values are not 1 and 2" in p for p in problems)


FLOW_MUTATIONS: list[tuple[str, Callable[[dict[str, Any]], None], str]] = [
    ("log group without key", lambda r: r["FlowLogGroup"]["Properties"].pop("KmsKeyId"), "FlowLogGroup: not encrypted"),
    (
        "log group fixed retention",
        lambda r: r["FlowLogGroup"]["Properties"].update({"RetentionInDays": 14}),
        "FlowLogGroup: retention is not",
    ),
    ("flow log unconditional", lambda r: r["FlowLog"].pop("Condition"), "FlowLog: not conditional on CreateFlowLogs"),
    (
        "role unconditional",
        lambda r: r["FlowLogRole"].pop("Condition"),
        "FlowLogRole: not conditional on CreateFlowLogs",
    ),
    (
        "role without boundary",
        lambda r: r["FlowLogRole"]["Properties"].pop("PermissionsBoundary"),
        "no permissions boundary",
    ),
    (
        "role long session",
        lambda r: r["FlowLogRole"]["Properties"].update({"MaxSessionDuration": 43200}),
        "MaxSessionDuration is not 3600",
    ),
    (
        "role trust any service",
        lambda r: r["FlowLogRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].update(
            {"Principal": {"Service": "ec2.amazonaws.com"}}
        ),
        "trust is not only vpc-flow-logs.amazonaws.com",
    ),
    (
        "role trust without conditions",
        lambda r: r["FlowLogRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].pop("Condition"),
        "trust without aws:SourceAccount and aws:SourceArn",
    ),
    (
        "role policy star",
        lambda r: r["FlowLogRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0].update(
            {"Resource": "*"}
        ),
        "policy is not limited to the flow log group",
    ),
    (
        "role policy extra action",
        lambda r: r["FlowLogRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Action"].append(
            "logs:*"
        ),
        "policy is not the three log actions",
    ),
    (
        "only accepted traffic",
        lambda r: r["FlowLog"]["Properties"].update({"TrafficType": "ACCEPT"}),
        "FlowLog: is not ALL traffic of the VPC",
    ),
    (
        "to s3",
        lambda r: r["FlowLog"]["Properties"].update({"LogDestinationType": "s3"}),
        "FlowLog: destination is not CloudWatch Logs",
    ),
    (
        "log group name",
        lambda r: r["FlowLogGroup"]["Properties"].update({"LogGroupName": "flow"}),
        "FlowLogGroup: LogGroupName does not follow",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), FLOW_MUTATIONS, ids=[m[0] for m in FLOW_MUTATIONS])
def test_flow_log_mutations_are_caught(
    network: Template, label: str, change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    assert any(expected in p for p in flow_log_violations(_mutate(network, change))), label


def test_flow_log_condition_and_missing_resources_are_caught(network: Template) -> None:
    bad = copy.deepcopy(network)
    bad["Conditions"]["CreateFlowLogs"] = {"Fn::Equals": [{"Ref": "EnvironmentType"}, "dev"]}
    assert any("CreateFlowLogs" in p for p in flow_log_violations(bad))
    bad = copy.deepcopy(network)
    del bad["Resources"]["FlowLog"]
    assert flow_log_violations(bad) == ["FlowLog: missing"]


def test_outputs_and_contents_are_the_contract(network: Template) -> None:
    bad = copy.deepcopy(network)
    del bad["Outputs"]["NatEipAllocationId"]
    bad["Outputs"]["VpcId"]["Export"] = {"Name": "x"}
    bad["Outputs"]["Extra"] = {"Value": "x"}
    problems = outputs_violations(bad)
    assert "output NatEipAllocationId is missing or wrong" in problems
    assert "output VpcId has an Export" in problems
    assert "output Extra is not part of the contract" in problems
    bad = copy.deepcopy(network)
    bad["Resources"]["Fn"] = {"Type": "AWS::Lambda::Function", "Properties": {}}
    bad["Resources"]["Vpc"]["Properties"]["Note"] = "123456789012 us-east-2 a@b"
    problems = contents_violations(bad)
    assert any("AWS::Lambda::Function does not belong" in p for p in problems)
    assert any("literal account id 123456789012" in p for p in problems)
    assert any("us-east-2" in p for p in problems)
    assert any("@" in p for p in problems)

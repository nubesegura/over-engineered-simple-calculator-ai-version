"""Control tests of ``nested/agent.yaml``: tool function, gateway and its policy, guardrail version, harness limits.

Each check is a small function that returns a list of violations. Every check is tested twice: on the real template
(no violation) and on planted defects (mutated copies of the template: at least one violation per defect).
Offline only. The replacement properties are listed in ``REPLACEMENT_PROPERTIES``.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from typing import Any

import pytest
from template_support import (
    as_list,
    getatt,
    policy_documents,
    props,
    resources,
    statements,
    sub_text,
    walk,
)

Template = dict[str, Any]
Change = Callable[[Template], None]

PARTITION_ARN = "arn:${AWS::Partition}"
NAME = "%s-${StrippedRegion}-${Context}-${Descriptor}-%s${EnvironmentType}"
UNDERSCORE_NAME = "%s_${StrippedRegion}_${Context}_${Descriptor}_${EnvironmentType}"
ROLE_ARN = (
    f"{PARTITION_ARN}:iam::${{AWS::AccountId}}:role/"
    "iamr-${StrippedRegion}-${Context}-${Descriptor}-%s-${EnvironmentType}"
)
FUNCTION_NAME = "fnc-${StrippedRegion}-${Context}-${Descriptor}-calc-tool-${EnvironmentType}"
FUNCTION_ARN = f"{PARTITION_ARN}:lambda:${{AWS::Region}}:${{AWS::AccountId}}:function:{FUNCTION_NAME}"
GATEWAY_ARN = (
    f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:gateway/${{Gateway.GatewayIdentifier}}"
)
GATEWAY_KEY_CONTEXT = (
    f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:"
    "gateway/agcg-${StrippedRegion}-${Context}-${Descriptor}-*-${EnvironmentType}-*"
)
GUARDRAIL_ARN = f"{PARTITION_ARN}:bedrock:${{AWS::Region}}:${{AWS::AccountId}}:guardrail/${{Guardrail.GuardrailId}}"
HARNESS_ARN = f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:harness/${{Harness.HarnessId}}"
BOUNDARY_ARN = f"{PARTITION_ARN}:iam::${{AWS::AccountId}}:policy/${{PermissionsBoundaryName}}"
SPLIT_SUBNETS = {"Fn::Split": [",", {"Ref": "PrivateSubnetIds"}]}
RUNTIME_ID = "${Harness.Environment.AgentCoreRuntimeEnvironment.AgentRuntimeId}"

ALLOWED_TYPES = frozenset(
    {
        "AWS::Bedrock::Guardrail",
        "AWS::Bedrock::GuardrailVersion",
        "AWS::Logs::LogGroup",
        "AWS::IAM::Role",
        "AWS::IAM::Policy",
        "AWS::Serverless::Function",
        "AWS::CloudWatch::Alarm",
        "AWS::BedrockAgentCore::Gateway",
        "AWS::BedrockAgentCore::GatewayTarget",
        "AWS::BedrockAgentCore::ResourcePolicy",
        "AWS::BedrockAgentCore::Harness",
        "AWS::BedrockAgentCore::HarnessEndpoint",
    }
)
FORBIDDEN_FUNCTION_PROPERTIES = (
    "FunctionUrlConfig",
    "Events",
    "Policies",
    "ReservedConcurrentExecutions",
    "ProvisionedConcurrencyConfig",
    "DeadLetterQueue",
    "EventInvokeConfig",
)
ROLES = {"CalcToolRole": "calc-tool", "GatewayRole": "gateway", "HarnessRole": "harness"}

# Update behaviour: properties whose change replaces the resource, per type used by the template.
REPLACEMENT_PROPERTIES: dict[str, frozenset[str]] = {
    "AWS::BedrockAgentCore::Harness": frozenset({"HarnessName", "Memory/ManagedMemoryConfiguration/EncryptionKeyArn"}),
    "AWS::BedrockAgentCore::HarnessEndpoint": frozenset({"EndpointName", "HarnessId"}),
    "AWS::BedrockAgentCore::GatewayTarget": frozenset({"GatewayIdentifier"}),
    "AWS::BedrockAgentCore::ResourcePolicy": frozenset({"ResourceArn"}),
    "AWS::BedrockAgentCore::Gateway": frozenset(),
    "AWS::Bedrock::GuardrailVersion": frozenset({"Description", "GuardrailIdentifier"}),
    "AWS::Bedrock::Guardrail": frozenset(),
    "AWS::Serverless::Function": frozenset({"FunctionName"}),
    "AWS::Logs::LogGroup": frozenset({"LogGroupName"}),
    "AWS::IAM::Role": frozenset({"RoleName", "Path"}),
    "AWS::IAM::Policy": frozenset({"PolicyName"}),
    "AWS::CloudWatch::Alarm": frozenset({"AlarmName"}),
}

PSEUDO_PARAMETERS = ("AWS::Partition", "AWS::Region", "AWS::AccountId")

# Harness limits (the two token caps are parameters, checked as references).
HARNESS_LIMITS = {"MaxIterations": 2, "TimeoutSeconds": 12}
LIFECYCLE = {"IdleRuntimeSessionTimeout": 60, "MaxLifetime": 300}
GUARDRAIL_FILTERS = {
    "SEXUAL": ("HIGH", "HIGH"),
    "VIOLENCE": ("HIGH", "HIGH"),
    "HATE": ("HIGH", "HIGH"),
    "INSULTS": ("HIGH", "HIGH"),
    "MISCONDUCT": ("HIGH", "HIGH"),
    "PROMPT_ATTACK": ("HIGH", "NONE"),
}
PII_TYPES = {"EMAIL", "PHONE", "NAME", "ADDRESS", "CREDIT_DEBIT_CARD_NUMBER"}
OUTPUTS = {
    "HarnessArn",
    "HarnessEndpointArn",
    "GuardrailId",
    "GuardrailArn",
    "GuardrailVersion",
    "GatewayUrl",
    "GatewayArn",
}


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _res(template: Template, logical_id: str) -> dict[str, Any] | None:
    found = (template.get("Resources") or {}).get(logical_id)
    return found if isinstance(found, dict) else None


def _flat(items: Any) -> list[dict[str, Any]]:
    """Statements of a policy, with the ``Fn::If`` entries replaced by their statement."""
    flat: list[dict[str, Any]] = []
    for item in as_list(items):
        if isinstance(item, dict) and "Fn::If" in item:
            flat += [s for s in as_list(item["Fn::If"][1:2]) if isinstance(s, dict)]
        elif isinstance(item, dict):
            flat.append(item)
    return flat


def _role_statements(template: Template, role_id: str) -> list[dict[str, Any]]:
    role = _res(template, role_id)
    if role is None:
        return []
    found: list[dict[str, Any]] = []
    for policy in as_list(props(role).get("Policies")):
        found += _flat((policy.get("PolicyDocument") or {}).get("Statement"))
    return found


def _actions(statement: dict[str, Any]) -> set[str]:
    return {str(a) for a in as_list(statement.get("Action"))}


def _resource_texts(statement: dict[str, Any]) -> list[str | None]:
    out: list[str | None] = []
    for item in as_list(statement.get("Resource")):
        out.append(sub_text(item) if isinstance(item, dict) else str(item))
    return out


def _condition(statement: dict[str, Any], operator: str, key: str) -> Any:
    return ((statement.get("Condition") or {}).get(operator) or {}).get(key)


def _by_sid(statement_list: list[dict[str, Any]], sid: str) -> dict[str, Any]:
    return next((s for s in statement_list if s.get("Sid") == sid), {})


def _policy_json(template: Template) -> dict[str, Any] | None:
    resource = _res(template, "GatewayResourcePolicy")
    text = sub_text(props(resource).get("Policy")) if resource else None
    if text is None:
        return None
    try:
        loaded = json.loads(text)
    except ValueError:
        return None
    return loaded if isinstance(loaded, dict) else None


def _trust_problems(template: Template, role_id: str, source_arns: list[str]) -> list[str]:
    role = _res(template, role_id)
    if role is None:
        return [f"{role_id} is missing"]
    problems: list[str] = []
    document = props(role).get("AssumeRolePolicyDocument") or {}
    trust = statements(document)
    if len(trust) != 1:
        return [f"{role_id}: trust policy does not have exactly one statement"]
    statement = trust[0]
    service = "lambda.amazonaws.com" if role_id == "CalcToolRole" else "bedrock-agentcore.amazonaws.com"
    if statement.get("Principal") != {"Service": service} or statement.get("Action") != "sts:AssumeRole":
        problems.append(f"{role_id}: the trust is not the service {service}")
    if _condition(statement, "StringEquals", "aws:SourceAccount") != {"Ref": "AWS::AccountId"}:
        problems.append(f"{role_id}: trust without aws:SourceAccount")
    if role_id != "CalcToolRole":
        found = sorted(sub_text(v) or "" for v in as_list(_condition(statement, "ArnLike", "aws:SourceArn")))
        if found != sorted(source_arns):
            problems.append(f"{role_id}: trust aws:SourceArn is not {source_arns}")
    return problems


def _role_common_problems(template: Template) -> list[str]:
    problems: list[str] = []
    for role_id, suffix in ROLES.items():
        role = _res(template, role_id)
        if role is None or role.get("Type") != "AWS::IAM::Role":
            problems.append(f"{role_id} is not an IAM role")
            continue
        properties = props(role)
        if sub_text(properties.get("RoleName")) != NAME % ("iamr", f"{suffix}-"):
            problems.append(f"{role_id}: RoleName is not the convention for {suffix}")
        if sub_text(properties.get("PermissionsBoundary")) != BOUNDARY_ARN:
            problems.append(f"{role_id}: PermissionsBoundary is not built from the parameter")
        if properties.get("MaxSessionDuration") != 3600:
            problems.append(f"{role_id}: MaxSessionDuration is not 3600")
        for statement in _role_statements(template, role_id):
            actions = _actions(statement)
            if statement.get("Effect") == "Allow" and any(a in {"*", "kms:*", "iam:*"} for a in actions):
                problems.append(f"{role_id}: {statement.get('Sid')} allows {sorted(actions)}")
            if statement.get("Effect") == "Allow" and "iam:PassRole" in actions:
                problems.append(f"{role_id}: {statement.get('Sid')} allows iam:PassRole")
    return problems


# --------------------------------------------------------------------------------------------------------------
# Checks (each returns a list of violations)
# --------------------------------------------------------------------------------------------------------------


def type_violations(template: Template) -> list[str]:
    """Only the planned types exist: no URL, event source, permission or trigger of any kind can be added."""
    return [
        f"{lid}: type {body.get('Type')} is not planned in the agent stack"
        for lid, body in resources(template)
        if body.get("Type") not in ALLOWED_TYPES
    ]


def tool_function_violations(template: Template) -> list[str]:
    """The tool function has no URL, event source or permission; only the gateway role may invoke it."""
    function = _res(template, "CalcToolFunction")
    if function is None:
        return ["CalcToolFunction is missing"]
    properties = props(function)
    problems = [f"CalcToolFunction: sets {key}" for key in FORBIDDEN_FUNCTION_PROPERTIES if key in properties]
    for key, expected in (("Runtime", "python3.14"), ("Architectures", ["arm64"]), ("Timeout", 5), ("MemorySize", 128)):
        if properties.get(key) != expected:
            problems.append(f"CalcToolFunction: {key} is not {expected}")
    if properties.get("Handler") != "calc_tool.handler.lambda_handler":
        problems.append("CalcToolFunction: handler is not calc_tool.handler.lambda_handler")
    if sub_text(properties.get("FunctionName")) != FUNCTION_NAME:
        problems.append("CalcToolFunction: FunctionName is not the convention")
    if sub_text(properties.get("Role")) != ROLE_ARN % "calc-tool":
        problems.append("CalcToolFunction: Role is not the deterministic ARN of the tool role")
    vpc = properties.get("VpcConfig") or {}
    if vpc.get("SubnetIds") != SPLIT_SUBNETS or vpc.get("SecurityGroupIds") != [{"Ref": "ToolSecurityGroupId"}]:
        problems.append("CalcToolFunction: not in the private subnets with the tool security group")
    logging = properties.get("LoggingConfig") or {}
    if logging.get("LogFormat") != "JSON" or logging.get("LogGroup") != {"Ref": "CalcToolLogGroup"}:
        problems.append("CalcToolFunction: logs are not JSON in its own group")
    if "Fn::If" not in (properties.get("Tracing") or {}):
        problems.append("CalcToolFunction: Tracing does not follow EnableXRay")
    code = properties.get("CodeUri")
    if not isinstance(code, str) or "://" in code or code.startswith("/") or not code.endswith("lambdas/calc-tool"):
        problems.append("CalcToolFunction: CodeUri is not the local build folder of the tool")
    # Nobody but the gateway role may invoke it: scan every policy document of the template.
    for label, document in policy_documents(template):
        for statement in statements(document):
            invoke = {a for a in _actions(statement) if a.startswith("lambda:Invoke") or a in {"lambda:*", "*"}}
            if invoke and not (label.startswith("GatewayRole.") and statement.get("Sid") == "InvokeToolFunction"):
                problems.append(f"{label}: {statement.get('Sid')} allows {sorted(invoke)} outside the gateway role")
    invoke_statement = _by_sid(_role_statements(template, "GatewayRole"), "InvokeToolFunction")
    if _actions(invoke_statement) != {"lambda:InvokeFunction"} or _resource_texts(invoke_statement) != [FUNCTION_ARN]:
        problems.append("GatewayRole: InvokeToolFunction is not InvokeFunction on the tool function only")
    return problems


def tool_role_violations(template: Template) -> list[str]:
    """The tool role writes its own log group and its interfaces; nothing else (no KMS, no invoke, no data)."""
    problems = _trust_problems(template, "CalcToolRole", [])
    allowed = {"WriteOwnLogs", "ManageNetworkInterfaces", "WriteTraces"}
    for statement in _role_statements(template, "CalcToolRole"):
        if statement.get("Sid") not in allowed:
            problems.append(f"CalcToolRole: unexpected statement {statement.get('Sid')}")
        if statement.get("Sid") == "WriteOwnLogs" and _resource_texts(statement) != [
            f"{PARTITION_ARN}:logs:${{AWS::Region}}:${{AWS::AccountId}}:log-group:/aws/lambda/{FUNCTION_NAME}:*"
        ]:
            problems.append("CalcToolRole: WriteOwnLogs is not scoped to the own log group")
        if statement.get("Resource") == "*" and statement.get("Sid") not in {"ManageNetworkInterfaces", "WriteTraces"}:
            problems.append(f"CalcToolRole: {statement.get('Sid')} uses a wildcard resource")
    return problems


def gateway_violations(template: Template) -> list[str]:
    """IAM-authorized gateway with the key, named by the convention, role by Sub, target to the tool only."""
    gateway = _res(template, "Gateway")
    if gateway is None or gateway.get("Type") != "AWS::BedrockAgentCore::Gateway":
        return ["Gateway is missing"]
    properties = props(gateway)
    problems: list[str] = []
    if sub_text(properties.get("Name")) != NAME % ("agcg", "calc-"):
        problems.append("Gateway: Name is not agcg-<...>-calc-<env>")
    if properties.get("AuthorizerType") != "AWS_IAM" or "AuthorizerConfiguration" in properties:
        problems.append("Gateway: authorization is not AWS_IAM only")
    if properties.get("ProtocolType") != "MCP":
        problems.append("Gateway: ProtocolType is not MCP")
    if properties.get("KmsKeyArn") != {"Ref": "KmsKeyArn"}:
        problems.append("Gateway: KmsKeyArn is not the environment key")
    if "ExceptionLevel" in properties or "InterceptorConfigurations" in properties:
        problems.append("Gateway: debug exceptions or interceptors are set")
    if sub_text(properties.get("RoleArn")) != ROLE_ARN % "gateway":
        problems.append("Gateway: RoleArn is not the deterministic ARN of the gateway role")
    problems += _trust_problems(
        template,
        "GatewayRole",
        [f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:gateway/*"],
    )
    target = _res(template, "GatewayTarget")
    if target is None or target.get("Type") != "AWS::BedrockAgentCore::GatewayTarget":
        return [*problems, "GatewayTarget is missing"]
    t_props = props(target)
    if sub_text(t_props.get("Name")) != NAME % ("agct", "calc-"):
        problems.append("GatewayTarget: Name is not agct-<...>-calc-<env>")
    if getatt(t_props.get("GatewayIdentifier")) != ["Gateway", "GatewayIdentifier"]:
        problems.append("GatewayTarget: GatewayIdentifier is not the gateway of this stack")
    if t_props.get("CredentialProviderConfigurations") != [{"CredentialProviderType": "GATEWAY_IAM_ROLE"}]:
        problems.append("GatewayTarget: credentials are not the gateway role only")
    lambda_config = (((t_props.get("TargetConfiguration") or {}).get("Mcp")) or {}).get("Lambda") or {}
    if sub_text(lambda_config.get("LambdaArn")) != FUNCTION_ARN:
        problems.append("GatewayTarget: LambdaArn is not the tool function")
    tools = (lambda_config.get("ToolSchema") or {}).get("InlinePayload") or []
    if len(tools) != 1 or tools[0].get("Name") != "calculate":
        problems.append("GatewayTarget: not exactly one tool named calculate")
    else:
        schema = tools[0].get("InputSchema") or {}
        if sorted(schema.get("Required") or []) != ["a", "b", "operation"] or set(schema.get("Properties") or {}) != {
            "a",
            "b",
            "operation",
        }:
            problems.append("GatewayTarget: the tool input is not exactly a, b and operation")
    return problems


def gateway_role_policy_violations(template: Template) -> list[str]:
    """The gateway role invokes the tool and uses the key for the gateway only, with the key conditions."""
    allowed = {"InvokeToolFunction", "UseKeyForGateway", "GrantKeyToGateway"}
    found = _role_statements(template, "GatewayRole")
    problems = [f"GatewayRole: unexpected statement {s.get('Sid')}" for s in found if s.get("Sid") not in allowed]
    via = {"Fn::Sub": "bedrock-agentcore.${AWS::Region}.amazonaws.com"}
    use = _by_sid(found, "UseKeyForGateway")
    if _actions(use) != {"kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"}:
        problems.append("GatewayRole: UseKeyForGateway actions differ from the key policy")
    grant = _by_sid(found, "GrantKeyToGateway")
    if _actions(grant) != {"kms:CreateGrant"}:
        problems.append("GatewayRole: GrantKeyToGateway is not CreateGrant")
    context = _condition(grant, "StringLike", "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn")
    if (
        _condition(grant, "StringEquals", "kms:GrantConstraintType") != "EncryptionContextSubset"
        or _condition(grant, "ForAllValues:StringEquals", "kms:GrantOperations") != ["Decrypt", "GenerateDataKey"]
        or sub_text(context) != GATEWAY_KEY_CONTEXT
    ):
        problems.append("GatewayRole: CreateGrant without the grant bounds")
    for statement in (use, grant):
        if statement.get("Resource") != {"Ref": "KmsKeyArn"}:
            problems.append(f"GatewayRole: {statement.get('Sid')} is not on the environment key")
        if _condition(statement, "StringEqualsIfExists", "kms:ViaService") != via:
            problems.append(f"GatewayRole: {statement.get('Sid')} without the ViaService condition")
    return problems


def resource_policy_violations(template: Template) -> list[str]:
    """The gateway resource policy: Allow for the api role only, plus a Deny of every other principal."""
    resource = _res(template, "GatewayResourcePolicy")
    if resource is None or resource.get("Type") != "AWS::BedrockAgentCore::ResourcePolicy":
        return ["GatewayResourcePolicy is missing"]
    problems: list[str] = []
    if sub_text(props(resource).get("ResourceArn")) != GATEWAY_ARN:
        problems.append("GatewayResourcePolicy: ResourceArn is not the gateway built with Sub")
    document = _policy_json(template)
    if document is None:
        return [*problems, "GatewayResourcePolicy: the policy is not a JSON text built with Sub"]
    found = as_list(document.get("Statement"))
    if len(found) != 2:
        return [*problems, "GatewayResourcePolicy: not exactly two statements (Allow, Deny)"]
    statement, deny = found
    if statement.get("Effect") != "Allow":
        problems.append("GatewayResourcePolicy: the statement is not an Allow")
    if statement.get("Action") != "bedrock-agentcore:InvokeGateway":
        problems.append("GatewayResourcePolicy: the action is not InvokeGateway only")
    if statement.get("Principal") != {"AWS": f"{PARTITION_ARN}:iam::${{AWS::AccountId}}:root"}:
        problems.append("GatewayResourcePolicy: the principal is not the account root narrowed by a condition")
    if statement.get("Resource") != GATEWAY_ARN:
        problems.append("GatewayResourcePolicy: the resource is not the gateway")
    if statement.get("Condition") != {"ArnEquals": {"aws:PrincipalArn": ROLE_ARN % "api"}}:
        problems.append("GatewayResourcePolicy: aws:PrincipalArn is not the api role only")
    if (
        deny.get("Effect") != "Deny"
        or deny.get("Principal") != "*"
        or deny.get("Action") != "bedrock-agentcore:InvokeGateway"
        or deny.get("Resource") != GATEWAY_ARN
        or deny.get("Condition") != {"ArnNotEquals": {"aws:PrincipalArn": ROLE_ARN % "api"}}
    ):
        problems.append("GatewayResourcePolicy: the Deny is not InvokeGateway for every principal except the api role")
    return problems


def guardrail_violations(template: Template) -> list[str]:
    """Filters, personal data blocking, key, and a version that is a stack resource the harness points to."""
    guardrail = _res(template, "Guardrail")
    version = _res(template, "GuardrailVersion")
    if guardrail is None or guardrail.get("Type") != "AWS::Bedrock::Guardrail":
        return ["Guardrail is missing"]
    problems: list[str] = []
    properties = props(guardrail)
    if sub_text(properties.get("Name")) != NAME % ("bdrg", ""):
        problems.append("Guardrail: Name is not bdrg-<...>-<env>")
    if properties.get("KmsKeyArn") != {"Ref": "KmsKeyArn"}:
        problems.append("Guardrail: KmsKeyArn is not the environment key")
    filters = {
        f.get("Type"): (f.get("InputStrength"), f.get("OutputStrength"))
        for f in (properties.get("ContentPolicyConfig") or {}).get("FiltersConfig") or []
    }
    if filters != GUARDRAIL_FILTERS:
        problems.append("Guardrail: content filters differ from the design (HIGH, prompt attack HIGH on input)")
    pii = (properties.get("SensitiveInformationPolicyConfig") or {}).get("PiiEntitiesConfig") or []
    if {p.get("Type") for p in pii} != PII_TYPES or any(p.get("Action") != "BLOCK" for p in pii):
        problems.append("Guardrail: personal data types are not all blocked")
    if version is None or version.get("Type") != "AWS::Bedrock::GuardrailVersion":
        return [*problems, "GuardrailVersion is not a stack resource"]
    if getatt(props(version).get("GuardrailIdentifier")) != ["Guardrail", "GuardrailId"]:
        problems.append("GuardrailVersion: GuardrailIdentifier is not the guardrail of this stack")
    if not props(version).get("Description"):
        problems.append("GuardrailVersion: Description is empty")
    model_config = (props(_res(template, "Harness") or {}).get("Model") or {}).get("BedrockModelConfig") or {}
    harness_params = (model_config.get("AdditionalParams") or {}).get("guardrailConfig") or {}
    if getatt(harness_params.get("guardrailIdentifier")) != ["Guardrail", "GuardrailId"]:
        problems.append("Harness: guardrailIdentifier is not the guardrail of this stack")
    if getatt(harness_params.get("guardrailVersion")) != ["GuardrailVersion", "Version"]:
        problems.append("Harness: guardrailVersion is not the stack version resource (DRAFT or a literal)")
    outputs = template.get("Outputs") or {}
    if getatt((outputs.get("GuardrailVersion") or {}).get("Value")) != ["GuardrailVersion", "Version"]:
        problems.append("Outputs: GuardrailVersion does not come from the version resource")
    return problems


def harness_violations(template: Template) -> list[str]:
    """Harness limits: no tools, memory off, 2 iterations, 12 s, temperature 0, idle 60 s, life 300 s."""
    harness = _res(template, "Harness")
    if harness is None or harness.get("Type") != "AWS::BedrockAgentCore::Harness":
        return ["Harness is missing"]
    properties = props(harness)
    problems: list[str] = []
    name = sub_text(properties.get("HarnessName"))
    if name != UNDERSCORE_NAME % "agch":
        problems.append("Harness: HarnessName is not agch_<...>_<env> (underscores are imposed by AWS)")
    elif len(re.sub(r"\$\{[^}]+\}", "xxxxxxxx", name)) > 40:
        problems.append("Harness: HarnessName may exceed 40 characters")
    for key, expected in HARNESS_LIMITS.items():
        if properties.get(key) != expected:
            problems.append(f"Harness: {key} is not {expected}")
    if properties.get("MaxTokens") != {"Ref": "HarnessMaxTokensPerInvocation"}:
        problems.append("Harness: MaxTokens is not the per-invocation parameter")
    for key in ("Tools", "Skills", "Hooks", "AuthorizerConfiguration", "EnvironmentArtifact"):
        if key in properties:
            problems.append(f"Harness: sets {key}")
    if properties.get("EnvironmentVariables") != {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "false"}:
        problems.append("Harness: model content capture is not turned off, or other variables are set")
    if properties.get("Memory") != {"Disabled": {}}:
        problems.append("Harness: memory is not explicitly disabled")
    allowed_tools = properties.get("AllowedTools")
    if not isinstance(allowed_tools, list) or not allowed_tools or "*" in allowed_tools or "all" in allowed_tools:
        problems.append("Harness: AllowedTools is missing or allows every tool")
    model = (properties.get("Model") or {}).get("BedrockModelConfig") or {}
    if model.get("ModelId") != {"Ref": "InferenceProfileId"}:
        problems.append("Harness: the model is not the inference profile parameter")
    if model.get("Temperature") != 0:
        problems.append("Harness: Temperature is not 0")
    if model.get("MaxTokens") != {"Ref": "HarnessMaxTokensPerCall"}:
        problems.append("Harness: model MaxTokens is not the per-call parameter")
    runtime = (properties.get("Environment") or {}).get("AgentCoreRuntimeEnvironment") or {}
    network = runtime.get("NetworkConfiguration") or {}
    config = network.get("NetworkModeConfig") or {}
    if network.get("NetworkMode") != "VPC":
        problems.append("Harness: NetworkMode is not VPC")
    if config.get("SecurityGroups") != [{"Ref": "HarnessSecurityGroupId"}] or config.get("Subnets") != SPLIT_SUBNETS:
        problems.append("Harness: not in the private subnets with the harness security group only")
    if runtime.get("LifecycleConfiguration") != LIFECYCLE:
        problems.append("Harness: lifecycle is not idle 60 s and lifetime 300 s")
    if sub_text(properties.get("ExecutionRoleArn")) != ROLE_ARN % "harness":
        problems.append("Harness: ExecutionRoleArn is not the deterministic ARN of the harness role")
    endpoint = _res(template, "HarnessEndpoint")
    if endpoint is None or endpoint.get("Type") != "AWS::BedrockAgentCore::HarnessEndpoint":
        return [*problems, "HarnessEndpoint is missing"]
    e_props = props(endpoint)
    if e_props.get("EndpointName") != "live":
        problems.append("HarnessEndpoint: EndpointName is not live (the code sends qualifier live)")
    if getatt(e_props.get("HarnessId")) != ["Harness", "HarnessId"]:
        problems.append("HarnessEndpoint: HarnessId is not the harness of this stack")
    if getatt(e_props.get("TargetVersion")) != ["Harness", "Version"]:
        problems.append("HarnessEndpoint: TargetVersion does not follow the harness version")
    return problems


def harness_role_violations(template: Template) -> list[str]:
    """Model, guardrail, key, image and metrics only; no logs in the role (they come after the harness)."""
    problems = _trust_problems(
        template,
        "HarnessRole",
        [
            f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:harness/*",
            f"{PARTITION_ARN}:bedrock-agentcore:${{AWS::Region}}:${{AWS::AccountId}}:runtime/*",
        ],
    )
    found = _role_statements(template, "HarnessRole")
    expected = {
        "InvokeModel",
        "ApplyGuardrail",
        "DecryptGuardrailThroughBedrock",
        "PullHarnessImage",
        "GetRegistryToken",
        "PublishRuntimeMetrics",
        "DenyAssumeRole",
    }
    problems += [f"HarnessRole: unexpected statement {s.get('Sid')}" for s in found if s.get("Sid") not in expected]
    problems += [f"HarnessRole: missing statement {sid}" for sid in sorted(expected) if not _by_sid(found, sid)]
    if any(a.startswith("logs:") for s in found for a in _actions(s)):
        problems.append("HarnessRole: log actions must come from the policy that follows the harness")
    model = _by_sid(found, "InvokeModel")
    if _actions(model) != {"bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"}:
        problems.append("HarnessRole: InvokeModel actions differ from the design")
    profile = f"{PARTITION_ARN}:bedrock:${{AWS::Region}}:${{AWS::AccountId}}:inference-profile/${{InferenceProfileId}}"
    regions = ("us-east-1", "${AWS::Region}", "us-west-2")
    models = [f"{PARTITION_ARN}:bedrock:{r}::foundation-model/${{ModelId}}" for r in regions]
    if _resource_texts(model) != [profile, *models]:
        problems.append("HarnessRole: InvokeModel is not the inference profile and the model in its three Regions")
    guard = _by_sid(found, "ApplyGuardrail")
    if _actions(guard) != {"bedrock:ApplyGuardrail"} or _resource_texts(guard) != [GUARDRAIL_ARN]:
        problems.append("HarnessRole: ApplyGuardrail is not on the guardrail of this stack only")
    key = _by_sid(found, "DecryptGuardrailThroughBedrock")
    if _actions(key) != {"kms:Decrypt"} or key.get("Resource") != {"Ref": "KmsKeyArn"}:
        problems.append("HarnessRole: the key use is not Decrypt on the environment key")
    if _condition(key, "StringEquals", "kms:ViaService") != {"Fn::Sub": "bedrock.${AWS::Region}.amazonaws.com"}:
        problems.append("HarnessRole: Decrypt without the bedrock ViaService condition")
    ecr = _by_sid(found, "PullHarnessImage")
    if _resource_texts(ecr) != [f"{PARTITION_ARN}:ecr:${{AWS::Region}}:*:repository/harness-*"]:
        problems.append("HarnessRole: PullHarnessImage is not limited to repository/harness-*")
    metrics = _by_sid(found, "PublishRuntimeMetrics")
    if _condition(metrics, "StringEquals", "cloudwatch:namespace") != "bedrock-agentcore":
        problems.append("HarnessRole: PutMetricData without the namespace condition")
    deny = _by_sid(found, "DenyAssumeRole")
    if deny.get("Effect") != "Deny" or _actions(deny) != {"sts:AssumeRole"}:
        problems.append("HarnessRole: sts:AssumeRole is not denied")
    for statement in found:
        wildcard = statement.get("Effect") == "Allow" and "*" in as_list(statement.get("Resource"))
        if wildcard and statement.get("Sid") not in {"GetRegistryToken", "PublishRuntimeMetrics"}:
            problems.append(f"HarnessRole: {statement.get('Sid')} uses a wildcard resource")
    return problems


def harness_logs_violations(template: Template) -> list[str]:
    """The log group and the log permissions are named by the runtime id, so they come after the harness."""
    group = _res(template, "HarnessLogGroup")
    policy = _res(template, "HarnessLogsPolicy")
    if group is None or policy is None:
        return ["HarnessLogGroup or HarnessLogsPolicy is missing"]
    problems: list[str] = []
    g_props = props(group)
    if sub_text(g_props.get("LogGroupName")) != f"/aws/bedrock-agentcore/runtimes/{RUNTIME_ID}-live":
        problems.append("HarnessLogGroup: the name is not the runtime id and the live endpoint")
    if g_props.get("RetentionInDays") != {"Ref": "LogRetentionDays"} or g_props.get("KmsKeyId") != {"Ref": "KmsKeyArn"}:
        problems.append("HarnessLogGroup: no retention parameter or no key")
    p_props = props(policy)
    if p_props.get("Roles") != [{"Ref": "HarnessRole"}]:
        problems.append("HarnessLogsPolicy: it does not attach to the harness role only")
    body = statements(p_props.get("PolicyDocument") or {})
    if len(body) != 1 or _actions(body[0]) != {"logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"}:
        problems.append("HarnessLogsPolicy: the statement does not hold the three log stream actions only")
    else:
        texts = _resource_texts(body[0])
        if not texts or any(RUNTIME_ID not in (t or "") or "runtimes/*" in (t or "") for t in texts):
            problems.append("HarnessLogsPolicy: resources are not tied to the runtime id")
    return problems


def alarm_violations(template: Template) -> list[str]:
    alarm = _res(template, "ToolErrorsAlarm")
    if alarm is None or alarm.get("Type") != "AWS::CloudWatch::Alarm":
        return ["ToolErrorsAlarm is missing"]
    properties = props(alarm)
    problems: list[str] = []
    if sub_text(properties.get("AlarmName")) != NAME % ("alrm", "tool-errors-"):
        problems.append("ToolErrorsAlarm: AlarmName is not alrm-<...>-tool-errors-<env> (the key grant matches it)")
    if (properties.get("Namespace"), properties.get("MetricName")) != ("AWS/Lambda", "Errors"):
        problems.append("ToolErrorsAlarm: metric is not AWS/Lambda Errors")
    if properties.get("Dimensions") != [{"Name": "FunctionName", "Value": {"Ref": "CalcToolFunction"}}]:
        problems.append("ToolErrorsAlarm: dimension is not the tool function")
    for key in ("AlarmActions", "OKActions"):
        if properties.get(key) != [{"Ref": "AlertTopicArn"}]:
            problems.append(f"ToolErrorsAlarm: {key} is not the alerts topic")
    if properties.get("TreatMissingData") != "notBreaching":
        problems.append("ToolErrorsAlarm: missing data is not notBreaching")
    return problems


def arn_violations(template: Template) -> list[str]:
    """ARNs are built with Sub: GetAtt of an Arn attribute appears only in the output of the endpoint (no format)."""
    problems: list[str] = []
    for lid, body in resources(template):
        for node in walk(body):
            att = getatt(node)
            if att is not None and att[-1].endswith("Arn"):
                problems.append(f"{lid}: GetAtt {'.'.join(att)} (build the ARN with Sub)")
    for name, output in (template.get("Outputs") or {}).items():
        att = getatt(output.get("Value"))
        if att is not None and att[-1].endswith("Arn") and name != "HarnessEndpointArn":
            problems.append(f"Outputs.{name}: GetAtt {'.'.join(att)} (build the ARN with Sub)")
    return problems


def outputs_violations(template: Template) -> list[str]:
    found = set(template.get("Outputs") or {})
    problems = [f"Outputs: {name} is missing" for name in sorted(OUTPUTS - found)]
    problems += [f"Outputs: {name} is not part of the contract" for name in sorted(found - OUTPUTS)]
    if any("Export" in out for out in (template.get("Outputs") or {}).values()):
        problems.append("Outputs: an output is exported")
    return problems


def replacement_violations(template: Template) -> list[str]:
    """Create-only properties are fed by naming parameters, constants or the same stack, never by an output."""
    problems: list[str] = []
    for lid, body in resources(template):
        kind = str(body.get("Type"))
        if kind not in REPLACEMENT_PROPERTIES:
            problems.append(f"{lid}: {kind} has no replacement data in REPLACEMENT_PROPERTIES")
            continue
        for path in sorted(REPLACEMENT_PROPERTIES[kind]):
            node: Any = props(body)
            for part in path.split("/"):
                node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                continue
            stable = {"StrippedRegion", "Context", "Descriptor", "EnvironmentType", *PSEUDO_PARAMETERS}
            stable |= set(template.get("Resources") or {})
            for name in re.findall(r"\$\{([^}.]+)", json.dumps(node)):
                if name not in stable:
                    problems.append(f"{lid}.{path} is create-only and uses ${{{name}}}")
    return problems


def parameter_violations(template: Template) -> list[str]:
    """No default for a security value, no reserved concurrency name and no secret-like name."""
    problems: list[str] = []
    for name, spec in (template.get("Parameters") or {}).items():
        if "Default" in spec:
            problems.append(f"parameter {name} has a default (values come from the root)")
        if re.search(r"(?i)reserved|concurren|secret|password", name):
            problems.append(f"parameter {name} has a forbidden name")
    return problems


def key_alignment_violations(template: Template, security: Template) -> list[str]:
    """The role policies allow the KMS actions the key policy bounds for the gateway and harness roles."""
    problems: list[str] = []
    key = next((props(b) for _, b in resources(security, "AWS::KMS::Key")), {})
    granted: dict[str, set[str]] = {}
    for statement in statements(key.get("KeyPolicy") or {}):
        arns = [sub_text(a) for a in as_list(_condition(statement, "ArnEquals", "aws:PrincipalArn"))]
        for suffix in ("gateway", "harness"):
            if ROLE_ARN % suffix in arns:
                granted.setdefault(suffix, set()).update(_actions(statement))
    for suffix, role_id in (("gateway", "GatewayRole"), ("harness", "HarnessRole")):
        allowed = {
            a
            for s in _role_statements(template, role_id)
            if s.get("Effect") == "Allow" and s.get("Resource") == {"Ref": "KmsKeyArn"}
            for a in _actions(s)
        }
        problems += [
            f"{role_id}: key policy bounds {a} but the role policy does not allow it"
            for a in sorted(granted.get(suffix, set()) - allowed)
        ]
        problems += [
            f"{role_id}: role policy allows {a}, which the key policy does not grant"
            for a in sorted(allowed - granted.get(suffix, set()))
        ]
    return problems


CHECKS: dict[str, Callable[[Template], list[str]]] = {
    "types": type_violations,
    "tool_function": tool_function_violations,
    "tool_role": tool_role_violations,
    "roles": _role_common_problems,
    "gateway": gateway_violations,
    "gateway_role": gateway_role_policy_violations,
    "resource_policy": resource_policy_violations,
    "guardrail": guardrail_violations,
    "harness": harness_violations,
    "harness_role": harness_role_violations,
    "harness_logs": harness_logs_violations,
    "alarm": alarm_violations,
    "arns": arn_violations,
    "outputs": outputs_violations,
    "replacement": replacement_violations,
    "parameters": parameter_violations,
}


# --------------------------------------------------------------------------------------------------------------
# Real template
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def agent(nested_templates: dict[str, Template]) -> Template:
    assert "agent" in nested_templates, "nested/agent.yaml does not exist"
    return nested_templates["agent"]


@pytest.fixture(scope="module")
def security(nested_templates: dict[str, Template]) -> Template:
    return nested_templates["security"]


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_real_template_has_no_violation(agent: Template, check: str) -> None:
    assert CHECKS[check](agent) == []


def test_real_template_agrees_with_the_key_policy(agent: Template, security: Template) -> None:
    assert key_alignment_violations(agent, security) == []


def test_template_is_a_sam_template_without_globals_code_uri(agent: Template) -> None:
    assert agent.get("Transform") == "AWS::Serverless-2016-10-31"
    assert "CodeUri" not in ((agent.get("Globals") or {}).get("Function") or {})


def test_the_replacement_list_covers_every_resource_type(agent: Template) -> None:
    assert {str(b["Type"]) for _, b in resources(agent)} <= set(REPLACEMENT_PROPERTIES)


def test_the_endpoint_waits_for_the_harness_log_group(agent: Template) -> None:
    assert agent["Resources"]["HarnessEndpoint"]["DependsOn"] == "HarnessLogGroup"


def test_the_five_agent_names_follow_the_convention(agent: Template) -> None:
    names = {
        "Guardrail": NAME % ("bdrg", ""),
        "Gateway": NAME % ("agcg", "calc-"),
        "GatewayTarget": NAME % ("agct", "calc-"),
        "CalcToolFunction": FUNCTION_NAME,
        "ToolErrorsAlarm": NAME % ("alrm", "tool-errors-"),
    }
    for logical_id, expected in names.items():
        key = "FunctionName" if logical_id == "CalcToolFunction" else "AlarmName" if "Alarm" in logical_id else "Name"
        assert sub_text(props(agent["Resources"][logical_id]).get(key)) == expected


# --------------------------------------------------------------------------------------------------------------
# Planted defects
# --------------------------------------------------------------------------------------------------------------


def _function(t: Template) -> dict[str, Any]:
    return t["Resources"]["CalcToolFunction"]["Properties"]  # type: ignore[no-any-return]


def _harness(t: Template) -> dict[str, Any]:
    return t["Resources"]["Harness"]["Properties"]  # type: ignore[no-any-return]


def _policy_text(t: Template, edit: Callable[[dict[str, Any]], None]) -> None:
    resource = t["Resources"]["GatewayResourcePolicy"]["Properties"]
    document = json.loads(resource["Policy"]["Fn::Sub"])
    edit(document)
    resource["Policy"]["Fn::Sub"] = json.dumps(document)


def _statement(t: Template, role_id: str, sid: str) -> dict[str, Any]:
    for policy in t["Resources"][role_id]["Properties"]["Policies"]:
        for item in policy["PolicyDocument"]["Statement"]:
            statement = item["Fn::If"][1] if "Fn::If" in item else item
            if statement.get("Sid") == sid:
                return statement  # type: ignore[no-any-return]
    raise KeyError(sid)


def _add_type(t: Template, logical_id: str, body: dict[str, Any]) -> None:
    t["Resources"][logical_id] = body


DEFECTS: list[tuple[str, str, Change, str]] = [
    # check, label, change, expected text in a violation
    (
        "types",
        "a function URL resource",
        lambda t: _add_type(t, "Url", {"Type": "AWS::Lambda::Url", "Properties": {}}),
        "AWS::Lambda::Url is not planned",
    ),
    (
        "types",
        "a lambda permission",
        lambda t: _add_type(t, "Perm", {"Type": "AWS::Lambda::Permission", "Properties": {}}),
        "AWS::Lambda::Permission is not planned",
    ),
    (
        "types",
        "an event source mapping",
        lambda t: _add_type(t, "Map", {"Type": "AWS::Lambda::EventSourceMapping", "Properties": {}}),
        "AWS::Lambda::EventSourceMapping is not planned",
    ),
    (
        "tool_function",
        "SAM function URL",
        lambda t: _function(t).update({"FunctionUrlConfig": {"AuthType": "NONE"}}),
        "sets FunctionUrlConfig",
    ),
    (
        "tool_function",
        "SAM event source",
        lambda t: _function(t).update({"Events": {"Q": {"Type": "SQS", "Properties": {}}}}),
        "sets Events",
    ),
    (
        "tool_function",
        "reserved concurrency",
        lambda t: _function(t).update({"ReservedConcurrentExecutions": 1}),
        "sets ReservedConcurrentExecutions",
    ),
    (
        "tool_function",
        "SAM policy template",
        lambda t: _function(t).update({"Policies": ["AWSLambdaBasicExecutionRole"]}),
        "sets Policies",
    ),
    (
        "tool_function",
        "function outside the vpc security group",
        lambda t: _function(t)["VpcConfig"].update({"SecurityGroupIds": [{"Ref": "HarnessSecurityGroupId"}]}),
        "not in the private subnets with the tool security group",
    ),
    (
        "tool_function",
        "x86 architecture",
        lambda t: _function(t).update({"Architectures": ["x86_64"]}),
        "Architectures is not",
    ),
    (
        "tool_function",
        "role by GetAtt",
        lambda t: _function(t).update({"Role": {"Fn::GetAtt": ["CalcToolRole", "Arn"]}}),
        "Role is not the deterministic ARN",
    ),
    (
        "tool_function",
        "another role may invoke the function",
        lambda t: _statement(t, "CalcToolRole", "WriteOwnLogs").update({"Action": ["lambda:InvokeFunction"]}),
        "outside the gateway role",
    ),
    (
        "tool_function",
        "gateway role may invoke every function",
        lambda t: _statement(t, "GatewayRole", "InvokeToolFunction").update({"Resource": "*"}),
        "InvokeToolFunction is not InvokeFunction on the tool function only",
    ),
    (
        "tool_role",
        "tool role reads the key",
        lambda t: t["Resources"]["CalcToolRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
            {"Sid": "Kms", "Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}
        ),
        "unexpected statement Kms",
    ),
    (
        "tool_role",
        "logs on every group",
        lambda t: _statement(t, "CalcToolRole", "WriteOwnLogs").update({"Resource": "*"}),
        "WriteOwnLogs is not scoped to the own log group",
    ),
    (
        "tool_role",
        "trust without the account",
        lambda t: t["Resources"]["CalcToolRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].pop(
            "Condition"
        ),
        "trust without aws:SourceAccount",
    ),
    (
        "roles",
        "role without boundary",
        lambda t: t["Resources"]["GatewayRole"]["Properties"].pop("PermissionsBoundary"),
        "PermissionsBoundary is not built from the parameter",
    ),
    (
        "roles",
        "role may pass roles",
        lambda t: _statement(t, "HarnessRole", "ApplyGuardrail").update({"Action": "iam:PassRole"}),
        "allows iam:PassRole",
    ),
    (
        "roles",
        "role with kms star",
        lambda t: _statement(t, "GatewayRole", "UseKeyForGateway").update({"Action": "kms:*"}),
        "allows ['kms:*']",
    ),
    (
        "gateway",
        "no authorization",
        lambda t: t["Resources"]["Gateway"]["Properties"].update({"AuthorizerType": "NONE"}),
        "authorization is not AWS_IAM only",
    ),
    (
        "gateway",
        "gateway without the key",
        lambda t: t["Resources"]["Gateway"]["Properties"].pop("KmsKeyArn"),
        "KmsKeyArn is not the environment key",
    ),
    (
        "gateway",
        "gateway name outside the key policy pattern",
        lambda t: t["Resources"]["Gateway"]["Properties"].update({"Name": {"Fn::Sub": "gw-${EnvironmentType}"}}),
        "Name is not agcg",
    ),
    (
        "gateway",
        "debug exceptions",
        lambda t: t["Resources"]["Gateway"]["Properties"].update({"ExceptionLevel": "DEBUG"}),
        "debug exceptions or interceptors",
    ),
    (
        "gateway",
        "gateway role by GetAtt",
        lambda t: t["Resources"]["Gateway"]["Properties"].update({"RoleArn": {"Fn::GetAtt": ["GatewayRole", "Arn"]}}),
        "RoleArn is not the deterministic ARN",
    ),
    (
        "gateway",
        "trust for every source",
        lambda t: t["Resources"]["GatewayRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"][
            "ArnLike"
        ].update({"aws:SourceArn": "*"}),
        "trust aws:SourceArn is not",
    ),
    (
        "gateway",
        "second tool",
        lambda t: t["Resources"]["GatewayTarget"]["Properties"]["TargetConfiguration"]["Mcp"]["Lambda"]["ToolSchema"][
            "InlinePayload"
        ].append({"Name": "extra"}),
        "not exactly one tool named calculate",
    ),
    (
        "gateway",
        "tool input with an extra field",
        lambda t: t["Resources"]["GatewayTarget"]["Properties"]["TargetConfiguration"]["Mcp"]["Lambda"]["ToolSchema"][
            "InlinePayload"
        ][0]["InputSchema"]["Properties"].update({"url": {"Type": "string"}}),
        "the tool input is not exactly a, b and operation",
    ),
    (
        "gateway",
        "target with oauth credentials",
        lambda t: t["Resources"]["GatewayTarget"]["Properties"].update(
            {"CredentialProviderConfigurations": [{"CredentialProviderType": "OAUTH"}]}
        ),
        "credentials are not the gateway role only",
    ),
    (
        "gateway_role",
        "key grant without the constraint type",
        lambda t: _statement(t, "GatewayRole", "GrantKeyToGateway")["Condition"]["StringEquals"].pop(
            "kms:GrantConstraintType"
        ),
        "CreateGrant without the grant bounds",
    ),
    (
        "gateway_role",
        "key grant with any operation",
        lambda t: _statement(t, "GatewayRole", "GrantKeyToGateway")["Condition"].pop("ForAllValues:StringEquals"),
        "CreateGrant without the grant bounds",
    ),
    (
        "gateway_role",
        "key grant without the gateway context",
        lambda t: _statement(t, "GatewayRole", "GrantKeyToGateway")["Condition"].pop("StringLike"),
        "CreateGrant without the grant bounds",
    ),
    (
        "gateway_role",
        "key use without via service",
        lambda t: _statement(t, "GatewayRole", "UseKeyForGateway")["Condition"].pop("StringEqualsIfExists"),
        "without the ViaService condition",
    ),
    (
        "gateway_role",
        "extra permission",
        lambda t: t["Resources"]["GatewayRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
            {"Sid": "Extra", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
        ),
        "unexpected statement Extra",
    ),
    (
        "resource_policy",
        "principal everyone",
        lambda t: _policy_text(t, lambda d: d["Statement"][0].update({"Principal": "*"})),
        "the principal is not the account root narrowed",
    ),
    (
        "resource_policy",
        "no condition",
        lambda t: _policy_text(t, lambda d: d["Statement"][0].pop("Condition")),
        "aws:PrincipalArn is not the api role only",
    ),
    (
        "resource_policy",
        "two roles",
        lambda t: _policy_text(
            t,
            lambda d: d["Statement"][0]["Condition"]["ArnEquals"].update(
                {"aws:PrincipalArn": [ROLE_ARN % "api", ROLE_ARN % "harness"]}
            ),
        ),
        "aws:PrincipalArn is not the api role only",
    ),
    (
        "resource_policy",
        "another role",
        lambda t: _policy_text(
            t,
            lambda d: d["Statement"][0]["Condition"]["ArnEquals"].update({"aws:PrincipalArn": ROLE_ARN % "harness"}),
        ),
        "aws:PrincipalArn is not the api role only",
    ),
    (
        "resource_policy",
        "more actions",
        lambda t: _policy_text(t, lambda d: d["Statement"][0].update({"Action": "bedrock-agentcore:*"})),
        "the action is not InvokeGateway only",
    ),
    (
        "resource_policy",
        "third statement",
        lambda t: _policy_text(t, lambda d: d["Statement"].append(dict(d["Statement"][0]))),
        "not exactly two statements",
    ),
    (
        "resource_policy",
        "deny removed",
        lambda t: _policy_text(t, lambda d: d["Statement"].pop()),
        "not exactly two statements",
    ),
    (
        "resource_policy",
        "deny exempts another role",
        lambda t: _policy_text(
            t,
            lambda d: d["Statement"][1]["Condition"]["ArnNotEquals"].update({"aws:PrincipalArn": ROLE_ARN % "harness"}),
        ),
        "the Deny is not InvokeGateway for every principal except the api role",
    ),
    (
        "resource_policy",
        "resource arn by GetAtt",
        lambda t: t["Resources"]["GatewayResourcePolicy"]["Properties"].update(
            {"ResourceArn": {"Fn::GetAtt": ["Gateway", "GatewayArn"]}}
        ),
        "ResourceArn is not the gateway built with Sub",
    ),
    (
        "guardrail",
        "guardrail version removed",
        lambda t: t["Resources"].pop("GuardrailVersion"),
        "GuardrailVersion is not a stack resource",
    ),
    (
        "guardrail",
        "harness uses the draft",
        lambda t: _harness(t)["Model"]["BedrockModelConfig"]["AdditionalParams"]["guardrailConfig"].update(
            {"guardrailVersion": "DRAFT"}
        ),
        "guardrailVersion is not the stack version resource",
    ),
    (
        "guardrail",
        "output version from a literal",
        lambda t: t["Outputs"]["GuardrailVersion"].update({"Value": "1"}),
        "GuardrailVersion does not come from the version resource",
    ),
    (
        "guardrail",
        "weaker filter",
        lambda t: t["Resources"]["Guardrail"]["Properties"]["ContentPolicyConfig"]["FiltersConfig"][0].update(
            {"InputStrength": "LOW"}
        ),
        "content filters differ",
    ),
    (
        "guardrail",
        "pii only anonymized",
        lambda t: t["Resources"]["Guardrail"]["Properties"]["SensitiveInformationPolicyConfig"]["PiiEntitiesConfig"][
            0
        ].update({"Action": "ANONYMIZE"}),
        "personal data types are not all blocked",
    ),
    (
        "guardrail",
        "guardrail without the key",
        lambda t: t["Resources"]["Guardrail"]["Properties"].pop("KmsKeyArn"),
        "Guardrail: KmsKeyArn is not the environment key",
    ),
    (
        "harness",
        "three iterations",
        lambda t: _harness(t).update({"MaxIterations": 3}),
        "MaxIterations is not 2",
    ),
    (
        "harness",
        "slow harness",
        lambda t: _harness(t).update({"TimeoutSeconds": 60}),
        "TimeoutSeconds is not 12",
    ),
    (
        "harness",
        "tools declared",
        lambda t: _harness(t).update({"Tools": [{"Type": "remote_mcp"}]}),
        "sets Tools",
    ),
    (
        "harness",
        "skills declared",
        lambda t: _harness(t).update({"Skills": []}),
        "sets Skills",
    ),
    (
        "harness",
        "memory on",
        lambda t: _harness(t).update({"Memory": {"ManagedMemoryConfiguration": {}}}),
        "memory is not explicitly disabled",
    ),
    (
        "harness",
        "all tools allowed",
        lambda t: _harness(t).update({"AllowedTools": ["*"]}),
        "AllowedTools is missing or allows every tool",
    ),
    (
        "harness",
        "public network",
        lambda t: _harness(t)["Environment"]["AgentCoreRuntimeEnvironment"]["NetworkConfiguration"].update(
            {"NetworkMode": "PUBLIC"}
        ),
        "NetworkMode is not VPC",
    ),
    (
        "harness",
        "harness in the api group",
        lambda t: _harness(t)["Environment"]["AgentCoreRuntimeEnvironment"]["NetworkConfiguration"][
            "NetworkModeConfig"
        ].update({"SecurityGroups": [{"Ref": "ToolSecurityGroupId"}]}),
        "not in the private subnets with the harness security group only",
    ),
    (
        "harness",
        "long lifetime",
        lambda t: _harness(t)["Environment"]["AgentCoreRuntimeEnvironment"]["LifecycleConfiguration"].update(
            {"MaxLifetime": 28800}
        ),
        "lifecycle is not idle 60 s and lifetime 300 s",
    ),
    (
        "harness",
        "warm model",
        lambda t: _harness(t)["Model"]["BedrockModelConfig"].update({"Temperature": 1}),
        "Temperature is not 0",
    ),
    (
        "harness",
        "token cap literal",
        lambda t: _harness(t)["Model"]["BedrockModelConfig"].update({"MaxTokens": 4096}),
        "model MaxTokens is not the per-call parameter",
    ),
    (
        "harness",
        "invocation cap removed",
        lambda t: _harness(t).pop("MaxTokens"),
        "MaxTokens is not the per-invocation parameter",
    ),
    (
        "harness",
        "name with hyphens",
        lambda t: _harness(t).update({"HarnessName": {"Fn::Sub": "agch-${EnvironmentType}"}}),
        "HarnessName is not agch_",
    ),
    (
        "harness",
        "endpoint renamed",
        lambda t: t["Resources"]["HarnessEndpoint"]["Properties"].update({"EndpointName": "prod"}),
        "EndpointName is not live",
    ),
    (
        "harness",
        "endpoint stays on an old version",
        lambda t: t["Resources"]["HarnessEndpoint"]["Properties"].update({"TargetVersion": "1"}),
        "TargetVersion does not follow the harness version",
    ),
    (
        "harness",
        "model content capture left on",
        lambda t: _harness(t).pop("EnvironmentVariables"),
        "model content capture is not turned off",
    ),
    (
        "harness_role",
        "all models",
        lambda t: _statement(t, "HarnessRole", "InvokeModel").update({"Resource": "*"}),
        "InvokeModel is not the inference profile",
    ),
    (
        "harness_role",
        "guardrail on every guardrail",
        lambda t: _statement(t, "HarnessRole", "ApplyGuardrail").update({"Resource": "*"}),
        "ApplyGuardrail is not on the guardrail of this stack only",
    ),
    (
        "harness_role",
        "assume role allowed",
        lambda t: _statement(t, "HarnessRole", "DenyAssumeRole").update({"Effect": "Allow"}),
        "sts:AssumeRole is not denied",
    ),
    (
        "harness_role",
        "key without via service",
        lambda t: _statement(t, "HarnessRole", "DecryptGuardrailThroughBedrock").pop("Condition"),
        "Decrypt without the bedrock ViaService condition",
    ),
    (
        "harness_role",
        "logs on every runtime",
        lambda t: t["Resources"]["HarnessRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
            {
                "Sid": "Logs",
                "Effect": "Allow",
                "Action": "logs:PutLogEvents",
                "Resource": {"Fn::Sub": "arn:aws:logs:r:a:log-group:/aws/bedrock-agentcore/runtimes/*"},
            }
        ),
        "log actions must come from the policy that follows the harness",
    ),
    (
        "harness_role",
        "metrics without namespace",
        lambda t: _statement(t, "HarnessRole", "PublishRuntimeMetrics").pop("Condition"),
        "PutMetricData without the namespace condition",
    ),
    (
        "harness_role",
        "image from every repository",
        lambda t: _statement(t, "HarnessRole", "PullHarnessImage").update({"Resource": "*"}),
        "PullHarnessImage is not limited",
    ),
    (
        "harness_logs",
        "log permissions on every runtime",
        lambda t: t["Resources"]["HarnessLogsPolicy"]["Properties"]["PolicyDocument"]["Statement"][0].update(
            {"Resource": {"Fn::Sub": "arn:aws:logs:r:a:log-group:/aws/bedrock-agentcore/runtimes/*"}}
        ),
        "resources are not tied to the runtime id",
    ),
    (
        "harness_logs",
        "log group without key",
        lambda t: t["Resources"]["HarnessLogGroup"]["Properties"].pop("KmsKeyId"),
        "no retention parameter or no key",
    ),
    (
        "harness_logs",
        "policy on another role",
        lambda t: t["Resources"]["HarnessLogsPolicy"]["Properties"].update({"Roles": [{"Ref": "GatewayRole"}]}),
        "does not attach to the harness role only",
    ),
    (
        "alarm",
        "alarm name outside the key grant pattern",
        lambda t: t["Resources"]["ToolErrorsAlarm"]["Properties"].update({"AlarmName": "tool-errors"}),
        "AlarmName is not alrm",
    ),
    (
        "alarm",
        "alarm on a metric nothing emits",
        lambda t: t["Resources"]["ToolErrorsAlarm"]["Properties"].update({"MetricName": "Failures"}),
        "metric is not AWS/Lambda Errors",
    ),
    (
        "alarm",
        "alarm without topic",
        lambda t: t["Resources"]["ToolErrorsAlarm"]["Properties"].pop("AlarmActions"),
        "AlarmActions is not the alerts topic",
    ),
    (
        "arns",
        "role arn by GetAtt in the harness",
        lambda t: _harness(t).update({"ExecutionRoleArn": {"Fn::GetAtt": ["HarnessRole", "Arn"]}}),
        "GetAtt HarnessRole.Arn",
    ),
    (
        "arns",
        "output arn by GetAtt",
        lambda t: t["Outputs"]["GatewayArn"].update({"Value": {"Fn::GetAtt": ["Gateway", "GatewayArn"]}}),
        "Outputs.GatewayArn: GetAtt",
    ),
    (
        "outputs",
        "output missing",
        lambda t: t["Outputs"].pop("GatewayUrl"),
        "GatewayUrl is missing",
    ),
    (
        "outputs",
        "output exported",
        lambda t: t["Outputs"]["GatewayUrl"].update({"Export": {"Name": "x"}}),
        "an output is exported",
    ),
    (
        "replacement",
        "harness name from an output of another stack",
        lambda t: _harness(t).update({"HarnessName": {"Fn::Sub": "agch_${KmsKeyArn}"}}),
        "Harness.HarnessName is create-only and uses ${KmsKeyArn}",
    ),
    (
        "replacement",
        "endpoint name from a parameter",
        lambda t: t["Resources"]["HarnessEndpoint"]["Properties"].update(
            {"EndpointName": {"Fn::Sub": "${PrivateSubnetIds}"}}
        ),
        "HarnessEndpoint.EndpointName is create-only and uses ${PrivateSubnetIds}",
    ),
    (
        "replacement",
        "a type without replacement data",
        lambda t: _add_type(t, "Other", {"Type": "AWS::SNS::Topic", "Properties": {}}),
        "has no replacement data",
    ),
    (
        "parameters",
        "default on a parameter",
        lambda t: t["Parameters"]["KmsKeyArn"].update({"Default": "x"}),
        "has a default",
    ),
    (
        "parameters",
        "reserved concurrency parameter",
        lambda t: t["Parameters"].update({"ReservedConcurrency": {"Type": "Number"}}),
        "has a forbidden name",
    ),
]


@pytest.mark.parametrize(("check", "label", "change", "expected"), DEFECTS, ids=[f"{d[0]}-{d[1]}" for d in DEFECTS])
def test_planted_defect_is_caught(agent: Template, check: str, label: str, change: Change, expected: str) -> None:
    bad = copy.deepcopy(agent)
    change(bad)
    problems = CHECKS[check](bad)
    assert any(expected in p for p in problems), (label, problems)


def test_every_check_has_a_planted_defect() -> None:
    assert {d[0] for d in DEFECTS} == set(CHECKS)


KEY_DEFECTS: list[tuple[str, Callable[[Template, Template], None], str]] = [
    (
        "gateway role loses CreateGrant",
        lambda a, s: a["Resources"]["GatewayRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].pop(2),
        "key policy bounds kms:CreateGrant but the role policy does not allow it",
    ),
    (
        "harness role loses Decrypt",
        lambda a, s: _statement(a, "HarnessRole", "DecryptGuardrailThroughBedrock").update(
            {"Action": "kms:DescribeKey"}
        ),
        "key policy bounds kms:Decrypt but the role policy does not allow it",
    ),
    (
        "harness role encrypts too",
        lambda a, s: _statement(a, "HarnessRole", "DecryptGuardrailThroughBedrock").update(
            {"Action": ["kms:Decrypt", "kms:GenerateDataKey"]}
        ),
        "role policy allows kms:GenerateDataKey, which the key policy does not grant",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), KEY_DEFECTS, ids=[d[0] for d in KEY_DEFECTS])
def test_key_alignment_defect_is_caught(
    agent: Template, security: Template, label: str, change: Callable[[Template, Template], None], expected: str
) -> None:
    bad_agent = copy.deepcopy(agent)
    bad_security = copy.deepcopy(security)
    change(bad_agent, bad_security)
    assert any(expected in p for p in key_alignment_violations(bad_agent, bad_security)), label


def test_the_list_names_the_replacement_properties() -> None:
    assert REPLACEMENT_PROPERTIES["AWS::BedrockAgentCore::Harness"] >= {"HarnessName"}
    assert REPLACEMENT_PROPERTIES["AWS::BedrockAgentCore::HarnessEndpoint"] == {"EndpointName", "HarnessId"}
    assert REPLACEMENT_PROPERTIES["AWS::BedrockAgentCore::GatewayTarget"] == {"GatewayIdentifier"}
    assert REPLACEMENT_PROPERTIES["AWS::BedrockAgentCore::Gateway"] == frozenset()

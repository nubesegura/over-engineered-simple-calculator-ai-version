"""Control tests of ``nested/api.yaml`` and of the secret, SSM and IAM rules that hold across every template.

Each check is a small function that returns a list of violations. Every check is tested twice: on the real template
(no violation) and on a planted defect (the fixture ``api_weak.yaml`` or a mutated copy: at least one violation).
The alarms are checked against what the nl-api code emits: the metric catalogue and the settings module are loaded
by file path from ``aws/src`` (standard library only), so a renamed metric or a new required variable fails here.
Offline only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest
from template_support import as_list, getatt, policy_documents, props, repo_root, resources, statements, sub_text, walk

Template = dict[str, Any]
Templates = dict[str, Template]
Loader = Callable[[Path], Template]

NAME = "%s-${StrippedRegion}-${Context}-${Descriptor}-%s${EnvironmentType}"
BOUNDARY_ARN = "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${PermissionsBoundaryName}"
TABLE_ARN = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/" + NAME % ("tb", "quota-")
FUNCTION_LOG_GROUP = "/aws/lambda/" + NAME % ("fnc", "api-")
FUNCTION_LOG_ARN = "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:" + FUNCTION_LOG_GROUP + ":*"
GATEWAY_ARN = "arn:${AWS::Partition}:bedrock-agentcore:${AWS::Region}:${AWS::AccountId}:gateway/${GatewayId}"
GATEWAY_ID = {"Fn::Select": [0, {"Fn::Split": [".", {"Fn::Select": [2, {"Fn::Split": ["/", {"Ref": "GatewayUrl"}]}]}]}]}
API_NAME = NAME % ("apig", "")
FIRST_ORIGIN = {"Fn::Select": [0, {"Fn::Split": [",", {"Ref": "WebOrigin"}]}]}
ORIGIN_VALUE = ["'${FirstOrigin}'", {"FirstOrigin": FIRST_ORIGIN}]
SSM_NAME = re.compile(r"^/\$\{Context\}/\$\{EnvironmentType\}/api-backends/\$\{Descriptor\}/(dns-name|hosted-zone-id)$")

ENI_ACTIONS = {
    "ec2:CreateNetworkInterface",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DeleteNetworkInterface",
    "ec2:AssignPrivateIpAddresses",
    "ec2:UnassignPrivateIpAddresses",
}
XRAY_ACTIONS = {"xray:PutTraceSegments", "xray:PutTelemetryRecords"}
API_ALLOWED_ACTIONS = (
    ENI_ACTIONS
    | XRAY_ACTIONS
    | {
        "bedrock-agentcore:InvokeHarness",
        "bedrock-agentcore:InvokeAgentRuntime",
        "bedrock-agentcore:InvokeGateway",
        "bedrock:ApplyGuardrail",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "kms:Decrypt",
        "kms:GenerateDataKey",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
    }
)
ALLOWED_TYPES = {
    "AWS::DynamoDB::Table",
    "AWS::Logs::LogGroup",
    "AWS::Logs::QueryDefinition",
    "AWS::IAM::Role",
    "AWS::Serverless::Function",
    "AWS::Serverless::Api",
    "AWS::ApiGateway::DomainName",
    "AWS::ApiGateway::BasePathMapping",
    "AWS::SSM::Parameter",
    "AWS::WAFv2::WebACLAssociation",
    "AWS::CloudWatch::Alarm",
}
# Gateway response type -> (status code or None for the default one, error code of the error shape).
GATEWAY_RESPONSES: dict[str, tuple[str | None, str]] = {
    "DEFAULT_4XX": (None, "INVALID_INPUT"),
    "DEFAULT_5XX": (None, "INTERNAL_ERROR"),
    "UNAUTHORIZED": ("401", "UNAUTHORIZED"),
    "ACCESS_DENIED": ("401", "UNAUTHORIZED"),
    "THROTTLED": ("429", "THROTTLED"),
    "BAD_REQUEST_BODY": ("400", "INVALID_INPUT"),
    "REQUEST_TOO_LARGE": ("413", "INVALID_INPUT"),
    "INTEGRATION_TIMEOUT": ("504", "UPSTREAM_TIMEOUT"),
}
ALARM_SUFFIX = {
    "Api5xxAlarm": "api-5xx-",
    "ApiFunctionErrorsAlarm": "api-fnc-errors-",
    "ApiFunctionThrottlesAlarm": "api-fnc-throttles-",
    "ModelFailuresAlarm": "model-failures-",
    "ModelThrottlesAlarm": "model-throttles-",
    "GuardrailSpikeAlarm": "guardrail-spike-",
    "FlowAMismatchAlarm": "flow-a-mismatch-",
}
# Which emitted metrics each custom alarm reads (the rest of the alarm is checked against the catalogue).
CUSTOM_ALARM_METRICS: dict[str, set[str]] = {
    "ModelFailuresAlarm": {"ModelFailure", "ExtractionFailure"},
    "ModelThrottlesAlarm": {"ModelThrottled"},
    "GuardrailSpikeAlarm": {"GuardrailInterventions"},
    "FlowAMismatchAlarm": {"FlowAMismatch"},
}
LOG_FORBIDDEN = ("header", "authorization", "cookie", "$input", "$util", "email", "requestoverride", "token")
CREDENTIAL_KEY = re.compile(r"(?i)(password|passwd|secret|token(?!s)|api_?key|credential|private_?key|access_?key)")


def _load_module(name: str, relative: str) -> ModuleType:
    path = repo_root() / "aws" / "src" / "services" / "nl-api" / "src" / "nl_api" / relative
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


METRICS = _load_module("nl_api_metrics_under_test", "observability/metrics.py")
SETTINGS = _load_module("nl_api_config_under_test", "config.py")
REQUIRED_VARIABLES = (
    set(SETTINGS._REQUIRED_TEXT_VARS) | set(SETTINGS._REQUIRED_POSITIVE_INT_VARS) | set(SETTINGS._PRESENT_VARS)
) - {
    "AWS_REGION"  # set by the Lambda runtime, never by the template
}


# --------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------


def _expand(statement: Any) -> tuple[dict[str, Any] | None, str | None]:
    """A statement of a policy list, with the condition name when it sits in an Fn::If (the other branch is NoValue)."""
    if isinstance(statement, dict) and "Fn::If" in statement:
        name, then, _otherwise = statement["Fn::If"]
        return (then if isinstance(then, dict) else None), str(name)
    return (statement if isinstance(statement, dict) else None), None


def _role_statements(template: Template, role: str) -> list[tuple[dict[str, Any], str | None]]:
    found: list[tuple[dict[str, Any], str | None]] = []
    body = (template.get("Resources") or {}).get(role) or {}
    for policy in as_list(props(body).get("Policies")):
        for entry in as_list(((policy or {}).get("PolicyDocument") or {}).get("Statement")):
            statement, condition = _expand(entry)
            if statement is not None:
                found.append((statement, condition))
    return found


def _by_sid(template: Template, role: str) -> dict[str, dict[str, Any]]:
    return {str(s.get("Sid")): s for s, _ in _role_statements(template, role)}


def _resources_of(statement: dict[str, Any]) -> list[str | None]:
    result: list[str | None] = []
    for entry in as_list(statement.get("Resource")):
        if isinstance(entry, dict) and "Ref" in entry:
            result.append(f"Ref:{entry['Ref']}")
        elif isinstance(entry, dict):
            result.append(sub_text(entry))
        else:
            result.append(entry)
    return result


def _function(template: Template) -> dict[str, Any]:
    return props((template.get("Resources") or {}).get("ApiFunction") or {})


def _api(template: Template) -> dict[str, Any]:
    return props((template.get("Resources") or {}).get("RestApi") or {})


# --------------------------------------------------------------------------------------------------------------
# Checks (each returns a list of violations)
# --------------------------------------------------------------------------------------------------------------


def table_violations(template: Template) -> list[str]:
    """DDB-01/02/03/04/07: on-demand, key, TTL, CMK; prod protections by parameter; the stack policy names it."""
    body = (template.get("Resources") or {}).get("QuotaTable")
    if body is None:
        return ["QuotaTable is missing"]
    properties = props(body)
    problems: list[str] = []
    if body.get("Type") != "AWS::DynamoDB::Table":
        problems.append("QuotaTable: is not a DynamoDB table")
    if sub_text(properties.get("TableName")) != NAME % ("tb", "quota-"):
        problems.append("QuotaTable: TableName does not follow the naming convention")
    if properties.get("BillingMode") != "PAY_PER_REQUEST":
        problems.append("QuotaTable: not on-demand")
    if properties.get("KeySchema") != [{"AttributeName": "user_hash", "KeyType": "HASH"}]:
        problems.append("QuotaTable: the key is not user_hash alone")
    if properties.get("AttributeDefinitions") != [{"AttributeName": "user_hash", "AttributeType": "S"}]:
        problems.append("QuotaTable: the key attribute is not a string")
    if properties.get("TimeToLiveSpecification") != {"AttributeName": "ttl", "Enabled": True}:
        problems.append("QuotaTable: no TTL on the ttl attribute")
    sse = properties.get("SSESpecification") or {}
    if (
        sse.get("SSEEnabled") is not True
        or sse.get("SSEType") != "KMS"
        or sse.get("KMSMasterKeyId") != {"Ref": "KmsKeyArn"}
    ):
        problems.append("QuotaTable: not encrypted with the environment key")
    conditions = template.get("Conditions") or {}
    for key, name, parameter, condition in (
        ("PointInTimeRecoverySpecification", "PointInTimeRecoveryEnabled", "TablePointInTimeRecovery", "PitrEnabled"),
        ("ContributorInsightsSpecification", "Enabled", "TableContributorInsights", "InsightsEnabled"),
    ):
        if (properties.get(key) or {}).get(name) != {"Fn::If": [condition, True, False]}:
            problems.append(f"QuotaTable: {key} does not follow {condition}")
        if conditions.get(condition) != {"Fn::Equals": [{"Ref": parameter}, "true"]}:
            problems.append(f"{condition}: is not '{parameter} is true'")
    if properties.get("DeletionProtectionEnabled") != {"Fn::If": ["DeletionProtected", True, False]}:
        problems.append("QuotaTable: deletion protection does not follow DeletionProtected")
    if conditions.get("DeletionProtected") != {"Fn::Equals": [{"Ref": "TableDeletionProtection"}, "true"]}:
        problems.append("DeletionProtected: is not 'TableDeletionProtection is true'")
    if body.get("DeletionPolicy") != "Delete" or body.get("UpdateReplacePolicy") != "Delete":
        problems.append("QuotaTable: the deletion and replace policies are not both Delete")
    return problems


def api_violations(template: Template) -> list[str]:
    """The REST API: Regional, no execute-api, authorizer, validator, throttle, no API key, no usage plan, safe logs."""
    body = (template.get("Resources") or {}).get("RestApi")
    if body is None:
        return ["RestApi is missing"]
    properties = props(body)
    problems: list[str] = []
    if body.get("Type") != "AWS::Serverless::Api":
        problems.append("RestApi: is not a SAM API")
    if sub_text(properties.get("Name")) != API_NAME:
        problems.append("RestApi: Name does not follow the naming convention")
    if properties.get("StageName") != {"Ref": "EnvironmentType"}:
        problems.append("RestApi: the stage name is not the environment")
    if properties.get("DisableExecuteApiEndpoint") is not True:
        problems.append("RestApi: the execute-api endpoint is not disabled")
    if (properties.get("EndpointConfiguration") or {}).get("Type") != "REGIONAL":
        problems.append("RestApi: not Regional")
    if properties.get("TracingEnabled") != {"Fn::If": ["XrayEnabled", True, False]}:
        problems.append("RestApi: tracing does not follow EnableXRay")
    problems += _auth_violations(properties)
    problems += _model_violations(properties, template)
    problems += _logging_violations(properties)
    problems += _cors_violations(properties)
    for node in walk(template.get("Resources")):
        if isinstance(node, dict):
            problems += [
                f"an API key or usage plan setting: {key}"
                for key in ("ApiKeyRequired", "UsagePlan", "ApiKey")
                if key in node
            ]
    return problems


def _auth_violations(properties: dict[str, Any]) -> list[str]:
    auth = properties.get("Auth") or {}
    problems: list[str] = []
    if auth.get("DefaultAuthorizer") != "CognitoAuth" or list(auth.get("Authorizers") or {}) != ["CognitoAuth"]:
        problems.append("RestApi: the default authorizer is not the Cognito authorizer alone")
    authorizer = (auth.get("Authorizers") or {}).get("CognitoAuth") or {}
    if (
        sub_text(authorizer.get("UserPoolArn"))
        != "arn:${AWS::Partition}:cognito-idp:${AWS::Region}:${AWS::AccountId}:userpool/${CognitoUserPoolId}"
    ):
        problems.append("RestApi: the user pool ARN is not built from the partition, Region, account and pool id")
    if authorizer.get("Identity") != {"Header": "Authorization"}:
        problems.append("RestApi: the authorizer does not read the Authorization header")
    if auth.get("AddDefaultAuthorizerToCorsPreflight") is not False:
        problems.append("RestApi: the preflight is not answered without the authorizer")
    return problems


def _model_violations(properties: dict[str, Any], template: Template) -> list[str]:
    problems: list[str] = []
    model = (properties.get("Models") or {}).get("CalculateRequest") or {}
    sentence = (model.get("properties") or {}).get("sentence") or {}
    mode = (model.get("properties") or {}).get("mode") or {}
    if (
        model.get("type") != "object"
        or model.get("required") != ["sentence", "mode"]
        or model.get("additionalProperties") is not False
        or set(model.get("properties") or {}) != {"sentence", "mode"}
    ):
        problems.append("RestApi: the request model is not exactly an object with sentence and mode and nothing else")
    if sentence.get("type") != "string" or sentence.get("minLength") != 1 or sentence.get("maxLength") != 200:
        problems.append("RestApi: the sentence is not a string of 1 to 200 characters")
    if mode.get("enum") != ["tool", "model"]:
        problems.append("RestApi: the mode is not the enum tool, model")
    events = _function(template).get("Events") or {}
    event = (events.get("PostCalculate") or {}).get("Properties") or {}
    if (
        list(events) != ["PostCalculate"]
        or (events["PostCalculate"].get("Type") if events else None) != "Api"
        or event.get("Path") != "/calculate"
        or str(event.get("Method")).lower() != "post"
        or event.get("RestApiId") != {"Ref": "RestApi"}
    ):
        problems.append("ApiFunction: the only event is not POST /calculate of RestApi")
    if event.get("RequestModel") != {"Model": "CalculateRequest", "Required": True, "ValidateBody": True}:
        problems.append("ApiFunction: the event does not validate the body against CalculateRequest")
    if "Auth" in event:
        problems.append("ApiFunction: the event overrides the authorizer")
    return problems


def _logging_violations(properties: dict[str, Any]) -> list[str]:
    """Access log JSON without headers or tokens, execution log ERROR, data trace off, throttle from parameters."""
    problems: list[str] = []
    access = properties.get("AccessLogSetting") or {}
    if access.get("DestinationArn") != {"Fn::GetAtt": ["ApiAccessLogGroup", "Arn"]}:
        problems.append("RestApi: the access log does not go to ApiAccessLogGroup")
    text = str(access.get("Format", ""))
    try:
        fields = json.loads(text)
    except ValueError:
        fields = None
        problems.append("RestApi: the access log format is not JSON")
    if isinstance(fields, dict):
        if fields.get("requestId") != "$context.requestId":
            problems.append("RestApi: the access log has no request id")
        for field, value in fields.items():
            if any(word in f"{field} {value}".lower() for word in LOG_FORBIDDEN):
                problems.append(f"RestApi: the access log field {field} may hold a header, a token or an input")
            if "$context.authorizer" in str(value) and str(value) != "$context.authorizer.claims.sub":
                problems.append(f"RestApi: the access log field {field} reads a claim other than sub")
    settings = as_list(properties.get("MethodSettings"))
    if len(settings) != 1:
        return [*problems, "RestApi: there is not exactly one method setting"]
    setting = settings[0]
    if (setting.get("ResourcePath"), setting.get("HttpMethod")) != ("/*", "*"):
        problems.append("RestApi: the method setting does not cover every method")
    if setting.get("LoggingLevel") != "ERROR":
        problems.append("RestApi: the execution log level is not ERROR")
    if setting.get("DataTraceEnabled") is not False:
        problems.append("RestApi: data trace is not off")
    if setting.get("MetricsEnabled") is not True:
        problems.append("RestApi: stage metrics are not on")
    if setting.get("ThrottlingRateLimit") != {"Ref": "ApiThrottlingRateLimit"}:
        problems.append("RestApi: the throttle rate is not the parameter")
    if setting.get("ThrottlingBurstLimit") != {"Ref": "ApiThrottlingBurstLimit"}:
        problems.append("RestApi: the throttle burst is not the parameter")
    if "CacheClusterEnabled" in properties or "CachingEnabled" in setting:
        problems.append("RestApi: a cache is not designed")
    return problems


def _cors_violations(properties: dict[str, Any]) -> list[str]:
    """Never a wildcard origin: the preflight and every gateway response carry the first configured origin."""
    problems: list[str] = []
    cors = properties.get("Cors") or {}
    if cors.get("AllowOrigin") != {"Fn::Sub": ORIGIN_VALUE}:
        problems.append("RestApi: the CORS origin is not the first configured web origin")
    if cors.get("AllowMethods") != "'POST,OPTIONS'" or cors.get("AllowHeaders") != "'Content-Type,Authorization'":
        problems.append("RestApi: the CORS methods or headers are not the designed ones")
    for node in walk(properties):
        if isinstance(node, str) and re.fullmatch(r"'?\*'?", node.strip()) and node.strip() != "*":
            problems.append("RestApi: a wildcard origin")
    return problems


def gateway_response_violations(template: Template) -> list[str]:
    """The eight responses return the error shape with the request id and CORS, with fixed texts."""
    responses = _api(template).get("GatewayResponses") or {}
    if sorted(responses) != sorted(GATEWAY_RESPONSES):
        return [f"gateway responses are {sorted(responses)}, expected {sorted(GATEWAY_RESPONSES)}"]
    problems: list[str] = []
    for response_type, (status, code) in GATEWAY_RESPONSES.items():
        response = responses[response_type]
        if response.get("StatusCode") != status:
            problems.append(f"{response_type}: the status code is {response.get('StatusCode')!r}, expected {status!r}")
        origin = ((response.get("ResponseParameters") or {}).get("Headers") or {}).get("Access-Control-Allow-Origin")
        if origin != {"Fn::Sub": ORIGIN_VALUE}:
            problems.append(f"{response_type}: the CORS origin is not the first configured web origin")
        templates = response.get("ResponseTemplates") or {}
        text = str(templates.get("application/json", ""))
        if "$context.error" in text or "$input" in text:
            problems.append(f"{response_type}: the body echoes an error message or an input")
        try:
            body = json.loads(text.replace("$context.requestId", "REQUEST"))
        except ValueError:
            problems.append(f"{response_type}: the body is not valid JSON")
            continue
        error = body.get("error") if isinstance(body, dict) else None
        if not isinstance(error, dict) or set(error) != {"code", "message", "request_id"}:
            problems.append(f"{response_type}: the body is not the error shape code, message, request_id")
            continue
        if error["code"] != code:
            problems.append(f"{response_type}: the error code is {error['code']!r}, expected {code!r}")
        if error["request_id"] != "REQUEST" or "$context.requestId" not in text:
            problems.append(f"{response_type}: the body does not carry the request id")
        if not str(error["message"]).strip():
            problems.append(f"{response_type}: the message is empty")
    return problems


def function_violations(template: Template) -> list[str]:
    problems: list[str] = []
    functions = dict(resources(template, "AWS::Serverless::Function"))
    if list(functions) != ["ApiFunction"]:
        return [f"functions are {sorted(functions)}, expected only ApiFunction"]
    properties = props(functions["ApiFunction"])
    if sub_text(properties.get("FunctionName")) != NAME % ("fnc", "api-"):
        problems.append("ApiFunction: FunctionName does not follow the naming convention")
    if properties.get("Role") != {"Fn::GetAtt": ["ApiRole", "Arn"]}:
        problems.append("ApiFunction: the role is not ApiRole")
    if properties.get("Runtime") != "python3.14" or properties.get("Architectures") != ["arm64"]:
        problems.append("ApiFunction: not python3.14 on arm64")
    if properties.get("Handler") != "nl_api.handler.lambda_handler":
        problems.append("ApiFunction: the handler is not nl_api.handler.lambda_handler")
    if properties.get("MemorySize") != 512 or properties.get("Timeout") != 28:
        problems.append("ApiFunction: not 512 MB and 28 s")
    if properties.get("VpcConfig") != {
        "SecurityGroupIds": [{"Ref": "ApiSecurityGroupId"}],
        "SubnetIds": {"Ref": "PrivateSubnetIds"},
    }:
        problems.append("ApiFunction: not in the private subnets with the api security group")
    if properties.get("Tracing") != {"Fn::If": ["XrayEnabled", "Active", "PassThrough"]}:
        problems.append("ApiFunction: tracing does not follow EnableXRay")
    if properties.get("LoggingConfig") != {"LogFormat": "JSON", "LogGroup": {"Ref": "ApiLogGroup"}}:
        problems.append("ApiFunction: logs are not JSON in ApiLogGroup")
    if "ReservedConcurrentExecutions" in properties:
        problems.append("ApiFunction: reserved concurrency is not allowed")
    variables = (properties.get("Environment") or {}).get("Variables") or {}
    if set(variables) != REQUIRED_VARIABLES:
        problems.append(
            f"ApiFunction: the environment differs from the variables the code requires: "
            f"missing {sorted(REQUIRED_VARIABLES - set(variables))}, "
            f"extra {sorted(set(variables) - REQUIRED_VARIABLES)}"
        )
    expected_values = {
        "ENV_TYPE": {"Ref": "EnvironmentType"},
        "QUOTA_TABLE_NAME": {"Ref": "QuotaTable"},
        "HARNESS_ARN": {"Ref": "HarnessArn"},
        "HARNESS_ENDPOINT_NAME": "live",
        "GUARDRAIL_ID": {"Ref": "GuardrailId"},
        "GUARDRAIL_VERSION": {"Ref": "GuardrailVersion"},
        "GATEWAY_URL": {"Ref": "GatewayUrl"},
        "CORS_ALLOWED_ORIGIN": {"Ref": "WebOrigin"},
        "COGNITO_APP_CLIENT_ID": {"Ref": "CognitoAppClientId"},
        "QUOTA_BURST_LIMIT": {"Ref": "QuotaBurstLimit"},
        "QUOTA_DAILY_LIMIT": {"Ref": "QuotaDailyLimit"},
    }
    problems += [
        f"ApiFunction: {key} is not {value!r}" for key, value in expected_values.items() if variables.get(key) != value
    ]
    if sub_text(variables.get("GATEWAY_TOOL_NAME")) != NAME % ("agct", "calc-") + "___calculate":
        problems.append("ApiFunction: GATEWAY_TOOL_NAME is not <gateway target name>___calculate built with Sub")
    return problems


def role_violations(template: Template) -> list[str]:
    """Rights of the nl-api role: harness, gateway, guardrail, table, key rights (as the key policy), ENIs, own logs."""
    body = (template.get("Resources") or {}).get("ApiRole")
    if body is None:
        return ["ApiRole is missing"]
    entries = _role_statements(template, "ApiRole")
    problems: list[str] = []
    actions = {a for s, _ in entries for a in as_list(s.get("Action"))}
    problems += [f"ApiRole: action {a} is outside the designed set" for a in sorted(actions - API_ALLOWED_ACTIONS)]
    for statement, _ in entries:
        if statement.get("Effect") != "Allow":
            problems.append(f"ApiRole: statement {statement.get('Sid')} is not an Allow")
        if "*" in as_list(statement.get("Resource")) and not (
            set(as_list(statement.get("Action"))) <= ENI_ACTIONS | XRAY_ACTIONS and as_list(statement.get("Action"))
        ):
            problems.append(
                f"ApiRole: statement {statement.get('Sid')} allows a non-interface action on every resource"
            )
    sids = _by_sid(template, "ApiRole")
    harness = sids.get("InvokeHarness", {})
    if set(as_list(harness.get("Action"))) != {
        "bedrock-agentcore:InvokeHarness",
        "bedrock-agentcore:InvokeAgentRuntime",
    } or _resources_of(harness) != ["Ref:HarnessArn", "Ref:HarnessEndpointArn"]:
        problems.append(
            "ApiRole: the harness rights are not InvokeHarness and InvokeAgentRuntime on the harness and its endpoint"
        )
    gateway = sids.get("InvokeGateway", {})
    gateway_resource = gateway.get("Resource")
    if (
        as_list(gateway.get("Action")) != ["bedrock-agentcore:InvokeGateway"]
        or sub_text(gateway_resource) != GATEWAY_ARN
        or ((gateway_resource or {}).get("Fn::Sub") or [None, {}])[1] != {"GatewayId": GATEWAY_ID}
    ):
        problems.append("ApiRole: InvokeGateway is not limited to the gateway ARN built from the gateway URL")
    guardrail = sids.get("ApplyGuardrail", {})
    if as_list(guardrail.get("Action")) != ["bedrock:ApplyGuardrail"] or _resources_of(guardrail) != [
        "Ref:GuardrailArn"
    ]:
        problems.append("ApiRole: ApplyGuardrail is not limited to the guardrail")
    table = sids.get("ReadAndWriteQuotaTable", {})
    if set(as_list(table.get("Action"))) != {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
    } or _resources_of(table) != [TABLE_ARN]:
        problems.append("ApiRole: the table rights are not GetItem, PutItem and UpdateItem on the quota table")
    for sid, key_actions, service in (
        ("UseKeyForQuotaTable", {"kms:Decrypt", "kms:GenerateDataKey"}, "dynamodb"),
        ("UseKeyForGuardrail", {"kms:Decrypt"}, "bedrock"),
    ):
        statement = sids.get(sid, {})
        via = ((statement.get("Condition") or {}).get("StringEquals") or {}).get("kms:ViaService")
        if (
            set(as_list(statement.get("Action"))) != key_actions
            or _resources_of(statement) != ["Ref:KmsKeyArn"]
            or sub_text(via) != f"{service}.${{AWS::Region}}.amazonaws.com"
        ):
            problems.append(
                f"ApiRole: {sid} is not {sorted(key_actions)} on the environment key through {service} only"
            )
    interfaces = sids.get("ManageNetworkInterfaces", {})
    if set(as_list(interfaces.get("Action"))) != ENI_ACTIONS or as_list(interfaces.get("Resource")) != ["*"]:
        problems.append("ApiRole: the interface rights are not the five network interface actions")
    logs = sids.get("WriteOwnLogs", {})
    if set(as_list(logs.get("Action"))) != {"logs:CreateLogStream", "logs:PutLogEvents"} or _resources_of(logs) != [
        FUNCTION_LOG_ARN
    ]:
        problems.append("ApiRole: the log rights are not limited to the own log group")
    xray = [(s, c) for s, c in entries if s.get("Sid") == "XRayTracing"]
    if len(xray) != 1 or xray[0][1] != "XrayEnabled" or set(as_list(xray[0][0].get("Action"))) != XRAY_ACTIONS:
        problems.append("ApiRole: the X-Ray rights are not conditional on EnableXRay")
    if any(getatt(node) for node in walk((body.get("Properties") or {}).get("Policies"))):
        problems.append("ApiRole: a policy ARN is built with GetAtt instead of Sub")
    return problems + _role_frame_violations(body)


def _role_frame_violations(body: dict[str, Any]) -> list[str]:
    properties = props(body)
    problems: list[str] = []
    if sub_text(properties.get("RoleName")) != NAME % ("iamr", "api-"):
        problems.append("ApiRole: RoleName does not follow the naming convention")
    if sub_text(properties.get("PermissionsBoundary")) != BOUNDARY_ARN:
        problems.append("ApiRole: no permissions boundary built from the parameter")
    if properties.get("MaxSessionDuration") != 3600:
        problems.append("ApiRole: MaxSessionDuration is not 3600")
    trust = statements(properties.get("AssumeRolePolicyDocument") or {})
    if (
        len(trust) != 1
        or trust[0].get("Principal") != {"Service": "lambda.amazonaws.com"}
        or trust[0].get("Action") != "sts:AssumeRole"
    ):
        problems.append("ApiRole: the trust policy is not lambda.amazonaws.com only")
    elif (trust[0].get("Condition") or {}).get("StringEquals") != {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}:
        problems.append("ApiRole: the trust policy does not carry aws:SourceAccount")
    policies = as_list(properties.get("Policies"))
    if len(policies) != 1 or sub_text(policies[0].get("PolicyName")) != NAME % ("iamp", "api-"):
        problems.append("ApiRole: the inline policy name does not follow the naming convention")
    return problems


def log_group_violations(template: Template) -> list[str]:
    problems: list[str] = []
    groups = dict(resources(template, "AWS::Logs::LogGroup"))
    expected = {
        "ApiLogGroup": FUNCTION_LOG_GROUP,
        "ApiAccessLogGroup": "/aws/apigateway/" + NAME % ("apig", ""),
        "ApiExecutionLogGroup": "API-Gateway-Execution-Logs_${RestApi}/${EnvironmentType}",
    }
    if sorted(groups) != sorted(expected):
        return [f"log groups are {sorted(groups)}, expected {sorted(expected)}"]
    for logical_id, name in expected.items():
        properties = props(groups[logical_id])
        if sub_text(properties.get("LogGroupName")) != name:
            problems.append(f"{logical_id}: the log group name is not {name}")
        if properties.get("RetentionInDays") != {"Ref": "LogRetentionDays"}:
            problems.append(f"{logical_id}: no retention from the parameter")
        if properties.get("KmsKeyId") != {"Ref": "KmsKeyArn"}:
            problems.append(f"{logical_id}: not encrypted with the environment key")
    return problems


def domain_violations(template: Template) -> list[str]:
    """Custom domain TLS 1.2, the mapping on the generated stage, the DNS contract parameters, the web ACL."""
    problems: list[str] = []
    found = template.get("Resources") or {}
    domain = found.get("CustomDomain") or {}
    properties = props(domain)
    conditions = template.get("Conditions") or {}
    if domain.get("Type") != "AWS::ApiGateway::DomainName" or domain.get("Condition") != "UseCustomDomain":
        problems.append("CustomDomain: is not a domain name that exists only with UseCustomDomain")
    if conditions.get("UseCustomDomain") != {"Fn::Equals": [{"Ref": "CustomDomainEnabled"}, "true"]}:
        problems.append("UseCustomDomain: is not 'CustomDomainEnabled is true'")
    if properties.get("SecurityPolicy") != "TLS_1_2":
        problems.append("CustomDomain: the security policy is not TLS_1_2")
    if (properties.get("EndpointConfiguration") or {}).get("Types") != ["REGIONAL"]:
        problems.append("CustomDomain: not Regional")
    if properties.get("DomainName") != {"Ref": "ApiDomainName"} or properties.get("RegionalCertificateArn") != {
        "Ref": "CertificateArn"
    }:
        problems.append("CustomDomain: the name and the certificate are not the parameters")
    mapping = found.get("BasePathMapping") or {}
    want = {"DomainName": {"Ref": "CustomDomain"}, "RestApiId": {"Ref": "RestApi"}, "Stage": {"Ref": "RestApiStage"}}
    if props(mapping) != want or mapping.get("Condition") != "UseCustomDomain":
        problems.append("BasePathMapping: is not the domain mapped to the generated stage RestApiStage")
    for logical_id, suffix, attribute in (
        ("DnsNameParameter", "dns-name", "RegionalDomainName"),
        ("HostedZoneIdParameter", "hosted-zone-id", "RegionalHostedZoneId"),
    ):
        parameter = props(found.get(logical_id) or {})
        if (
            sub_text(parameter.get("Name"))
            != f"/${{Context}}/${{EnvironmentType}}/api-backends/${{Descriptor}}/{suffix}"
        ):
            problems.append(f"{logical_id}: the name is not under api-backends/<descriptor>/")
        if parameter.get("Type") != "String":
            problems.append(f"{logical_id}: is not a plain String (public routing data)")
        if parameter.get("Value") != {
            "Fn::If": ["UseCustomDomain", {"Fn::GetAtt": ["CustomDomain", attribute]}, "none"]
        }:
            problems.append(f"{logical_id}: the value is not the {attribute} or none while the domain is off")
    acl = found.get("WebAclAssociation") or {}
    if (
        acl.get("Type") != "AWS::WAFv2::WebACLAssociation"
        or acl.get("Condition") != "HasWebAcl"
        or conditions.get("HasWebAcl") != {"Fn::Not": [{"Fn::Equals": [{"Ref": "WebAclArn"}, ""]}]}
        or props(acl).get("WebACLArn") != {"Ref": "WebAclArn"}
        or sub_text(props(acl).get("ResourceArn"))
        != "arn:${AWS::Partition}:apigateway:${AWS::Region}::/restapis/${RestApi}/stages/${RestApiStage}"
    ):
        problems.append("WebAclAssociation: is not the optional association of the generated stage")
    return problems


def _metric_problems(alarm: str, metric: dict[str, Any]) -> list[str]:
    """One custom metric of an alarm against the catalogue of what the code emits."""
    problems: list[str] = []
    name = metric.get("MetricName")
    spec = METRICS.EMITTED_METRICS.get(name)
    if metric.get("Namespace") != METRICS.NAMESPACE:
        problems.append(f"{alarm}: namespace {metric.get('Namespace')!r} is not {METRICS.NAMESPACE!r}")
    if spec is None:
        return [*problems, f"{alarm}: metric {name!r} is not emitted by the code"]
    dimensions = {d.get("Name"): d.get("Value") for d in as_list(metric.get("Dimensions"))}
    if set(dimensions) != set(spec["dimensions"]):
        problems.append(
            f"{alarm}: {name} dimensions {sorted(dimensions)} differ from the emitted {sorted(spec['dimensions'])}"
        )
    for dimension, value in dimensions.items():
        if dimension == "EnvType":
            if value != {"Ref": "EnvironmentType"}:
                problems.append(f"{alarm}: the EnvType dimension is not the environment")
        elif not isinstance(value, str) or not METRICS.DIMENSION_PATTERNS[dimension].match(value):
            problems.append(f"{alarm}: dimension {dimension} value {value!r} is not one the code emits")
    return problems


def _dimension(stat: dict[str, Any], name: str) -> str:
    return str(next(d["Value"] for d in stat["MetricStat"]["Metric"]["Dimensions"] if d["Name"] == name))


def alarm_violations(template: Template) -> list[str]:
    alarms = dict(resources(template, "AWS::CloudWatch::Alarm"))
    if sorted(alarms) != sorted(ALARM_SUFFIX):
        return [f"alarms are {sorted(alarms)}, expected {sorted(ALARM_SUFFIX)}"]
    problems: list[str] = []
    for logical_id, suffix in ALARM_SUFFIX.items():
        properties = props(alarms[logical_id])
        if sub_text(properties.get("AlarmName")) != NAME % ("alrm", suffix):
            problems.append(f"{logical_id}: AlarmName does not follow the naming convention")
        if properties.get("AlarmActions") != [{"Ref": "AlertTopicArn"}] or properties.get("OKActions") != [
            {"Ref": "AlertTopicArn"}
        ]:
            problems.append(f"{logical_id}: alarm and OK actions are not the alerts topic")
        if properties.get("TreatMissingData") != "notBreaching":
            problems.append(f"{logical_id}: missing data is not notBreaching")
        if properties.get("ComparisonOperator") != "GreaterThanOrEqualToThreshold":
            problems.append(f"{logical_id}: the comparison is not 'greater than or equal'")
        if not isinstance(properties.get("Threshold"), int) or properties["Threshold"] < 1:
            problems.append(f"{logical_id}: no positive threshold")
        problems += _alarm_source_problems(logical_id, properties)
    return problems


def _alarm_source_problems(logical_id: str, properties: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    if "Metrics" not in properties:
        if properties.get("Period") != 300:
            problems.append(f"{logical_id}: the period is not 5 minutes")
        namespace = properties.get("Namespace")
        dimensions = {d.get("Name"): d.get("Value") for d in as_list(properties.get("Dimensions"))}
        if logical_id == "Api5xxAlarm":
            if (namespace, properties.get("MetricName")) != ("AWS/ApiGateway", "5XXError") or dimensions != {
                "ApiName": {"Fn::Sub": NAME % ("apig", "")},
                "Stage": {"Ref": "EnvironmentType"},
            }:
                problems.append(f"{logical_id}: is not the API 5XXError of this API and stage")
        elif logical_id in {"ApiFunctionErrorsAlarm", "ApiFunctionThrottlesAlarm"}:
            metric = "Errors" if logical_id == "ApiFunctionErrorsAlarm" else "Throttles"
            if (namespace, properties.get("MetricName")) != ("AWS/Lambda", metric) or dimensions != {
                "FunctionName": {"Ref": "ApiFunction"}
            }:
                problems.append(f"{logical_id}: is not the Lambda {metric} of ApiFunction")
        else:
            problems += _metric_problems(logical_id, properties)
            if {properties.get("MetricName")} != CUSTOM_ALARM_METRICS.get(logical_id, set()):
                problems.append(
                    f"{logical_id}: reads {properties.get('MetricName')!r}, "
                    f"not {sorted(CUSTOM_ALARM_METRICS.get(logical_id, []))}"
                )
        return problems
    items = as_list(properties.get("Metrics"))
    returned = [i for i in items if i.get("ReturnData") is not False]
    expressions = [i for i in items if "Expression" in i]
    stats = {i["Id"]: i for i in items if "MetricStat" in i}
    if len(returned) != 1 or len(expressions) != 1 or returned[0] is not expressions[0]:
        return [*problems, f"{logical_id}: the metrics are not one returned expression over hidden metrics"]
    used = {name for name in re.findall(r"[a-z_]+", expressions[0]["Expression"]) if name != "FILL"}
    if used != set(stats):
        problems.append(f"{logical_id}: the expression uses {sorted(used)}, the metrics are {sorted(stats)}")
    seen: set[str] = set()
    for stat in stats.values():
        metric = stat["MetricStat"]["Metric"]
        if stat["MetricStat"].get("Period") != 300 or stat["MetricStat"].get("Stat") != "Sum":
            problems.append(f"{logical_id}: {stat['Id']} is not the Sum over 5 minutes")
        problems += _metric_problems(logical_id, metric)
        seen.add(str(metric.get("MetricName")))
        if "FILL(" + stat["Id"] + ", 0)" not in expressions[0]["Expression"]:
            problems.append(f"{logical_id}: {stat['Id']} is not filled with zero when it has no data")
    if seen != CUSTOM_ALARM_METRICS.get(logical_id):
        problems.append(f"{logical_id}: reads {sorted(seen)}, not {sorted(CUSTOM_ALARM_METRICS.get(logical_id, []))}")
    if logical_id == "GuardrailSpikeAlarm":
        combos = {f"{_dimension(stat, 'Mode')}/{_dimension(stat, 'Stage')}" for stat in stats.values()}
        if combos != {"tool/input", "tool/output", "model/input", "model/output"}:
            problems.append(f"{logical_id}: does not cover both modes and both stages: {sorted(combos)}")
    return problems


def query_violations(template: Template) -> list[str]:
    problems: list[str] = []
    queries = dict(resources(template, "AWS::Logs::QueryDefinition"))
    expected = {"QueryByRequestId": "by-request-id", "QueryByMode": "by-mode"}
    if sorted(queries) != sorted(expected):
        return [f"queries are {sorted(queries)}, expected {sorted(expected)}"]
    for logical_id, suffix in expected.items():
        properties = props(queries[logical_id])
        if sub_text(properties.get("Name")) != f"${{Context}}-${{Descriptor}}-${{EnvironmentType}}/{suffix}":
            problems.append(f"{logical_id}: the name is not <context>-<descriptor>-<env>/{suffix}")
        if properties.get("LogGroupNames") != [{"Ref": "ApiLogGroup"}]:
            problems.append(f"{logical_id}: does not read ApiLogGroup")
        if not str(properties.get("QueryString", "")).strip():
            problems.append(f"{logical_id}: the query is empty")
    return problems


def contents_violations(template: Template) -> list[str]:
    """Nothing else is created; outputs are the contract; no literal Region, context or account."""
    problems = [
        f"{lid}: type {body.get('Type')} does not belong in the api stack"
        for lid, body in resources(template)
        if body.get("Type") not in ALLOWED_TYPES
    ]
    outputs = template.get("Outputs") or {}
    expected = {
        "ApiId": {"Ref": "RestApi"},
        "ApiBaseUrl": {"Fn::If": ["UseCustomDomain", {"Fn::Sub": "https://${ApiDomainName}"}, "none"]},
        "ApiRegionalDomainName": {
            "Fn::If": ["UseCustomDomain", {"Fn::GetAtt": ["CustomDomain", "RegionalDomainName"]}, "none"]
        },
    }
    if {name: out.get("Value") for name, out in outputs.items()} != expected:
        problems.append("outputs are not exactly ApiId, ApiBaseUrl and ApiRegionalDomainName")
    if any("Export" in out for out in outputs.values()):
        problems.append("an output has an Export")
    text = json.dumps({"Resources": template.get("Resources"), "Outputs": outputs})
    problems += [f"template holds {word}" for word in ("us-east-2", "useast2", "oecalc") if word in text]
    problems += [
        f"template holds the literal account id {m}" for m in re.findall(r"(?<![0-9a-f])[0-9]{12}(?![0-9a-f])", text)
    ]
    return problems


def kms_mirror_violations(api: Template, security: Template) -> list[str]:
    """Key policy and identity policy agree: every key right of ApiRole has a key policy statement for its ARN."""
    key_statements = [
        s for _, body in resources(security, "AWS::KMS::Key") for s in statements(props(body).get("KeyPolicy") or {})
    ]
    role_arn = "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/" + NAME % ("iamr", "api-")
    problems: list[str] = []
    for statement, _ in _role_statements(api, "ApiRole"):
        key_actions = {a for a in as_list(statement.get("Action")) if str(a).startswith("kms:")}
        if not key_actions:
            continue
        via = sub_text(((statement.get("Condition") or {}).get("StringEquals") or {}).get("kms:ViaService"))
        matching = []
        for key_statement in key_statements:
            principals = [
                sub_text(arn)
                for arn in as_list(
                    ((key_statement.get("Condition") or {}).get("ArnEquals") or {}).get("aws:PrincipalArn")
                )
            ]
            key_via = sub_text(((key_statement.get("Condition") or {}).get("StringEquals") or {}).get("kms:ViaService"))
            if role_arn in principals and key_via == via and key_actions <= set(as_list(key_statement.get("Action"))):
                matching.append(key_statement)
        if not matching:
            problems.append(f"ApiRole: {sorted(key_actions)} through {via} has no matching key policy statement")
    return problems


# --------------------------------------------------------------------------------------------------------------
# Rules that hold across every template (SSM parameters, secrets and wide rights, credential variables)
# --------------------------------------------------------------------------------------------------------------


def _all_policy_statements(template: Template) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    for label, document in policy_documents(template):
        for entry in as_list(document.get("Statement")):
            statement, _ = _expand(entry)
            if statement is not None:
                found.append((label, statement))
    return found


def no_secrets_manager_violations(templates: Templates) -> list[str]:
    """No Secrets Manager resource and no Secrets Manager action in any policy."""
    problems: list[str] = []
    for name, template in sorted(templates.items()):
        problems += [
            f"{name}: {lid} is a Secrets Manager resource"
            for lid, body in resources(template)
            if str(body.get("Type")).startswith("AWS::SecretsManager::")
        ]
        for label, statement in _all_policy_statements(template):
            actions = [str(a) for a in as_list(statement.get("Action"))]
            problems += [f"{name}: {label} allows {a}" for a in actions if a.lower().startswith("secretsmanager:")]
    return problems


def no_parameter_read_violations(templates: Templates) -> list[str]:
    """No ssm:GetParameter* (or ssm:*, or a bare wildcard) in any policy: the application reads no SSM value."""
    problems: list[str] = []
    for name, template in sorted(templates.items()):
        for label, statement in _all_policy_statements(template):
            if statement.get("Effect") != "Allow":
                continue
            for action in (str(a) for a in as_list(statement.get("Action"))):
                if re.fullmatch(r"(?i)ssm:(\*|get.*|describeparameters)", action) or action == "*":
                    problems.append(f"{name}: {label} allows {action}")
    return problems


def no_wide_key_or_iam_violations(templates: Templates) -> list[str]:
    """No kms:* and no iam:* (nor a bare wildcard) allowed on every resource, in role and key policies."""
    problems: list[str] = []
    for name, template in sorted(templates.items()):
        for label, statement in _all_policy_statements(template):
            if statement.get("Effect") != "Allow" or "*" not in as_list(statement.get("Resource")):
                continue
            problems += [
                f"{name}: {label} allows {a} on every resource"
                for a in (str(x) for x in as_list(statement.get("Action")))
                if a.lower() in {"kms:*", "iam:*", "*", "*:*"}
            ]
    return problems


def _function_variables(template: Template) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    variables = ((template.get("Globals") or {}).get("Function") or {}).get("Environment", {}).get("Variables")
    if isinstance(variables, dict):
        found.append(("Globals", variables))
    for lid, body in resources(template):
        if body.get("Type") in {"AWS::Serverless::Function", "AWS::Lambda::Function"}:
            variables = (props(body).get("Environment") or {}).get("Variables")
            if isinstance(variables, dict):
                found.append((lid, variables))
    return found


def no_credential_environment_violations(templates: Templates) -> list[str]:
    """No environment variable of a function is named like a credential."""
    return [
        f"{name}: {where} has the environment variable {key}"
        for name, template in sorted(templates.items())
        for where, variables in _function_variables(template)
        for key in variables
        if CREDENTIAL_KEY.search(str(key))
    ]


def ssm_parameter_violations(templates: Templates) -> list[str]:
    """SSM parameters exist only under api-backends/<descriptor>/ and are plain String."""
    problems: list[str] = []
    for name, template in sorted(templates.items()):
        for lid, body in resources(template, "AWS::SSM::Parameter"):
            text = sub_text(props(body).get("Name")) or ""
            if not SSM_NAME.match(text):
                problems.append(f"{name}: {lid} is not under /<context>/<env>/api-backends/<descriptor>/")
            if props(body).get("Type") != "String":
                problems.append(f"{name}: {lid} is not a plain String")
    return problems


ACROSS: dict[str, Callable[[Templates], list[str]]] = {
    "secrets_manager": no_secrets_manager_violations,
    "parameter_reads": no_parameter_read_violations,
    "wide_key_or_iam": no_wide_key_or_iam_violations,
    "credential_environment": no_credential_environment_violations,
    "ssm_parameters": ssm_parameter_violations,
}


CHECKS: dict[str, Callable[[Template], list[str]]] = {
    "table": table_violations,
    "api": api_violations,
    "gateway_responses": gateway_response_violations,
    "function": function_violations,
    "role": role_violations,
    "log_groups": log_group_violations,
    "domain": domain_violations,
    "alarms": alarm_violations,
    "queries": query_violations,
    "contents": contents_violations,
}


# --------------------------------------------------------------------------------------------------------------
# Tests on the real templates
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def api(nested_templates: Templates) -> Template:
    return nested_templates["api"]


@pytest.fixture(scope="module")
def all_templates(root_template: Template, nested_templates: Templates) -> Templates:
    return {"root": root_template, **nested_templates}


@pytest.fixture(scope="module")
def controls(fixtures_dir: Path) -> Path:
    return fixtures_dir / "controls"


@pytest.mark.parametrize("check", sorted(CHECKS))
def test_api_template_on_tree(api: Template, check: str) -> None:
    assert CHECKS[check](api) == []


@pytest.mark.parametrize("rule", sorted(ACROSS))
def test_cross_template_rule_on_tree(all_templates: Templates, rule: str) -> None:
    assert ACROSS[rule](all_templates) == []


def test_the_api_stack_declares_the_contract_parameters(api: Template) -> None:
    assert set(api["Parameters"]) == {
        "EnvironmentType",
        "Context",
        "Descriptor",
        "StrippedRegion",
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
    }


def test_the_key_policy_and_the_role_agree_on_the_key_rights(api: Template, nested_templates: Templates) -> None:
    assert kms_mirror_violations(api, nested_templates["security"]) == []


def test_the_prod_stack_policy_names_resources_that_exist(api: Template, templates_dir: Path) -> None:
    policy = json.loads((templates_dir / "stack-policy-api-prod.json").read_text(encoding="utf-8"))
    denied = [r for s in policy["Statement"] if s["Effect"] == "Deny" for r in as_list(s["Resource"])]
    assert sorted(denied) == ["LogicalResourceId/CustomDomain", "LogicalResourceId/QuotaTable"]
    assert {"QuotaTable", "CustomDomain"} <= set(api["Resources"])


def test_the_web_origin_pattern_accepts_origins_and_rejects_the_wildcard(
    api: Template, root_template: Template
) -> None:
    for template in (api, root_template):
        pattern = template["Parameters"]["WebOrigin"]["AllowedPattern"]
        assert re.fullmatch(pattern, "https://web.example.com")
        assert re.fullmatch(pattern, "https://web.example.com,https://other.example.com:8443")
        for bad in ("*", "https://*", "http://web.example.com", "https://web.example.com,*", ""):
            assert re.fullmatch(pattern, bad) is None, bad


def test_no_wildcard_origin_in_the_real_template(api: Template) -> None:
    text = json.dumps({"Resources": api["Resources"]})
    assert "'*'" not in text
    assert '"*"' not in json.dumps(_api(api)["Cors"])


def test_the_api_role_has_no_queue_parameter_secret_or_identity_action(api: Template) -> None:
    actions = {a for s, _ in _role_statements(api, "ApiRole") for a in as_list(s.get("Action"))}
    assert not {a for a in actions if a.startswith(("sqs:", "ssm:", "secretsmanager:", "iam:", "sts:"))}


def test_parameter_files_enable_the_table_protections_in_prod_only(parameter_files: dict[str, Any]) -> None:
    prod, dev = parameter_files["prod"]["Parameters"], parameter_files["dev"]["Parameters"]
    for key in ("TablePointInTimeRecovery", "TableDeletionProtection", "TableContributorInsights", "EnableXRay"):
        assert (dev[key], prod[key]) == ("false", "true"), key
    assert dev["CustomDomainEnabled"] == prod["CustomDomainEnabled"] == "true"


def test_the_catalogue_names_every_metric_the_alarms_read() -> None:
    assert METRICS.NAMESPACE == "OECalc/NL"
    for metrics in CUSTOM_ALARM_METRICS.values():
        assert metrics <= set(METRICS.EMITTED_METRICS)


# --------------------------------------------------------------------------------------------------------------
# Planted defects
# --------------------------------------------------------------------------------------------------------------


def test_planted_weak_api_fixture(cfn_load: Loader, controls: Path) -> None:
    template = cfn_load(controls / "api_weak.yaml")
    problems = api_violations(template)
    for text in (
        "RestApi: not Regional",
        "the execute-api endpoint is not disabled",
        "a wildcard origin",
        "the CORS origin is not the first configured web origin",
        "an API key or usage plan setting: ApiKeyRequired",
        "an API key or usage plan setting: UsagePlan",
        "the default authorizer is not the Cognito authorizer alone",
        "the access log field authorization may hold a header, a token or an input",
        "the access log field email may hold a header, a token or an input",
        "the execution log level is not ERROR",
        "data trace is not off",
        "the throttle rate is not the parameter",
    ):
        assert any(text in p for p in problems), (text, problems)
    responses = gateway_response_violations(template)
    assert any("gateway responses are" in p for p in responses)
    contents = contents_violations(template)
    assert any("Key: type AWS::ApiGateway::ApiKey does not belong in the api stack" in p for p in contents)
    assert any("Plan: type AWS::ApiGateway::UsagePlan does not belong in the api stack" in p for p in contents)
    assert any("Credentials: type AWS::SecretsManager::Secret does not belong in the api stack" in p for p in contents)


def test_planted_weak_fixture_trips_the_cross_template_rules(cfn_load: Loader, controls: Path) -> None:
    templates = {"weak": cfn_load(controls / "api_weak.yaml")}
    secrets = no_secrets_manager_violations(templates)
    assert any("Credentials is a Secrets Manager resource" in p for p in secrets)
    assert any("secretsmanager:GetSecretValue" in p for p in secrets)
    reads = no_parameter_read_violations(templates)
    assert any("ssm:GetParameter" in p for p in reads) and any("ssm:GetParametersByPath" in p for p in reads)
    assert any("allows *" in p for p in reads)
    wide = no_wide_key_or_iam_violations(templates)
    assert any("kms:* on every resource" in p for p in wide) and any("iam:* on every resource" in p for p in wide)
    environment = no_credential_environment_violations(templates)
    for key in ("API_TOKEN", "DB_PASSWORD", "THE_SECRET"):
        assert any(key in p for p in environment), key
    assert any("Parameter is not under" in p for p in ssm_parameter_violations(templates))


def _mutated(template: Template, change: Callable[[Template], None]) -> Template:
    bad = copy.deepcopy(template)
    change(bad)
    return bad


def _res(logical_id: str) -> Callable[[Template], dict[str, Any]]:
    return lambda t: t["Resources"][logical_id]


def _stmt(role: str, sid: str) -> Callable[[Template], dict[str, Any]]:
    def find(t: Template) -> dict[str, Any]:
        for policy in t["Resources"][role]["Properties"]["Policies"]:
            for entry in policy["PolicyDocument"]["Statement"]:
                inner = entry["Fn::If"][1] if "Fn::If" in entry else entry
                if inner.get("Sid") == sid:
                    return inner  # type: ignore[no-any-return]
        raise KeyError(sid)

    return find


def _set(target: Callable[[Template], dict[str, Any]], key: str, value: Any) -> Callable[[Template], None]:
    def change(t: Template) -> None:
        target(t)[key] = value

    return change


def _pop(target: Callable[[Template], dict[str, Any]], *path: str) -> Callable[[Template], None]:
    def change(t: Template) -> None:
        node = target(t)
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    return change


def _api_props(t: Template) -> dict[str, Any]:
    return cast(dict[str, Any], t["Resources"]["RestApi"]["Properties"])


def _fn_props(t: Template) -> dict[str, Any]:
    return cast(dict[str, Any], t["Resources"]["ApiFunction"]["Properties"])


def _prop_of(logical_id: str) -> Callable[[Template], dict[str, Any]]:
    return lambda t: t["Resources"][logical_id]["Properties"]


def _setting(t: Template) -> dict[str, Any]:
    return cast(dict[str, Any], _api_props(t)["MethodSettings"][0])


def _access_format(text: str) -> Callable[[Template], None]:
    return _set(lambda t: _api_props(t)["AccessLogSetting"], "Format", text)


API_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "execute-api endpoint on",
        _set(_api_props, "DisableExecuteApiEndpoint", False),
        "execute-api endpoint is not disabled",
    ),
    ("edge endpoint", _set(_api_props, "EndpointConfiguration", {"Type": "EDGE"}), "not Regional"),
    ("another stage name", _set(_api_props, "StageName", "prod"), "the stage name is not the environment"),
    ("hardcoded api name", _set(_api_props, "Name", "apig-useast2-oecalc-ai-dev"), "Name does not follow"),
    ("no default authorizer", _pop(_api_props, "Auth", "DefaultAuthorizer"), "the default authorizer is not"),
    (
        "preflight with the authorizer",
        _set(lambda t: _api_props(t)["Auth"], "AddDefaultAuthorizerToCorsPreflight", True),
        "the preflight is not answered",
    ),
    (
        "authorizer reads another header",
        _set(lambda t: _api_props(t)["Auth"]["Authorizers"]["CognitoAuth"], "Identity", {"Header": "X-Token"}),
        "does not read the Authorization header",
    ),
    (
        "an API key",
        _set(lambda t: _api_props(t)["Auth"], "ApiKeyRequired", True),
        "an API key or usage plan setting: ApiKeyRequired",
    ),
    (
        "a usage plan",
        _set(lambda t: _api_props(t)["Auth"], "UsagePlan", {"CreateUsagePlan": "PER_API"}),
        "an API key or usage plan setting: UsagePlan",
    ),
    (
        "event overrides the authorizer",
        _set(lambda t: _fn_props(t)["Events"]["PostCalculate"]["Properties"], "Auth", {"Authorizer": "NONE"}),
        "the event overrides the authorizer",
    ),
    (
        "no body validation",
        _set(
            lambda t: _fn_props(t)["Events"]["PostCalculate"]["Properties"],
            "RequestModel",
            {"Model": "CalculateRequest", "Required": True},
        ),
        "does not validate the body",
    ),
    (
        "a second event",
        lambda t: _fn_props(t)["Events"].update({"Get": {"Type": "Api", "Properties": {}}}),
        "the only event is not POST /calculate",
    ),
    (
        "extra properties allowed",
        lambda t: _api_props(t)["Models"]["CalculateRequest"].update({"additionalProperties": True}),
        "the request model is not exactly",
    ),
    (
        "sentence too long",
        lambda t: _api_props(t)["Models"]["CalculateRequest"]["properties"]["sentence"].update({"maxLength": 4096}),
        "1 to 200 characters",
    ),
    (
        "mode free text",
        lambda t: _api_props(t)["Models"]["CalculateRequest"]["properties"]["mode"].pop("enum"),
        "the mode is not the enum",
    ),
    (
        "wildcard preflight origin",
        lambda t: _api_props(t)["Cors"].update({"AllowOrigin": "'*'"}),
        "the CORS origin is not the first configured web origin",
    ),
    (
        "wildcard methods",
        lambda t: _api_props(t)["Cors"].update({"AllowMethods": "'*'"}),
        "the CORS methods or headers",
    ),
    (
        "access log with headers",
        _access_format('{"requestId":"$context.requestId","h":"$input.params().header"}'),
        "may hold a header, a token or an input",
    ),
    (
        "access log with the authorization",
        _access_format('{"requestId":"$context.requestId","a":"$context.authorizer.claims.email"}'),
        "reads a claim other than sub",
    ),
    (
        "access log with the e-mail claim name",
        _access_format('{"requestId":"$context.requestId","email":"x"}'),
        "may hold a header, a token or an input",
    ),
    ("access log not JSON", _access_format("$context.requestId"), "the access log format is not JSON"),
    ("access log without request id", _access_format('{"status":"$context.status"}'), "has no request id"),
    (
        "access log to another group",
        _set(lambda t: _api_props(t)["AccessLogSetting"], "DestinationArn", "arn"),
        "does not go to ApiAccessLogGroup",
    ),
    ("execution log INFO", _set(_setting, "LoggingLevel", "INFO"), "the execution log level is not ERROR"),
    ("data trace on", _set(_setting, "DataTraceEnabled", True), "data trace is not off"),
    ("no stage metrics", _set(_setting, "MetricsEnabled", False), "stage metrics are not on"),
    ("literal throttle", _set(_setting, "ThrottlingRateLimit", 100), "the throttle rate is not the parameter"),
    ("literal burst", _set(_setting, "ThrottlingBurstLimit", 100), "the throttle burst is not the parameter"),
    ("a cache", _set(_setting, "CachingEnabled", True), "a cache is not designed"),
    ("tracing literal", _set(_api_props, "TracingEnabled", True), "tracing does not follow EnableXRay"),
]


@pytest.mark.parametrize(("label", "change", "expected"), API_MUTATIONS, ids=[m[0] for m in API_MUTATIONS])
def test_api_mutations_are_caught(api: Template, label: str, change: Callable[[Template], None], expected: str) -> None:
    problems = api_violations(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


def _response(response_type: str) -> Callable[[Template], dict[str, Any]]:
    return lambda t: _api_props(t)["GatewayResponses"][response_type]


def _body(response_type: str, text: str) -> Callable[[Template], None]:
    return lambda t: _response(response_type)(t)["ResponseTemplates"].update({"application/json": text})


RESPONSE_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    ("a response missing", lambda t: _api_props(t)["GatewayResponses"].pop("THROTTLED"), "gateway responses are"),
    (
        "an extra response",
        lambda t: _api_props(t)["GatewayResponses"].update({"MISSING_AUTHENTICATION_TOKEN": {}}),
        "gateway responses are",
    ),
    ("wrong status", _set(_response("THROTTLED"), "StatusCode", "500"), "THROTTLED: the status code"),
    (
        "status on a default response",
        _set(_response("DEFAULT_4XX"), "StatusCode", "400"),
        "DEFAULT_4XX: the status code",
    ),
    (
        "wildcard origin",
        lambda t: _response("UNAUTHORIZED")(t)["ResponseParameters"]["Headers"].update(
            {"Access-Control-Allow-Origin": "'*'"}
        ),
        "UNAUTHORIZED: the CORS origin",
    ),
    (
        "no origin header",
        lambda t: _response("BAD_REQUEST_BODY")(t)["ResponseParameters"]["Headers"].clear(),
        "BAD_REQUEST_BODY: the CORS origin",
    ),
    (
        "echoed error message",
        _body(
            "DEFAULT_5XX",
            '{"error":{"code":"INTERNAL_ERROR","message":$context.error.messageString,"request_id":"$context.requestId"}}',
        ),
        "echoes an error message",
    ),
    (
        "no request id",
        _body("THROTTLED", '{"error":{"code":"THROTTLED","message":"x","request_id":"1"}}'),
        "does not carry the request id",
    ),
    ("not JSON", _body("THROTTLED", "too many"), "the body is not valid JSON"),
    ("another shape", _body("THROTTLED", '{"message":"x","requestId":"$context.requestId"}'), "not the error shape"),
    (
        "another code",
        _body("THROTTLED", '{"error":{"code":"OTHER","message":"x","request_id":"$context.requestId"}}'),
        "the error code is",
    ),
    (
        "empty message",
        _body("THROTTLED", '{"error":{"code":"THROTTLED","message":" ","request_id":"$context.requestId"}}'),
        "the message is empty",
    ),
]


@pytest.mark.parametrize(("label", "change", "expected"), RESPONSE_MUTATIONS, ids=[m[0] for m in RESPONSE_MUTATIONS])
def test_gateway_response_mutations_are_caught(
    api: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = gateway_response_violations(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


TABLE_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    ("provisioned", _set(_prop_of("QuotaTable"), "BillingMode", "PROVISIONED"), "not on-demand"),
    ("no TTL", _pop(_prop_of("QuotaTable"), "TimeToLiveSpecification"), "no TTL"),
    ("no key", _pop(_prop_of("QuotaTable"), "SSESpecification"), "not encrypted"),
    ("owned key", _set(_prop_of("QuotaTable"), "SSESpecification", {"SSEEnabled": True}), "not encrypted"),
    (
        "literal protection",
        _set(_prop_of("QuotaTable"), "DeletionProtectionEnabled", False),
        "deletion protection does not follow",
    ),
    (
        "literal recovery",
        _set(_prop_of("QuotaTable"), "PointInTimeRecoverySpecification", {"PointInTimeRecoveryEnabled": False}),
        "PointInTimeRecoverySpecification does not follow",
    ),
    (
        "no insights",
        _pop(_prop_of("QuotaTable"), "ContributorInsightsSpecification"),
        "ContributorInsightsSpecification does not follow",
    ),
    (
        "condition on the wrong parameter",
        lambda t: t["Conditions"].update({"PitrEnabled": {"Fn::Equals": [{"Ref": "TableDeletionProtection"}, "true"]}}),
        "PitrEnabled: is not",
    ),
    ("retained", _set(_res("QuotaTable"), "DeletionPolicy", "Retain"), "the deletion and replace policies"),
    ("renamed", _set(_prop_of("QuotaTable"), "TableName", "quota"), "TableName does not follow"),
    (
        "another key",
        _set(_prop_of("QuotaTable"), "KeySchema", [{"AttributeName": "id", "KeyType": "HASH"}]),
        "the key is not user_hash",
    ),
    ("missing", lambda t: t["Resources"].pop("QuotaTable"), "QuotaTable is missing"),
]


@pytest.mark.parametrize(("label", "change", "expected"), TABLE_MUTATIONS, ids=[m[0] for m in TABLE_MUTATIONS])
def test_table_mutations_are_caught(
    api: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = table_violations(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


def _variables(t: Template) -> dict[str, Any]:
    return cast(dict[str, Any], _fn_props(t)["Environment"]["Variables"])


FUNCTION_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    ("reserved concurrency", _set(_fn_props, "ReservedConcurrentExecutions", 5), "reserved concurrency is not allowed"),
    ("outside the VPC", _pop(_fn_props, "VpcConfig"), "not in the private subnets"),
    (
        "another group",
        lambda t: _fn_props(t)["VpcConfig"].update({"SecurityGroupIds": ["sg-1"]}),
        "not in the private subnets",
    ),
    ("x86", _set(_fn_props, "Architectures", ["x86_64"]), "not python3.14 on arm64"),
    ("timeout over the integration", _set(_fn_props, "Timeout", 29), "not 512 MB and 28 s"),
    ("text logs", _set(_fn_props, "LoggingConfig", {"LogFormat": "Text"}), "logs are not JSON"),
    ("wrong handler", _set(_fn_props, "Handler", "handler.handler"), "the handler is not"),
    ("a missing variable", lambda t: _variables(t).pop("QUOTA_DAILY_LIMIT"), "missing ['QUOTA_DAILY_LIMIT']"),
    ("an extra variable", lambda t: _variables(t).update({"SOMETHING": "x"}), "extra ['SOMETHING']"),
    (
        "another endpoint name",
        lambda t: _variables(t).update({"HARNESS_ENDPOINT_NAME": "DEFAULT"}),
        "HARNESS_ENDPOINT_NAME is not",
    ),
    (
        "a wildcard origin variable",
        lambda t: _variables(t).update({"CORS_ALLOWED_ORIGIN": "*"}),
        "CORS_ALLOWED_ORIGIN is not",
    ),
    (
        "a literal client id",
        lambda t: _variables(t).update({"COGNITO_APP_CLIENT_ID": "abc"}),
        "COGNITO_APP_CLIENT_ID is not",
    ),
    (
        "a literal tool name",
        lambda t: _variables(t).update({"GATEWAY_TOOL_NAME": "calc___calculate"}),
        "GATEWAY_TOOL_NAME is not",
    ),
    ("another role", _set(_fn_props, "Role", "arn"), "the role is not ApiRole"),
]


@pytest.mark.parametrize(("label", "change", "expected"), FUNCTION_MUTATIONS, ids=[m[0] for m in FUNCTION_MUTATIONS])
def test_function_mutations_are_caught(
    api: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = function_violations(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


def _unconditional_xray(t: Template) -> None:
    statements_list = t["Resources"]["ApiRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    statements_list[:] = [e["Fn::If"][1] if "Fn::If" in e else e for e in statements_list]


ROLE_MUTATIONS: list[tuple[str, Callable[[Template], None], str]] = [
    (
        "harness on every resource",
        _set(_stmt("ApiRole", "InvokeHarness"), "Resource", "*"),
        "non-interface action on every resource",
    ),
    (
        "harness without the endpoint",
        _set(_stmt("ApiRole", "InvokeHarness"), "Resource", {"Ref": "HarnessArn"}),
        "the harness rights",
    ),
    (
        "gateway on every gateway",
        _set(_stmt("ApiRole", "InvokeGateway"), "Resource", "arn:aws:bedrock-agentcore:*:*:gateway/*"),
        "InvokeGateway is not limited",
    ),
    (
        "guardrail on every resource",
        _set(_stmt("ApiRole", "ApplyGuardrail"), "Resource", "*"),
        "non-interface action on every resource",
    ),
    (
        "table scan",
        _set(
            _stmt("ApiRole", "ReadAndWriteQuotaTable"),
            "Action",
            ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Scan"],
        ),
        "outside the designed set",
    ),
    (
        "table on every table",
        _set(_stmt("ApiRole", "ReadAndWriteQuotaTable"), "Resource", "arn:aws:dynamodb:*:*:table/*"),
        "the table rights",
    ),
    (
        "key without the service condition",
        _set(_stmt("ApiRole", "UseKeyForQuotaTable"), "Condition", {}),
        "UseKeyForQuotaTable is not",
    ),
    (
        "key on every key",
        _set(_stmt("ApiRole", "UseKeyForGuardrail"), "Resource", "*"),
        "non-interface action on every resource",
    ),
    (
        "key admin right",
        _set(_stmt("ApiRole", "UseKeyForGuardrail"), "Action", ["kms:Decrypt", "kms:CreateGrant"]),
        "outside the designed set",
    ),
    (
        "wide interface rights",
        _set(_stmt("ApiRole", "ManageNetworkInterfaces"), "Action", ["ec2:*"]),
        "outside the designed set",
    ),
    ("logs on every group", _set(_stmt("ApiRole", "WriteOwnLogs"), "Resource", "*"), "the log rights are not limited"),
    (
        "parameter read",
        _set(_stmt("ApiRole", "WriteOwnLogs"), "Action", ["logs:PutLogEvents", "ssm:GetParameter"]),
        "outside the designed set",
    ),
    (
        "queue right",
        _set(_stmt("ApiRole", "WriteOwnLogs"), "Action", ["logs:PutLogEvents", "sqs:SendMessage"]),
        "outside the designed set",
    ),
    ("a deny statement", _set(_stmt("ApiRole", "InvokeHarness"), "Effect", "Deny"), "is not an Allow"),
    (
        "an ARN with GetAtt",
        _set(_stmt("ApiRole", "ReadAndWriteQuotaTable"), "Resource", {"Fn::GetAtt": ["QuotaTable", "Arn"]}),
        "built with GetAtt",
    ),
    ("X-Ray without the condition", _unconditional_xray, "not conditional on EnableXRay"),
    ("no boundary", _pop(_res("ApiRole"), "Properties", "PermissionsBoundary"), "no permissions boundary"),
    (
        "trust without the account",
        lambda t: _res("ApiRole")(t)["Properties"]["AssumeRolePolicyDocument"]["Statement"][0].pop("Condition"),
        "does not carry aws:SourceAccount",
    ),
    (
        "hardcoded role name",
        _set(_prop_of("ApiRole"), "RoleName", "iamr-useast2-oecalc-ai-api-dev"),
        "RoleName does not follow",
    ),
    ("missing", lambda t: t["Resources"].pop("ApiRole"), "ApiRole is missing"),
]


@pytest.mark.parametrize(("label", "change", "expected"), ROLE_MUTATIONS, ids=[m[0] for m in ROLE_MUTATIONS])
def test_role_mutations_are_caught(
    api: Template, label: str, change: Callable[[Template], None], expected: str
) -> None:
    problems = role_violations(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


def test_a_key_right_without_a_key_policy_statement_is_caught(api: Template, nested_templates: Templates) -> None:
    bad = copy.deepcopy(nested_templates["security"])
    for _, body in resources(bad, "AWS::KMS::Key"):
        body["Properties"]["KeyPolicy"]["Statement"] = [
            s for s in body["Properties"]["KeyPolicy"]["Statement"] if s.get("Sid") != "QuotaTableUsers"
        ]
    problems = kms_mirror_violations(api, bad)
    assert any(
        "through dynamodb.${AWS::Region}.amazonaws.com has no matching key policy statement" in p for p in problems
    )


LOG_MUTATIONS: list[tuple[str, Callable[[Template], list[str]], Callable[[Template], None], str]] = [
    (
        "log group without retention",
        log_group_violations,
        _pop(_prop_of("ApiAccessLogGroup"), "RetentionInDays"),
        "no retention",
    ),
    (
        "log group without key",
        log_group_violations,
        _pop(_prop_of("ApiExecutionLogGroup"), "KmsKeyId"),
        "not encrypted",
    ),
    (
        "execution group of another stage",
        log_group_violations,
        _set(_prop_of("ApiExecutionLogGroup"), "LogGroupName", "API-Gateway-Execution-Logs_x/dev"),
        "ApiExecutionLogGroup: the log group name",
    ),
    (
        "a fourth group",
        log_group_violations,
        lambda t: t["Resources"].update({"More": {"Type": "AWS::Logs::LogGroup", "Properties": {}}}),
        "log groups are",
    ),
    ("TLS 1.0", domain_violations, _set(_prop_of("CustomDomain"), "SecurityPolicy", "TLS_1_0"), "TLS_1_2"),
    (
        "edge domain",
        domain_violations,
        _set(_prop_of("CustomDomain"), "EndpointConfiguration", {"Types": ["EDGE"]}),
        "CustomDomain: not Regional",
    ),
    (
        "literal certificate",
        domain_violations,
        _set(_prop_of("CustomDomain"), "RegionalCertificateArn", "arn"),
        "the name and the certificate are not the parameters",
    ),
    (
        "domain without condition",
        domain_violations,
        lambda t: t["Resources"]["CustomDomain"].pop("Condition"),
        "exists only with UseCustomDomain",
    ),
    (
        "mapping on a literal stage",
        domain_violations,
        _set(_prop_of("BasePathMapping"), "Stage", {"Ref": "EnvironmentType"}),
        "generated stage RestApiStage",
    ),
    (
        "mapping with a base path",
        domain_violations,
        _set(_prop_of("BasePathMapping"), "BasePath", "v1"),
        "generated stage RestApiStage",
    ),
    (
        "dns outside api-backends",
        domain_violations,
        _set(_prop_of("DnsNameParameter"), "Name", {"Fn::Sub": "/${Context}/other/dns-name"}),
        "not under api-backends",
    ),
    (
        "dns as secure string",
        domain_violations,
        _set(_prop_of("HostedZoneIdParameter"), "Type", "SecureString"),
        "not a plain String",
    ),
    (
        "dns without none",
        domain_violations,
        _set(_prop_of("DnsNameParameter"), "Value", {"Fn::GetAtt": ["CustomDomain", "RegionalDomainName"]}),
        "or none while the domain is off",
    ),
    (
        "web ACL always associated",
        domain_violations,
        lambda t: t["Resources"]["WebAclAssociation"].pop("Condition"),
        "optional association",
    ),
    (
        "web ACL on a literal stage",
        domain_violations,
        _set(_prop_of("WebAclAssociation"), "ResourceArn", "arn"),
        "optional association",
    ),
    ("alarm without OK action", alarm_violations, _pop(_prop_of("Api5xxAlarm"), "OKActions"), "alarm and OK actions"),
    (
        "alarm breaching on missing data",
        alarm_violations,
        _set(_prop_of("Api5xxAlarm"), "TreatMissingData", "breaching"),
        "missing data is not notBreaching",
    ),
    (
        "alarm on another stage",
        alarm_violations,
        _set(
            _prop_of("Api5xxAlarm"),
            "Dimensions",
            [{"Name": "ApiName", "Value": "x"}, {"Name": "Stage", "Value": "dev"}],
        ),
        "is not the API 5XXError",
    ),
    (
        "alarm on another function",
        alarm_violations,
        _set(_prop_of("ApiFunctionErrorsAlarm"), "Dimensions", [{"Name": "FunctionName", "Value": "f"}]),
        "is not the Lambda Errors",
    ),
    (
        "a metric the code never emits",
        alarm_violations,
        _set(_prop_of("ModelThrottlesAlarm"), "MetricName", "ModelThrottle"),
        "is not emitted by the code",
    ),
    (
        "another namespace",
        alarm_violations,
        _set(_prop_of("FlowAMismatchAlarm"), "Namespace", "OECalc/Other"),
        "namespace",
    ),
    (
        "a dimension the code does not emit",
        alarm_violations,
        _set(
            _prop_of("FlowAMismatchAlarm"),
            "Dimensions",
            [{"Name": "EnvType", "Value": {"Ref": "EnvironmentType"}}, {"Name": "Mode", "Value": "tool"}],
        ),
        "dimensions",
    ),
    ("a missing dimension", alarm_violations, _set(_prop_of("FlowAMismatchAlarm"), "Dimensions", []), "dimensions"),
    (
        "a literal environment dimension",
        alarm_violations,
        _set(_prop_of("ModelThrottlesAlarm"), "Dimensions", [{"Name": "EnvType", "Value": "dev"}]),
        "the EnvType dimension is not the environment",
    ),
    (
        "alarm reading another metric",
        alarm_violations,
        _set(_prop_of("ModelThrottlesAlarm"), "MetricName", "ToolFailure"),
        "reads 'ToolFailure'",
    ),
    (
        "a period of one minute",
        alarm_violations,
        _set(_prop_of("ApiFunctionThrottlesAlarm"), "Period", 60),
        "the period is not 5 minutes",
    ),
    (
        "a threshold of zero",
        alarm_violations,
        _set(_prop_of("ApiFunctionThrottlesAlarm"), "Threshold", 0),
        "no positive threshold",
    ),
    ("an alarm missing", alarm_violations, lambda t: t["Resources"].pop("GuardrailSpikeAlarm"), "alarms are"),
    (
        "hardcoded alarm name",
        alarm_violations,
        _set(_prop_of("ApiFunctionThrottlesAlarm"), "AlarmName", "alrm-x"),
        "AlarmName does not follow",
    ),
    (
        "failures alarm without the extraction metric",
        alarm_violations,
        lambda t: _prop_of("ModelFailuresAlarm")(t).update(
            {"Metrics": [m for m in _prop_of("ModelFailuresAlarm")(t)["Metrics"] if m["Id"] != "extraction"]}
        ),
        "the expression uses",
    ),
    (
        "spike alarm without a stage",
        alarm_violations,
        lambda t: _prop_of("GuardrailSpikeAlarm")(t).update(
            {"Metrics": [m for m in _prop_of("GuardrailSpikeAlarm")(t)["Metrics"] if m["Id"] != "model_output"]}
        ),
        "the expression uses",
    ),
    (
        "spike alarm with an unknown stage",
        alarm_violations,
        lambda t: _prop_of("GuardrailSpikeAlarm")(t)["Metrics"][1]["MetricStat"]["Metric"]["Dimensions"][1].update(
            {"Value": "both"}
        ),
        "dimension Stage value",
    ),
    (
        "expression without fill",
        alarm_violations,
        lambda t: _prop_of("ModelFailuresAlarm")(t)["Metrics"][0].update({"Expression": "model + extraction"}),
        "is not filled with zero",
    ),
    (
        "two returned series",
        alarm_violations,
        lambda t: _prop_of("ModelFailuresAlarm")(t)["Metrics"][1].pop("ReturnData"),
        "not one returned expression",
    ),
    (
        "a query on another group",
        query_violations,
        _set(_prop_of("QueryByMode"), "LogGroupNames", ["x"]),
        "does not read ApiLogGroup",
    ),
    (
        "a query with a literal name",
        query_violations,
        _set(_prop_of("QueryByMode"), "Name", "by-mode"),
        "the name is not",
    ),
    ("a query missing", query_violations, lambda t: t["Resources"].pop("QueryByMode"), "queries are"),
    (
        "a bucket",
        contents_violations,
        lambda t: t["Resources"].update({"Bucket": {"Type": "AWS::S3::Bucket"}}),
        "does not belong in the api stack",
    ),
    (
        "a usage plan",
        contents_violations,
        lambda t: t["Resources"].update({"Plan": {"Type": "AWS::ApiGateway::UsagePlan"}}),
        "does not belong in the api stack",
    ),
    (
        "an API key",
        contents_violations,
        lambda t: t["Resources"].update({"Key": {"Type": "AWS::ApiGateway::ApiKey"}}),
        "does not belong in the api stack",
    ),
    (
        "a secret",
        contents_violations,
        lambda t: t["Resources"].update({"Secret": {"Type": "AWS::SecretsManager::Secret"}}),
        "does not belong in the api stack",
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
        lambda t: t["Outputs"]["ApiId"].update({"Export": {"Name": "x"}}),
        "has an Export",
    ),
    (
        "a literal Region",
        contents_violations,
        lambda t: t["Resources"]["QuotaTable"]["Properties"].update({"TableName": "tb-useast2"}),
        "template holds useast2",
    ),
    (
        "a literal account",
        contents_violations,
        lambda t: t["Resources"]["QuotaTable"]["Properties"].update({"TableName": "tb-123456789012"}),
        "literal account id",
    ),
]


@pytest.mark.parametrize(("label", "check", "change", "expected"), LOG_MUTATIONS, ids=[m[0] for m in LOG_MUTATIONS])
def test_other_mutations_are_caught(
    api: Template, label: str, check: Callable[[Template], list[str]], change: Callable[[Template], None], expected: str
) -> None:
    problems = check(_mutated(api, change))
    assert any(expected in p for p in problems), (label, problems)


# --------------------------------------------------------------------------------------------------------------
# Cross-template rules: planted defects on a mutated copy of the whole tree
# --------------------------------------------------------------------------------------------------------------


def _tree(all_templates: Templates) -> Templates:
    return copy.deepcopy(all_templates)


def _add_statement(templates: Templates, statement: dict[str, Any]) -> None:
    templates["api"]["Resources"]["ApiRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"].append(
        statement
    )


CROSS_MUTATIONS: list[tuple[str, str, Callable[[Templates], None], str]] = [
    (
        "secrets_manager",
        "a secret resource",
        lambda t: t["scheduler"]["Resources"].update({"S": {"Type": "AWS::SecretsManager::Secret"}}),
        "S is a Secrets Manager resource",
    ),
    (
        "secrets_manager",
        "a secret action in a role",
        lambda t: _add_statement(t, {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}),
        "allows secretsmanager:GetSecretValue",
    ),
    (
        "parameter_reads",
        "GetParameter in the api role",
        lambda t: _add_statement(t, {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "*"}),
        "allows ssm:GetParameter",
    ),
    (
        "parameter_reads",
        "GetParametersByPath in the scheduler role",
        lambda t: t["scheduler"]["Resources"]["NatSchedulerRole"]["Properties"]["Policies"][0]["PolicyDocument"][
            "Statement"
        ].append({"Effect": "Allow", "Action": ["ssm:GetParametersByPath"], "Resource": "*"}),
        "allows ssm:GetParametersByPath",
    ),
    (
        "parameter_reads",
        "ssm wildcard",
        lambda t: _add_statement(t, {"Effect": "Allow", "Action": "ssm:*", "Resource": "*"}),
        "allows ssm:*",
    ),
    (
        "wide_key_or_iam",
        "kms star on every key",
        lambda t: _add_statement(t, {"Effect": "Allow", "Action": "kms:*", "Resource": "*"}),
        "allows kms:* on every resource",
    ),
    (
        "wide_key_or_iam",
        "iam star on every resource",
        lambda t: _add_statement(t, {"Effect": "Allow", "Action": ["iam:*"], "Resource": ["*"]}),
        "allows iam:* on every resource",
    ),
    (
        "wide_key_or_iam",
        "a bare wildcard in the key policy",
        lambda t: t["security"]["Resources"]["KeyDev"]["Properties"]["KeyPolicy"]["Statement"].append(
            {"Effect": "Allow", "Principal": {"AWS": "x"}, "Action": "*", "Resource": "*"}
        ),
        "allows * on every resource",
    ),
    (
        "credential_environment",
        "a token variable",
        lambda t: t["api"]["Resources"]["ApiFunction"]["Properties"]["Environment"]["Variables"].update(
            {"ID_TOKEN": "x"}
        ),
        "ApiFunction has the environment variable ID_TOKEN",
    ),
    (
        "credential_environment",
        "a password variable in Globals",
        lambda t: t["scheduler"].update(
            {"Globals": {"Function": {"Environment": {"Variables": {"DB_PASSWORD": "x"}}}}}
        ),
        "Globals has the environment variable DB_PASSWORD",
    ),
    (
        "credential_environment",
        "an api key variable",
        lambda t: t["scheduler"]["Resources"]["NatSchedulerFunction"]["Properties"]["Environment"]["Variables"].update(
            {"APIKEY": "x"}
        ),
        "has the environment variable APIKEY",
    ),
    (
        "ssm_parameters",
        "a parameter elsewhere",
        lambda t: t["scheduler"]["Resources"].update(
            {
                "P": {
                    "Type": "AWS::SSM::Parameter",
                    "Properties": {"Name": {"Fn::Sub": "/${Context}/other"}, "Type": "String", "Value": "x"},
                }
            }
        ),
        "P is not under",
    ),
    (
        "ssm_parameters",
        "a secure string",
        lambda t: _props_of(t["api"], "DnsNameParameter").update({"Type": "SecureString"}),
        "DnsNameParameter is not a plain String",
    ),
]


def _props_of(template: Template, logical_id: str) -> dict[str, Any]:
    return template["Resources"][logical_id]["Properties"]  # type: ignore[no-any-return]


@pytest.mark.parametrize(
    ("rule", "label", "change", "expected"), CROSS_MUTATIONS, ids=[f"{m[0]}-{m[1]}" for m in CROSS_MUTATIONS]
)
def test_cross_template_mutations_are_caught(
    all_templates: Templates, rule: str, label: str, change: Callable[[Templates], None], expected: str
) -> None:
    bad = _tree(all_templates)
    change(bad)
    problems = ACROSS[rule](bad)
    assert any(expected in p for p in problems), (label, problems)


def test_a_deny_statement_is_not_a_wide_allow(all_templates: Templates) -> None:
    bad = _tree(all_templates)
    _add_statement(bad, {"Effect": "Deny", "Action": "kms:*", "Resource": "*"})
    assert no_wide_key_or_iam_violations(bad) == []

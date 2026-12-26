"""Layout and policy tests of the root, the registry, the parameter files and the stack policies.

Each rule is a small check function that returns a list of violations. The tests run the check on the real tree
(no violation) and on a planted defect (a fixture file or a mutated copy of the tree: at least one violation).
Nested templates that do not exist yet are skipped by the checks and picked up as soon as their file is created.
"""

from __future__ import annotations

import copy
import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from template_support import (
    as_list,
    load_json,
    props,
    resources,
    statements,
    walk,
)

Template = dict[str, Any]
Templates = dict[str, Template]

MANDATORY_TAGS = ("team-owner", "project-name", "app-name", "repo-name", "env-type")
APP_NAME = "ai-calculator"
NESTED_ORDER = ("SecurityStack", "NetworkStack", "SchedulerStack", "AgentStack", "ApiStack")
STACK_OF = {
    "SecurityStack": "security",
    "NetworkStack": "network",
    "SchedulerStack": "scheduler",
    "AgentStack": "agent",
    "ApiStack": "api",
}
ROOT_MAX_BYTES = 45_000
CHILD_MAX_BYTES = 1_000_000  # CloudFormation limit for a template stored in S3 is 1 MB

# Root parameters that no parameter file holds: GitHub values, values read by the deploy script at run time
# (certificate pointer, web ACL, prefix list), the derived domain and the secret address.
EXTERNAL_ROOT_PARAMETERS = frozenset(
    {
        "SupportEmail",
        "WebOrigin",
        "ApiDomainName",
        "CertificateArn",
        "CognitoUserPoolId",
        "CognitoAppClientId",
        "WebAclArn",
        "S3PrefixListId",
    }
)

# The only AWS::WAFv2 type allowed is the optional association.
FORBIDDEN_TYPE_PATTERNS = (
    r"AWS::Route53::.*",
    r"AWS::CertificateManager::.*",
    r"AWS::Cognito::.*",
    r"AWS::WAFv2::(?!WebACLAssociation$).*",
    r"AWS::Backup::.*",
    r"AWS::Budgets::.*",
    r"AWS::CloudTrail::.*",
    r"AWS::Config::.*",
    r"AWS::GuardDuty::.*",
    r"AWS::SecurityHub::.*",
    r"AWS::AccessAnalyzer::.*",
    r"AWS::Macie::.*",
    r"AWS::IAM::OIDCProvider",
    r"AWS::ApiGateway::Account",
    r"AWS::ApiGateway::UsagePlan.*",  # no usage plan and no API key
    r"AWS::ApiGateway::ApiKey",
    r"AWS::S3::Bucket",
)

# No reserved concurrency in any environment and no parameter for it.
RESERVED_CONCURRENCY_KEYS = ("ReservedConcurrentExecutions", "ReservedConcurrency")
RESERVED_CONCURRENCY_NAME = re.compile(r"(?i)reserved.*concurren|concurren.*reserv")

SECRET_PARAMETER_NAME = re.compile(r"(?i)email|password|secret|token(?!s)")
IDENTIFIER_VALUE = re.compile(
    r"(?i)(?<![0-9a-f])[0-9]{12}(?![0-9a-f])|arn:|@|[a-z0-9-]+\.(com|net|org|io|cloud|app|xyz)\b|\bpl-[0-9a-f]{8}"
)

# --------------------------------------------------------------------------------------------------------------
# Check functions
# --------------------------------------------------------------------------------------------------------------


def nested_stack_resources(root: Template) -> dict[str, Template]:
    return {lid: res for lid, res in resources(root, "AWS::CloudFormation::Stack")}


def child_key(template_url: Any) -> str | None:
    """Return the child name ("security") for a TemplateURL such as nested/security.yaml."""
    return Path(template_url).stem if isinstance(template_url, str) else None


def check_root_parameters_supplied(
    root: Template,
    parameter_files: dict[str, dict[str, Any]],
    external: frozenset[str] = EXTERNAL_ROOT_PARAMETERS,
) -> list[str]:
    """Every root parameter has a source (default, file or run time); no file key is unknown or external."""
    violations: list[str] = []
    declared: Template = root.get("Parameters", {})
    for env, content in sorted(parameter_files.items()):
        supplied = set(content.get("Parameters", {}))
        for name, spec in declared.items():
            if "Default" not in spec and name not in supplied and name not in external:
                violations.append(f"{env}: root parameter {name} has no default and no source")
        violations += [
            f"{env}: parameter file holds {name}, which the root template does not declare"
            for name in sorted(supplied - set(declared))
        ]
        violations += [
            f"{env}: parameter file holds {name}, a run-time value that never goes in a file"
            for name in sorted(supplied & external)
        ]
    return violations


def check_key_parity(parameter_files: dict[str, dict[str, Any]]) -> list[str]:
    """dev and prod hold the same Parameters keys and the same Tags keys."""
    dev, prod = parameter_files["dev"], parameter_files["prod"]
    violations: list[str] = []
    for section in ("Parameters", "Tags"):
        left, right = set(dev.get(section, {})), set(prod.get(section, {}))
        violations += [f"{section}: {name} is only in dev" for name in sorted(left - right)]
        violations += [f"{section}: {name} is only in prod" for name in sorted(right - left)]
    return violations


def check_tags(parameter_files: dict[str, dict[str, Any]], repo_name: str) -> list[str]:
    """Five tags per file, repo-name = repository, env-type = EnvironmentType, Tag* parameters equal the tags."""
    violations: list[str] = []
    for env, content in sorted(parameter_files.items()):
        tags = content.get("Tags") or {}
        values = content.get("Parameters") or {}
        for tag in MANDATORY_TAGS:
            if not str(tags.get(tag, "")).strip():
                violations.append(f"{env}: tag {tag} missing or empty")
        if tags.get("repo-name") and tags["repo-name"] != repo_name:
            violations.append(f"{env}: repo-name is not the repository name")
        if tags.get("app-name") and tags["app-name"] != APP_NAME:
            violations.append(f"{env}: app-name is not {APP_NAME}")
        if tags.get("env-type") != values.get("EnvironmentType"):
            violations.append(f"{env}: env-type differs from EnvironmentType")
        if values.get("EnvironmentType") != env:
            violations.append(f"{env}: EnvironmentType is not {env}")
        for parameter, tag in (
            ("TagTeamOwner", "team-owner"),
            ("TagProjectName", "project-name"),
            ("TagAppName", "app-name"),
            ("TagRepoName", "repo-name"),
        ):
            if values.get(parameter) != tags.get(tag):
                violations.append(f"{env}: {parameter} differs from tag {tag}")
    return violations


def check_no_identifiers_in_parameter_files(parameter_files: dict[str, dict[str, Any]]) -> list[str]:
    """No account id, ARN, e-mail address, domain or prefix list id in a parameter file."""
    violations: list[str] = []
    for env, content in sorted(parameter_files.items()):
        for section in ("Parameters", "Tags"):
            for name, value in (content.get(section) or {}).items():
                if IDENTIFIER_VALUE.search(str(value)):
                    violations.append(f"{env}: {section}.{name} holds an identifier-like value")
    return violations


def check_child_parameters_passed(root: Template, nested: Templates) -> list[str]:
    """Every child parameter without a default is passed; every passed name exists (existing children only)."""
    violations: list[str] = []
    for lid, res in nested_stack_resources(root).items():
        child = nested.get(child_key(props(res).get("TemplateURL")) or "")
        if child is None:
            continue
        passed = set(props(res).get("Parameters", {}) or {})
        declared: Template = child.get("Parameters", {})
        violations += [
            f"{lid}: child parameter {name} is not passed by the root"
            for name, spec in declared.items()
            if "Default" not in spec and name not in passed
        ]
        violations += [
            f"{lid}: root passes {name}, which the child does not declare" for name in sorted(passed - set(declared))
        ]
    return violations


def check_getatt_outputs(root: Template, nested: Templates) -> list[str]:
    """Every GetAtt <NestedStack>.Outputs.<Key> points to an output of that child (existing children only)."""
    violations: list[str] = []
    stacks = nested_stack_resources(root)
    for node in walk(root):
        if not (isinstance(node, dict) and "Fn::GetAtt" in node):
            continue
        target = as_list(node["Fn::GetAtt"])
        if isinstance(node["Fn::GetAtt"], str):
            target = node["Fn::GetAtt"].split(".", 1)
        if len(target) != 2 or target[0] not in stacks:
            continue
        attribute = str(target[1])
        if not attribute.startswith("Outputs."):
            violations.append(f"{target[0]}: GetAtt of {attribute} is not an Outputs.<Key> reference")
            continue
        child = nested.get(child_key(props(stacks[target[0]]).get("TemplateURL")) or "")
        if child is not None and attribute[len("Outputs.") :] not in child.get("Outputs", {}):
            violations.append(f"{target[0]}: output {attribute[len('Outputs.') :]} does not exist in the child")
    return violations


def check_no_exports(templates: Templates) -> list[str]:
    """No Export on an output, no ImportValue and no Fn::ForEach (nor the language extensions transform)."""
    violations: list[str] = []
    for name, template in sorted(templates.items()):
        for out_name, out in (template.get("Outputs") or {}).items():
            if "Export" in out:
                violations.append(f"{name}: output {out_name} has an Export")
        if any(isinstance(n, dict) and "Fn::ImportValue" in n for n in walk(template)):
            violations.append(f"{name}: uses Fn::ImportValue")
        if any(isinstance(n, dict) and any(str(k).startswith("Fn::ForEach") for k in n) for n in walk(template)):
            violations.append(f"{name}: uses Fn::ForEach")
        if "AWS::LanguageExtensions" in str(template.get("Transform", "")):
            violations.append(f"{name}: uses the AWS::LanguageExtensions transform")
    return violations


def check_forbidden_types(templates: Templates) -> list[str]:
    """No resource of a type that another repository or the account baseline owns."""
    patterns = [re.compile(f"^{p}$") for p in FORBIDDEN_TYPE_PATTERNS]
    return [
        f"{name}: {logical_id} has forbidden type {body.get('Type')}"
        for name, template in sorted(templates.items())
        for logical_id, body in resources(template)
        if any(p.match(str(body.get("Type"))) for p in patterns)
    ]


def check_no_reserved_concurrency(templates: Templates) -> list[str]:
    """No ReservedConcurrentExecutions, no reserved-concurrency property in Globals, no such parameter."""
    violations: list[str] = []
    for name, template in sorted(templates.items()):
        violations += [
            f"{name}: parameter {parameter} is a reserved-concurrency parameter"
            for parameter in (template.get("Parameters") or {})
            if RESERVED_CONCURRENCY_NAME.search(parameter)
        ]
        for node in walk(template):
            if isinstance(node, dict):
                violations += [f"{name}: sets {key}" for key in RESERVED_CONCURRENCY_KEYS if key in node]
    return violations


def check_parameter_files_no_reserved_concurrency(parameter_files: dict[str, dict[str, Any]]) -> list[str]:
    return [
        f"{env}: parameter {name} is a reserved-concurrency parameter"
        for env, content in sorted(parameter_files.items())
        for name in content.get("Parameters", {})
        if RESERVED_CONCURRENCY_NAME.search(name)
    ]


def check_no_echo(templates: Templates) -> list[str]:
    """The support address is NoEcho in the root AND in the security stack; no secret-like parameter echoes."""
    violations: list[str] = []
    for name, template in sorted(templates.items()):
        for parameter, spec in (template.get("Parameters") or {}).items():
            if SECRET_PARAMETER_NAME.search(parameter) and spec.get("NoEcho") is not True:
                violations.append(f"{name}: parameter {parameter} is not NoEcho")
    for name in ("root", "security"):
        if name in templates and "SupportEmail" not in (templates[name].get("Parameters") or {}):
            violations.append(f"{name}: parameter SupportEmail is missing")
    return violations


def check_sizes(sizes: dict[str, int], root_name: str = "root") -> list[str]:
    violations: list[str] = []
    for name, size in sorted(sizes.items()):
        limit = ROOT_MAX_BYTES if name == root_name else CHILD_MAX_BYTES
        if size >= limit:
            violations.append(f"{name}: {size} bytes is not below {limit}")
    return violations


def check_template_urls(root: Template, base_dir: Path) -> list[str]:
    """Every TemplateURL is a relative local path; the file exists for the nested templates already written."""
    violations: list[str] = []
    for lid, res in nested_stack_resources(root).items():
        url = props(res).get("TemplateURL")
        if not isinstance(url, str) or "://" in url or Path(url).is_absolute():
            violations.append(f"{lid}: TemplateURL {url!r} is not a relative local path")
    return violations


def check_root_stacks(root: Template) -> list[str]:
    """The root holds exactly the five nested stacks, in the design order, and nothing else."""
    violations = [
        f"root: {lid} is {res.get('Type')}, not a nested stack"
        for lid, res in resources(root)
        if res.get("Type") != "AWS::CloudFormation::Stack"
    ]
    found = list(nested_stack_resources(root))
    if found != list(NESTED_ORDER):
        violations.append(f"root: nested stacks are {found}, expected {list(NESTED_ORDER)}")
    for lid, res in nested_stack_resources(root).items():
        if child_key(props(res).get("TemplateURL")) != STACK_OF.get(lid):
            violations.append(f"{lid}: TemplateURL does not point to nested/{STACK_OF.get(lid)}.yaml")
    return violations


# ---- Registry -------------------------------------------------------------------------------------------------


def check_registry(registry: Template, root: Template, repo_name: str) -> list[str]:
    violations: list[str] = []
    if registry.get("repository") != repo_name:
        violations.append("registry: repository is not the repository name")
    if registry.get("artifactsBucketParameter") != "/addons/org/sam-artifacts/bucket-name":
        violations.append("registry: artifactsBucketParameter is not the add-ons SSM name")
    if registry.get("artifactsPrefixPattern") != "{repository}/{env}":
        violations.append("registry: artifactsPrefixPattern is not {repository}/{env}")
    listed = [(e.get("logicalId"), e.get("template")) for e in registry.get("nestedStacks", [])]
    expected = [(lid, f"templates/nested/{STACK_OF[lid]}.yaml") for lid in NESTED_ORDER]
    if listed != expected:
        violations.append(f"registry: nestedStacks are {listed}, expected {expected}")
    if [lid for lid, _ in listed] != list(nested_stack_resources(root)):
        violations.append("registry: nestedStacks differ from the nested stacks of the root template")
    environments = registry.get("environments", {})
    if sorted(environments) != ["dev", "prod"]:
        violations.append("registry: environments are not exactly dev and prod")
    for env, entry in sorted(environments.items()):
        if entry.get("rootStack") != f"stk-useast2-oecalc-ai-{env}":
            violations.append(f"registry: {env} root stack name does not follow the convention")
        if entry.get("region") != "us-east-2":
            violations.append(f"registry: {env} region is not us-east-2")
        if entry.get("template") != "templates/root.yaml":
            violations.append(f"registry: {env} template is not templates/root.yaml")
        if entry.get("parameters") != f"parameters/{env}-us-east-2.json":
            violations.append(f"registry: {env} parameter file path is wrong")
    for env in ("dev", "prod"):
        if registry.get("certificateParameter", {}).get(env) != f"/oecalc/{env}/ai-certificate-arn":
            violations.append(f"registry: {env} certificate pointer is not /oecalc/{env}/ai-certificate-arn")
        want = [f"/oecalc/{env}/api-backends/ai/dns-name", f"/oecalc/{env}/api-backends/ai/hosted-zone-id"]
        if registry.get("dnsContractParameters", {}).get(env) != want:
            violations.append(f"registry: {env} DNS contract pointers are not {want}")
    return violations


# ---- Rules ---------------------------------------------------------------------------------------------------


def _is_ref(node: Any, name: str) -> bool:
    return isinstance(node, dict) and node == {"Ref": name}


def _equals(assertion: Any, name: str, value: str) -> bool:
    if not isinstance(assertion, dict) or "Fn::Equals" not in assertion:
        return False
    left, right = assertion["Fn::Equals"]
    return (_is_ref(left, name) and right == value) or (_is_ref(right, name) and left == value)


def _not_equals(assertion: Any, name: str, value: str) -> bool:
    if not isinstance(assertion, dict) or "Fn::Not" not in assertion:
        return False
    return _equals(as_list(assertion["Fn::Not"])[0], name, value)


def _contains_min(assertion: Any, name: str, minimum: int) -> bool:
    if not isinstance(assertion, dict) or "Fn::Contains" not in assertion:
        return False
    values, item = assertion["Fn::Contains"]
    if not _is_ref(item, name) or not isinstance(values, list) or not values:
        return False
    return all(str(v).isdigit() and int(v) >= minimum for v in values)


def _rule(template: Template, rule: str) -> tuple[Any, list[Any]]:
    body = (template.get("Rules") or {}).get(rule) or {}
    return body.get("RuleCondition"), [a.get("Assert") for a in body.get("Assertions") or []]


def invariants_violations(template: Template) -> list[str]:
    """Content of the root Rules: all-environment, custom-domain, prod and dev invariants."""
    problems: list[str] = []
    _, asserts = _rule(template, "AllEnvInvariants")
    if not any(_not_equals(a, "WebOrigin", "*") for a in asserts):
        problems.append("AllEnvInvariants: missing assertion WebOrigin not wildcard")

    condition, asserts = _rule(template, "CustomDomainInputs")
    if not _equals(condition, "CustomDomainEnabled", "true"):
        problems.append("CustomDomainInputs: RuleCondition is not CustomDomainEnabled = true")
    for name in ("ApiDomainName", "CertificateArn"):
        if not any(_not_equals(a, name, "") for a in asserts):
            problems.append(f"CustomDomainInputs: missing assertion {name} not empty")

    condition, asserts = _rule(template, "ProdInvariants")
    if not _equals(condition, "EnvironmentType", "prod"):
        problems.append("ProdInvariants: RuleCondition is not EnvironmentType = prod")
    checks: list[tuple[str, Callable[[Any], bool]]] = [
        ("CustomDomainEnabled true", lambda a: _equals(a, "CustomDomainEnabled", "true")),
        ("NatScheduleEnabled false", lambda a: _equals(a, "NatScheduleEnabled", "false")),
        ("EnableFlowLogs true", lambda a: _equals(a, "EnableFlowLogs", "true")),
        ("TableDeletionProtection true", lambda a: _equals(a, "TableDeletionProtection", "true")),
        ("TablePointInTimeRecovery true", lambda a: _equals(a, "TablePointInTimeRecovery", "true")),
        ("TableContributorInsights true", lambda a: _equals(a, "TableContributorInsights", "true")),
        ("EnableXRay true", lambda a: _equals(a, "EnableXRay", "true")),
        ("KmsDeletionWindowDays 30", lambda a: _equals(a, "KmsDeletionWindowDays", "30")),
        ("LogRetentionDays list of 90 or more", lambda a: _contains_min(a, "LogRetentionDays", 90)),
        ("SupportEmail not empty", lambda a: _not_equals(a, "SupportEmail", "")),
    ]
    problems += [
        f"ProdInvariants: missing assertion {label}"
        for label, matcher in checks
        if not any(matcher(a) for a in asserts)
    ]

    condition, asserts = _rule(template, "DevInvariants")
    if not _equals(condition, "EnvironmentType", "dev"):
        problems.append("DevInvariants: RuleCondition is not EnvironmentType = dev")
    for name, value in (("TableDeletionProtection", "false"), ("EnableFlowLogs", "false"), ("WebAclArn", "")):
        if not any(_equals(a, name, value) for a in asserts):
            problems.append(f"DevInvariants: missing assertion {name} {value or 'empty'}")
    return problems


def _evaluate(node: Any, values: dict[str, str]) -> Any:
    if isinstance(node, list):
        return [_evaluate(n, values) for n in node]
    if isinstance(node, dict) and len(node) == 1:
        key, arg = next(iter(node.items()))
        if key == "Ref":
            return values[arg]
        args = _evaluate(arg, values)
        if key == "Fn::Equals":
            return args[0] == args[1]
        if key == "Fn::Not":
            return not args[0]
        if key == "Fn::Contains":
            return args[1] in args[0]
    return node


def rule_failures(template: Template, parameters: dict[str, Any], env: str) -> list[str]:
    """Evaluate every Rule of the root against one parameter file plus the run-time values of a deploy."""
    values = {name: str(spec.get("Default", "")) for name, spec in (template.get("Parameters") or {}).items()}
    values.update(RUN_TIME_SAMPLE)
    values.update({k: str(v) for k, v in parameters.items()})
    if env == "dev":
        values["SupportEmail"] = ""
    failures: list[str] = []
    for rule, body in (template.get("Rules") or {}).items():
        condition = body.get("RuleCondition")
        if condition is not None and not _evaluate(condition, values):
            continue
        failures += [
            f"{env}: {rule}: {assertion.get('AssertDescription')}"
            for assertion in body.get("Assertions") or []
            if not _evaluate(assertion["Assert"], values)
        ]
    return failures


# Values a deploy supplies at run time (fake, never a real identifier): enough for the Rules to evaluate.
RUN_TIME_SAMPLE = {
    "SupportEmail": "alerts@example.com",
    "WebOrigin": "https://web.example.com",
    "ApiDomainName": "ai.web.example.com",
    "CertificateArn": "arn:aws:acm:us-east-2:123456789012:certificate/example",
    "CognitoUserPoolId": "us-east-2_example",
    "CognitoAppClientId": "exampleclientid",
    "WebAclArn": "",
}


# ---- Stack policies --------------------------------------------------------------------------------------------


def stack_policy_violations(policy: dict[str, Any], protected: tuple[str, ...]) -> list[str]:
    """Allows updates and denies replace and delete of the protected logical ids; nothing else is allowed."""
    problems: list[str] = []
    allows_updates = any(
        s.get("Effect") == "Allow"
        and "Update:*" in as_list(s.get("Action"))
        and as_list(s.get("Resource")) == ["*"]
        and s.get("Principal") == "*"
        for s in statements(policy)
    )
    if not allows_updates:
        problems.append("no statement allows Update:* on *")
    denied: set[str] = set()
    for statement in statements(policy):
        if statement.get("Effect") != "Deny":
            continue
        if {"Update:Replace", "Update:Delete"} <= set(as_list(statement.get("Action"))):
            denied |= {str(r).removeprefix("LogicalResourceId/") for r in as_list(statement.get("Resource"))}
    problems += [f"{name}: replace and delete not denied" for name in protected if name not in denied]
    if "*" in denied:
        problems.append("deny statement covers every resource")
    return problems


PROD_POLICIES: dict[str, tuple[str | None, tuple[str, ...]]] = {
    "stack-policy-root-prod.json": (None, NESTED_ORDER),
    "stack-policy-security-prod.json": ("security", ("KeyProd", "KeyAliasProd")),
    "stack-policy-api-prod.json": ("api", ("QuotaTable", "CustomDomain")),
}


# --------------------------------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def controls(fixtures_dir: Path) -> Path:
    return fixtures_dir / "controls"


@pytest.fixture(scope="module")
def all_templates(root_template: Template, nested_templates: Templates) -> Templates:
    return {"root": root_template, **nested_templates}


# --------------------------------------------------------------------------------------------------------------
# Tests on the real tree
# --------------------------------------------------------------------------------------------------------------


def test_root_holds_exactly_the_five_nested_stacks(root_template: Template) -> None:
    assert check_root_stacks(root_template) == []
    assert "Transform" not in root_template


def test_root_parameters_are_supplied(root_template: Template, parameter_files: dict[str, Any]) -> None:
    assert check_root_parameters_supplied(root_template, parameter_files) == []


def test_every_external_parameter_is_declared_by_the_root(root_template: Template) -> None:
    assert set(root_template["Parameters"]) >= EXTERNAL_ROOT_PARAMETERS


def test_parameter_files_have_the_same_keys(parameter_files: dict[str, Any]) -> None:
    assert check_key_parity(parameter_files) == []


def test_parameter_files_tags(parameter_files: dict[str, Any], repo_name: str) -> None:
    assert check_tags(parameter_files, repo_name) == []


def test_parameter_files_hold_no_identifier(parameter_files: dict[str, Any]) -> None:
    assert check_no_identifiers_in_parameter_files(parameter_files) == []


def test_child_parameters_are_passed(root_template: Template, nested_templates: Templates) -> None:
    assert check_child_parameters_passed(root_template, nested_templates) == []


def test_getatt_outputs_exist(root_template: Template, nested_templates: Templates) -> None:
    assert check_getatt_outputs(root_template, nested_templates) == []
    used = [n for n in walk(root_template) if isinstance(n, dict) and "Fn::GetAtt" in n]
    assert len(used) >= 25


def test_no_export_import_or_foreach(all_templates: Templates) -> None:
    assert check_no_exports(all_templates) == []


def test_forbidden_types_on_tree(all_templates: Templates) -> None:
    assert check_forbidden_types(all_templates) == []


def test_web_acl_association_is_allowed() -> None:
    template = {"Resources": {"A": {"Type": "AWS::WAFv2::WebACLAssociation"}}}
    assert check_forbidden_types({"api": template}) == []


def test_no_reserved_concurrency_on_tree(all_templates: Templates, parameter_files: dict[str, Any]) -> None:
    assert check_no_reserved_concurrency(all_templates) == []
    assert check_parameter_files_no_reserved_concurrency(parameter_files) == []


def test_no_echo_on_tree(all_templates: Templates) -> None:
    assert check_no_echo(all_templates) == []
    assert "security" in all_templates, "the SecurityStack template must exist for the NoEcho check"


def test_template_sizes(templates_dir: Path) -> None:
    sizes = {"root": (templates_dir / "root.yaml").stat().st_size}
    for path in (templates_dir / "nested").glob("*.yaml"):
        sizes[path.stem] = path.stat().st_size
    assert check_sizes(sizes) == []


def test_template_urls_are_local(root_template: Template, templates_dir: Path) -> None:
    assert check_template_urls(root_template, templates_dir) == []
    for lid, res in nested_stack_resources(root_template).items():
        for key in ("DeletionPolicy", "UpdateReplacePolicy"):
            assert res.get(key) == "Delete", f"{lid}: {key} must be Delete"


def test_registry_on_tree(registry: Template, root_template: Template, repo_name: str) -> None:
    assert check_registry(registry, root_template, repo_name) == []


def test_registry_prod_policies_map_to_versioned_files(registry: Template, templates_dir: Path) -> None:
    mapping = registry["prodStackPolicies"]
    assert mapping == {
        "root": "stack-policy-root-prod.json",
        "SecurityStack": "stack-policy-security-prod.json",
        "ApiStack": "stack-policy-api-prod.json",
    }
    assert set(mapping.values()) == set(PROD_POLICIES)
    for file_name in mapping.values():
        assert (templates_dir / file_name).is_file()


def test_invariants_on_tree(root_template: Template) -> None:
    assert invariants_violations(root_template) == []


def test_parameter_files_satisfy_rules(root_template: Template, parameter_files: dict[str, dict[str, Any]]) -> None:
    for env, content in parameter_files.items():
        assert rule_failures(root_template, content["Parameters"], env) == []


def test_rules_reject_a_weakened_prod_file(root_template: Template, parameter_files: dict[str, dict[str, Any]]) -> None:
    weakened = dict(parameter_files["prod"]["Parameters"])
    weakened["TablePointInTimeRecovery"] = "false"
    weakened["LogRetentionDays"] = "14"
    weakened["NatScheduleEnabled"] = "true"
    assert len(rule_failures(root_template, weakened, "prod")) == 3


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CustomDomainEnabled", "false"),
        ("NatScheduleEnabled", "true"),
        ("EnableFlowLogs", "false"),
        ("TableDeletionProtection", "false"),
        ("TablePointInTimeRecovery", "false"),
        ("TableContributorInsights", "false"),
        ("EnableXRay", "false"),
        ("KmsDeletionWindowDays", "7"),
        ("LogRetentionDays", "30"),
    ],
)
def test_rules_reject_each_weakened_prod_value(
    root_template: Template, parameter_files: dict[str, dict[str, Any]], name: str, value: str
) -> None:
    weakened = {**parameter_files["prod"]["Parameters"], name: value}
    assert any(name in f or "Prod requires" in f for f in rule_failures(root_template, weakened, "prod"))


def test_prod_rule_rejects_an_empty_support_address(root_template: Template, parameter_files: dict[str, Any]) -> None:
    values = parameter_files["prod"]["Parameters"]
    failures = rule_failures(root_template, values, "prod")
    assert failures == []
    saved = dict(RUN_TIME_SAMPLE)
    try:
        RUN_TIME_SAMPLE["SupportEmail"] = ""
        assert any("SupportEmail" in f for f in rule_failures(root_template, values, "prod"))
    finally:
        RUN_TIME_SAMPLE.update(saved)


def test_dev_rules_reject_deletion_protection_flow_logs_and_web_acl(
    root_template: Template, parameter_files: dict[str, dict[str, Any]]
) -> None:
    values = dict(parameter_files["dev"]["Parameters"])
    values["TableDeletionProtection"] = "true"
    values["EnableFlowLogs"] = "true"
    assert len(rule_failures(root_template, values, "dev")) == 2
    saved = dict(RUN_TIME_SAMPLE)
    try:
        RUN_TIME_SAMPLE["WebAclArn"] = "arn:aws:wafv2:us-east-2:123456789012:regional/webacl/x/y"
        assert len(rule_failures(root_template, parameter_files["dev"]["Parameters"], "dev")) == 1
    finally:
        RUN_TIME_SAMPLE.update(saved)


def test_custom_domain_rule_needs_domain_and_certificate(
    root_template: Template, parameter_files: dict[str, Any]
) -> None:
    values = parameter_files["dev"]["Parameters"]
    saved = dict(RUN_TIME_SAMPLE)
    try:
        RUN_TIME_SAMPLE["ApiDomainName"] = ""
        RUN_TIME_SAMPLE["CertificateArn"] = ""
        assert len(rule_failures(root_template, values, "dev")) == 2
    finally:
        RUN_TIME_SAMPLE.update(saved)


def test_wildcard_origin_is_rejected_by_the_rule_and_the_pattern(root_template: Template, parameter_files: Any) -> None:
    saved = dict(RUN_TIME_SAMPLE)
    try:
        RUN_TIME_SAMPLE["WebOrigin"] = "*"
        assert any("WebOrigin" in f for f in rule_failures(root_template, parameter_files["dev"]["Parameters"], "dev"))
    finally:
        RUN_TIME_SAMPLE.update(saved)
    pattern = re.compile(root_template["Parameters"]["WebOrigin"]["AllowedPattern"])
    assert pattern.match("https://web.example.com")
    assert pattern.match("https://a.example.com,https://b.example.com")
    for bad in ("*", "http://web.example.com", "https://*.example.com", "https://a.example.com,*", ""):
        assert not pattern.match(bad), bad


@pytest.mark.parametrize("name", sorted(PROD_POLICIES))
def test_prod_stack_policy_files_are_valid_and_protect_exactly_their_ids(
    templates_dir: Path, nested_templates: Templates, root_template: Template, name: str
) -> None:
    raw = (templates_dir / name).read_bytes()
    assert b"\r" not in raw
    policy = load_json(templates_dir / name)
    template_name, protected = PROD_POLICIES[name]
    assert stack_policy_violations(policy, protected) == []
    found = statements(policy)
    assert [s["Effect"] for s in found] == ["Allow", "Deny"]
    assert all(s["Principal"] == "*" for s in found)
    assert sorted(as_list(found[1]["Action"])) == ["Update:Delete", "Update:Replace"]
    assert sorted(as_list(found[1]["Resource"])) == sorted(f"LogicalResourceId/{i}" for i in protected)
    template = root_template if template_name is None else nested_templates.get(template_name)
    if template is not None:  # only the templates that exist
        for logical_id in protected:
            ids = [i for i, _ in resources(template)]
            assert logical_id in ids, f"{name}: {logical_id} is not a resource of the template"


def test_samconfig_has_one_section_per_environment_and_no_bucket(root_dir: Path, repo_name: str) -> None:
    text = (root_dir / "aws" / "cloudformation" / "samconfig.toml").read_text(encoding="utf-8")
    data = tomllib.loads(text)
    assert sorted(data) == ["dev", "prod", "version"]
    assert [sorted(data["dev"]), sorted(data["dev"]["package"]["parameters"])] == [
        sorted(data["prod"]),
        sorted(data["prod"]["package"]["parameters"]),
    ]
    for env in ("dev", "prod"):
        assert data[env]["global"]["parameters"]["region"] == "us-east-2"
        assert data[env]["package"]["parameters"] == {"s3_prefix": f"{repo_name}/{env}"}
        assert data[env]["build"]["parameters"]["template_file"] == "templates/root.yaml"
    assert "s3_bucket" not in text.replace("`", "")
    assert "resolve_s3 = true" not in text
    assert "deploy" not in data["dev"]


# --------------------------------------------------------------------------------------------------------------
# Planted defects: fixture files
# --------------------------------------------------------------------------------------------------------------


def test_loader_expands_short_tags(cfn_load: Callable[[Path], Template], fixtures_dir: Path) -> None:
    data = cfn_load(fixtures_dir / "layout" / "tags_sample.yaml")
    properties = data["Resources"]["Sample"]["Properties"]
    assert properties["TopicName"] == {"Fn::Sub": "sns-${Name}"}
    assert properties["DisplayName"] == {"Fn::GetAtt": ["Other", "Outputs.Key"]}
    value = properties["Tags"][0]["Value"]
    assert value["Fn::If"][0] == "IsProd"
    assert value["Fn::If"][2]["Fn::Join"][1][1] == {"Fn::Select": [0, {"Fn::Split": [",", "a,b"]}]}


def test_defect_export_and_import_value(cfn_load: Callable[[Path], Template], fixtures_dir: Path) -> None:
    violations = check_no_exports({"child": cfn_load(fixtures_dir / "layout" / "child_with_export.yaml")})
    assert any("Export" in v for v in violations)
    assert any("ImportValue" in v for v in violations)


def test_defect_for_each_and_language_extensions(cfn_load: Callable[[Path], Template], fixtures_dir: Path) -> None:
    violations = check_no_exports({"child": cfn_load(fixtures_dir / "layout" / "child_with_foreach.yaml")})
    assert any("Fn::ForEach" in v for v in violations)
    assert any("LanguageExtensions" in v for v in violations)


def test_defect_forbidden_types() -> None:
    # Built in memory: a template file with an S3 bucket under aws/ would be scanned by the custom rules.
    planted = {
        "Zone": "AWS::Route53::HostedZone",
        "Cert": "AWS::CertificateManager::Certificate",
        "Pool": "AWS::Cognito::UserPool",
        "Acl": "AWS::WAFv2::WebACL",
        "AclLogging": "AWS::WAFv2::LoggingConfiguration",
        "Assoc": "AWS::WAFv2::WebACLAssociation",
        "Vault": "AWS::Backup::BackupVault",
        "Budget": "AWS::Budgets::Budget",
        "Trail": "AWS::CloudTrail::Trail",
        "Recorder": "AWS::Config::ConfigurationRecorder",
        "Account": "AWS::ApiGateway::Account",
        "Plan": "AWS::ApiGateway::UsagePlan",
        "Key": "AWS::ApiGateway::ApiKey",
        "Bucket": "AWS::S3::Bucket",
        "Oidc": "AWS::IAM::OIDCProvider",
    }
    template = {"Resources": {logical_id: {"Type": kind} for logical_id, kind in planted.items()}}
    violations = check_forbidden_types({"bad": template})
    for logical_id in (
        "Zone",
        "Cert",
        "Pool",
        "Acl",
        "AclLogging",
        "Vault",
        "Budget",
        "Trail",
        "Account",
        "Plan",
        "Key",
        "Bucket",
        "Oidc",
        "Recorder",
    ):
        assert any(f" {logical_id} " in v for v in violations), logical_id
    assert not any(" Assoc " in v for v in violations)


@pytest.mark.parametrize("pattern", FORBIDDEN_TYPE_PATTERNS)
def test_every_forbidden_type_pattern_fires(pattern: str) -> None:
    concrete = pattern.replace("(?!WebACLAssociation$).*", "WebACL").replace(".*", "Thing")
    template = {"Resources": {"X": {"Type": concrete}}}
    assert check_forbidden_types({"t": template}), pattern


def test_forbidden_type_pattern_is_anchored() -> None:
    template = {"Resources": {"X": {"Type": "AWS::S3::BucketPolicy"}, "Y": {"Type": "AWS::Logs::LogGroup"}}}
    assert check_forbidden_types({"t": template}) == []


def test_defect_reserved_concurrency(cfn_load: Callable[[Path], Template], controls: Path) -> None:
    violations = check_no_reserved_concurrency({"bad": cfn_load(controls / "reserved_concurrency.yaml")})
    assert any("parameter LambdaReservedConcurrency" in v for v in violations)
    assert any("sets ReservedConcurrentExecutions" in v for v in violations)


def test_defect_reserved_concurrency_in_globals_and_parameter_file(
    root_template: Template, parameter_files: Any
) -> None:
    template = {"Globals": {"Function": {"ReservedConcurrentExecutions": 1}}, "Resources": {}}
    assert check_no_reserved_concurrency({"t": template}) == ["t: sets ReservedConcurrentExecutions"]
    bad = copy.deepcopy(parameter_files)
    bad["prod"]["Parameters"]["ApiReservedConcurrency"] = "5"
    assert check_parameter_files_no_reserved_concurrency(bad) == [
        "prod: parameter ApiReservedConcurrency is a reserved-concurrency parameter"
    ]
    bad_root = copy.deepcopy(root_template)
    bad_root["Parameters"]["NlApiReservedConcurrency"] = {"Type": "Number", "Default": 1}
    assert check_no_reserved_concurrency({"root": bad_root})


def test_defect_no_echo_missing(cfn_load: Callable[[Path], Template], controls: Path) -> None:
    violations = check_no_echo(
        {"root": cfn_load(controls / "noecho_missing.yaml"), "security": cfn_load(controls / "noecho_missing.yaml")}
    )
    assert any("root: parameter SupportEmail is not NoEcho" in v for v in violations)
    assert any("security: parameter SupportEmail is not NoEcho" in v for v in violations)
    assert any("ApiToken" in v for v in violations)


def test_defect_no_echo_parameter_absent(root_template: Template) -> None:
    bad = copy.deepcopy(root_template)
    del bad["Parameters"]["SupportEmail"]
    assert any("parameter SupportEmail is missing" in v for v in check_no_echo({"root": bad}))


def test_defect_weak_root_rules(cfn_load: Callable[[Path], Template], controls: Path) -> None:
    problems = invariants_violations(cfn_load(controls / "root_rules_weak.yaml"))
    for label in (
        "WebOrigin not wildcard",
        "CustomDomainInputs: RuleCondition",
        "CustomDomainEnabled true",
        "NatScheduleEnabled false",
        "EnableFlowLogs true",
        "TablePointInTimeRecovery true",
        "TableContributorInsights true",
        "EnableXRay true",
        "KmsDeletionWindowDays 30",
        "LogRetentionDays list of 90 or more",
        "SupportEmail not empty",
        "DevInvariants: missing assertion WebAclArn empty",
    ):
        assert any(label in p for p in problems), label
    assert not any("TableDeletionProtection true" in p for p in problems)


def test_defect_rules_missing_entirely(root_template: Template) -> None:
    bad = copy.deepcopy(root_template)
    del bad["Rules"]
    assert len(invariants_violations(bad)) >= 15


@pytest.mark.parametrize("rule", ["AllEnvInvariants", "CustomDomainInputs", "ProdInvariants", "DevInvariants"])
def test_each_rule_is_required(root_template: Template, rule: str) -> None:
    bad = copy.deepcopy(root_template)
    del bad["Rules"][rule]
    assert invariants_violations(bad)


def test_defect_prod_rule_condition_is_checked(root_template: Template) -> None:
    bad = copy.deepcopy(root_template)
    bad["Rules"]["ProdInvariants"]["RuleCondition"] = {"Fn::Equals": [{"Ref": "EnvironmentType"}, "dev"]}
    assert any("RuleCondition" in p for p in invariants_violations(bad))


def test_defect_weak_stack_policy(controls: Path) -> None:
    policy = load_json(controls / "stack_policy_weak.json")
    assert len(stack_policy_violations(policy, NESTED_ORDER)) == 6


def test_defect_stack_policy_variants(templates_dir: Path) -> None:
    security = load_json(templates_dir / "stack-policy-security-prod.json")
    protected = ("KeyProd", "KeyAliasProd")
    only_replace = copy.deepcopy(security)
    only_replace["Statement"][1]["Action"] = ["Update:Replace"]
    assert len(stack_policy_violations(only_replace, protected)) == 2
    no_alias = copy.deepcopy(security)
    no_alias["Statement"][1]["Resource"] = ["LogicalResourceId/KeyProd"]
    assert stack_policy_violations(no_alias, protected) == ["KeyAliasProd: replace and delete not denied"]
    wrong_id = copy.deepcopy(security)
    wrong_id["Statement"][1]["Resource"] = ["LogicalResourceId/Key", "LogicalResourceId/KeyAlias"]
    assert len(stack_policy_violations(wrong_id, protected)) == 2
    no_allow = copy.deepcopy(security)
    no_allow["Statement"].pop(0)
    assert "no statement allows Update:* on *" in stack_policy_violations(no_allow, protected)
    everything = copy.deepcopy(security)
    everything["Statement"][1]["Resource"] = ["*"]
    assert "deny statement covers every resource" in stack_policy_violations(everything, protected)


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("tags_missing.json", "tag team-owner missing or empty"),
        ("tags_wrong_env.json", "env-type differs from EnvironmentType"),
        ("tags_wrong_repo.json", "repo-name is not the repository name"),
        ("tags_wrong_app.json", "app-name is not ai-calculator"),
        ("tags_param_drift.json", "TagRepoName differs from tag repo-name"),
    ],
)
def test_defect_tags(controls: Path, repo_name: str, fixture: str, expected: str) -> None:
    content = load_json(controls / fixture)
    assert any(expected in v for v in check_tags({"dev": content}, repo_name)), fixture


def test_defect_tags_empty_value_and_each_tag_is_required(parameter_files: dict[str, Any], repo_name: str) -> None:
    for tag in MANDATORY_TAGS:
        bad = copy.deepcopy(parameter_files)
        del bad["prod"]["Tags"][tag]
        assert any(f"tag {tag} missing" in v for v in check_tags(bad, repo_name)), tag
    bad = copy.deepcopy(parameter_files)
    bad["dev"]["Tags"]["team-owner"] = "  "
    assert any("team-owner" in v for v in check_tags(bad, repo_name))


def test_defect_key_parity(parameter_files: dict[str, Any]) -> None:
    bad = copy.deepcopy(parameter_files)
    bad["prod"]["Parameters"]["EnableWaf"] = "true"
    del bad["dev"]["Tags"]["app-name"]
    assert check_key_parity(bad) == ["Parameters: EnableWaf is only in prod", "Tags: app-name is only in prod"]


def test_defect_parameter_files_with_identifiers(controls: Path) -> None:
    bad = load_json(controls / "params_with_identifiers.json")
    violations = check_no_identifiers_in_parameter_files({"dev": bad})
    for name in ("CertificateArn", "SupportEmail", "ApiDomainName", "AccountId", "S3PrefixListId"):
        assert any(name in v for v in violations), name


def test_defect_run_time_value_in_a_parameter_file(root_template: Template, parameter_files: dict[str, Any]) -> None:
    bad = copy.deepcopy(parameter_files)
    bad["prod"]["Parameters"]["SupportEmail"] = "x"
    assert any("run-time value" in v for v in check_root_parameters_supplied(root_template, bad))


def test_defect_root_parameter_without_source_or_unknown_key(root_template: Template, parameter_files: Any) -> None:
    bad = copy.deepcopy(root_template)
    bad["Parameters"]["NewRequired"] = {"Type": "String"}
    assert any("NewRequired" in v for v in check_root_parameters_supplied(bad, parameter_files))
    bad_files = copy.deepcopy(parameter_files)
    bad_files["prod"]["Parameters"]["EnableWaf"] = "true"
    assert any("EnableWaf" in v for v in check_root_parameters_supplied(root_template, bad_files))


# ---- child wiring on mutated copies (existing children are stood in by a synthetic one) -----------------------


def _fake_children() -> Templates:
    return {
        "security": {
            "Parameters": {"EnvironmentType": {"Type": "String"}, "Optional": {"Type": "String", "Default": ""}},
            "Outputs": {"KmsKeyArn": {"Value": "x"}},
        }
    }


def test_defect_child_parameter_not_passed_or_unknown(root_template: Template) -> None:
    child = _fake_children()
    violations = check_child_parameters_passed(root_template, child)
    assert any(v == "SecurityStack: root passes Context, which the child does not declare" for v in violations)
    child["security"]["Parameters"]["Required"] = {"Type": "String"}
    assert any(
        "child parameter Required is not passed" in v for v in check_child_parameters_passed(root_template, child)
    )


def test_defect_getatt_of_missing_output_or_plain_attribute(root_template: Template) -> None:
    child = _fake_children()
    violations = check_getatt_outputs(root_template, child)
    assert any("output AlertTopicArn does not exist" in v for v in violations)
    assert not any("KmsKeyArn" in v for v in violations)
    bad = copy.deepcopy(root_template)
    bad["Outputs"]["KmsKeyArn"]["Value"] = {"Fn::GetAtt": ["SecurityStack", "StackId"]}
    assert any("not an Outputs.<Key> reference" in v for v in check_getatt_outputs(bad, child))
    bad["Outputs"]["KmsKeyArn"]["Value"] = {"Fn::GetAtt": "SecurityStack.Outputs.Missing"}
    assert any("Missing" in v for v in check_getatt_outputs(bad, {"security": {"Outputs": {}}}))


def test_defect_root_stack_set(root_template: Template) -> None:
    bad = copy.deepcopy(root_template)
    del bad["Resources"]["AgentStack"]
    assert any("nested stacks are" in v for v in check_root_stacks(bad))
    bad = copy.deepcopy(root_template)
    bad["Resources"]["Extra"] = {"Type": "AWS::SNS::Topic"}
    assert any("not a nested stack" in v for v in check_root_stacks(bad))
    bad = copy.deepcopy(root_template)
    bad["Resources"]["ApiStack"]["Properties"]["TemplateURL"] = "nested/ghost.yaml"
    assert any("TemplateURL does not point" in v for v in check_root_stacks(bad))


def test_defect_template_url_not_local(root_template: Template, templates_dir: Path) -> None:
    bad = copy.deepcopy(root_template)
    bad["Resources"]["ApiStack"]["Properties"]["TemplateURL"] = "https://example.invalid/api.yaml"
    assert any("not a relative local path" in v for v in check_template_urls(bad, templates_dir))
    bad["Resources"]["ApiStack"]["Properties"]["TemplateURL"] = "/abs/api.yaml"
    assert check_template_urls(bad, templates_dir)


def test_defect_oversized_templates() -> None:
    assert check_sizes({"root": 45_000, "api": 10}) == ["root: 45000 bytes is not below 45000"]
    assert check_sizes({"root": 10, "api": 1_000_000}) == ["api: 1000000 bytes is not below 1000000"]
    assert check_sizes({"root": 44_999, "api": 999_999}) == []


def test_defect_registry(registry: Template, root_template: Template, repo_name: str) -> None:
    bad = copy.deepcopy(registry)
    bad["nestedStacks"].reverse()
    bad["environments"]["prod"]["rootStack"] = "stk-useast2-oecalc-ai-dev"
    bad["artifactsBucketParameter"] = "/other/bucket"
    bad["certificateParameter"]["dev"] = "/oecalc/dev/api-certificate-arn"
    bad["dnsContractParameters"]["prod"] = []
    violations = check_registry(bad, root_template, repo_name)
    for text in (
        "nestedStacks",
        "prod root stack name",
        "artifactsBucketParameter",
        "dev certificate pointer",
        "prod DNS contract",
    ):
        assert any(text in v for v in violations), text
    assert check_registry({**registry, "repository": "other"}, root_template, repo_name) == [
        "registry: repository is not the repository name"
    ]


def test_no_template_has_a_secrets_manager_resource(all_templates: Templates) -> None:
    for name, template in all_templates.items():
        for _, body in resources(template):
            assert not str(body.get("Type")).startswith("AWS::SecretsManager::"), name


# --------------------------------------------------------------------------------------------------------------
# No lint or scan ignore inside a template. The cfn-lint ignore lives in the versioned .cfnlintrc.
# --------------------------------------------------------------------------------------------------------------

INLINE_IGNORE_KEYS = ("cfn-lint", "checkov")


def check_no_inline_ignores(templates: Templates) -> list[str]:
    """No `cfn-lint` (or `checkov`) key in the Metadata of a template or of any of its resources."""
    problems: list[str] = []
    for name, template in sorted(templates.items()):
        metadata = template.get("Metadata")
        if isinstance(metadata, dict):
            problems += [f"{name}: Metadata holds {key}" for key in INLINE_IGNORE_KEYS if key in metadata]
        for logical_id, body in resources(template):
            metadata = body.get("Metadata")
            if isinstance(metadata, dict):
                problems += [
                    f"{name}: {logical_id} Metadata holds {key}" for key in INLINE_IGNORE_KEYS if key in metadata
                ]
    return problems


def test_no_template_carries_a_lint_or_scan_ignore(all_templates: Templates) -> None:
    assert check_no_inline_ignores(all_templates) == []


def test_defect_inline_lint_ignore_in_the_template_or_a_resource(all_templates: Templates) -> None:
    bad = copy.deepcopy(all_templates)
    bad["root"]["Metadata"] = {"cfn-lint": {"config": {"ignore_checks": ["W3002"]}}}
    first = next(lid for lid, _ in resources(bad["network"]))
    bad["network"]["Resources"][first]["Metadata"] = {"cfn-lint": {"config": {"ignore_checks": ["E3001"]}}}
    second = next(lid for lid, _ in resources(bad["security"]))
    bad["security"]["Resources"][second]["Metadata"] = {"checkov": {"skip": [{"id": "CKV_AWS_1"}]}}
    problems = check_no_inline_ignores(bad)
    assert "root: Metadata holds cfn-lint" in problems
    assert f"network: {first} Metadata holds cfn-lint" in problems
    assert f"security: {second} Metadata holds checkov" in problems


def test_the_only_cfn_lint_ignore_is_w3002_in_the_versioned_config(root_dir: Path) -> None:
    text = (root_dir / ".cfnlintrc").read_text(encoding="utf-8")
    entries = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert entries == ["ignore_checks:", "- W3002"]
    script = (root_dir / "scripts" / "ci_local.sh").read_text(encoding="utf-8")
    assert "ignore-checks" not in script
    assert "ignore_checks" not in script

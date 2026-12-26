"""Assembly of the root stack parameters and stack tags for one environment.

Static values and tags come from `cloudformation/parameters/<env>-us-east-2.json`. Run-time values come from the
environment (`SUPPORT_EMAIL`, `WEB_ORIGIN`, `COGNITO_USER_POOL_ID`, `COGNITO_APP_CLIENT_ID`) or from the account
(S3 prefix list of the Region, certificate pointer and regional web ACL read from the SSM names in the stack
registry). The root receives only the keys its template declares, so a key the template drops is never sent.

Every value that holds an id, an address or a domain is masked before it is used. Every
refusal names a variable, a parameter or an error code, never a value. The assembly goes to the change set call
of `cfn_deploy`; nothing here writes the parameters to a file, an output or a summary.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import (
    AWS_ROOT,
    ClientFactory,
    ScriptError,
    environment_entry,
    error_code,
    load_template,
    read_json_object,
    read_registry,
    ssm_value,
)
from mask import Masker

COGNITO_VALUES = {"COGNITO_USER_POOL_ID": "CognitoUserPoolId", "COGNITO_APP_CLIENT_ID": "CognitoAppClientId"}
REQUIRED_TAGS = ("team-owner", "project-name", "app-name", "repo-name", "env-type")
API_HOST_LABEL = "ai"
SUPPORT_EMAIL_SHAPE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ORIGIN_SHAPE = re.compile(r"^https://[a-z0-9.-]+(:[0-9]+)?$")
CERTIFICATE_ARN = re.compile(r"^arn:aws:acm:(?P<region>[a-z0-9-]+):[0-9]{12}:certificate/[a-z0-9-]+$")
WEB_ACL_ARN = re.compile(r"^arn:aws:wafv2:us-east-2:[0-9]{12}:regional/webacl/.+$")
PREFIX_LIST_ID = re.compile(r"^pl-[0-9a-f]{8,17}$")
NO_WAF_SUMMARY = "prod without a web ACL (no regional web ACL published)"
OWNER_ACTION_CERTIFICATE = "owner action: certificate pointer of the ai host is missing or empty"


@dataclass(frozen=True)
class Assembly:
    """Parameters and tags for the root change set, and lines for the job summary (never values)."""

    parameters: dict[str, str]
    tags: dict[str, str]
    summary: list[str]


def declared_parameters(template: Path) -> dict[str, bool]:
    """Parameter name -> True when the template gives it a default, for every parameter the root declares."""
    parameters = load_template(template).get("Parameters") or {}
    return {str(name): isinstance(spec, dict) and "Default" in spec for name, spec in parameters.items()}


def _samconfig_region(root: Path, env: str) -> str:
    try:
        data = tomllib.loads((root / "samconfig.toml").read_text(encoding="utf-8"))
        return str(data[env]["global"]["parameters"]["region"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ScriptError(f"cannot read the region of {env} from samconfig.toml") from exc


def _check_region(environ: Mapping[str, str], root: Path, env: str, stripped: str) -> None:
    runner_region = environ.get("AWS_REGION", "").strip()
    if not runner_region:
        raise ScriptError("AWS_REGION is empty")
    if runner_region != _samconfig_region(root, env):
        raise ScriptError("region mismatch: AWS_REGION differs from the samconfig.toml region")
    if runner_region.replace("-", "") != stripped:
        raise ScriptError("region mismatch: AWS_REGION differs from StrippedRegion")


def _tags(parameter_file: Mapping[str, Any], env: str) -> dict[str, str]:
    tags = parameter_file.get("Tags")
    if not isinstance(tags, dict):
        raise ScriptError("the parameter file has no Tags object")
    missing = [name for name in REQUIRED_TAGS if not tags.get(name)]
    if missing:
        raise ScriptError(f"missing tags: {', '.join(missing)}")
    if tags["env-type"] != env:
        raise ScriptError(f"tag env-type must be {env}")
    return {name: str(value) for name, value in tags.items()}


def _support_email(env: str, environ: Mapping[str, str], masker: Masker) -> str:
    """The alarm address: optional in dev (no subscription), required in prod."""
    email = environ.get("SUPPORT_EMAIL", "").strip()
    masker.mask(email, always=True)
    if not email and env == "prod":
        raise ScriptError("empty or missing: SUPPORT_EMAIL")
    if email and not SUPPORT_EMAIL_SHAPE.match(email):
        raise ScriptError("SUPPORT_EMAIL is not an e-mail address")
    return email


def _web_origin(environ: Mapping[str, str], masker: Masker) -> tuple[str, str]:
    """The CORS origin list and the API host `ai.<host of the first origin>`; both masked."""
    origins = environ.get("WEB_ORIGIN", "").strip()
    masker.mask(origins, always=True)
    if not origins:
        raise ScriptError("empty or missing: WEB_ORIGIN")
    parts = [part.strip() for part in origins.split(",")]
    if not all(ORIGIN_SHAPE.match(part) for part in parts):
        raise ScriptError("WEB_ORIGIN must be a comma separated list of https origins")
    masker.mask_many(parts, always=True)
    api_host = f"{API_HOST_LABEL}.{urlsplit(parts[0]).hostname}"
    masker.mask(api_host, always=True)
    return ",".join(parts), api_host


def _certificate(env: str, registry: Mapping[str, Any], factory: ClientFactory, masker: Masker, region: str) -> str:
    """The regional certificate ARN from the shared-resources pointer; missing or malformed stops the run."""
    name = (registry.get("certificateParameter") or {}).get(env)
    if not name:
        raise ScriptError("the stack registry has no certificate pointer for this environment")
    value = ssm_value(factory("ssm", region), str(name))
    if not value:
        raise ScriptError(OWNER_ACTION_CERTIFICATE)
    masker.mask(value, always=True)
    match = CERTIFICATE_ARN.match(value)
    if not match or match["region"] != region:
        raise ScriptError("the certificate pointer is not a certificate ARN of the deployment Region")
    return value


def _web_acl_arn(
    env: str, registry: Mapping[str, Any], factory: ClientFactory, masker: Masker, region: str
) -> tuple[str, list[str]]:
    """The regional web ACL ARN, or empty (with a summary line in prod) when none is published."""
    name = (registry.get("webAclArnParameter") or {}).get(env) or ""
    value = ssm_value(factory("ssm", region), str(name)) if name else None
    if not value:
        return "", ([NO_WAF_SUMMARY] if env == "prod" else [])
    masker.mask(value, always=True)
    if not WEB_ACL_ARN.match(value):
        raise ScriptError("WebAclArn is not a regional web ACL ARN of us-east-2")
    return value, []


def _s3_prefix_list(factory: ClientFactory, region: str) -> str:
    """Id of the AWS-managed S3 prefix list of the Region (public, not secret), through a read-only call."""
    try:
        found = factory("ec2", region).describe_managed_prefix_lists(
            Filters=[{"Name": "prefix-list-name", "Values": [f"com.amazonaws.{region}.s3"]}]
        )["PrefixLists"]
    except ClientError as exc:
        raise ScriptError(f"cannot read the S3 prefix list: {error_code(exc) or 'ClientError'}") from exc
    except (BotoCoreError, KeyError) as exc:
        raise ScriptError(f"cannot read the S3 prefix list: {type(exc).__name__}") from exc
    identifier = str(found[0].get("PrefixListId", "")) if len(found) == 1 else ""
    if not PREFIX_LIST_ID.match(identifier):
        raise ScriptError("the S3 prefix list of the Region was not found exactly once")
    return identifier


def assemble(
    env: str,
    *,
    environ: Mapping[str, str],
    factory: ClientFactory,
    masker: Masker,
    aws_root: Path = AWS_ROOT,
) -> Assembly:
    """Validate the run-time inputs and return the parameters and tags of one environment."""
    # Masks first: whatever happens next, no later line can leak these values.
    masker.mask_many(
        (environ.get(variable, "") for variable in (*COGNITO_VALUES, "SUPPORT_EMAIL", "WEB_ORIGIN")), always=True
    )
    registry = read_registry(aws_root)
    entry = environment_entry(registry, env)
    cloudformation = aws_root / "cloudformation"
    parameter_file = read_json_object(cloudformation / str(entry["parameters"]), "parameter file")
    file_parameters = parameter_file.get("Parameters")
    if not isinstance(file_parameters, dict):
        raise ScriptError("the parameter file has no Parameters object")
    region = str(entry["region"])
    _check_region(environ, cloudformation, env, str(file_parameters.get("StrippedRegion")))
    tags = _tags(parameter_file, env)
    declared = declared_parameters(cloudformation / str(entry["template"]))

    supplied = {parameter: environ.get(variable, "").strip() for variable, parameter in COGNITO_VALUES.items()}
    missing = [variable for variable, parameter in COGNITO_VALUES.items() if not supplied[parameter]]
    if missing:
        raise ScriptError(f"empty or missing: {', '.join(missing)}")
    origins, api_host = _web_origin(environ, masker)
    custom_domain = str(file_parameters.get("CustomDomainEnabled")) == "true"
    web_acl, summary = _web_acl_arn(env, registry, factory, masker, region)
    runtime = {
        **supplied,
        "SupportEmail": _support_email(env, environ, masker),
        "WebOrigin": origins,
        "ApiDomainName": api_host if custom_domain else "",
        "CertificateArn": _certificate(env, registry, factory, masker, region) if custom_domain else "",
        "WebAclArn": web_acl,
        "S3PrefixListId": _s3_prefix_list(factory, region),
    }

    parameters = {name: str(value) for name, value in file_parameters.items() if name in declared}
    parameters.update({name: value for name, value in runtime.items() if name in declared})
    absent = sorted(name for name, has_default in declared.items() if name not in parameters and not has_default)
    if absent:
        raise ScriptError(f"parameters without a value for the root: {', '.join(absent)}")
    return Assembly(parameters=parameters, tags=tags, summary=summary)

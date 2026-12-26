"""Runtime settings for the natural-language API, validated once at cold start.

Every value comes from the Lambda environment; nothing has a default. A missing or invalid
value raises ConfigurationError, so the function fails closed instead of running half-configured.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

_REQUIRED_TEXT_VARS = (
    "ENV_TYPE",
    "AWS_REGION",  # set by the Lambda runtime
    "QUOTA_TABLE_NAME",
    "HARNESS_ARN",
    "HARNESS_ENDPOINT_NAME",
    "GUARDRAIL_ID",
    "GUARDRAIL_VERSION",
    "GATEWAY_URL",
    "GATEWAY_TOOL_NAME",
    "CORS_ALLOWED_ORIGIN",
)
_REQUIRED_POSITIVE_INT_VARS = ("QUOTA_BURST_LIMIT", "QUOTA_DAILY_LIMIT")
# Present in every deployment; empty means "no client is trusted" and every request gets 401.
_PRESENT_VARS = ("COGNITO_APP_CLIENT_ID",)

# scheme://host[:port], no path, query, wildcard or whitespace
_ORIGIN_PATTERN = re.compile(r"https://[A-Za-z0-9.-]+(?::\d{1,5})?")


class ConfigurationError(Exception):
    """Raised when required environment configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Validated configuration read from the Lambda environment."""

    env_type: str
    aws_region: str
    quota_table_name: str
    harness_arn: str
    harness_endpoint_name: str
    guardrail_id: str
    guardrail_version: str
    gateway_url: str
    gateway_tool_name: str
    allowed_origins: tuple[str, ...]
    expected_client_id: str
    quota_burst_limit: int
    quota_daily_limit: int


def _parse_origins(raw: str) -> tuple[str, ...]:
    origins = tuple(item.strip() for item in raw.split(","))
    if not all(_ORIGIN_PATTERN.fullmatch(origin) for origin in origins):
        raise ConfigurationError(
            "CORS_ALLOWED_ORIGIN must be a comma-separated list of https origins"
        )
    return origins


def _parse_https_url(name: str, raw: str) -> str:
    parts = urlsplit(raw)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ConfigurationError(f"{name} must be an https URL without credentials")
    return raw


def _parse_positive_int(name: str, raw: str) -> int:
    if not raw.isascii() or not raw.isdigit() or int(raw) < 1:
        raise ConfigurationError(f"{name} must be a positive integer")
    return int(raw)


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Read and validate settings, reporting every missing variable in one error.

    ``COGNITO_APP_CLIENT_ID`` must be defined but may be empty; an empty value makes the
    claims check reject every request. ``CORS_ALLOWED_ORIGIN`` lists the web origins allowed
    to call the API (no wildcard). ``GATEWAY_URL`` must be an https URL.
    """
    env = os.environ if environ is None else environ
    text = {name: env.get(name, "").strip() for name in _REQUIRED_TEXT_VARS}
    numbers = {name: env.get(name, "").strip() for name in _REQUIRED_POSITIVE_INT_VARS}
    missing = [name for name, value in {**text, **numbers}.items() if not value]
    missing.extend(name for name in _PRESENT_VARS if name not in env)
    if missing:
        raise ConfigurationError(
            f"Missing required environment variables: {', '.join(sorted(missing))}"
        )

    return Settings(
        env_type=text["ENV_TYPE"],
        aws_region=text["AWS_REGION"],
        quota_table_name=text["QUOTA_TABLE_NAME"],
        harness_arn=text["HARNESS_ARN"],
        harness_endpoint_name=text["HARNESS_ENDPOINT_NAME"],
        guardrail_id=text["GUARDRAIL_ID"],
        guardrail_version=text["GUARDRAIL_VERSION"],
        gateway_url=_parse_https_url("GATEWAY_URL", text["GATEWAY_URL"]),
        gateway_tool_name=text["GATEWAY_TOOL_NAME"],
        allowed_origins=_parse_origins(text["CORS_ALLOWED_ORIGIN"]),
        expected_client_id=env["COGNITO_APP_CLIENT_ID"].strip(),
        quota_burst_limit=_parse_positive_int("QUOTA_BURST_LIMIT", numbers["QUOTA_BURST_LIMIT"]),
        quota_daily_limit=_parse_positive_int("QUOTA_DAILY_LIMIT", numbers["QUOTA_DAILY_LIMIT"]),
    )

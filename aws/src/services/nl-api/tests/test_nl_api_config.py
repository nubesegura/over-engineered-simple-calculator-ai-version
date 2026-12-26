"""Tests for nl_api settings validation: no defaults, fail closed (cold start)."""

from __future__ import annotations

import json

import pytest
from conftest import CLIENT_ID, SERVICE_ENV, WEB_ORIGIN

from nl_api.config import ConfigurationError, load_settings
from nl_api.handler import lambda_handler


def _env(**overrides: str) -> dict[str, str]:
    return {**SERVICE_ENV, **overrides}


def test_valid_environment_is_loaded() -> None:
    settings = load_settings(_env())
    assert settings.allowed_origins == (WEB_ORIGIN,)
    assert settings.expected_client_id == CLIENT_ID
    assert settings.gateway_tool_name == "target-test___calculate"
    assert (settings.quota_burst_limit, settings.quota_daily_limit) == (3, 100)


def test_harness_endpoint_name_is_loaded() -> None:
    assert load_settings(_env()).harness_endpoint_name == "live"


@pytest.mark.parametrize("value", ["", "   "])
def test_harness_endpoint_name_is_required(value: str) -> None:
    with pytest.raises(ConfigurationError, match="HARNESS_ENDPOINT_NAME"):
        load_settings(_env(HARNESS_ENDPOINT_NAME=value))


def test_harness_endpoint_name_missing_fails() -> None:
    env = _env()
    del env["HARNESS_ENDPOINT_NAME"]
    with pytest.raises(ConfigurationError, match="HARNESS_ENDPOINT_NAME"):
        load_settings(env)


def test_origin_list_is_split_and_trimmed() -> None:
    settings = load_settings(
        _env(CORS_ALLOWED_ORIGIN="https://a.example.invalid, https://b.example.invalid:8443")
    )
    assert settings.allowed_origins == (
        "https://a.example.invalid",
        "https://b.example.invalid:8443",
    )


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "https://*.example.invalid",
        "http://app.example.invalid",
        "https://app.example.invalid/path",
        "https://app.example.invalid,*",
        "app.example.invalid",
        "https://app.example.invalid,",
    ],
)
def test_wildcard_and_malformed_origins_are_rejected_in_every_environment(origin: str) -> None:
    for env_type in ("dev", "prod"):
        with pytest.raises(ConfigurationError, match="CORS_ALLOWED_ORIGIN"):
            load_settings(_env(ENV_TYPE=env_type, CORS_ALLOWED_ORIGIN=origin))


@pytest.mark.parametrize("name", [n for n in SERVICE_ENV if n != "COGNITO_APP_CLIENT_ID"])
def test_each_required_variable_is_reported_when_missing_or_empty(name: str) -> None:
    missing = _env()
    del missing[name]
    for env in (missing, _env(**{name: "  "})):
        with pytest.raises(ConfigurationError, match=name):
            load_settings(env)


def test_dev_has_no_cors_default() -> None:
    env = _env(ENV_TYPE="dev")
    del env["CORS_ALLOWED_ORIGIN"]
    with pytest.raises(ConfigurationError, match="CORS_ALLOWED_ORIGIN"):
        load_settings(env)


def test_client_id_must_be_defined_but_may_be_empty() -> None:
    assert load_settings(_env(COGNITO_APP_CLIENT_ID="")).expected_client_id == ""
    env = _env()
    del env["COGNITO_APP_CLIENT_ID"]
    with pytest.raises(ConfigurationError, match="COGNITO_APP_CLIENT_ID"):
        load_settings(env)


@pytest.mark.parametrize(
    "url",
    [
        "http://gateway.example.invalid/mcp",
        "file:///etc/passwd",
        "ftp://gateway.example.invalid",
        "gateway.example.invalid",
        "https://user:pw@gateway.example.invalid/mcp",
        "https:///mcp",
    ],
)
def test_gateway_url_must_be_https(url: str) -> None:
    with pytest.raises(ConfigurationError, match="GATEWAY_URL"):
        load_settings(_env(GATEWAY_URL=url))


@pytest.mark.parametrize("value", ["0", "-1", "abc", "1.5", "٣"])
@pytest.mark.parametrize("name", ["QUOTA_BURST_LIMIT", "QUOTA_DAILY_LIMIT"])
def test_quota_limits_must_be_positive_integers(name: str, value: str) -> None:
    with pytest.raises(ConfigurationError, match=name):
        load_settings(_env(**{name: value}))


def test_handler_returns_500_without_leaking_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HARNESS_ARN")
    response = lambda_handler({"requestContext": {"requestId": "r-1"}, "body": "{}"})
    assert response["statusCode"] == 500
    assert "HARNESS_ARN" not in response["body"]
    assert json.loads(response["body"])["error"]["code"] == "INTERNAL_ERROR"
    assert "Access-Control-Allow-Origin" not in response["headers"]

"""Shared fixtures: a complete, fake runtime environment for the nl-api service under test."""

from __future__ import annotations

import io
import logging

import pytest

CLIENT_ID = "client-id-test"
WEB_ORIGIN = "https://app.example.invalid"

SERVICE_ENV = {
    "ENV_TYPE": "dev",
    "AWS_REGION": "us-east-2",
    "QUOTA_TABLE_NAME": "quota-table-test",
    "HARNESS_ARN": "arn:aws:bedrock-agentcore:us-east-2:000000000000:harness/test",
    "HARNESS_ENDPOINT_NAME": "live",
    "GUARDRAIL_ID": "guardrail-test",
    "GUARDRAIL_VERSION": "1",
    "GATEWAY_URL": "https://gateway.example.invalid/mcp",
    "GATEWAY_TOOL_NAME": "target-test___calculate",
    "CORS_ALLOWED_ORIGIN": WEB_ORIGIN,
    "COGNITO_APP_CLIENT_ID": CLIENT_ID,
    "QUOTA_BURST_LIMIT": "3",
    "QUOTA_DAILY_LIMIT": "100",
}


@pytest.fixture(autouse=True)
def service_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide required environment variables and reset the cached nl_api settings."""
    for name, value in SERVICE_ENV.items():
        monkeypatch.setenv(name, value)
    import nl_api.handler as handler

    monkeypatch.setattr(handler, "_SETTINGS", None)
    monkeypatch.setattr(handler, "_DEFAULT_ADAPTERS", None)


def capture_log_lines(logger_name: str) -> tuple[io.StringIO, logging.StreamHandler[io.StringIO]]:
    """Redirect the configured stream handler of a logger into an in-memory buffer."""
    buffer = io.StringIO()
    handlers = [
        h for h in logging.getLogger(logger_name).handlers if isinstance(h, logging.StreamHandler)
    ]
    handler: logging.StreamHandler[io.StringIO] = handlers[0]
    handler.setStream(buffer)
    return buffer, handler

"""Shared fixtures: a fake runtime environment for the nat-scheduler service under test."""

from __future__ import annotations

import io
import logging

import pytest

SERVICE_ENV = {
    "ENV_TYPE": "dev",
    "PUBLIC_SUBNET_ID": "subnet-12345",
    "NAT_EIP_ALLOCATION_ID": "eipalloc-67890",
    "PRIVATE_ROUTE_TABLE_ID": "rtb-abcde",
    "NAT_NAME": "nat-test",
    "REPO_NAME": "repo-test",
    "TEAM_OWNER": "team-test",
    "PROJECT_NAME": "project-test",
    "APP_NAME": "app-test",
    "NAT_SCHEDULE_ENABLED": "true",
}


@pytest.fixture(autouse=True)
def service_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide the required environment variables of the scheduler."""
    for name, value in SERVICE_ENV.items():
        monkeypatch.setenv(name, value)


def capture_log_lines(logger_name: str) -> tuple[io.StringIO, logging.StreamHandler[io.StringIO]]:
    """Redirect the configured stream handler of a logger into an in-memory buffer."""
    buffer = io.StringIO()
    handlers = [
        h for h in logging.getLogger(logger_name).handlers if isinstance(h, logging.StreamHandler)
    ]
    handler: logging.StreamHandler[io.StringIO] = handlers[0]
    handler.setStream(buffer)
    return buffer, handler

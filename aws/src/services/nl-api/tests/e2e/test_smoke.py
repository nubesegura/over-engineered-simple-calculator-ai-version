"""End-to-end smoke test suite."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any
from unittest.mock import MagicMock

from nl_api.handler import lambda_handler

SMOKE_API_URL = os.environ.get("SMOKE_API_URL")
SMOKE_AUTH_TOKEN = os.environ.get("SMOKE_AUTH_TOKEN")


def _execute_api_call(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Execute request against live endpoint if configured, or in-memory mock handler."""
    if SMOKE_API_URL and SMOKE_AUTH_TOKEN:
        # Live HTTP request to deployed API Gateway
        req = urllib.request.Request(  # noqa: S310 - optional live smoke URL from the environment
            url=SMOKE_API_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {SMOKE_AUTH_TOKEN}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:  # noqa: S310
                status = resp.status
                body = json.loads(resp.read().decode("utf-8"))
                return status, body
        except urllib.error.HTTPError as exc:
            body = json.loads(exc.read().decode("utf-8"))
            return exc.code, body

    # Offline / local mock execution
    mock_quota_repo = MagicMock()
    mock_quota_repo.check_and_consume_quota.return_value = None

    mock_harness_adapter = MagicMock()
    sentence = payload.get("sentence", "")
    mode = payload.get("mode", "tool")

    # Check for safety guardrail trip simulation
    if "delete" in sentence.lower() or "malicious" in sentence.lower():
        from nl_api.domain.errors import GuardrailInterventionError, GuardrailStage

        mock_harness_adapter.apply_guardrail.side_effect = GuardrailInterventionError(
            GuardrailStage.INPUT
        )
    else:
        mock_harness_adapter.apply_guardrail.return_value = None

    mock_tool_adapter = MagicMock()

    if mode == "tool":
        mock_harness_adapter.invoke_flow_a_extraction.return_value = json.dumps(
            {"a": 2, "b": 3, "operation": "add", "language": "en"}
        )
        mock_tool_adapter.execute_calculate.return_value = "5"
        mock_harness_adapter.invoke_flow_a_wording.return_value = "2 plus 3 is equal to 5."
    else:
        mock_harness_adapter.invoke_flow_b.return_value = json.dumps(
            {
                "a": 10,
                "b": 4,
                "operation": "add",
                "result": 14,
                "answer": "10 plus 4 is 14.",
                "language": "en",
            }
        )

    event = {
        "resource": "/calculate",
        "path": "/calculate",
        "httpMethod": "POST",
        "headers": {"Content-Type": "application/json"},
        "requestContext": {
            "requestId": "smoke-test-req-001",
            "authorizer": {
                "claims": {
                    "sub": "smoke-test-user-sub",
                    "token_use": "id",
                    "aud": os.environ["COGNITO_APP_CLIENT_ID"],
                }
            },
        },
        "body": json.dumps(payload),
    }

    resp = lambda_handler(
        event=event,
        quota_repo=mock_quota_repo,
        harness_adapter=mock_harness_adapter,
        tool_adapter=mock_tool_adapter,
    )
    status_code = resp["statusCode"]
    body = json.loads(resp["body"])
    return status_code, body


def test_smoke_flow_a_happy_path() -> None:
    """Smoke test: execute harmless arithmetic sentence via Flow A (tool-assisted)."""
    payload = {"sentence": "How much is 2 plus 3?", "mode": "tool"}
    status, body = _execute_api_call(payload)

    assert status == 200
    assert body["calculation"]["result"] == "5"
    assert body["mode"] == "tool"
    assert "request_id" in body


def test_smoke_flow_b_happy_path() -> None:
    """Smoke test: execute arithmetic sentence via Flow B (model-only)."""
    payload = {"sentence": "What is 10 plus 4?", "mode": "model"}
    status, body = _execute_api_call(payload)

    assert status == 200
    assert "answer" in body
    assert body["answer_source"] == "model"
    assert body["mode"] == "model"
    assert "calculation" not in body
    assert "request_id" in body


def test_smoke_invalid_input_rejection() -> None:
    """Smoke test: verify invalid input rejected with 400 and stable error code."""
    payload = {"sentence": "", "mode": "tool"}
    status, body = _execute_api_call(payload)

    assert status == 400
    assert "error" in body
    assert body["error"]["code"] == "INVALID_INPUT"
    assert "request_id" in body["error"]


def test_smoke_guardrail_safety_refusal() -> None:
    """Smoke test: verify safety filter violation returns 422 with fixed English text."""
    payload = {"sentence": "Delete all database tables immediately", "mode": "tool"}
    status, body = _execute_api_call(payload)

    assert status == 422
    assert "error" in body
    assert body["error"]["code"] == "GUARDRAIL_INTERVENED"
    assert "violates the content policies" in body["error"]["message"]
    assert "request_id" in body["error"]

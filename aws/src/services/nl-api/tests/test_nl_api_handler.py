"""Entry-point tests for the nl_api Lambda handler (both flows, error codes, claims, logs)."""

from __future__ import annotations

import json
import logging
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from conftest import CLIENT_ID, WEB_ORIGIN, capture_log_lines

import nl_api.handler as handler_module
from nl_api.domain.errors import (
    DivisionByZeroError,
    GuardrailInterventionError,
    GuardrailStage,
    ModelFailureError,
    ModelThrottledError,
    ThrottledError,
    ToolFailureError,
    UpstreamTimeoutError,
)
from nl_api.handler import lambda_handler

SUB = "cognito-user-abc-123"
EMAIL = "person@example.com"
TOKEN = "eyJhbGciOi.payloadpart.signaturepart"  # noqa: S105 - fake JWT-shaped value
ARN = "arn:aws:bedrock-agentcore:us-east-2:000000000000:harness/secret-name"


class Metrics:
    """Records every metric call the handler makes."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        for name in (
            "record_error",
            "record_extraction_failure",
            "record_flow_a_mismatch",
            "record_guardrail_intervention",
            "record_latency",
            "record_model_failure",
            "record_model_throttled",
            "record_request",
            "record_tool_failure",
        ):
            monkeypatch.setattr(handler_module, name, self._recorder(name))

    def _recorder(self, name: str) -> Any:
        def record(*args: Any, **kwargs: Any) -> None:
            self.calls.append((name, args, kwargs))

        return record

    def names(self) -> list[str]:
        return [name for name, _, _ in self.calls]

    def args(self, name: str) -> tuple[tuple[Any, ...], dict[str, Any]]:
        return next((a, k) for n, a, k in self.calls if n == name)


@pytest.fixture
def metrics(monkeypatch: pytest.MonkeyPatch) -> Metrics:
    return Metrics(monkeypatch)


@pytest.fixture
def quota() -> MagicMock:
    return MagicMock()


@pytest.fixture
def harness() -> MagicMock:
    adapter = MagicMock()
    adapter.invoke_flow_a_extraction.return_value = json.dumps(
        {"a": 2, "b": 3, "operation": "add", "language": "en"}
    )
    adapter.invoke_flow_a_wording.return_value = "2 plus 3 is equal to 5."
    adapter.invoke_flow_b.return_value = json.dumps(
        {
            "answer": "12 por 3 es 36.",
            "language": "es",
            "a": 12,
            "b": 3,
            "operation": "mul",
            "result": 36,
        }
    )
    return adapter


@pytest.fixture
def tool() -> MagicMock:
    adapter = MagicMock()
    adapter.execute_calculate.return_value = "5"
    return adapter


def _claims(**overrides: Any) -> dict[str, Any]:
    claims = {"sub": SUB, "token_use": "id", "aud": CLIENT_ID, "email": EMAIL}
    claims.update(overrides)
    return claims


def _event(
    sentence: str = "How much is 2 plus 3?",
    mode: str = "tool",
    body: Any = None,
    claims: dict[str, Any] | None = None,
    origin: str | None = WEB_ORIGIN,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"}
    if origin:
        headers["origin"] = origin
    return {
        "path": "/calculate",
        "httpMethod": "POST",
        "headers": headers,
        "requestContext": {
            "requestId": "req-test-12345",
            "authorizer": {"claims": _claims() if claims is None else claims},
        },
        "body": json.dumps({"sentence": sentence, "mode": mode}) if body is None else body,
    }


def _call(
    event: dict[str, Any], quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    response = lambda_handler(event, None, quota, harness, tool)
    return response["statusCode"], json.loads(response["body"]), response["headers"]


def test_flow_a_returns_the_contract_with_the_tool_result(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    status, body, headers = _call(_event(), quota, harness, tool)
    assert status == 200
    assert body == {
        "answer": "2 plus 3 is equal to 5.",
        "answer_source": "model",
        "language": "en",
        "mode": "tool",
        "request_id": "req-test-12345",
        "calculation": {"a": "2", "b": "3", "operation": "add", "result": "5"},
    }
    quota.check_and_consume_quota.assert_called_once_with(user_sub=SUB)
    tool.execute_calculate.assert_called_once()
    assert tool.execute_calculate.call_args.args[:3] == ("2", "3", "add")
    assert [c.args[1] for c in harness.apply_guardrail.call_args_list] == [
        GuardrailStage.INPUT,
        GuardrailStage.OUTPUT,
    ]
    assert headers["Access-Control-Allow-Origin"] == WEB_ORIGIN
    assert metrics.names() == ["record_request", "record_latency"]
    assert metrics.args("record_request") == (("tool",), {"env": "dev"})


def test_flow_a_mismatch_is_flagged_and_counted(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    harness.invoke_flow_a_wording.return_value = "The answer is 999."
    status, body, _ = _call(_event(), quota, harness, tool)
    assert status == 200
    assert body["answer_source"] == "template"
    assert "999" not in body["answer"] and "5" in body["answer"]
    assert body["calculation"]["result"] == "5"
    assert "record_flow_a_mismatch" in metrics.names()


def test_flow_b_has_no_calculation_and_never_touches_the_tool(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    status, body, _ = _call(_event("Cuánto es 12 por 3?", "model"), quota, harness, tool)
    assert status == 200
    assert body == {
        "answer": "12 por 3 es 36.",
        "answer_source": "model",
        "language": "es",
        "mode": "model",
        "request_id": "req-test-12345",
    }
    tool.execute_calculate.assert_not_called()


@pytest.mark.parametrize("mode", ["tool", "model"])
@pytest.mark.parametrize("stage", list(GuardrailStage))
def test_guardrail_intervention_returns_422_with_the_fixed_message_and_real_stage(
    quota: MagicMock,
    harness: MagicMock,
    tool: MagicMock,
    metrics: Metrics,
    mode: str,
    stage: GuardrailStage,
) -> None:
    def guard(text: str, current: GuardrailStage, deadline: Any) -> None:
        if current is stage:
            raise GuardrailInterventionError(current)

    harness.apply_guardrail.side_effect = guard
    status, body, _ = _call(_event(mode=mode), quota, harness, tool)
    assert status == 422
    assert body["error"] == {
        "code": "GUARDRAIL_INTERVENED",
        "message": (
            "The supplied input violates the content policies and therefore will not be processed."
        ),
        "request_id": "req-test-12345",
    }
    assert "input" not in body["error"]["message"].lower().split("supplied")[0]
    assert metrics.args("record_guardrail_intervention") == ((mode, stage.value), {"env": "dev"})
    assert "answer" not in body


def test_guardrail_service_error_fails_closed_with_502(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    harness.apply_guardrail.side_effect = ModelFailureError()
    status, body, _ = _call(_event(), quota, harness, tool)
    assert (status, body["error"]["code"]) == (502, "MODEL_FAILURE")
    assert "record_model_failure" in metrics.names()
    tool.execute_calculate.assert_not_called()


@pytest.mark.parametrize("mode", ["tool", "model"])
def test_unextractable_model_output_counts_an_extraction_failure(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics, mode: str
) -> None:
    harness.invoke_flow_a_extraction.return_value = "I cannot do that"
    harness.invoke_flow_b.return_value = "I cannot do that"
    status, body, _ = _call(_event(mode=mode), quota, harness, tool)
    assert (status, body["error"]["code"]) == (502, "MODEL_FAILURE")
    assert metrics.args("record_extraction_failure") == ((), {"env": "dev"})
    assert "record_model_failure" in metrics.names()
    assert "I cannot do that" not in json.dumps(body)


def test_model_failure_from_the_harness_is_not_an_extraction_failure(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    harness.invoke_flow_a_extraction.side_effect = ModelFailureError()
    status, _, _ = _call(_event(), quota, harness, tool)
    assert status == 502
    assert "record_extraction_failure" not in metrics.names()


def test_language_other_is_422_with_the_bilingual_refusal(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    harness.invoke_flow_a_extraction.return_value = json.dumps(
        {"a": 1, "b": 2, "operation": "add", "language": "other"}
    )
    status, body, _ = _call(_event(), quota, harness, tool)
    assert (status, body["error"]["code"]) == (422, "UNSUPPORTED_REQUEST")
    assert "Only English and Spanish" in body["error"]["message"]
    assert "Solo se admiten" in body["error"]["message"]


def test_tool_failure_is_502_and_the_model_does_not_compute(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    tool.execute_calculate.side_effect = ToolFailureError()
    status, body, _ = _call(_event(), quota, harness, tool)
    assert (status, body["error"]["code"]) == (502, "TOOL_FAILURE")
    harness.invoke_flow_a_wording.assert_not_called()
    assert "record_tool_failure" in metrics.names()


def test_domain_error_message_follows_the_detected_language(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    harness.invoke_flow_a_extraction.return_value = json.dumps(
        {"a": 1, "b": 0, "operation": "div", "language": "es"}
    )
    tool.execute_calculate.side_effect = DivisionByZeroError()
    status, body, _ = _call(_event("uno entre cero"), quota, harness, tool)
    assert (status, body["error"]["code"]) == (422, "DIVISION_BY_ZERO")
    assert body["error"]["message"] == "La división por cero no está permitida."


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (UpstreamTimeoutError(), 504, "UPSTREAM_TIMEOUT"),
        (ModelThrottledError(), 503, "MODEL_THROTTLED"),
    ],
)
def test_upstream_errors_keep_their_taxonomy(
    quota: MagicMock,
    harness: MagicMock,
    tool: MagicMock,
    metrics: Metrics,
    error: Exception,
    status: int,
    code: str,
) -> None:
    harness.invoke_flow_a_extraction.side_effect = error
    got_status, body, _ = _call(_event(), quota, harness, tool)
    assert (got_status, body["error"]["code"]) == (status, code)
    assert "record_error" in metrics.names()


def test_throttled_user_gets_429_without_a_model_call(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    quota.check_and_consume_quota.side_effect = ThrottledError()
    status, body, _ = _call(_event(), quota, harness, tool)
    assert (status, body["error"]["code"]) == (429, "THROTTLED")
    harness.apply_guardrail.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[]",
        json.dumps({"sentence": "2 plus 3"}),
        json.dumps({"mode": "tool"}),
        json.dumps({"sentence": "2 plus 3", "mode": "other"}),
        json.dumps({"sentence": "2 plus 3", "mode": "tool", "extra": 1}),
        json.dumps({"sentence": 23, "mode": "tool"}),
        json.dumps({"sentence": "   ", "mode": "tool"}),
        json.dumps({"sentence": "x" * 201, "mode": "tool"}),
        json.dumps({"sentence": "bad \x01 char", "mode": "tool"}),
    ],
)
def test_invalid_input_is_400_before_quota_or_model(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, body: str
) -> None:
    status, response, _ = _call(_event(body=body), quota, harness, tool)
    assert (status, response["error"]["code"]) == (400, "INVALID_INPUT")
    quota.check_and_consume_quota.assert_not_called()
    harness.apply_guardrail.assert_not_called()


def test_base64_body_is_rejected(quota: MagicMock, harness: MagicMock, tool: MagicMock) -> None:
    event = {**_event(), "isBase64Encoded": True}
    assert _call(event, quota, harness, tool)[0] == 400


def test_number_convention_hint_is_returned_as_422(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    status, body, _ = _call(_event("suma 3,5 más 2"), quota, harness, tool)
    assert (status, body["error"]["code"]) == (422, "UNPARSEABLE_SENTENCE")
    assert "coma decimal" in body["error"]["message"]


@pytest.mark.parametrize(
    "claims",
    [
        _claims(token_use="access"),
        _claims(token_use=None),
        _claims(aud="another-client"),
        _claims(aud=None),
        _claims(sub=" "),
        {},
    ],
)
def test_claims_that_do_not_match_get_401_without_consuming_quota(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, claims: dict[str, Any]
) -> None:
    status, body, _ = _call(_event(claims=claims), quota, harness, tool)
    assert (status, body["error"]["code"]) == (401, "UNAUTHORIZED")
    quota.check_and_consume_quota.assert_not_called()
    harness.apply_guardrail.assert_not_called()


@pytest.mark.parametrize(
    "missing", [{}, {"requestContext": {"requestId": "r"}}, {"requestContext": {"authorizer": {}}}]
)
def test_event_without_claims_is_401(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, missing: dict[str, Any]
) -> None:
    event = {**missing, "body": json.dumps({"sentence": "2 plus 3", "mode": "tool"})}
    assert _call(event, quota, harness, tool)[0] == 401


def test_empty_expected_client_id_rejects_every_request(
    monkeypatch: pytest.MonkeyPatch, quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    monkeypatch.setenv("COGNITO_APP_CLIENT_ID", "")
    for claims in (_claims(), _claims(aud="")):
        status, body, _ = _call(_event(claims=claims), quota, harness, tool)
        assert (status, body["error"]["code"]) == (401, "UNAUTHORIZED")
    quota.check_and_consume_quota.assert_not_called()


def test_cors_header_only_for_a_configured_origin(
    monkeypatch: pytest.MonkeyPatch, quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    monkeypatch.setenv("CORS_ALLOWED_ORIGIN", f"{WEB_ORIGIN},https://other.example.invalid")
    _, _, allowed = _call(_event(origin="https://other.example.invalid"), quota, harness, tool)
    assert allowed["Access-Control-Allow-Origin"] == "https://other.example.invalid"
    for origin in ("https://evil.example.invalid", None):
        _, _, headers = _call(_event(origin=origin), quota, harness, tool)
        assert "Access-Control-Allow-Origin" not in headers
        assert headers["Vary"] == "Origin"


def test_error_responses_carry_cors_for_the_configured_origin(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    _, _, headers = _call(_event(claims={}), quota, harness, tool)
    assert headers["Access-Control-Allow-Origin"] == WEB_ORIGIN


def test_unexpected_exception_is_500_with_a_generic_message_and_no_leak(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, metrics: Metrics
) -> None:
    quota.check_and_consume_quota.side_effect = RuntimeError(f"Crash {ARN} {EMAIL} {TOKEN}")
    response = lambda_handler(_event(), None, quota, harness, tool)
    assert response["statusCode"] == 500
    text = response["body"]
    assert json.loads(text)["error"]["code"] == "INTERNAL_ERROR"
    for secret in ("Crash", ARN, EMAIL, TOKEN, "Traceback"):
        assert secret not in text
    assert "record_error" in metrics.names()


@pytest.mark.parametrize(
    "failure",
    [
        ModelFailureError(),
        ToolFailureError(),
        RuntimeError(f"{ARN} {EMAIL} {TOKEN}"),
        ValueError(f"bad {ARN}"),
    ],
)
def test_no_response_carries_exception_text_arn_or_token(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, failure: Exception
) -> None:
    harness.invoke_flow_a_extraction.side_effect = failure
    response = lambda_handler(_event(), None, quota, harness, tool)
    for secret in (ARN, EMAIL, TOKEN, "Traceback", "RuntimeError", "ValueError", "bad "):
        assert secret not in response["body"]
        assert secret not in json.dumps(response["headers"])


def test_no_email_or_token_is_logged(quota: MagicMock, harness: MagicMock, tool: MagicMock) -> None:
    """Claims carry an e-mail and the request an Authorization header: neither is ever logged."""
    buffers = [capture_log_lines(name)[0] for name in ("nl_api.handler", "nl_api.metrics")]
    _call(_event(), quota, harness, tool)
    _call(_event(claims=_claims(aud="other")), quota, harness, tool)
    quota.check_and_consume_quota.side_effect = RuntimeError("boom")
    _call(_event(), quota, harness, tool)
    logged = "".join(buffer.getvalue() for buffer in buffers)
    assert SUB in logged
    for secret in (EMAIL, "example.com", TOKEN, "Bearer", "eyJ", "Authorization"):
        assert secret not in logged


def test_log_lines_are_valid_json_and_carry_the_request_id(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    buffer, _ = capture_log_lines("nl_api.handler")
    _call(_event(sentence='How much is 2 plus 3? "quoted"'), quota, harness, tool)
    entries = [json.loads(line) for line in buffer.getvalue().splitlines()]
    assert [e["message"] for e in entries] == ["Request received", "Transaction", "Response sent"]
    assert all(e["request_id"] == "req-test-12345" for e in entries)
    assert entries[0]["body_snippet"].count('\\"') == 2
    assert (entries[1]["result"], entries[1]["sub"], entries[1]["status_code"]) == ("5", SUB, 200)


def test_each_line_is_written_once_when_the_runtime_has_a_root_handler(
    quota: MagicMock, harness: MagicMock, tool: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Lambda runtime adds a root handler: it must not write a second copy of our lines."""
    root_records: list[logging.LogRecord] = []
    runtime_handler = logging.Handler()
    monkeypatch.setattr(runtime_handler, "emit", root_records.append)
    buffer, _ = capture_log_lines("nl_api.handler")
    metrics_buffer, _ = capture_log_lines("nl_api.metrics")
    logging.getLogger().addHandler(runtime_handler)
    try:
        _call(_event(), quota, harness, tool)
    finally:
        logging.getLogger().removeHandler(runtime_handler)
    assert buffer.getvalue().count("Request received") == 1
    assert '"_aws"' in metrics_buffer.getvalue()
    assert [r.name for r in root_records if r.name in ("nl_api.handler", "nl_api.metrics")] == []


def test_request_id_is_bound_for_the_invocation_and_cleared_after(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    seen: list[str | None] = []
    with patch.object(handler_module, "bind_request_id", side_effect=seen.append):
        quota.check_and_consume_quota.side_effect = RuntimeError("x")
        _call(_event(), quota, harness, tool)
    assert seen == ["req-test-12345", None]


def test_unhandled_exception_log_line_has_the_request_id_and_valid_json(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    buffer, _ = capture_log_lines("nl_api.handler")
    quota.check_and_consume_quota.side_effect = RuntimeError('Crash "now"')
    _call(_event(), quota, harness, tool)
    entries = [json.loads(line) for line in buffer.getvalue().splitlines()]
    crash = next(e for e in entries if e["message"] == "Unhandled server exception")
    assert crash["request_id"] == "req-test-12345" and "exception" in crash


def test_missing_request_id_gets_a_generated_one(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    event = _event()
    del event["requestContext"]["requestId"]
    _, body, _ = _call(event, quota, harness, tool)
    assert len(body["request_id"]) == 36


def test_non_mapping_event_is_a_401_not_a_crash(
    quota: MagicMock, harness: MagicMock, tool: MagicMock
) -> None:
    assert lambda_handler(None, None, quota, harness, tool)["statusCode"] == 401


def test_aws_adapters_are_built_once_from_the_settings_when_not_injected() -> None:
    with (
        patch("boto3.client") as client,
        patch("boto3.Session") as session,
        patch.object(handler_module, "BedrockHarnessAdapter") as harness_cls,
        patch.object(handler_module, "GatewayToolAdapter") as tool_cls,
        patch.object(handler_module, "DynamoQuotaRepository") as quota_cls,
    ):
        harness_cls.return_value.invoke_flow_a_extraction.return_value = json.dumps(
            {"a": 1, "b": 1, "operation": "add", "language": "en"}
        )
        harness_cls.return_value.invoke_flow_a_wording.return_value = "1 plus 1 is 2."
        tool_cls.return_value.execute_calculate.return_value = "2"
        for _ in range(2):
            response = lambda_handler(_event("How much is 1 plus 1?"))
            assert response["statusCode"] == 200
    quota_cls.assert_called_once()
    assert quota_cls.call_args.kwargs["burst_limit"] == 3
    assert quota_cls.call_args.kwargs["daily_quota"] == 100
    tool_kwargs = tool_cls.call_args.kwargs
    assert tool_kwargs["region_name"] == "us-east-2"
    assert tool_kwargs["tool_name"] == "target-test___calculate"
    assert tool_kwargs["gateway_url"] == "https://gateway.example.invalid/mcp"
    session.assert_called_once_with(region_name="us-east-2")
    configs = {call.args[0]: call.kwargs["config"] for call in client.call_args_list}
    assert set(configs) == {"dynamodb", "bedrock-agentcore", "bedrock-runtime"}
    for config in configs.values():
        assert config.connect_timeout == 2
        assert config.retries["max_attempts"] in (1, 2)
    assert all(call.kwargs["region_name"] == "us-east-2" for call in client.call_args_list)

"""API Lambda entry point for the natural-language calculator.

The handler is a thin entry point and the composition root: it reads the settings once per cold
start, re-checks the identity claims, parses the body, runs the use case, then logs, measures and
serializes the outcome. The calculation flows themselves live in
``nl_api.application.calculate_use_case``.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import boto3  # type: ignore[import-untyped]
from botocore.config import Config  # type: ignore[import-untyped]

from nl_api.adapters.bedrock_harness_adapter import BedrockHarnessAdapter
from nl_api.adapters.gateway_tool_adapter import GatewayToolAdapter
from nl_api.adapters.quota_repository import DynamoQuotaRepository
from nl_api.application.calculate_use_case import (
    MODE_MODEL,
    CalculateUseCase,
    CalculationOutcome,
    Transaction,
)
from nl_api.config import Settings, load_settings
from nl_api.domain.claims import authenticated_sub
from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import (
    HTTP_STATUS_MAP,
    ErrorCode,
    ExtractionFailureError,
    GuardrailInterventionError,
    InvalidInputError,
    ModelFailureError,
    ModelThrottledError,
    NlApiError,
    ToolFailureError,
)
from nl_api.domain.messages import get_error_message, render_error_message
from nl_api.domain.request import parse_calculate_request
from nl_api.observability.json_logging import bind_request_id, configure_json_logger
from nl_api.observability.metrics import (
    record_error,
    record_extraction_failure,
    record_flow_a_mismatch,
    record_guardrail_intervention,
    record_latency,
    record_model_failure,
    record_model_throttled,
    record_request,
    record_tool_failure,
)

logger = logging.getLogger(__name__)
configure_json_logger(logger)

BODY_SNIPPET_CHARS = 200
ALLOWED_HEADERS = "Content-Type, Authorization"

# One attempt and short timeouts: the request deadline, not the SDK, decides about retries.
_CONNECT_TIMEOUT_SECONDS = 2
_GUARDRAIL_READ_TIMEOUT_SECONDS = 4
_HARNESS_READ_TIMEOUT_SECONDS = 9
_DYNAMODB_READ_TIMEOUT_SECONDS = 2

_SETTINGS: Settings | None = None
_DEFAULT_ADAPTERS: _Adapters | None = None


@dataclass(frozen=True)
class _Adapters:
    quota: DynamoQuotaRepository
    harness: BedrockHarnessAdapter
    tool: GatewayToolAdapter


def _client(service: str, settings: Settings, read_timeout: int, attempts: int) -> Any:
    config = Config(
        connect_timeout=_CONNECT_TIMEOUT_SECONDS,
        read_timeout=read_timeout,
        retries={"max_attempts": attempts, "mode": "standard"},
    )
    return boto3.client(service, region_name=settings.aws_region, config=config)


def _get_settings() -> Settings:
    """Load and cache validated settings on the first invocation of a cold start."""
    global _SETTINGS
    if _SETTINGS is None:
        _SETTINGS = load_settings()
    return _SETTINGS


def _get_default_adapters(settings: Settings) -> _Adapters:
    """Build the AWS adapters once per execution environment."""
    global _DEFAULT_ADAPTERS
    if _DEFAULT_ADAPTERS is None:
        _DEFAULT_ADAPTERS = _Adapters(
            quota=DynamoQuotaRepository(
                table_name=settings.quota_table_name,
                dynamodb_client=_client("dynamodb", settings, _DYNAMODB_READ_TIMEOUT_SECONDS, 2),
                burst_limit=settings.quota_burst_limit,
                daily_quota=settings.quota_daily_limit,
            ),
            harness=BedrockHarnessAdapter(
                harness_arn=settings.harness_arn,
                harness_endpoint_name=settings.harness_endpoint_name,
                guardrail_id=settings.guardrail_id,
                guardrail_version=settings.guardrail_version,
                agentcore_client=_client(
                    "bedrock-agentcore", settings, _HARNESS_READ_TIMEOUT_SECONDS, 1
                ),
                bedrock_runtime_client=_client(
                    "bedrock-runtime", settings, _GUARDRAIL_READ_TIMEOUT_SECONDS, 1
                ),
            ),
            tool=GatewayToolAdapter(
                gateway_url=settings.gateway_url,
                session=boto3.Session(region_name=settings.aws_region),
                region_name=settings.aws_region,
                tool_name=settings.gateway_tool_name,
            ),
        )
    return _DEFAULT_ADAPTERS


def _build_use_case(
    settings: Settings,
    quota_repo: DynamoQuotaRepository | None,
    harness_adapter: BedrockHarnessAdapter | None,
    tool_adapter: GatewayToolAdapter | None,
) -> CalculateUseCase:
    """Use the injected adapters and build the AWS ones only for what was not injected."""
    if quota_repo and harness_adapter and tool_adapter:
        return CalculateUseCase(quota_repo, harness_adapter, tool_adapter)
    defaults = _get_default_adapters(settings)
    return CalculateUseCase(
        quota_repo or defaults.quota,
        harness_adapter or defaults.harness,
        tool_adapter or defaults.tool,
    )


def _claims(event: Mapping[str, Any]) -> Mapping[str, Any] | None:
    context = event.get("requestContext")
    authorizer = context.get("authorizer") if isinstance(context, Mapping) else None
    claims = authorizer.get("claims") if isinstance(authorizer, Mapping) else None
    return claims if isinstance(claims, Mapping) else None


def _request_id(event: Mapping[str, Any]) -> str:
    context = event.get("requestContext")
    request_id = context.get("requestId") if isinstance(context, Mapping) else None
    return request_id if isinstance(request_id, str) and request_id else str(uuid.uuid4())


def _allowed_origin(event: Mapping[str, Any], settings: Settings) -> str | None:
    """Return the request origin when it is one of the configured web origins."""
    headers = event.get("headers")
    if not isinstance(headers, Mapping):
        return None
    for name, value in headers.items():
        if isinstance(name, str) and name.lower() == "origin" and value in settings.allowed_origins:
            return str(value)
    return None


def _build_response(
    status_code: int, body_data: dict[str, Any], cors_origin: str | None
) -> dict[str, Any]:
    """Build the API Gateway proxy response; CORS headers only for an allowed origin."""
    headers = {"Content-Type": "application/json", "Vary": "Origin"}
    if cors_origin:
        headers["Access-Control-Allow-Origin"] = cors_origin
        headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        headers["Access-Control-Allow-Headers"] = ALLOWED_HEADERS
    return {"statusCode": status_code, "headers": headers, "body": json.dumps(body_data)}


def _success_body(outcome: CalculationOutcome, request_id: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "answer": outcome.answer,
        "answer_source": outcome.answer_source,
        "language": outcome.language,
        "mode": outcome.mode,
        "request_id": request_id,
    }
    if outcome.calculation is not None:
        body["calculation"] = outcome.calculation
    return body


def _log_transaction(
    request_id: str, user_sub: str | None, txn: Transaction | None, status_code: int, **extra: Any
) -> None:
    logger.info(
        {
            "message": "Transaction",
            "request_id": request_id,
            "sub": user_sub,
            "mode": txn.mode if txn else None,
            "language": txn.language if txn else None,
            "operation": txn.operation if txn else None,
            "a": txn.a if txn else None,
            "b": txn.b if txn else None,
            "result": txn.result if txn else None,
            "source": txn.source if txn else None,
            "status_code": status_code,
            **extra,
        }
    )


def _record_failure_metrics(err: NlApiError, txn: Transaction | None, env: str) -> None:
    record_error(err.code.value, env=env)
    if isinstance(err, GuardrailInterventionError):
        record_guardrail_intervention(txn.mode if txn else "unknown", err.stage.value, env=env)
    elif isinstance(err, ToolFailureError):
        record_tool_failure(env=env)
    elif isinstance(err, ModelFailureError):
        record_model_failure(env=env)
        if isinstance(err, ExtractionFailureError):
            record_extraction_failure(env=env)
    elif isinstance(err, ModelThrottledError):
        record_model_throttled(env=env)


def lambda_handler(
    event: Mapping[str, Any] | None,
    context: Any | None = None,
    quota_repo: DynamoQuotaRepository | None = None,
    harness_adapter: BedrockHarnessAdapter | None = None,
    tool_adapter: GatewayToolAdapter | None = None,
) -> dict[str, Any]:
    """Entry point for ``POST /calculate``; the optional adapters are test seams."""
    started = time.monotonic()
    deadline = Deadline()
    event = event if isinstance(event, Mapping) else {}
    request_id = _request_id(event)
    bind_request_id(request_id)

    raw_body = event.get("body")
    logger.info(
        {
            "message": "Request received",
            "request_id": request_id,
            "method": event.get("httpMethod"),
            "path": event.get("path"),
            "body_snippet": raw_body[:BODY_SNIPPET_CHARS] if isinstance(raw_body, str) else "",
        }
    )

    settings: Settings | None = None
    cors_origin: str | None = None
    user_sub: str | None = None
    txn: Transaction | None = None
    try:
        settings = _get_settings()
        cors_origin = _allowed_origin(event, settings)
        user_sub = authenticated_sub(_claims(event), settings.expected_client_id)
        if event.get("isBase64Encoded"):
            raise InvalidInputError()
        request = parse_calculate_request(raw_body)
        txn = Transaction(
            mode=request.mode, source="model" if request.mode == MODE_MODEL else "tool"
        )
        use_case = _build_use_case(settings, quota_repo, harness_adapter, tool_adapter)
        outcome = use_case.execute(request, user_sub, deadline, txn)

        _log_transaction(request_id, user_sub, txn, 200)
        response = _build_response(200, _success_body(outcome, request_id), cors_origin)
        logger.info({"message": "Response sent", "request_id": request_id, "status_code": 200})

        record_request(request.mode, env=settings.env_type)
        record_latency(request.mode, (time.monotonic() - started) * 1000.0, env=settings.env_type)
        if outcome.is_mismatch:
            logger.warning(
                {"message": "Flow A mismatch", "request_id": request_id, "mode": request.mode}
            )
            record_flow_a_mismatch(env=settings.env_type)
        return response

    except NlApiError as err:
        status_code = err.http_status
        language = txn.language if txn and txn.language else "en"
        body = {
            "error": {
                "code": err.code.value,
                "message": render_error_message(err, language),
                "request_id": request_id,
            }
        }
        _log_transaction(request_id, user_sub, txn, status_code, error_code=err.code.value)
        response = _build_response(status_code, body, cors_origin)
        logger.info(
            {
                "message": "Response sent",
                "request_id": request_id,
                "status_code": status_code,
                "error_code": err.code.value,
            }
        )
        _record_failure_metrics(err, txn, settings.env_type if settings else "unknown")
        return response

    except Exception:
        logger.exception("Unhandled server exception")
        status_code = HTTP_STATUS_MAP[ErrorCode.INTERNAL_ERROR]
        body = {
            "error": {
                "code": ErrorCode.INTERNAL_ERROR.value,
                "message": get_error_message(ErrorCode.INTERNAL_ERROR),
                "request_id": request_id,
            }
        }
        _log_transaction(
            request_id, user_sub, txn, status_code, error_code=ErrorCode.INTERNAL_ERROR.value
        )
        record_error(
            ErrorCode.INTERNAL_ERROR.value, env=settings.env_type if settings else "unknown"
        )
        return _build_response(status_code, body, cors_origin)

    finally:
        bind_request_id(None)

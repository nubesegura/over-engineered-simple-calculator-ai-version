"""Unit tests for CloudWatch EMF metrics emission helper."""

from __future__ import annotations

import json
from base64 import urlsafe_b64encode
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from nl_api.observability.metrics import (
    EMITTED_METRICS,
    INVALID_DIMENSION_VALUE,
    NAMESPACE,
    emit_emf_metric,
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


def test_emit_emf_metric_structure() -> None:
    """Validate EMF format complies with CloudWatch specification."""
    with patch("nl_api.observability.metrics.logger.info") as mock_log:
        payload = emit_emf_metric(
            metric_name="Requests",
            value=1,
            unit="Count",
            dimensions={"Mode": "tool", "EnvType": "dev"},
            properties={"extra": "data"},
        )

        assert "_aws" in payload
        aws_meta = payload["_aws"]
        assert "Timestamp" in aws_meta
        assert len(aws_meta["CloudWatchMetrics"]) == 1
        cw_metric = aws_meta["CloudWatchMetrics"][0]
        assert cw_metric["Namespace"] == NAMESPACE
        assert cw_metric["Dimensions"] == [["Mode", "EnvType"]]
        assert cw_metric["Metrics"] == [{"Name": "Requests", "Unit": "Count"}]

        assert payload["Requests"] == 1
        assert payload["Mode"] == "tool"
        assert payload["EnvType"] == "dev"
        assert payload["extra"] == "data"
        mock_log.assert_called_once_with(json.dumps(payload))


def test_record_request() -> None:
    """Test record_request helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_request(mode="model", env="prod")
        mock_emit.assert_called_once_with(
            metric_name="Requests",
            value=1,
            unit="Count",
            dimensions={"Mode": "model", "EnvType": "prod"},
        )


def test_record_latency() -> None:
    """Test record_latency helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_latency(mode="tool", latency_ms=145.2, env="dev")
        mock_emit.assert_called_once_with(
            metric_name="Latency",
            value=145.2,
            unit="Milliseconds",
            dimensions={"Mode": "tool", "EnvType": "dev"},
        )


def test_record_error() -> None:
    """Test record_error helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_error(error_code="INVALID_INPUT", env="dev")
        mock_emit.assert_called_once_with(
            metric_name="Errors",
            value=1,
            unit="Count",
            dimensions={"ErrorCode": "INVALID_INPUT", "EnvType": "dev"},
        )


def test_record_guardrail_intervention() -> None:
    """Test record_guardrail_intervention helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_guardrail_intervention(mode="tool", stage="input", env="dev")
        mock_emit.assert_called_once_with(
            metric_name="GuardrailInterventions",
            value=1,
            unit="Count",
            dimensions={"Mode": "tool", "Stage": "input", "EnvType": "dev"},
        )


def test_record_flow_a_mismatch() -> None:
    """Test record_flow_a_mismatch helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_flow_a_mismatch(env="dev")
        mock_emit.assert_called_once_with(
            metric_name="FlowAMismatch",
            value=1,
            unit="Count",
            dimensions={"EnvType": "dev"},
        )


def test_record_extraction_failure() -> None:
    """Test record_extraction_failure helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_extraction_failure(env="dev")
        mock_emit.assert_called_once_with(
            metric_name="ExtractionFailure",
            value=1,
            unit="Count",
            dimensions={"EnvType": "dev"},
        )


def test_record_tool_failure() -> None:
    """Test record_tool_failure helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_tool_failure(env="dev")
        mock_emit.assert_called_once_with(
            metric_name="ToolFailure",
            value=1,
            unit="Count",
            dimensions={"EnvType": "dev"},
        )


def test_record_model_failure() -> None:
    """Test record_model_failure helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_model_failure(env="dev")
        mock_emit.assert_called_once_with(
            metric_name="ModelFailure",
            value=1,
            unit="Count",
            dimensions={"EnvType": "dev"},
        )


def test_record_model_throttled() -> None:
    """Test record_model_throttled helper."""
    with patch("nl_api.observability.metrics.emit_emf_metric") as mock_emit:
        record_model_throttled(env="dev")
        mock_emit.assert_called_once_with(
            metric_name="ModelThrottled",
            value=1,
            unit="Count",
            dimensions={"EnvType": "dev"},
        )


EXPECTED_DIMENSIONS = {
    "Requests": ("Mode", "EnvType"),
    "Latency": ("Mode", "EnvType"),
    "Errors": ("ErrorCode", "EnvType"),
    "GuardrailInterventions": ("Mode", "Stage", "EnvType"),
    "FlowAMismatch": ("EnvType",),
    "ExtractionFailure": ("EnvType",),
    "ToolFailure": ("EnvType",),
    "ModelFailure": ("EnvType",),
    "ModelThrottled": ("EnvType",),
}


def _emit_all() -> list[dict[str, Any]]:
    """Call every record_* function once and return the payloads that were logged."""
    with patch("nl_api.observability.metrics.logger.info") as mock_log:
        record_request("tool")
        record_latency("model", 12.5)
        record_error("INVALID_INPUT")
        record_guardrail_intervention("tool", "input")
        record_flow_a_mismatch()
        record_extraction_failure()
        record_tool_failure()
        record_model_failure()
        record_model_throttled()
    return [json.loads(call.args[0]) for call in mock_log.call_args_list]


def test_catalogue_matches_what_every_record_function_emits() -> None:
    """The data read by the alarm template test equals the emitted payloads, name by name."""
    payloads = _emit_all()
    assert len(payloads) == len(EMITTED_METRICS) == len(EXPECTED_DIMENSIONS)
    for payload in payloads:
        directive = payload["_aws"]["CloudWatchMetrics"][0]
        metric = directive["Metrics"][0]
        name = metric["Name"]
        assert directive["Namespace"] == NAMESPACE
        assert metric["Unit"] == EMITTED_METRICS[name]["unit"]
        assert tuple(directive["Dimensions"][0]) == EMITTED_METRICS[name]["dimensions"]
        assert EXPECTED_DIMENSIONS[name] == EMITTED_METRICS[name]["dimensions"]


def test_intervention_metric_carries_input_or_output_and_mode() -> None:
    """The real stage and the mode are dimensions; a constant stage is not valid."""
    for stage in ("input", "output"):
        with patch("nl_api.observability.metrics.logger.info") as mock_log:
            record_guardrail_intervention("model", stage, env="prod")
        payload = json.loads(mock_log.call_args.args[0])
        assert (payload["Mode"], payload["Stage"], payload["EnvType"]) == ("model", stage, "prod")
    with patch("nl_api.observability.metrics.logger.info") as mock_log:
        record_guardrail_intervention("tool", "GUARDRAIL")  # type: ignore[arg-type]
    assert json.loads(mock_log.call_args.args[0])["Stage"] == INVALID_DIMENSION_VALUE


def test_extraction_failure_metric_name_and_dimensions() -> None:
    """record_extraction_failure emits ExtractionFailure with the EnvType dimension."""
    with patch("nl_api.observability.metrics.logger.info") as mock_log:
        record_extraction_failure(env="prod")
    payload = json.loads(mock_log.call_args.args[0])
    directive = payload["_aws"]["CloudWatchMetrics"][0]
    assert directive["Metrics"] == [{"Name": "ExtractionFailure", "Unit": "Count"}]
    assert directive["Dimensions"] == [["EnvType"]]
    assert payload["EnvType"] == "prod"
    assert payload["ExtractionFailure"] == 1


# An invented token in JWT shape, built at run time so secret scanners do not read it as a real one.
FAKE_JWT = ".".join(
    urlsafe_b64encode(part).decode("ascii").rstrip("=")
    for part in (b'{"alg":"RS256"}', b'{"sub":"u"}', b"signature")
)

HOSTILE_VALUES = {
    "exception_text": "ValueError: invalid literal for int() with base 10: 'abc'",
    "arn": "arn:aws:bedrock-agentcore:us-east-2:000000000000:harness/h1",
    "token": FAKE_JWT,
    "url": "https://gateway.example.invalid/mcp",
}


@pytest.mark.parametrize("kind", sorted(HOSTILE_VALUES))
def test_metric_dimensions_never_carry_free_text(kind: str) -> None:
    """exception text, ARNs, tokens and URLs are replaced before they become a dimension."""
    hostile = HOSTILE_VALUES[kind]
    with patch("nl_api.observability.metrics.logger.info") as mock_log:
        record_error(hostile, env=hostile)
        record_request(hostile, env=hostile)
        record_guardrail_intervention(hostile, "input", env=hostile)
    for call in mock_log.call_args_list:
        line = call.args[0]
        assert hostile not in line
        payload = json.loads(line)
        for name in EMITTED_METRICS[payload["_aws"]["CloudWatchMetrics"][0]["Metrics"][0]["Name"]][
            "dimensions"
        ]:
            assert payload[name] == INVALID_DIMENSION_VALUE or name == "Stage"


def test_unknown_dimension_names_are_not_trusted() -> None:
    """A dimension without a declared pattern is masked, not emitted as given."""
    payload = emit_emf_metric("Requests", 1, dimensions={"Detail": "free text"})
    assert payload["Detail"] == INVALID_DIMENSION_VALUE


def test_log_event_is_off_because_powertools_is_not_used() -> None:
    """the service has no Powertools, so no decorator can log the whole event."""
    service_root = Path(__file__).resolve().parents[1]
    sources = [*service_root.joinpath("src").rglob("*.py")]
    runtime_requirements = service_root.parents[1].joinpath("requirements.txt")
    assert sources
    for path in sources:
        text = path.read_text(encoding="utf-8")
        assert "powertools" not in text.lower(), path.name
        assert "log_event" not in text, path.name
    assert "powertools" not in runtime_requirements.read_text(encoding="utf-8").lower()

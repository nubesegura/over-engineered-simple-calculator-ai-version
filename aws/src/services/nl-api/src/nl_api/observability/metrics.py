"""CloudWatch Embedded Metric Format (EMF) helper for natural language calculator.

``EMITTED_METRICS`` is the single description of what the service emits; the alarm templates are
checked against it, and every ``record_*`` function builds its payload from it.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Mapping
from typing import Any, Literal, TypedDict

logger = logging.getLogger("nl_api.metrics")
if not logger.handlers:
    _h = logging.StreamHandler()
    logger.addHandler(_h)
logger.setLevel(logging.INFO)
logger.propagate = False  # the runtime root handler would copy each line

NAMESPACE = "OECalc/NL"

GuardrailStage = Literal["input", "output"]

# A dimension value must look like a short code. Free text (exception messages, ARNs, URLs, tokens)
# never matches, so it cannot reach CloudWatch as a dimension.
DIMENSION_PATTERNS: Mapping[str, re.Pattern[str]] = {
    "Mode": re.compile(r"^[a-z]{1,10}$"),
    "Stage": re.compile(r"^(input|output)$"),
    "EnvType": re.compile(r"^[a-z]{2,10}$"),
    "ErrorCode": re.compile(r"^[A-Z][A-Z0-9_]{0,39}$"),
}
INVALID_DIMENSION_VALUE = "invalid"


class MetricSpec(TypedDict):
    """Name, unit and ordered dimension names of one emitted metric."""

    unit: str
    dimensions: tuple[str, ...]


# Metric name -> unit and dimension set, in the order they are emitted. The namespace is NAMESPACE.
EMITTED_METRICS: Mapping[str, MetricSpec] = {
    "Requests": {"unit": "Count", "dimensions": ("Mode", "EnvType")},
    "Latency": {"unit": "Milliseconds", "dimensions": ("Mode", "EnvType")},
    "Errors": {"unit": "Count", "dimensions": ("ErrorCode", "EnvType")},
    "GuardrailInterventions": {"unit": "Count", "dimensions": ("Mode", "Stage", "EnvType")},
    "FlowAMismatch": {"unit": "Count", "dimensions": ("EnvType",)},
    "ExtractionFailure": {"unit": "Count", "dimensions": ("EnvType",)},
    "ToolFailure": {"unit": "Count", "dimensions": ("EnvType",)},
    "ModelFailure": {"unit": "Count", "dimensions": ("EnvType",)},
    "ModelThrottled": {"unit": "Count", "dimensions": ("EnvType",)},
}


def _safe_dimensions(dimensions: Mapping[str, str]) -> dict[str, str]:
    """Replace every value that is not a short code of its dimension by a fixed marker."""
    safe: dict[str, str] = {}
    for key, value in dimensions.items():
        pattern = DIMENSION_PATTERNS.get(key)
        valid = pattern is not None and isinstance(value, str) and pattern.match(value)
        safe[key] = value if valid else INVALID_DIMENSION_VALUE
    return safe


def _emit_catalogued(metric_name: str, value: float, **dimensions: str) -> None:
    """Emit a metric of EMITTED_METRICS with its dimensions in the catalogue order."""
    spec = EMITTED_METRICS[metric_name]
    emit_emf_metric(
        metric_name=metric_name,
        value=value,
        unit=spec["unit"],
        dimensions={name: dimensions[name] for name in spec["dimensions"]},
    )


def emit_emf_metric(
    metric_name: str,
    value: float,
    unit: str = "Count",
    dimensions: dict[str, str] | None = None,
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Format and log an AWS Embedded Metric Format (EMF) JSON payload.

    Args:
        metric_name: Name of the metric (e.g. 'Requests', 'Latency').
        value: Numeric metric value.
        unit: CloudWatch metric unit (e.g. 'Count', 'Milliseconds').
        dimensions: Dictionary of dimension key-value pairs.
        properties: Additional metadata properties not used as dimensions.

    Returns:
        The generated EMF dictionary.
    """
    dims = _safe_dimensions(dimensions or {})
    dim_keys = list(dims.keys())
    timestamp_ms = int(time.time() * 1000)

    payload: dict[str, Any] = {
        "_aws": {
            "Timestamp": timestamp_ms,
            "CloudWatchMetrics": [
                {
                    "Namespace": NAMESPACE,
                    "Dimensions": [dim_keys] if dim_keys else [],
                    "Metrics": [
                        {
                            "Name": metric_name,
                            "Unit": unit,
                        }
                    ],
                }
            ],
        },
        metric_name: value,
    }

    # Add dimensions to root payload
    for k, v in dims.items():
        payload[k] = v

    # Add custom properties to root payload
    if properties:
        for k, v in properties.items():
            payload[k] = v

    logger.info(json.dumps(payload))
    return payload


def record_request(mode: str, env: str = "dev") -> None:
    """Record a request execution count metric."""
    _emit_catalogued("Requests", 1, Mode=mode, EnvType=env)


def record_latency(mode: str, latency_ms: float, env: str = "dev") -> None:
    """Record request latency in milliseconds."""
    _emit_catalogued("Latency", latency_ms, Mode=mode, EnvType=env)


def record_error(error_code: str, env: str = "dev") -> None:
    """Record an error code occurrence metric."""
    _emit_catalogued("Errors", 1, ErrorCode=error_code, EnvType=env)


def record_guardrail_intervention(mode: str, stage: GuardrailStage, env: str = "dev") -> None:
    """Record a guardrail intervention with the mode and the real stage (input or output)."""
    _emit_catalogued("GuardrailInterventions", 1, Mode=mode, Stage=stage, EnvType=env)


def record_flow_a_mismatch(env: str = "dev") -> None:
    """Record a Flow A model wording mismatch event."""
    _emit_catalogued("FlowAMismatch", 1, EnvType=env)


def record_extraction_failure(env: str = "dev") -> None:
    """Record an extraction failure event."""
    _emit_catalogued("ExtractionFailure", 1, EnvType=env)


def record_tool_failure(env: str = "dev") -> None:
    """Record a calculator tool execution failure."""
    _emit_catalogued("ToolFailure", 1, EnvType=env)


def record_model_failure(env: str = "dev") -> None:
    """Record a model execution failure."""
    _emit_catalogued("ModelFailure", 1, EnvType=env)


def record_model_throttled(env: str = "dev") -> None:
    """Record a foundation model capacity throttling event."""
    _emit_catalogued("ModelThrottled", 1, EnvType=env)

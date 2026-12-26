"""Lambda handler for the deterministic calculator tool (Flow A).

The function is invoked only by the AgentCore Gateway and receives the tool arguments as the
event. It accepts exactly ``{"a", "b", "operation"}``, validates them itself and returns the
exact decimal result or an error of the domain taxonomy. It assumes no URL and no other trigger.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from calc_tool.json_logging import configure_json_logger
from calculator_core.adapters.memory_calculator import MemoryCalculator
from calculator_core.application.use_cases import CalculateUseCase
from calculator_core.domain.exceptions import (
    DivisionByZeroError,
    InvalidOperandError,
    ResultOutOfRangeError,
)
from calculator_core.domain.models import Operation

logger = logging.getLogger(__name__)
configure_json_logger(logger)

_CALCULATE_USE_CASE = CalculateUseCase(MemoryCalculator())

_ALLOWED_KEYS = frozenset({"a", "b", "operation"})
_MAX_OPERAND_TEXT_LENGTH = 64
_INVALID_PAYLOAD_MESSAGE = "Expected exactly 'a', 'b' and 'operation' with valid values"


def _error(code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message}}


def _operand_text(value: object) -> str | None:
    """Return the operand as text, or None when it is not a number or a short numeric string."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    text = str(value).strip()
    if not text or len(text) > _MAX_OPERAND_TEXT_LENGTH:
        return None
    return text


def _parse_payload(event: object) -> tuple[str, str, Operation] | None:
    """Return the validated arguments, or None for any payload other than {a, b, operation}."""
    if not isinstance(event, Mapping) or set(event) != _ALLOWED_KEYS:
        return None
    operation_value = event["operation"]
    if not isinstance(operation_value, str):
        return None
    try:
        operation = Operation(operation_value)
    except ValueError:
        return None
    a_text = _operand_text(event["a"])
    b_text = _operand_text(event["b"])
    if a_text is None or b_text is None:
        return None
    return a_text, b_text, operation


def lambda_handler(
    event: Mapping[str, Any] | None,
    context: Any | None = None,
    use_case: CalculateUseCase | None = None,
) -> dict[str, Any]:
    """Lambda entry point for the calculator tool.

    Accepts only ``{"a": <str or number>, "b": <str or number>, "operation": "add|sub|mul|div"}``.

    Returns ``{"result": "<decimal string>"}`` or
    ``{"error": {"code": "<ERROR_CODE>", "message": "<safe description>"}}``.
    """
    parsed = _parse_payload(event)
    if parsed is None:
        logger.warning("Calculation tool call rejected: payload is not {a, b, operation}")
        return _error("INVALID_OPERAND", _INVALID_PAYLOAD_MESSAGE)
    a_text, b_text, operation = parsed

    active_use_case = use_case or _CALCULATE_USE_CASE
    try:
        calc_result = active_use_case.execute(a=a_text, b=b_text, operation=operation)
    except DivisionByZeroError:
        logger.info("Calculation tool call failed: DIVISION_BY_ZERO")
        return _error("DIVISION_BY_ZERO", "Division by zero is not allowed")
    except InvalidOperandError:
        logger.warning("Calculation tool call failed: INVALID_OPERAND")
        return _error("INVALID_OPERAND", "Invalid operand value or format")
    except ResultOutOfRangeError:
        logger.warning("Calculation tool call failed: RESULT_OUT_OF_RANGE")
        return _error("RESULT_OUT_OF_RANGE", "Calculation result exceeds maximum allowed range")
    logger.info("Calculation succeeded: %s", operation.value)
    return {"result": calc_result.formatted_result}

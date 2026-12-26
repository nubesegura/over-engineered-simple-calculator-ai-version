"""Entry-point tests for the calculation tool Lambda handler."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from conftest import capture_log_lines

from calc_tool.handler import lambda_handler
from calculator_core.domain.exceptions import ResultOutOfRangeError


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ({"a": "12", "b": "7", "operation": "add"}, "19"),
        ({"a": "5", "b": "10", "operation": "sub"}, "-5"),
        ({"a": "3.5", "b": "2", "operation": "mul"}, "7"),
        ({"a": "10", "b": "4", "operation": "div"}, "2.5"),
        ({"a": 1.5, "b": 2, "operation": "add"}, "3.5"),
        ({"a": "1000000000000000", "b": "0", "operation": "add"}, "1000000000000000"),
    ],
)
def test_valid_payload_returns_the_decimal_string(event: dict[str, Any], expected: str) -> None:
    assert lambda_handler(event) == {"result": expected}


@pytest.mark.parametrize(
    ("event", "code"),
    [
        ({"a": "42", "b": "0", "operation": "div"}, "DIVISION_BY_ZERO"),
        ({"a": "not_a_number", "b": "5", "operation": "add"}, "INVALID_OPERAND"),
        ({"a": "1e16", "b": "5", "operation": "add"}, "INVALID_OPERAND"),
        (
            {"a": "1000000000000000.000000000000001", "b": "0", "operation": "add"},
            "INVALID_OPERAND",
        ),
        ({"a": "1e999999999999", "b": "0", "operation": "add"}, "INVALID_OPERAND"),
        ({"a": "1000000000000000", "b": "10", "operation": "mul"}, "RESULT_OUT_OF_RANGE"),
    ],
)
def test_domain_errors_map_to_the_error_taxonomy(event: dict[str, Any], code: str) -> None:
    result = lambda_handler(event)
    assert set(result) == {"error"}
    assert result["error"]["code"] == code


def test_result_out_of_range_from_the_use_case_is_mapped() -> None:
    use_case = MagicMock()
    use_case.execute.side_effect = ResultOutOfRangeError("Result exceeds 1e15")
    result = lambda_handler({"a": "1", "b": "1", "operation": "add"}, use_case=use_case)
    assert result["error"]["code"] == "RESULT_OUT_OF_RANGE"


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"a": "1"},
        {"a": "1", "b": "2"},
        {"a": "1", "b": "2", "operation": "add", "extra": "x"},
        {"a": "1", "b": "2", "operation": "add", "arguments": {"a": "1"}},
        {"params": {"name": "calculate", "arguments": {"a": "1", "b": "2", "operation": "add"}}},
        {"arguments": {"a": "1", "b": "2", "operation": "add"}},
        {"a": None, "b": "2", "operation": "add"},
        {"a": True, "b": "2", "operation": "add"},
        {"a": ["1"], "b": "2", "operation": "add"},
        {"a": {"v": "1"}, "b": "2", "operation": "add"},
        {"a": "1", "b": "2", "operation": 7},
        {"a": "1", "b": "2", "operation": "power"},
        {"a": "1", "b": "2", "operation": "ADD"},
        {"a": "1", "b": "2", "operation": " add"},
        {"a": "1", "b": "2", "operation": "+"},
        {"a": "1" * 200, "b": "2", "operation": "add"},
    ],
)
def test_any_payload_other_than_a_b_operation_is_rejected(event: Any) -> None:
    use_case = MagicMock()
    result = lambda_handler(event, use_case=use_case)
    assert result["error"]["code"] == "INVALID_OPERAND"
    use_case.execute.assert_not_called()


def test_rejection_message_does_not_echo_the_input() -> None:
    result = lambda_handler({"a": "1", "b": "2", "operation": "SECRET-OP"})
    assert "SECRET-OP" not in json.dumps(result)


def test_log_lines_are_valid_json_and_do_not_carry_the_payload() -> None:
    buffer, _ = capture_log_lines("calc_tool.handler")
    lambda_handler({"a": "2", "b": "3", "operation": "add"})
    lambda_handler({"a": '1"', "b": "0", "operation": "div"})
    lambda_handler({"a": "1", "b": "2", "operation": "add", "note": "PAYLOAD-MARKER"})
    lines = buffer.getvalue().splitlines()
    entries = [json.loads(line) for line in lines]
    assert len(entries) == 3
    assert entries[0]["level"] == "INFO"
    assert entries[0]["message"] == "Calculation succeeded: add"
    assert "PAYLOAD-MARKER" not in buffer.getvalue()

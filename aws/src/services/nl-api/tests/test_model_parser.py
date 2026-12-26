"""Unit tests for model output parser, schema validation, and test doubles."""

from decimal import Decimal

import pytest

from calculator_core.domain.models import (
    MAX_DECIMAL_PLACES,
    MAX_OPERAND_MAGNITUDE,
    Operation,
)
from nl_api.application.model_parser import (
    extract_json_from_text,
    parse_and_validate_operand,
    parse_flow_a_output,
    parse_flow_b_output,
)
from nl_api.domain.errors import (
    ErrorCode,
    InvalidOperandError,
    ModelFailureError,
    UnsupportedRequestError,
)


def test_extract_json_clean() -> None:
    raw = '{"key": "value"}'
    assert extract_json_from_text(raw) == {"key": "value"}


def test_extract_json_from_markdown_block() -> None:
    raw = 'Here is the response:\n```json\n{"a": 10, "b": 5}\n```\nHope it helps!'
    assert extract_json_from_text(raw) == {"a": 10, "b": 5}


def test_extract_json_empty_text() -> None:
    with pytest.raises(ModelFailureError) as exc_info:
        extract_json_from_text("")
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_extract_json_invalid_syntax() -> None:
    with pytest.raises(ModelFailureError) as exc_info:
        extract_json_from_text("{invalid_json}")
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_extract_json_non_dict() -> None:
    with pytest.raises(ModelFailureError):
        extract_json_from_text('["item1", "item2"]')


# ============================================================================
# Operand Validation Tests
# ============================================================================


def test_parse_valid_operand() -> None:
    assert parse_and_validate_operand("12.5", "a") == Decimal("12.5")
    assert parse_and_validate_operand(100, "b") == Decimal("100")


@pytest.mark.parametrize(
    "invalid_val", [None, True, False, "abc", float("nan"), float("inf"), float("-inf")]
)
def test_parse_invalid_operand(invalid_val: object) -> None:
    with pytest.raises(InvalidOperandError) as exc_info:
        parse_and_validate_operand(invalid_val, "op")
    assert exc_info.value.code == ErrorCode.INVALID_OPERAND


def test_parse_operand_exceeding_magnitude() -> None:
    huge = MAX_OPERAND_MAGNITUDE + 1
    with pytest.raises(InvalidOperandError):
        parse_and_validate_operand(huge, "a")


def test_parse_operand_exceeding_precision() -> None:
    too_many_decimals = "0." + "1" * (MAX_DECIMAL_PLACES + 1)
    with pytest.raises(InvalidOperandError):
        parse_and_validate_operand(too_many_decimals, "a")


# ============================================================================
# Flow A Output Parsing Tests
# ============================================================================


def test_parse_flow_a_happy_path() -> None:
    raw = '{"a": "12.5", "b": "4", "operation": "mul", "language": "en"}'
    res = parse_flow_a_output(raw)
    assert res.a == Decimal("12.5")
    assert res.b == Decimal("4")
    assert res.operation == Operation.MUL
    assert res.language == "en"


def test_parse_flow_a_spanish_happy_path() -> None:
    raw = '{"a": 100, "b": 20, "operation": "div", "language": "es"}'
    res = parse_flow_a_output(raw)
    assert res.a == Decimal("100")
    assert res.b == Decimal("20")
    assert res.operation == Operation.DIV
    assert res.language == "es"


def test_parse_flow_a_unsupported_language() -> None:
    raw = '{"a": 1, "b": 2, "operation": "add", "language": "fr"}'
    with pytest.raises(UnsupportedRequestError) as exc_info:
        parse_flow_a_output(raw)
    assert exc_info.value.code == ErrorCode.UNSUPPORTED_REQUEST


def test_parse_flow_a_missing_language() -> None:
    raw = '{"a": 1, "b": 2, "operation": "add"}'
    with pytest.raises(ModelFailureError) as exc_info:
        parse_flow_a_output(raw)
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_parse_flow_a_missing_operation() -> None:
    raw = '{"a": 1, "b": 2, "language": "en"}'
    with pytest.raises(ModelFailureError) as exc_info:
        parse_flow_a_output(raw)
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_parse_flow_a_unsupported_operation() -> None:
    raw = '{"a": 1, "b": 2, "operation": "sin", "language": "en"}'
    with pytest.raises(ModelFailureError) as exc_info:
        parse_flow_a_output(raw)
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


# ============================================================================
# Flow B Output Parsing Tests
# ============================================================================


def test_parse_flow_b_happy_path_full() -> None:
    raw = (
        '{"answer": "10 plus 5 is 15.", "language": "en", '
        '"a": 10, "b": 5, "operation": "add", "result": 15}'
    )
    res = parse_flow_b_output(raw)
    assert res.answer == "10 plus 5 is 15."
    assert res.language == "en"
    assert res.a == Decimal("10")
    assert res.b == Decimal("5")
    assert res.operation == Operation.ADD
    assert res.result == Decimal("15")


def test_parse_flow_b_minimal_fields() -> None:
    raw = '{"answer": "10 times 2 is 20.", "language": "en"}'
    res = parse_flow_b_output(raw)
    assert res.answer == "10 times 2 is 20."
    assert res.language == "en"
    assert res.a is None
    assert res.result is None


def test_parse_flow_b_missing_answer() -> None:
    raw = '{"language": "en", "result": 15}'
    with pytest.raises(ModelFailureError) as exc_info:
        parse_flow_b_output(raw)
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_parse_flow_b_missing_language() -> None:
    raw = '{"answer": "10 plus 5 is 15."}'
    with pytest.raises(ModelFailureError) as exc_info:
        parse_flow_b_output(raw)
    assert exc_info.value.code == ErrorCode.MODEL_FAILURE


def test_parse_flow_b_invalid_optional_fields_tolerated() -> None:
    raw = (
        '{"answer": "Answer text", "language": "en", '
        '"a": "invalid-num", "b": "bad", "operation": "unknown-op", "result": "nan"}'
    )
    res = parse_flow_b_output(raw)
    assert res.answer == "Answer text"
    assert res.language == "en"
    assert res.a is None
    assert res.b is None
    assert res.operation is None
    assert res.result is None


def test_parse_flow_b_unsupported_language() -> None:
    raw = '{"answer": "Hello", "language": "de"}'
    with pytest.raises(UnsupportedRequestError) as exc_info:
        parse_flow_b_output(raw)
    assert exc_info.value.code == ErrorCode.UNSUPPORTED_REQUEST


# ============================================================================
# Fake Model Gateway Test Double
# ============================================================================

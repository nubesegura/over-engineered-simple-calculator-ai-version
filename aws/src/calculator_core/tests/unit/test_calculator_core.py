"""Comprehensive unit tests for calculator_core ensuring 100% coverage."""

from decimal import Decimal

import pytest

from calculator_core.adapters.memory_calculator import MemoryCalculator
from calculator_core.application.use_cases import CalculateUseCase
from calculator_core.domain.exceptions import (
    CalculationError,
    DivisionByZeroError,
    InvalidOperandError,
    ResultOutOfRangeError,
)
from calculator_core.domain.formatting import format_decimal
from calculator_core.domain.models import (
    MAX_DECIMAL_PLACES,
    MAX_OPERAND_MAGNITUDE,
    CalculationResult,
    Operation,
)
from calculator_core.ports.calculator_port import CalculatorPort


class FakeCalculatorPort(CalculatorPort):
    """Test fake implementation of CalculatorPort."""

    def calculate(self, a: object, b: object, operation: Operation | str) -> CalculationResult:
        dec_a = Decimal(str(a))
        dec_b = Decimal(str(b))
        op = Operation.ADD if isinstance(operation, str) else operation
        return CalculationResult(
            a=dec_a,
            b=dec_b,
            operation=op,
            result=Decimal("42"),
            formatted_result="42",
        )


@pytest.fixture
def calculator() -> MemoryCalculator:
    return MemoryCalculator()


@pytest.fixture
def use_case(calculator: MemoryCalculator) -> CalculateUseCase:
    return CalculateUseCase(calculator=calculator)


# ============================================================================
# Basic Operations
# ============================================================================


def test_addition(use_case: CalculateUseCase) -> None:
    res = use_case.execute(10, 5, Operation.ADD)
    assert res.result == Decimal("15")
    assert res.formatted_result == "15"
    assert res.operation == Operation.ADD


def test_subtraction(use_case: CalculateUseCase) -> None:
    res = use_case.execute("10", "4", Operation.SUB)
    assert res.result == Decimal("6")
    assert res.formatted_result == "6"
    assert res.operation == Operation.SUB


def test_multiplication(use_case: CalculateUseCase) -> None:
    res = use_case.execute(Decimal("2.5"), Decimal("4"), Operation.MUL)
    assert res.result == Decimal("10.0")
    assert res.formatted_result == "10"
    assert res.operation == Operation.MUL


def test_division(use_case: CalculateUseCase) -> None:
    res = use_case.execute(10, 4, Operation.DIV)
    assert res.result == Decimal("2.5")
    assert res.formatted_result == "2.5"
    assert res.operation == Operation.DIV


# ============================================================================
# Operation Parsing Variations
# ============================================================================


@pytest.mark.parametrize(
    "op_str,expected_op",
    [
        ("add", Operation.ADD),
        ("+", Operation.ADD),
        ("plus", Operation.ADD),
        ("sum", Operation.ADD),
        ("sub", Operation.SUB),
        ("-", Operation.SUB),
        ("minus", Operation.SUB),
        ("subtract", Operation.SUB),
        ("mul", Operation.MUL),
        ("*", Operation.MUL),
        ("times", Operation.MUL),
        ("multiply", Operation.MUL),
        ("div", Operation.DIV),
        ("/", Operation.DIV),
        ("divide", Operation.DIV),
    ],
)
def test_operation_string_parsing(
    calculator: MemoryCalculator, op_str: str, expected_op: Operation
) -> None:
    res = calculator.calculate(10, 2, op_str)
    assert res.operation == expected_op


def test_unsupported_operation_string(calculator: MemoryCalculator) -> None:
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(10, 2, "exponent")
    assert exc_info.value.code == "INVALID_OPERAND"
    assert "Unsupported operation" in exc_info.value.message


def test_operation_enum_from_str_invalid() -> None:
    with pytest.raises(ValueError, match="Unsupported operation: invalid"):
        Operation.from_str("invalid")


# ============================================================================
# Operand Validation and Bounds
# ============================================================================


@pytest.mark.parametrize(
    "invalid_val",
    [None, True, False, "abc", "12.34.56", float("nan"), float("inf"), float("-inf")],
)
def test_invalid_operand_type(calculator: MemoryCalculator, invalid_val: object) -> None:
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(invalid_val, 2, Operation.ADD)
    assert exc_info.value.code == "INVALID_OPERAND"


@pytest.mark.parametrize(
    "hostile",
    [
        "NaN",
        "sNaN",
        "Infinity",
        "-Infinity",
        "",
        "   ",
        "1e999999999999",
        "-1e999999999999",
        "0x10",
    ],
)
def test_hostile_string_operands_are_rejected(calculator: MemoryCalculator, hostile: str) -> None:
    with pytest.raises(InvalidOperandError):
        calculator.calculate(hostile, 1, Operation.ADD)


def test_minimum_operand_is_accepted_and_just_beyond_is_rejected(
    calculator: MemoryCalculator,
) -> None:
    assert calculator.calculate("-1000000000000000", 0, Operation.ADD).formatted_result == (
        "-1000000000000000"
    )
    with pytest.raises(InvalidOperandError):
        calculator.calculate("-1000000000000000.000000000000001", 0, Operation.ADD)


def test_repeating_division_keeps_a_bounded_result(calculator: MemoryCalculator) -> None:
    res = calculator.calculate(1, 3, Operation.DIV)
    assert res.formatted_result.startswith("0.3333333333")
    assert len(res.formatted_result) <= 30


def test_invalid_second_operand(calculator: MemoryCalculator) -> None:
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(5, "not-a-number", Operation.ADD)
    assert exc_info.value.code == "INVALID_OPERAND"
    assert "second" in exc_info.value.message


def test_operand_exceeds_magnitude(calculator: MemoryCalculator) -> None:
    huge = Decimal("1e16")
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(huge, 1, Operation.ADD)
    assert exc_info.value.code == "INVALID_OPERAND"
    assert "magnitude exceeds" in exc_info.value.message


def test_operand_at_max_magnitude(calculator: MemoryCalculator) -> None:
    max_val = MAX_OPERAND_MAGNITUDE
    res = calculator.calculate(max_val, 0, Operation.ADD)
    assert res.result == max_val


def test_operand_negative_magnitude(calculator: MemoryCalculator) -> None:
    huge_neg = -Decimal("1e16")
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(huge_neg, 1, Operation.ADD)
    assert exc_info.value.code == "INVALID_OPERAND"


def test_operand_decimal_places_limit(calculator: MemoryCalculator) -> None:
    # 15 decimals is allowed
    valid_dec = "0." + "1" * MAX_DECIMAL_PLACES
    res = calculator.calculate(valid_dec, 0, Operation.ADD)
    assert res.formatted_result == valid_dec

    # 16 decimals exceeds limit
    invalid_dec = "0." + "1" * (MAX_DECIMAL_PLACES + 1)
    with pytest.raises(InvalidOperandError) as exc_info:
        calculator.calculate(invalid_dec, 0, Operation.ADD)
    assert exc_info.value.code == "INVALID_OPERAND"
    assert "decimal places" in exc_info.value.message


def test_operand_trailing_zeros_exceeding_decimal_places(calculator: MemoryCalculator) -> None:
    # Trailing zeros that normalize to <= 15 decimals should be accepted
    value_with_trailing = "0.5000000000000000000"
    res = calculator.calculate(value_with_trailing, 0, Operation.ADD)
    assert res.formatted_result == "0.5"


# ============================================================================
# Division By Zero and Range Errors
# ============================================================================


def test_division_by_zero(calculator: MemoryCalculator) -> None:
    with pytest.raises(DivisionByZeroError) as exc_info:
        calculator.calculate(10, 0, Operation.DIV)
    assert exc_info.value.code == "DIVISION_BY_ZERO"


def test_result_out_of_range(calculator: MemoryCalculator) -> None:
    val1 = MAX_OPERAND_MAGNITUDE
    val2 = Decimal("10")
    with pytest.raises(ResultOutOfRangeError) as exc_info:
        calculator.calculate(val1, val2, Operation.MUL)
    assert exc_info.value.code == "RESULT_OUT_OF_RANGE"


# ============================================================================
# Formatting Verification
# ============================================================================


@pytest.mark.parametrize(
    "dec_input,expected_format",
    [
        (Decimal("0"), "0"),
        (Decimal("0.0"), "0"),
        (Decimal("100"), "100"),
        (Decimal("-45"), "-45"),
        (Decimal("3.5"), "3.5"),
        (Decimal("3.500"), "3.5"),
        (Decimal("0.125"), "0.125"),
        (Decimal("-0.75"), "-0.75"),
        (Decimal("1000000"), "1000000"),
    ],
)
def test_format_decimal(dec_input: Decimal, expected_format: str) -> None:
    assert format_decimal(dec_input) == expected_format


# ============================================================================
# Fake Port and CalculationError Hierarchy
# ============================================================================


def test_fake_calculator_port() -> None:
    fake = FakeCalculatorPort()
    use_case = CalculateUseCase(calculator=fake)
    res = use_case.execute(1, 2, "add")
    assert res.result == Decimal("42")
    assert res.formatted_result == "42"


def test_base_calculation_error() -> None:
    err = CalculationError(code="TEST_CODE", message="Test message")
    assert err.code == "TEST_CODE"
    assert err.message == "Test message"
    assert str(err) == "Test message"
    assert isinstance(err, Exception)

"""Domain layer package for calculator_core."""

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
    MAX_RESULT_MAGNITUDE,
    CalculationResult,
    Operation,
)

__all__ = [
    "CalculationError",
    "DivisionByZeroError",
    "InvalidOperandError",
    "ResultOutOfRangeError",
    "MAX_DECIMAL_PLACES",
    "MAX_OPERAND_MAGNITUDE",
    "MAX_RESULT_MAGNITUDE",
    "CalculationResult",
    "Operation",
    "format_decimal",
]

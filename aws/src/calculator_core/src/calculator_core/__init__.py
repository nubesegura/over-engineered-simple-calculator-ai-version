"""Hexagonal calculation core package."""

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
    MAX_RESULT_MAGNITUDE,
    CalculationResult,
    Operation,
)
from calculator_core.ports.calculator_port import CalculatorPort

__all__ = [
    "CalculationError",
    "InvalidOperandError",
    "DivisionByZeroError",
    "ResultOutOfRangeError",
    "MAX_DECIMAL_PLACES",
    "MAX_OPERAND_MAGNITUDE",
    "MAX_RESULT_MAGNITUDE",
    "CalculationResult",
    "Operation",
    "CalculatorPort",
    "CalculateUseCase",
    "MemoryCalculator",
    "format_decimal",
]

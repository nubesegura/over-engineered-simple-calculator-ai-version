"""Domain models and value objects for calculation core."""

from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum

MAX_OPERAND_MAGNITUDE: Decimal = Decimal("1e15")
MAX_RESULT_MAGNITUDE: Decimal = Decimal("1e15")
MAX_DECIMAL_PLACES: int = 15


class Operation(StrEnum):
    """Supported arithmetic operations."""

    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"

    @classmethod
    def from_str(cls, value: str) -> Operation:
        """Parse string to Operation enum safely."""
        cleaned = value.strip().lower()
        mapping = {
            "add": cls.ADD,
            "+": cls.ADD,
            "plus": cls.ADD,
            "sum": cls.ADD,
            "sub": cls.SUB,
            "-": cls.SUB,
            "minus": cls.SUB,
            "subtract": cls.SUB,
            "mul": cls.MUL,
            "*": cls.MUL,
            "times": cls.MUL,
            "multiply": cls.MUL,
            "div": cls.DIV,
            "/": cls.DIV,
            "divide": cls.DIV,
        }
        if cleaned in mapping:
            return mapping[cleaned]
        raise ValueError(f"Unsupported operation: {value}")


@dataclass(frozen=True)
class CalculationResult:
    """Immutable calculation result representation."""

    a: Decimal
    b: Decimal
    operation: Operation
    result: Decimal
    formatted_result: str

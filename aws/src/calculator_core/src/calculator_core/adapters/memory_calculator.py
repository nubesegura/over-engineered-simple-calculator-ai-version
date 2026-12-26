"""In-memory decimal calculator adapter implementing CalculatorPort."""

from decimal import Decimal
from typing import Any

from calculator_core.domain.exceptions import (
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


class MemoryCalculator(CalculatorPort):
    """Deterministic in-memory calculation engine using python decimal.Decimal."""

    def calculate(
        self,
        a: Decimal | str | int | float | Any,
        b: Decimal | str | int | float | Any,
        operation: Operation | str,
    ) -> CalculationResult:
        """Execute calculation with strict bounds, division-by-zero, and range checks."""
        op = self._resolve_operation(operation)
        dec_a = self._parse_operand(a, "first")
        dec_b = self._parse_operand(b, "second")

        if op == Operation.ADD:
            raw_result = dec_a + dec_b
        elif op == Operation.SUB:
            raw_result = dec_a - dec_b
        elif op == Operation.MUL:
            raw_result = dec_a * dec_b
        else:  # Operation.DIV
            if dec_b == 0:
                raise DivisionByZeroError("Cannot divide by zero")
            raw_result = dec_a / dec_b

        if raw_result.copy_abs() > MAX_RESULT_MAGNITUDE:
            raise ResultOutOfRangeError(
                f"Result magnitude {raw_result} exceeds maximum limit of {MAX_RESULT_MAGNITUDE}"
            )

        formatted = format_decimal(raw_result)
        return CalculationResult(
            a=dec_a,
            b=dec_b,
            operation=op,
            result=raw_result,
            formatted_result=formatted,
        )

    def _resolve_operation(self, operation: Operation | str) -> Operation:
        """Resolve and validate operation enum."""
        if isinstance(operation, Operation):
            return operation
        try:
            return Operation.from_str(str(operation))
        except (ValueError, AttributeError) as exc:
            raise InvalidOperandError(f"Unsupported operation: {operation}") from exc

    def _parse_operand(self, val: Any, position: str) -> Decimal:
        """Parse, validate finiteness, precision and magnitude of operand."""
        if val is None or isinstance(val, bool):
            raise InvalidOperandError(f"Invalid {position} operand: {val}")

        try:
            dec = Decimal(str(val).strip())
        except (ArithmeticError, ValueError) as exc:
            raise InvalidOperandError(f"Invalid {position} operand: {val}") from exc

        if not dec.is_finite():
            raise InvalidOperandError(f"Operand {val} must be finite")

        # copy_abs is exact; abs() would round to the context precision and hide 1e15 + 1e-15.
        if dec.copy_abs() > MAX_OPERAND_MAGNITUDE:
            raise InvalidOperandError(
                f"Operand magnitude exceeds maximum allowed limit of {MAX_OPERAND_MAGNITUDE}"
            )

        # Check decimal places
        exponent = dec.as_tuple().exponent
        if isinstance(exponent, int) and exponent < 0:
            decimal_places = -exponent
            if decimal_places > MAX_DECIMAL_PLACES:
                # Check if stripping trailing zeros still exceeds limit
                normalized = dec.normalize()
                norm_exp = normalized.as_tuple().exponent
                if isinstance(norm_exp, int) and norm_exp < 0 and -norm_exp > MAX_DECIMAL_PLACES:
                    raise InvalidOperandError(
                        f"Operand exceeds maximum of {MAX_DECIMAL_PLACES} decimal places"
                    )

        return dec

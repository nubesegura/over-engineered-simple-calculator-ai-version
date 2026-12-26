"""Application use cases for calculation core."""

from decimal import Decimal
from typing import Any

from calculator_core.domain.models import CalculationResult, Operation
from calculator_core.ports.calculator_port import CalculatorPort


class CalculateUseCase:
    """Use case to coordinate arithmetic calculation via the calculator port."""

    def __init__(self, calculator: CalculatorPort) -> None:
        self._calculator = calculator

    def execute(
        self,
        a: Decimal | str | int | float | Any,
        b: Decimal | str | int | float | Any,
        operation: Operation | str,
    ) -> CalculationResult:
        """Execute calculation through the calculator port."""
        return self._calculator.calculate(a=a, b=b, operation=operation)

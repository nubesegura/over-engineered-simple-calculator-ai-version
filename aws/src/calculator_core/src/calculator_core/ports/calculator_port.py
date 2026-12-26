"""Calculator port interface definition."""

from abc import ABC, abstractmethod
from decimal import Decimal
from typing import Any

from calculator_core.domain.models import CalculationResult, Operation


class CalculatorPort(ABC):
    """Abstract port interface for arithmetic calculation engine."""

    @abstractmethod
    def calculate(
        self,
        a: Decimal | str | int | float | Any,
        b: Decimal | str | int | float | Any,
        operation: Operation | str,
    ) -> CalculationResult:
        """Perform calculation and return result."""
        ...

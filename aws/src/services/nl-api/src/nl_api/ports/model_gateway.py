"""Structured results of the model calls."""

from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from calculator_core.domain.models import Operation

SUPPORTED_LANGUAGES: Final[set[str]] = {"en", "es"}


@dataclass(frozen=True)
class FlowAParseResult:
    """Validated structured parse output from Flow A model call."""

    a: Decimal
    b: Decimal
    operation: Operation
    language: str


@dataclass(frozen=True)
class FlowBResult:
    """Validated output from Flow B model-only execution."""

    answer: str
    language: str
    a: Decimal | None = None
    b: Decimal | None = None
    operation: Operation | None = None
    result: Decimal | None = None

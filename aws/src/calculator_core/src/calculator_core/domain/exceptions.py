"""Domain exceptions for calculation core."""


class CalculationError(Exception):
    """Base exception for all calculation domain errors."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class InvalidOperandError(CalculationError):
    """Raised when an operand is not a valid finite decimal or exceeds allowed bounds."""

    def __init__(self, message: str = "Invalid operand provided") -> None:
        super().__init__(code="INVALID_OPERAND", message=message)


class DivisionByZeroError(CalculationError):
    """Raised when division by zero is attempted."""

    def __init__(self, message: str = "Division by zero is not permitted") -> None:
        super().__init__(code="DIVISION_BY_ZERO", message=message)


class ResultOutOfRangeError(CalculationError):
    """Raised when the calculated result exceeds maximum magnitude limits."""

    def __init__(self, message: str = "Calculation result exceeds range limits") -> None:
        super().__init__(code="RESULT_OUT_OF_RANGE", message=message)

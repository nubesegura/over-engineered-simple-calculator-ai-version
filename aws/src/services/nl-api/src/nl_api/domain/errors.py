"""Domain error taxonomy and exception definitions for the natural-language API."""

from enum import StrEnum


class ErrorCode(StrEnum):
    """Machine-readable error codes."""

    INVALID_INPUT = "INVALID_INPUT"
    UNAUTHORIZED = "UNAUTHORIZED"
    UNPARSEABLE_SENTENCE = "UNPARSEABLE_SENTENCE"
    UNSUPPORTED_REQUEST = "UNSUPPORTED_REQUEST"
    INVALID_OPERAND = "INVALID_OPERAND"
    DIVISION_BY_ZERO = "DIVISION_BY_ZERO"
    RESULT_OUT_OF_RANGE = "RESULT_OUT_OF_RANGE"
    THROTTLED = "THROTTLED"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    TOOL_FAILURE = "TOOL_FAILURE"
    MODEL_FAILURE = "MODEL_FAILURE"
    MODEL_THROTTLED = "MODEL_THROTTLED"
    UPSTREAM_TIMEOUT = "UPSTREAM_TIMEOUT"
    GUARDRAIL_INTERVENED = "GUARDRAIL_INTERVENED"


HTTP_STATUS_MAP: dict[ErrorCode, int] = {
    ErrorCode.INVALID_INPUT: 400,
    ErrorCode.UNAUTHORIZED: 401,
    ErrorCode.UNPARSEABLE_SENTENCE: 422,
    ErrorCode.UNSUPPORTED_REQUEST: 422,
    ErrorCode.INVALID_OPERAND: 422,
    ErrorCode.DIVISION_BY_ZERO: 422,
    ErrorCode.RESULT_OUT_OF_RANGE: 422,
    ErrorCode.THROTTLED: 429,
    ErrorCode.INTERNAL_ERROR: 500,
    ErrorCode.TOOL_FAILURE: 502,
    ErrorCode.MODEL_FAILURE: 502,
    ErrorCode.MODEL_THROTTLED: 503,
    ErrorCode.UPSTREAM_TIMEOUT: 504,
    ErrorCode.GUARDRAIL_INTERVENED: 422,
}


class GuardrailStage(StrEnum):
    """Side of the exchange a guardrail check evaluated."""

    INPUT = "input"
    OUTPUT = "output"


class NlApiError(Exception):
    """Base application exception for the natural-language calculator API.

    ``message`` is empty unless the error carries a fixed text (for example a number-format
    hint); an empty message is rendered from the bilingual catalogue in the request language.
    """

    def __init__(self, code: ErrorCode, message: str = "", http_status: int | None = None) -> None:
        super().__init__(message or code.value)
        self.code = code
        self.message = message
        self.http_status = http_status if http_status is not None else HTTP_STATUS_MAP[code]


class InvalidInputError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.INVALID_INPUT, message)


class UnauthorizedError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.UNAUTHORIZED, message)


class UnparseableSentenceError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.UNPARSEABLE_SENTENCE, message)


class UnsupportedRequestError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.UNSUPPORTED_REQUEST, message)


class InvalidOperandError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.INVALID_OPERAND, message)


class DivisionByZeroError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.DIVISION_BY_ZERO, message)


class ResultOutOfRangeError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.RESULT_OUT_OF_RANGE, message)


class ThrottledError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.THROTTLED, message)


class ToolFailureError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.TOOL_FAILURE, message)


class ModelFailureError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.MODEL_FAILURE, message)


class ExtractionFailureError(ModelFailureError):
    """The model answered, but its output could not be turned into the expected structure."""


class ModelThrottledError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.MODEL_THROTTLED, message)


class UpstreamTimeoutError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.UPSTREAM_TIMEOUT, message)


class InternalError(NlApiError):
    def __init__(self, message: str = "") -> None:
        super().__init__(ErrorCode.INTERNAL_ERROR, message)


class GuardrailInterventionError(NlApiError):
    """The guardrail blocked the text; ``stage`` is for metrics only and never reaches a client."""

    def __init__(self, stage: GuardrailStage) -> None:
        super().__init__(ErrorCode.GUARDRAIL_INTERVENED)
        self.stage = stage

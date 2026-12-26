from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

from nl_api.domain.errors import (
    HTTP_STATUS_MAP,
    DivisionByZeroError,
    ErrorCode,
    GuardrailInterventionError,
    GuardrailStage,
    InternalError,
    InvalidInputError,
    InvalidOperandError,
    ModelFailureError,
    ModelThrottledError,
    NlApiError,
    ResultOutOfRangeError,
    ThrottledError,
    ToolFailureError,
    UnauthorizedError,
    UnparseableSentenceError,
    UnsupportedRequestError,
    UpstreamTimeoutError,
)
from nl_api.domain.messages import (
    MESSAGES_EN,
    MESSAGES_ES,
    get_comma_decimal_hint,
    get_dot_thousands_hint,
    get_error_message,
    guess_language,
    render_error_message,
)


def test_all_error_codes_have_bilingual_translations() -> None:
    """Ensure every declared ErrorCode has an English and Spanish message."""
    for code in ErrorCode:
        assert code in MESSAGES_EN, f"Missing English message for {code}"
        assert code in MESSAGES_ES, f"Missing Spanish message for {code}"
        assert len(MESSAGES_EN[code].strip()) > 0
        assert len(MESSAGES_ES[code].strip()) > 0


def test_get_error_message_language_resolution() -> None:
    """Verify localized message retrieval and fallbacks."""
    # Spanish lookup
    es_msg = get_error_message(ErrorCode.DIVISION_BY_ZERO, language="es")
    assert es_msg == MESSAGES_ES[ErrorCode.DIVISION_BY_ZERO]

    # English lookup
    en_msg = get_error_message(ErrorCode.DIVISION_BY_ZERO, language="en")
    assert en_msg == MESSAGES_EN[ErrorCode.DIVISION_BY_ZERO]

    # Fallback to English for unknown language
    fallback_msg = get_error_message(ErrorCode.DIVISION_BY_ZERO, language="fr")
    assert fallback_msg == en_msg

    # Empty language fallback
    empty_lang_msg = get_error_message(ErrorCode.DIVISION_BY_ZERO, language="")
    assert empty_lang_msg == en_msg


def test_guardrail_message_is_fixed_in_both_languages() -> None:
    """The guardrail intervention message is fixed in English."""
    expected = (
        "The supplied input violates the content policies and therefore will not be processed."
    )
    assert MESSAGES_EN[ErrorCode.GUARDRAIL_INTERVENED] == expected
    assert MESSAGES_ES[ErrorCode.GUARDRAIL_INTERVENED] == expected


def test_number_convention_hints() -> None:
    """Verify localized comma decimal and dot thousands hints."""
    assert "dot" in get_comma_decimal_hint("en").lower()
    assert "punto" in get_comma_decimal_hint("es").lower()

    assert "comma" in get_dot_thousands_hint("en").lower()
    assert "coma" in get_dot_thousands_hint("es").lower()


def test_http_status_mapping() -> None:
    """Verify all ErrorCodes map to valid HTTP status codes."""
    for code in ErrorCode:
        status = HTTP_STATUS_MAP[code]
        assert status in {200, 400, 401, 422, 429, 500, 502, 503, 504}


@pytest.mark.parametrize(
    "exc_cls,expected_code,expected_status",
    [
        (InvalidInputError, ErrorCode.INVALID_INPUT, 400),
        (UnauthorizedError, ErrorCode.UNAUTHORIZED, 401),
        (UnparseableSentenceError, ErrorCode.UNPARSEABLE_SENTENCE, 422),
        (UnsupportedRequestError, ErrorCode.UNSUPPORTED_REQUEST, 422),
        (InvalidOperandError, ErrorCode.INVALID_OPERAND, 422),
        (DivisionByZeroError, ErrorCode.DIVISION_BY_ZERO, 422),
        (ResultOutOfRangeError, ErrorCode.RESULT_OUT_OF_RANGE, 422),
        (ThrottledError, ErrorCode.THROTTLED, 429),
        (ToolFailureError, ErrorCode.TOOL_FAILURE, 502),
        (ModelFailureError, ErrorCode.MODEL_FAILURE, 502),
        (ModelThrottledError, ErrorCode.MODEL_THROTTLED, 503),
        (UpstreamTimeoutError, ErrorCode.UPSTREAM_TIMEOUT, 504),
        (InternalError, ErrorCode.INTERNAL_ERROR, 500),
    ],
)
def test_exception_classes(
    exc_cls: Callable[[], NlApiError], expected_code: ErrorCode, expected_status: int
) -> None:
    exc = exc_cls()
    assert exc.code == expected_code
    assert exc.http_status == expected_status
    assert exc.message == ""
    assert get_error_message(exc.code, "en")


def test_fixed_message_wins_over_the_catalogue() -> None:
    fixed = NlApiError(code=ErrorCode.INVALID_INPUT, message="Custom error", http_status=400)
    assert render_error_message(fixed, "es") == "Custom error"
    assert render_error_message(InvalidInputError(), "es") == MESSAGES_ES[ErrorCode.INVALID_INPUT]
    assert render_error_message(InvalidInputError(), "en") == MESSAGES_EN[ErrorCode.INVALID_INPUT]


def test_guardrail_error_carries_stage_and_the_fixed_english_text() -> None:
    err = GuardrailInterventionError(GuardrailStage.OUTPUT)
    assert err.http_status == 422
    assert err.stage is GuardrailStage.OUTPUT
    assert render_error_message(err, "es") == MESSAGES_EN[ErrorCode.GUARDRAIL_INTERVENED]
    assert (
        MESSAGES_ES[ErrorCode.GUARDRAIL_INTERVENED] == MESSAGES_EN[ErrorCode.GUARDRAIL_INTERVENED]
    )


@pytest.mark.parametrize(
    ("sentence", "expected"),
    [
        ("What is 12 times 7?", "en"),
        ("Cuánto es 12 más 7", "es"),
        ("doce por siete menos tres", "es"),
        ("12 + 7", "en"),
        ("uno plus two", "en"),
    ],
)
def test_guess_language_is_deterministic_and_ties_resolve_to_english(
    sentence: str, expected: str
) -> None:
    assert guess_language(sentence) == expected


def test_openapi_spec_structure() -> None:
    """Validate openapi.yaml YAML parsing and key components."""
    spec_path = Path(__file__).parents[5] / "docs" / "openapi.yaml"
    assert spec_path.exists(), f"OpenAPI spec not found at {spec_path}"

    with spec_path.open("r", encoding="utf-8") as f:
        spec = yaml.safe_load(f)

    assert spec.get("openapi") == "3.0.3"
    assert "paths" in spec
    assert "/calculate" in spec["paths"]
    assert "post" in spec["paths"]["/calculate"]
    assert "options" in spec["paths"]["/calculate"]

    # Verify request body schema
    post_op = spec["paths"]["/calculate"]["post"]
    assert "security" in post_op
    req_schema = post_op["requestBody"]["content"]["application/json"]["schema"]
    assert req_schema["$ref"] == "#/components/schemas/CalculateRequest"

    # Verify responses
    responses = post_op["responses"]
    for status in ["200", "400", "401", "422", "429", "500", "502", "503", "504"]:
        assert status in responses, f"Missing status {status} in OpenAPI responses"

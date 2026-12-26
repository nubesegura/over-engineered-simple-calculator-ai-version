"""Unit tests for sentence validator and number convention rules."""

import pytest

from nl_api.domain.errors import (
    ErrorCode,
    InvalidInputError,
    UnparseableSentenceError,
    UnsupportedRequestError,
)
from nl_api.domain.sentence_validator import (
    MAX_SENTENCE_LENGTH,
    detect_unsupported_patterns,
    validate_number_conventions,
    validate_sentence,
    validate_sentence_structure,
)

# ============================================================================
# Sentence Structure and Length
# ============================================================================


def test_valid_sentence_structure() -> None:
    validate_sentence_structure("What is 10 plus 5?")
    validate_sentence_structure("cuanto es 10 mas 5")


def test_sentence_too_long() -> None:
    long_sentence = "a" * (MAX_SENTENCE_LENGTH + 1)
    with pytest.raises(InvalidInputError) as exc_info:
        validate_sentence_structure(long_sentence)
    assert exc_info.value.code == ErrorCode.INVALID_INPUT


def test_sentence_exactly_max_length() -> None:
    sentence = "What is " + "1" * (MAX_SENTENCE_LENGTH - 8)
    assert len(sentence) == MAX_SENTENCE_LENGTH
    validate_sentence_structure(sentence)


@pytest.mark.parametrize("empty_val", ["", "   ", "\t\n  "])
def test_empty_or_whitespace_sentence(empty_val: str) -> None:
    with pytest.raises(InvalidInputError) as exc_info:
        validate_sentence_structure(empty_val)
    assert exc_info.value.code == ErrorCode.INVALID_INPUT


def test_non_string_sentence() -> None:
    with pytest.raises(InvalidInputError):
        validate_sentence_structure(123)  # type: ignore[arg-type]


def test_control_characters_rejected() -> None:
    with pytest.raises(InvalidInputError) as exc_info:
        validate_sentence_structure("Hello\x00World")
    assert exc_info.value.code == ErrorCode.INVALID_INPUT


# ============================================================================
# Unsupported Patterns
# ============================================================================


@pytest.mark.parametrize(
    "pattern_sentence,expected_keyword",
    [
        ("What is 50% of 100?", "Percentages"),
        ("Calculate 10 percent of 200", "Percentages"),
        ("Cuanto es el 20 por ciento de 50", "Percentages"),
        ("What is half of 100?", "Fractions"),
        ("Divide 50 by half", "Fractions"),
        ("Cuanto es la mitad de 80?", "Fractions"),
        ("Calcula un tercio de 90", "Fractions"),
        ("What is 1e5 plus 20?", "Scientific"),
        ("Calculate 2.5E-3 times 4", "Scientific"),
        ("What is pi times 4?", "Mathematical constants"),
        ("Multiply tau by 2", "Mathematical constants"),
        ("What is XII plus IV?", "Roman numerals"),
    ],
)
def test_unsupported_patterns_rejected(pattern_sentence: str, expected_keyword: str) -> None:
    with pytest.raises(UnsupportedRequestError) as exc_info:
        detect_unsupported_patterns(pattern_sentence)
    assert exc_info.value.code == ErrorCode.UNSUPPORTED_REQUEST


# ============================================================================
# Mandatory number convention test tokens
# ============================================================================


@pytest.mark.parametrize(
    "sentence,language",
    [
        ("What is 3.5 times 2?", "en"),
        ("Cuanto es 3.5 por 2?", "es"),
        ("Add 1,200 and 500", "en"),
        ("Suma 1,200 y 500", "es"),
        ("What is 1,200,000.5 plus 10?", "en"),
        ("Cuanto es 1,200,000.5 mas 10?", "es"),
        ("Calculate 0.5 times 4", "en"),
        ("Calcula 0.5 por 4", "es"),
        ("What is .5 times 4?", "en"),
        ("Cuanto es .5 por 4?", "es"),
        ("Calculate 0.125 plus 1", "en"),
        ("Calculate 1.5 times 2", "en"),
        ("Calculate 1.25 plus 2", "en"),
        ("Calculate 1.2345 times 2", "en"),
        ("What is -4 plus 10?", "en"),
        ("What is minus 4 plus 10?", "en"),
        ("Cuanto es menos cuatro mas diez?", "es"),
    ],
)
def test_accepted_number_conventions(sentence: str, language: str) -> None:
    """Verify accepted tokens."""
    validate_number_conventions(sentence, language=language)


@pytest.mark.parametrize(
    "sentence,language,expected_hint_word",
    [
        # "3,5" Spanish comma decimal
        ("What is 3,5 times 2?", "en", "dot"),
        ("Cuanto es 3,5 por 2?", "es", "punto"),
        # "1.200" Ambiguous dot thousands (non-zero integer followed by 3 digits)
        ("What is 1.200 plus 500?", "en", "comma"),
        ("Cuanto es 1.200 mas 500?", "es", "coma"),
        # "1.200.000" Multiple dots
        ("Add 1.200.000 and 100", "en", "comma"),
        ("Suma 1.200.000 y 100", "es", "coma"),
        # "1,2" Comma followed by 1 digit
        ("Divide 10 by 1,2", "en", "dot"),
        ("Divide 10 entre 1,2", "es", "punto"),
        # "12,34,56" Malformed non-3-digit comma groups
        ("Add 12,34,56 and 1", "en", "comma"),
        ("Suma 12,34,56 y 1", "es", "coma"),
        # "1,2345" Comma followed by 4 digits
        ("Add 1,2345 and 1", "en", "dot"),
        ("Suma 1,2345 y 1", "es", "punto"),
        # "0,125" Comma after single zero
        ("What is 0,125 times 8?", "en", "dot"),
        ("Cuanto es 0,125 por 8?", "es", "punto"),
        # "1.125" Ambiguous decimal
        ("What is 1.125 plus 2?", "en", "comma"),
        ("Cuanto es 1.125 mas 2?", "es", "coma"),
        # "2.500" Ambiguous dot thousands
        ("Calculate 2.500 minus 100", "en", "comma"),
        ("Calcula 2.500 menos 100", "es", "coma"),
    ],
)
def test_rejected_number_conventions(sentence: str, language: str, expected_hint_word: str) -> None:
    """Verify rejected tokens and localized hints."""
    with pytest.raises(UnparseableSentenceError) as exc_info:
        validate_number_conventions(sentence, language=language)
    assert exc_info.value.code == ErrorCode.UNPARSEABLE_SENTENCE
    assert expected_hint_word in exc_info.value.message.lower()


# ============================================================================
# Full Pipeline Validation
# ============================================================================


def test_full_pipeline_success() -> None:
    validate_sentence("What is 12.5 times 4?", language="en")
    validate_sentence("Cuanto es 1,200 dividido entre 3?", language="es")


def test_full_pipeline_rejections() -> None:
    with pytest.raises(InvalidInputError):
        validate_sentence("a" * 205)

    with pytest.raises(UnsupportedRequestError):
        validate_sentence("What is 50 percent of 20?")

    with pytest.raises(UnparseableSentenceError):
        validate_sentence("What is 3,5 plus 2?")

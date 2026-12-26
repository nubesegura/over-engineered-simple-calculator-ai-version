"""Deterministic sentence and number convention validation for the supported number conventions."""

import re
from typing import Final

from nl_api.domain.errors import (
    InvalidInputError,
    UnparseableSentenceError,
    UnsupportedRequestError,
)
from nl_api.domain.messages import (
    get_comma_decimal_hint,
    get_dot_thousands_hint,
)

MAX_SENTENCE_LENGTH: Final[int] = 200

# Regex patterns for unsupported requests
RE_PERCENTAGE: Final[re.Pattern[str]] = re.compile(
    r"(?:\d+\s*%)|(?:%\s*\d+)|(?:\b(?:percent|percentage|por\s*ciento|porcentaje)\b)",
    re.IGNORECASE,
)
RE_FRACTIONS: Final[re.Pattern[str]] = re.compile(
    r"\b(?:half|halves|third|thirds|quarter|quarters|mitad|mitades|tercio|tercios|cuarto|cuartos)\b",
    re.IGNORECASE,
)
RE_SCIENTIFIC: Final[re.Pattern[str]] = re.compile(r"\b\d+(?:\.\d+)?[eE][+-]?\d+\b")
RE_CONSTANTS: Final[re.Pattern[str]] = re.compile(
    r"\b(?:pi|tau|euler)\b",
    re.IGNORECASE,
)
RE_ROMAN_NUMERALS: Final[re.Pattern[str]] = re.compile(
    r"\b(?:IV|VI|VII|VIII|IX|XI|XII|XIII|XIV|XV|XVI|XVII|XVIII|XIX|XX|XL|L|XC|C|D|M)\b"
)

# Number convention patterns
# Spanish comma decimal: single zero comma ("0,125") or digits comma 1-2 digits
RE_COMMA_DECIMAL: Final[re.Pattern[str]] = re.compile(r"(?:\b0,\d+\b)|(?:\b\d+,\d{1,2}\b)")

# Ambiguous or non-3-digit comma groupings (e.g. "12,34,56", "1,20")
RE_MALFORMED_COMMAS: Final[re.Pattern[str]] = re.compile(r"\b\d+(?:,\d+)+\b")

# Multiple dots (e.g. "1.200.000")
RE_MULTIPLE_DOTS: Final[re.Pattern[str]] = re.compile(r"\b\d+(?:\.\d+){2,}\b")

# Ambiguous dot: non-zero integer part followed by dot and exactly 3 digits
RE_AMBIGUOUS_DOT_THOUSANDS: Final[re.Pattern[str]] = re.compile(r"\b[1-9]\d*\.\d{3}(?!\d)\b")


def validate_sentence_structure(sentence: str) -> None:
    """Validate sentence length, emptiness, and control characters."""
    if not isinstance(sentence, str):
        raise InvalidInputError()

    stripped = sentence.strip()
    if len(stripped) == 0:
        raise InvalidInputError()

    if len(sentence) > MAX_SENTENCE_LENGTH:
        raise InvalidInputError()

    # Reject control characters (allow common whitespace: space, \t, \n, \r)
    for char in sentence:
        code_point = ord(char)
        if code_point < 32 and char not in "\t\n\r":
            raise InvalidInputError()


def detect_unsupported_patterns(sentence: str) -> None:
    """Detect percentages, fractions in words, scientific notation, and constants."""
    if RE_PERCENTAGE.search(sentence):
        raise UnsupportedRequestError()

    if RE_FRACTIONS.search(sentence):
        raise UnsupportedRequestError()

    if RE_SCIENTIFIC.search(sentence):
        raise UnsupportedRequestError()

    if RE_CONSTANTS.search(sentence):
        raise UnsupportedRequestError()

    if RE_ROMAN_NUMERALS.search(sentence):
        raise UnsupportedRequestError()


def validate_number_conventions(sentence: str, language: str = "en") -> None:
    """Enforce dot decimal and comma thousands conventions; reject Spanish/ambiguous forms."""
    # 1. Check for Spanish comma decimal (e.g. "3,5", "0,125", "1,2")
    if RE_COMMA_DECIMAL.search(sentence):
        hint = get_comma_decimal_hint(language)
        raise UnparseableSentenceError(hint)

    # 2. Check for multiple dots (e.g. "1.200.000")
    if RE_MULTIPLE_DOTS.search(sentence):
        hint = get_dot_thousands_hint(language)
        raise UnparseableSentenceError(hint)

    # 3. Check for ambiguous dot thousands (e.g. "1.200", "2.500", "1.125")
    if RE_AMBIGUOUS_DOT_THOUSANDS.search(sentence):
        hint = get_dot_thousands_hint(language)
        raise UnparseableSentenceError(hint)

    # 4. Check for comma groupings that violate 3-digit thousands (e.g. "12,34,56", "1,2345")
    comma_matches = RE_MALFORMED_COMMAS.finditer(sentence)
    for match in comma_matches:
        token = match.group(0)
        parts = token.split(",")
        # First part can be 1-3 digits; subsequent parts must be exactly 3 digits
        for part in parts[1:]:
            digits_only = part.split(".")[0]
            if len(digits_only) != 3:
                hint = get_comma_decimal_hint(language)
                raise UnparseableSentenceError(hint)


def validate_sentence(sentence: str, language: str = "en") -> None:
    """Full deterministic validation pipeline for sentence input."""
    validate_sentence_structure(sentence)
    detect_unsupported_patterns(sentence)
    validate_number_conventions(sentence, language=language)

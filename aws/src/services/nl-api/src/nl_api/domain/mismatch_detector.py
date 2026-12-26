"""Flow A model wording check, mismatch detection, and template fallback."""

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from calculator_core.domain.formatting import format_decimal
from calculator_core.domain.models import Operation

# The wording may round the exact result to 6 decimal places.
ROUNDING_TOLERANCE: Final[Decimal] = Decimal("0.000001")

# Template operation words
OP_WORDS_EN: Final[dict[Operation, str]] = {
    Operation.ADD: "plus",
    Operation.SUB: "minus",
    Operation.MUL: "times",
    Operation.DIV: "divided by",
}

OP_WORDS_ES: Final[dict[Operation, str]] = {
    Operation.ADD: "más",
    Operation.SUB: "menos",
    Operation.MUL: "por",
    Operation.DIV: "dividido entre",
}

# A number token: optional minus sign, digits and the separators that may sit between them.
RE_NUMBER_TOKEN: Final[re.Pattern[str]] = re.compile(r"(?<![\w.,])-?\d(?:[\d.,]*\d)?")
# English: comma thousands and dot decimal. Spanish: dot thousands and comma decimal.
RE_EN_NUMBER: Final[re.Pattern[str]] = re.compile(r"-?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")
RE_ES_THOUSANDS: Final[re.Pattern[str]] = re.compile(r"-?\d{1,3}(?:\.\d{3})+(?:,\d+)?")
RE_ES_PLAIN: Final[re.Pattern[str]] = re.compile(r"-?\d+(?:[.,]\d+)?")


@dataclass(frozen=True)
class MismatchCheckResult:
    """Result of Flow A mismatch evaluation."""

    answer: str
    answer_source: str  # "model" or "template"
    is_mismatch: bool


def build_template_answer(
    a: Decimal,
    b: Decimal,
    operation: Operation,
    result: Decimal,
    language: str = "en",
) -> str:
    """Construct deterministic template answer when model wording differs or misses result."""
    formatted_a = format_decimal(a)
    formatted_b = format_decimal(b)
    formatted_res = format_decimal(result)

    normalized_lang = language.strip().lower() if language else "en"
    if normalized_lang == "es":
        op_word = OP_WORDS_ES.get(operation, "operado con")
        return f"{formatted_a} {op_word} {formatted_b} es {formatted_res}."

    op_word = OP_WORDS_EN.get(operation, "operated with")
    return f"{formatted_a} {op_word} {formatted_b} is {formatted_res}."


def _parse_token(token: str, language: str) -> Decimal | None:
    """Read one numeric token with the separators of the answer's language, or None."""
    if language == "es":
        if RE_ES_THOUSANDS.fullmatch(token):
            return Decimal(token.replace(".", "").replace(",", "."))
        if RE_ES_PLAIN.fullmatch(token):
            return Decimal(token.replace(",", "."))
        return None
    if RE_EN_NUMBER.fullmatch(token):
        return Decimal(token.replace(",", ""))
    return None


def extract_numbers_from_text(text: str, language: str = "en") -> list[Decimal]:
    """Extract the numbers a sentence states, reading them in the number format of ``language``.

    English uses comma thousands and a dot decimal; Spanish uses dot thousands and a comma
    decimal. Tokens that are not valid in that format are ignored.
    """
    parsed = (_parse_token(token, language) for token in RE_NUMBER_TOKEN.findall(text))
    return [value for value in parsed if value is not None]


def check_flow_a_mismatch(
    model_answer: str,
    tool_result: Decimal,
    a: Decimal,
    b: Decimal,
    operation: Operation,
    language: str = "en",
) -> MismatchCheckResult:
    """Compare model answer numbers against tool result.

    If a stated number is within the 6-decimal rounding tolerance of the result, accept the answer.
    If different or absent, flag mismatch and substitute template answer.
    """
    extracted_numbers = extract_numbers_from_text(model_answer, language)

    match_found = any(abs(num - tool_result) <= ROUNDING_TOLERANCE for num in extracted_numbers)

    if match_found:
        return MismatchCheckResult(
            answer=model_answer,
            answer_source="model",
            is_mismatch=False,
        )

    # Mismatch detected: replace with fixed template sentence
    template_answer = build_template_answer(
        a=a,
        b=b,
        operation=operation,
        result=tool_result,
        language=language,
    )
    return MismatchCheckResult(
        answer=template_answer,
        answer_source="template",
        is_mismatch=True,
    )

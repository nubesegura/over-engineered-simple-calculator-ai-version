"""Parsing and schema validation for model structured outputs."""

import json
import logging
import re
from decimal import Decimal
from typing import Any

from calculator_core.domain.models import (
    MAX_DECIMAL_PLACES,
    MAX_OPERAND_MAGNITUDE,
    Operation,
)
from nl_api.domain.errors import (
    ExtractionFailureError,
    InvalidOperandError,
    UnsupportedRequestError,
)
from nl_api.domain.messages import BILINGUAL_REFUSAL
from nl_api.ports.model_gateway import (
    SUPPORTED_LANGUAGES,
    FlowAParseResult,
    FlowBResult,
)

logger = logging.getLogger(__name__)

RE_MARKDOWN_JSON = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```")


def extract_json_from_text(raw_text: str) -> dict[str, Any]:
    """Extract and parse JSON object from raw model string unwrapping markdown fences."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ExtractionFailureError()

    cleaned = raw_text.strip()
    match = RE_MARKDOWN_JSON.search(cleaned)
    if match:
        cleaned = match.group(1).strip()

    try:
        data = json.loads(cleaned)
    except (ValueError, RecursionError) as exc:
        raise ExtractionFailureError() from exc

    if not isinstance(data, dict):
        raise ExtractionFailureError()

    return data


def parse_and_validate_operand(val: Any, field_name: str) -> Decimal:
    """Parse, check finiteness, decimal precision and magnitude limits of operand."""
    if val is None or isinstance(val, bool):
        raise InvalidOperandError()

    try:
        dec = Decimal(str(val).strip())
    except (ArithmeticError, ValueError) as exc:
        raise InvalidOperandError() from exc

    if not dec.is_finite():
        raise InvalidOperandError()

    if dec.copy_abs() > MAX_OPERAND_MAGNITUDE:
        raise InvalidOperandError()

    exponent = dec.as_tuple().exponent
    if isinstance(exponent, int) and exponent < 0:
        normalized = dec.normalize()
        norm_exp = normalized.as_tuple().exponent
        if isinstance(norm_exp, int) and norm_exp < 0 and -norm_exp > MAX_DECIMAL_PLACES:
            raise InvalidOperandError()

    return dec


def _try_decimal(val: Any, field_name: str) -> Decimal | None:
    """Parse an optional evaluation field; log the field name and drop it when invalid."""
    try:
        return parse_and_validate_operand(val, field_name)
    except InvalidOperandError as exc:
        logger.debug("Ignoring invalid optional model field '%s' (%s)", field_name, exc.code)
        return None


def parse_flow_a_output(raw_text: str) -> FlowAParseResult:
    """Parse and validate Flow A model structured output: {a, b, operation, language}."""
    data = extract_json_from_text(raw_text)

    # Validate language
    lang_val = data.get("language")
    if not isinstance(lang_val, str) or not lang_val.strip():
        raise ExtractionFailureError()

    normalized_lang = lang_val.strip().lower()
    if normalized_lang not in SUPPORTED_LANGUAGES:
        raise UnsupportedRequestError(BILINGUAL_REFUSAL)

    # Validate operation
    op_val = data.get("operation")
    if not isinstance(op_val, str) or not op_val.strip():
        raise ExtractionFailureError()

    try:
        operation = Operation.from_str(op_val)
    except ValueError as exc:
        raise ExtractionFailureError() from exc

    # Validate operands
    dec_a = parse_and_validate_operand(data.get("a"), "a")
    dec_b = parse_and_validate_operand(data.get("b"), "b")

    return FlowAParseResult(
        a=dec_a,
        b=dec_b,
        operation=operation,
        language=normalized_lang,
    )


def parse_flow_b_output(raw_text: str) -> FlowBResult:
    """Parse and validate Flow B output: {answer, language, a, b, operation, result}."""
    data = extract_json_from_text(raw_text)

    # Validate answer
    answer_val = data.get("answer")
    if not isinstance(answer_val, str) or not answer_val.strip():
        raise ExtractionFailureError()

    # Validate language
    lang_val = data.get("language")
    if not isinstance(lang_val, str) or not lang_val.strip():
        raise ExtractionFailureError()

    normalized_lang = lang_val.strip().lower()
    if normalized_lang not in SUPPORTED_LANGUAGES:
        raise UnsupportedRequestError(BILINGUAL_REFUSAL)

    # Optional fields for evaluation comparison
    dec_a: Decimal | None = None
    dec_b: Decimal | None = None
    operation: Operation | None = None
    dec_res: Decimal | None = None

    if "a" in data and data["a"] is not None:
        dec_a = _try_decimal(data["a"], "a")

    if "b" in data and data["b"] is not None:
        dec_b = _try_decimal(data["b"], "b")

    if "operation" in data and isinstance(data["operation"], str):
        try:
            operation = Operation.from_str(data["operation"])
        except ValueError:
            logger.debug("Ignoring unknown optional model field 'operation'")

    if "result" in data and data["result"] is not None:
        dec_res = _try_decimal(data["result"], "result")

    return FlowBResult(
        answer=answer_val.strip(),
        language=normalized_lang,
        a=dec_a,
        b=dec_b,
        operation=operation,
        result=dec_res,
    )

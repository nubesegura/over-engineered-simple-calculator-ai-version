"""Bilingual error message catalogue for English and Spanish."""

import re
from typing import Final

from nl_api.domain.errors import ErrorCode, NlApiError

MESSAGES_EN: Final[dict[ErrorCode, str]] = {
    ErrorCode.INVALID_INPUT: "Invalid request payload or schema.",
    ErrorCode.UNAUTHORIZED: "Missing or invalid authorization token.",
    ErrorCode.UNPARSEABLE_SENTENCE: (
        "The sentence could not be parsed as an arithmetic expression. "
        "Please use dot for decimals (e.g. 3.5) and comma for thousands (e.g. 1,000)."
    ),
    ErrorCode.UNSUPPORTED_REQUEST: (
        "The request or operation is not supported. Supported operations are "
        "add, subtract, multiply, and divide in English or Spanish."
    ),
    ErrorCode.INVALID_OPERAND: (
        "An operand is invalid, non-finite, or exceeds the maximum "
        "precision limit of 15 decimal places."
    ),
    ErrorCode.DIVISION_BY_ZERO: "Division by zero is not permitted.",
    ErrorCode.RESULT_OUT_OF_RANGE: "Calculation result exceeds maximum allowed magnitude.",
    ErrorCode.THROTTLED: (
        "Rate limit or daily quota exceeded. Please slow down and try again later."
    ),
    ErrorCode.INTERNAL_ERROR: "An internal server error occurred.",
    ErrorCode.TOOL_FAILURE: "Calculation tool execution failed.",
    ErrorCode.MODEL_FAILURE: ("Foundation model invocation or structured output parsing failed."),
    ErrorCode.MODEL_THROTTLED: "Upstream foundation model capacity is temporarily throttled.",
    ErrorCode.UPSTREAM_TIMEOUT: ("Upstream service invocation timed out. Please try again later."),
    ErrorCode.GUARDRAIL_INTERVENED: (
        "The supplied input violates the content policies and therefore will not be processed."
    ),
}

MESSAGES_ES: Final[dict[ErrorCode, str]] = {
    ErrorCode.INVALID_INPUT: "Cuerpo de solicitud o esquema inválido.",
    ErrorCode.UNAUTHORIZED: "Token de autorización faltante o inválido.",
    ErrorCode.UNPARSEABLE_SENTENCE: (
        "No se pudo interpretar la frase como una expresión aritmética. "
        "Por favor utilice punto para decimales (ej. 3.5) y coma para miles (ej. 1,000)."
    ),
    ErrorCode.UNSUPPORTED_REQUEST: (
        "La solicitud u operación no es compatible. Las operaciones soportadas "
        "son suma, resta, multiplicación y división en inglés o español."
    ),
    ErrorCode.INVALID_OPERAND: (
        "Un operando es inválido, no finito o excede el límite máximo de precisión de 15 decimales."
    ),
    ErrorCode.DIVISION_BY_ZERO: "La división por cero no está permitida.",
    ErrorCode.RESULT_OUT_OF_RANGE: (
        "El resultado del cálculo excede el límite de magnitud permitido."
    ),
    ErrorCode.THROTTLED: (
        "Límite de peticiones o cuota diaria excedida. Por favor espere antes "
        "de intentar nuevamente."
    ),
    ErrorCode.INTERNAL_ERROR: "Ocurrió un error interno del servidor.",
    ErrorCode.TOOL_FAILURE: "Falló la ejecución de la herramienta de cálculo.",
    ErrorCode.MODEL_FAILURE: (
        "Falló la invocación del modelo fundacional o el procesamiento de su respuesta."
    ),
    ErrorCode.MODEL_THROTTLED: "La capacidad del modelo fundacional está temporalmente saturada.",
    ErrorCode.UPSTREAM_TIMEOUT: (
        "Tiempo de espera agotado al invocar el servicio. Por favor intente más tarde."
    ),
    # Fixed English text
    ErrorCode.GUARDRAIL_INTERVENED: (
        "The supplied input violates the content policies and therefore will not be processed."
    ),
}

# Number convention specific hints
HINT_COMMA_DECIMAL_EN: Final[str] = (
    "Detected comma decimal (e.g. '3,5'). This API requires dot for decimal numbers (e.g. '3.5')."
)
HINT_COMMA_DECIMAL_ES: Final[str] = (
    "Se detectó coma decimal (ej. '3,5'). "
    "Esta API requiere punto para números decimales (ej. '3.5')."
)

HINT_DOT_THOUSANDS_EN: Final[str] = (
    "Detected dot thousands separator (e.g. '1.200'). "
    "This API requires comma for thousands (e.g. '1,200')."
)
HINT_DOT_THOUSANDS_ES: Final[str] = (
    "Se detectó punto como separador de miles (ej. '1.200'). "
    "Esta API requiere coma para separar miles (ej. '1,200')."
)


# Refusal for a request in any language other than English or Spanish (both languages at once).
BILINGUAL_REFUSAL: Final[str] = (
    "Only English and Spanish are supported. / Solo se admiten inglés y español."
)

SPANISH_WORDS: Final[frozenset[str]] = frozenset(
    {
        "más", "menos", "por", "entre", "dividido", "dividir", "multiplicado", "multiplicar",
        "sumar", "restar", "suma", "resta", "cuánto", "cuanto", "cuál", "qué", "mil", "millón",
        "millones", "cero", "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho",
        "nueve", "diez", "cien", "veinte", "treinta", "cuarenta", "cincuenta", "con", "y",
    }
)  # fmt: skip
ENGLISH_WORDS: Final[frozenset[str]] = frozenset(
    {
        "plus", "minus", "times", "divided", "multiplied", "by", "add", "subtract", "sum",
        "how", "much", "what", "is", "thousand", "million", "zero", "one", "two", "three", "four",
        "five", "six", "seven", "eight", "nine", "ten", "hundred", "twenty", "thirty", "forty",
        "fifty", "and", "the", "of",
    }
)  # fmt: skip
RE_WORD: Final[re.Pattern[str]] = re.compile(r"[^\W\d_]+")


def guess_language(sentence: str) -> str:
    """Deterministic language guess ("en" or "es") used before any model call.

    Counts known Spanish and English words; a tie resolves to English.
    """
    words = [word.lower() for word in RE_WORD.findall(sentence)]
    spanish = sum(word in SPANISH_WORDS for word in words)
    english = sum(word in ENGLISH_WORDS for word in words)
    return "es" if spanish > english else "en"


def render_error_message(error: NlApiError, language: str = "en") -> str:
    """Return the fixed text of the error, or the catalogue message in the request language."""
    return error.message or get_error_message(error.code, language)


def get_error_message(code: ErrorCode, language: str = "en") -> str:
    """Retrieve error message in requested language, falling back to English."""
    normalized_lang = language.strip().lower() if language else "en"
    catalog = MESSAGES_ES if normalized_lang == "es" else MESSAGES_EN
    return catalog.get(code, MESSAGES_EN.get(code, "An error occurred."))


def get_comma_decimal_hint(language: str = "en") -> str:
    return HINT_COMMA_DECIMAL_ES if language.strip().lower() == "es" else HINT_COMMA_DECIMAL_EN


def get_dot_thousands_hint(language: str = "en") -> str:
    return HINT_DOT_THOUSANDS_ES if language.strip().lower() == "es" else HINT_DOT_THOUSANDS_EN

"""Validation of the request body against ``schemas/calculate_request.json``."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Final

from nl_api.domain.errors import InvalidInputError

MODES: Final[tuple[str, ...]] = ("tool", "model")
REQUIRED_FIELDS: Final[frozenset[str]] = frozenset({"sentence", "mode"})
# 200 characters can take up to 12 bytes each once escaped; anything larger is not this schema.
MAX_BODY_CHARS: Final[int] = 4096


@dataclass(frozen=True)
class CalculateRequest:
    """A body that satisfies the schema: both fields present, no others, mode in the enum."""

    sentence: str
    mode: str


def parse_calculate_request(raw_body: object) -> CalculateRequest:
    """Parse the body; the sentence rules (length, characters, conventions) are checked later."""
    if not isinstance(raw_body, str) or len(raw_body) > MAX_BODY_CHARS:
        raise InvalidInputError()
    try:
        body = json.loads(raw_body)
    except (ValueError, RecursionError) as exc:
        raise InvalidInputError() from exc
    if not isinstance(body, dict) or set(body) != REQUIRED_FIELDS:
        raise InvalidInputError()
    sentence = body["sentence"]
    mode = body["mode"]
    if not isinstance(sentence, str) or mode not in MODES:
        raise InvalidInputError()
    return CalculateRequest(sentence=sentence, mode=mode)

"""Single-line JSON log formatter compatible with CloudWatch Logs Insights."""

from __future__ import annotations

import contextvars
import json
import logging
import re
from typing import Any

REDACTED = "[redacted]"

# Keys whose values are never written to a log line.
SENSITIVE_KEYS = frozenset(
    {"authorization", "token", "id_token", "access_token", "refresh_token", "password", "secret"}
)

# Bearer credentials and JSON web tokens that slipped into free text.
_TOKEN_TEXT = re.compile(r"(Bearer\s+\S+|eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*)")

_request_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)


def bind_request_id(request_id: str | None) -> None:
    """Set the request id added to every log line of the current invocation (None clears it)."""
    _request_id.set(request_id)


def _redact_text(text: str) -> str:
    return _TOKEN_TEXT.sub(REDACTED, text)


def _redact_fields(fields: dict[str, Any]) -> dict[str, Any]:
    return {
        key: REDACTED if key.lower() in SENSITIVE_KEYS else value for key, value in fields.items()
    }


class JsonFormatter(logging.Formatter):
    """Render each record as one valid JSON object.

    A ``dict`` log message is merged into the payload, so structured fields such as
    ``request_id`` become top-level keys. Any other message is stored under ``message``.
    Sensitive keys and bearer or JWT strings are redacted; ``request_id`` is added from the
    invocation context when the message does not carry one.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "name": record.name,
        }
        if isinstance(record.msg, dict):
            payload.update(_redact_fields(record.msg))
        else:
            payload["message"] = _redact_text(record.getMessage())
        if "request_id" not in payload:
            bound = _request_id.get()
            if bound:
                payload["request_id"] = bound
        if record.exc_info:
            payload["exception"] = _redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_json_logger(logger: logging.Logger) -> None:
    """Attach a stream handler with the JSON formatter once and set INFO level."""
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    # The Lambda runtime has its own root handler, which would write every line a second time.
    logger.propagate = False

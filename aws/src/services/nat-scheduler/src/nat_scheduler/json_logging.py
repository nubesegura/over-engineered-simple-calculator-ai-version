"""Single-line JSON log formatter compatible with CloudWatch Logs Insights."""

from __future__ import annotations

import json
import logging
from typing import Any


class JsonFormatter(logging.Formatter):
    """Render each record as one valid JSON object.

    A ``dict`` log message is merged into the payload, so structured fields such as
    ``request_id`` become top-level keys. Any other message is stored under ``message``.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record),
            "level": record.levelname,
            "name": record.name,
        }
        if isinstance(record.msg, dict):
            payload.update(record.msg)
        else:
            payload["message"] = record.getMessage()
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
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

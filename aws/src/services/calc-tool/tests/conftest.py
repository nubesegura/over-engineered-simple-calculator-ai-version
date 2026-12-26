"""Shared helpers for the calc-tool tests."""

from __future__ import annotations

import io
import logging


def capture_log_lines(logger_name: str) -> tuple[io.StringIO, logging.StreamHandler[io.StringIO]]:
    """Redirect the configured stream handler of a logger into an in-memory buffer."""
    buffer = io.StringIO()
    handlers = [
        h for h in logging.getLogger(logger_name).handlers if isinstance(h, logging.StreamHandler)
    ]
    handler: logging.StreamHandler[io.StringIO] = handlers[0]
    handler.setStream(buffer)
    return buffer, handler

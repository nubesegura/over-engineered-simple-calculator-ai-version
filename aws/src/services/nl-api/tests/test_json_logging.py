"""Unit tests for the single-line JSON log formatter."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Iterator

import pytest

from nl_api.observability.json_logging import (
    REDACTED,
    JsonFormatter,
    bind_request_id,
    configure_json_logger,
)

JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl"


@pytest.fixture(autouse=True)
def _clear_request_id() -> Iterator[None]:
    bind_request_id(None)
    yield
    bind_request_id(None)


def _render(msg: object, *args: object, exc_info: bool = False) -> dict[str, object]:
    exception = None
    if exc_info:
        try:
            raise RuntimeError(f"upstream said Bearer {JWT}")
        except RuntimeError:
            exception = sys.exc_info()
    record = logging.LogRecord("t", logging.INFO, __file__, 1, msg, args, exception)
    return json.loads(JsonFormatter().format(record))  # type: ignore[no-any-return]


def test_dict_message_is_merged_as_top_level_fields() -> None:
    line = _render({"event": "Transaction", "request_id": "r-1"})
    assert line["event"] == "Transaction"
    assert line["request_id"] == "r-1"
    assert {"timestamp", "level", "name"} <= line.keys()


def test_request_id_is_added_to_every_line_from_the_invocation_context() -> None:
    """request_id on every line, also on plain-text and exception lines."""
    bind_request_id("req-42")
    assert _render("plain text")["request_id"] == "req-42"
    assert _render({"event": "x"})["request_id"] == "req-42"
    assert _render("boom", exc_info=True)["request_id"] == "req-42"
    assert _render({"request_id": "own"})["request_id"] == "own"
    bind_request_id(None)
    assert "request_id" not in _render("after the invocation")


def test_sensitive_keys_are_redacted() -> None:
    line = _render({"Authorization": f"Bearer {JWT}", "token": "abc", "sentence_length": 5})
    assert line["Authorization"] == REDACTED
    assert line["token"] == REDACTED
    assert line["sentence_length"] == 5


def test_bearer_and_jwt_strings_are_redacted_in_messages_and_tracebacks() -> None:
    message = _render("header was Bearer %s and id %s", JWT, JWT)["message"]
    assert JWT not in str(message)
    assert REDACTED in str(message)
    exception = str(_render("failed", exc_info=True)["exception"])
    assert JWT not in exception
    assert "RuntimeError" in exception


def test_configure_attaches_one_json_handler() -> None:
    logger = logging.getLogger("nl_api.test_json_logging")
    configure_json_logger(logger)
    configure_json_logger(logger)
    assert len(logger.handlers) == 1
    assert isinstance(logger.handlers[0].formatter, JsonFormatter)
    assert logger.level == logging.INFO

"""Unit tests for GatewayToolAdapter."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from botocore.credentials import Credentials  # type: ignore[import-untyped]

from nl_api.adapters.gateway_tool_adapter import GatewayToolAdapter
from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import (
    DivisionByZeroError,
    InvalidOperandError,
    ResultOutOfRangeError,
    ToolFailureError,
    UpstreamTimeoutError,
)

URL = "https://gateway.example.com/mcp"


def _session() -> MagicMock:
    """Session whose credentials are temporary (access key, secret, token)."""
    session = MagicMock()
    session.get_credentials.return_value = Credentials("AKIAEXAMPLE", "secret-example", "token-x")
    return session


@pytest.fixture
def adapter() -> GatewayToolAdapter:
    return GatewayToolAdapter(
        gateway_url=URL, session=_session(), region_name="us-east-2", tool_name="calculate"
    )


@pytest.fixture
def deadline() -> Deadline:
    return Deadline()


@contextmanager
def _gateway(
    payload: object,
    content_type: str = "application/json",
    status: int = 200,
) -> Iterator[MagicMock]:
    """Replace the TLS connection by one that answers with ``payload``."""
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    response = MagicMock()
    response.status = status
    response.read.return_value = raw
    response.getheader.return_value = content_type
    connection = MagicMock()
    connection.getresponse.return_value = response
    with patch("http.client.HTTPSConnection", return_value=connection) as factory:
        factory.connection = connection
        yield factory


def _text(text: str, is_error: bool = False) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"isError": is_error, "content": [{"type": "text", "text": text}]},
    }


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (_text("42.5"), "42.5"),
        (_text('{"result": "100"}'), "100"),
        ({"jsonrpc": "2.0", "id": 1, "result": {"result": "84"}}, "84"),
        ({"jsonrpc": "2.0", "id": 1, "result": "15"}, "15"),
    ],
)
def test_result_shapes_are_understood(
    adapter: GatewayToolAdapter, deadline: Deadline, payload: object, expected: str
) -> None:
    with _gateway(payload):
        assert adapter.execute_calculate("1", "2", "add", deadline) == expected


def test_signed_request_carries_sigv4_headers_and_the_exact_body(
    adapter: GatewayToolAdapter, deadline: Deadline
) -> None:
    with _gateway({"result": "10"}) as factory:
        assert adapter.execute_calculate("5", "5", "add", deadline) == "10"
    assert factory.call_args.args == ("gateway.example.com", 443)
    method, path = factory.connection.request.call_args.args
    kwargs = factory.connection.request.call_args.kwargs
    assert (method, path) == ("POST", "/mcp")
    headers = {k.lower(): v for k, v in kwargs["headers"].items()}
    assert headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/")
    assert "/us-east-2/bedrock-agentcore/aws4_request" in headers["authorization"]
    assert headers["x-amz-security-token"] == "token-x"
    assert headers["accept"] == "application/json, text/event-stream"
    sent = json.loads(kwargs["body"])
    assert sent["params"]["name"] == "calculate"
    assert sent["params"]["arguments"] == {"a": "5", "b": "5", "operation": "add"}
    factory.connection.close.assert_called_once()


def test_tool_name_is_sent_as_configured(deadline: Deadline) -> None:
    prefixed = GatewayToolAdapter(
        gateway_url=URL, session=_session(), region_name="us-east-2", tool_name="agct-x___calculate"
    )
    with _gateway({"result": "1"}) as factory:
        prefixed.execute_calculate("1", "0", "add", deadline)
    body = json.loads(factory.connection.request.call_args.kwargs["body"])
    assert body["params"]["name"] == "agct-x___calculate"


@pytest.mark.parametrize(
    "url", ["http://gateway.example.com/mcp", "file:///etc/passwd", "ftp://x.example.com", "mcp"]
)
def test_only_https_urls_are_accepted(url: str) -> None:
    with pytest.raises(ValueError, match="https"):
        GatewayToolAdapter(gateway_url=url, session=_session(), region_name="r", tool_name="t")


def test_refuses_unsigned_call_without_credentials(deadline: Deadline) -> None:
    session = MagicMock()
    session.get_credentials.return_value = None
    unsigned = GatewayToolAdapter(gateway_url=URL, session=session, region_name="r", tool_name="t")
    with _gateway({"result": "1"}) as factory, pytest.raises(ToolFailureError):
        unsigned.execute_calculate("1", "1", "add", deadline)
    factory.assert_not_called()


@pytest.mark.parametrize(
    ("code", "error_type"),
    [
        ("DIVISION_BY_ZERO", DivisionByZeroError),
        ("INVALID_OPERAND", InvalidOperandError),
        ("RESULT_OUT_OF_RANGE", ResultOutOfRangeError),
        ("UNKNOWN_ERROR", ToolFailureError),
    ],
)
def test_tool_errors_map_to_the_taxonomy_without_the_tool_text(
    adapter: GatewayToolAdapter, deadline: Deadline, code: str, error_type: type[Exception]
) -> None:
    direct = {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": "tool-text"}}
    wrapped = _text(json.dumps({"error": {"code": code, "message": "tool-text"}}))
    for payload in (direct, wrapped):
        with _gateway(payload), pytest.raises(error_type) as info:
            adapter.execute_calculate("1", "0", "div", deadline)
        assert "tool-text" not in str(info.value)


@pytest.mark.parametrize(
    "payload",
    [
        _text("Lambda failed", is_error=True),
        {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": []}},
        {"jsonrpc": "2.0", "id": 1},
        [1, 2],
    ],
)
def test_error_and_malformed_replies_are_tool_failures(
    adapter: GatewayToolAdapter, deadline: Deadline, payload: object
) -> None:
    with _gateway(payload), pytest.raises(ToolFailureError):
        adapter.execute_calculate("1", "1", "add", deadline)


def test_event_stream_reply_is_parsed(adapter: GatewayToolAdapter, deadline: Deadline) -> None:
    message = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"result": "3"}})
    with _gateway(f"event: message\ndata: {message}\n\n".encode(), "text/event-stream"):
        assert adapter.execute_calculate("1", "2", "add", deadline) == "3"


def test_empty_event_stream_fails(adapter: GatewayToolAdapter, deadline: Deadline) -> None:
    with _gateway(b"\n", "text/event-stream"), pytest.raises(ToolFailureError):
        adapter.execute_calculate("1", "2", "add", deadline)


def test_non_200_status_is_a_tool_failure(adapter: GatewayToolAdapter, deadline: Deadline) -> None:
    with _gateway({"result": "1"}, status=403), pytest.raises(ToolFailureError):
        adapter.execute_calculate("1", "1", "add", deadline)


def test_oversized_reply_is_a_tool_failure(adapter: GatewayToolAdapter, deadline: Deadline) -> None:
    with _gateway(b"x" * 70000), pytest.raises(ToolFailureError):
        adapter.execute_calculate("1", "1", "add", deadline)


def test_network_error_is_a_tool_failure(adapter: GatewayToolAdapter, deadline: Deadline) -> None:
    with (
        patch("http.client.HTTPSConnection") as factory,
        pytest.raises(ToolFailureError),
    ):
        factory.return_value.connect.side_effect = ConnectionRefusedError()
        adapter.execute_calculate("1", "1", "add", deadline)
    factory.return_value.close.assert_called_once()


def test_socket_timeout_is_an_upstream_timeout(
    adapter: GatewayToolAdapter, deadline: Deadline
) -> None:
    with patch("http.client.HTTPSConnection") as factory, pytest.raises(UpstreamTimeoutError):
        factory.return_value.connect.side_effect = TimeoutError()
        adapter.execute_calculate("1", "1", "add", deadline)


def test_expired_deadline_makes_no_connection(adapter: GatewayToolAdapter) -> None:
    now = [0.0]
    expired = Deadline(1.0, lambda: now[0])
    now[0] = 2.0
    with _gateway({"result": "1"}) as factory, pytest.raises(UpstreamTimeoutError):
        adapter.execute_calculate("1", "1", "add", expired)
    factory.assert_not_called()


def test_timeouts_never_exceed_the_remaining_time(adapter: GatewayToolAdapter) -> None:
    now = [0.0]
    short = Deadline(1.5, lambda: now[0])
    with _gateway({"result": "1"}) as factory:
        adapter.execute_calculate("1", "1", "add", short)
    assert factory.call_args.kwargs["timeout"] == 1.5
    factory.connection.sock.settimeout.assert_called_once_with(1.5)

"""Adapter for invoking the deterministic calculator tool via AgentCore Gateway (Flow A)."""

from __future__ import annotations

import http.client
import json
import logging
from typing import Any, Final
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth  # type: ignore[import-untyped]
from botocore.awsrequest import AWSRequest  # type: ignore[import-untyped]

from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import (
    DivisionByZeroError,
    InvalidOperandError,
    ResultOutOfRangeError,
    ToolFailureError,
    UpstreamTimeoutError,
)

logger = logging.getLogger(__name__)


_SIGV4_SERVICE = "bedrock-agentcore"
_ACCEPT = "application/json, text/event-stream"
_CONNECT_TIMEOUT_SECONDS: Final = 2.0
_READ_TIMEOUT_SECONDS: Final = 5.0
_MAX_RESPONSE_BYTES: Final = 65536
_TOOL_ERROR_TYPES: dict[
    str, type[DivisionByZeroError | InvalidOperandError | ResultOutOfRangeError]
] = {
    "DIVISION_BY_ZERO": DivisionByZeroError,
    "INVALID_OPERAND": InvalidOperandError,
    "RESULT_OUT_OF_RANGE": ResultOutOfRangeError,
}


def _raise_tool_error(err: Any) -> None:
    """Map a calculator error object (``{"code", "message"}``) to the domain taxonomy.

    The tool's own message is never forwarded: the response text comes from the catalogue.
    """
    err_code = err.get("code") if isinstance(err, dict) else None
    error_type = _TOOL_ERROR_TYPES.get(str(err_code))
    if error_type is not None:
        raise error_type()
    raise ToolFailureError()


def _decode_body(raw: bytes, content_type: str) -> dict[str, Any]:
    """Decode a JSON-RPC reply sent either as plain JSON or as a server-sent event stream."""
    text = raw.decode("utf-8")
    if content_type.startswith("text/event-stream"):
        events = [
            line[5:].strip() for line in text.splitlines() if line.startswith("data:") and line[5:]
        ]
        if not events:
            raise json.JSONDecodeError("Empty event stream", text, 0)
        text = events[-1]
    data = json.loads(text)
    if not isinstance(data, dict):
        raise json.JSONDecodeError("JSON-RPC reply is not an object", text, 0)
    return data


class GatewayToolAdapter:
    """Invokes the AgentCore Gateway MCP tool target for deterministic calculations.

    Every request is signed with SigV4; the gateway uses the AWS_IAM authorizer. The URL must be
    https, and the call is bound by the request deadline.
    """

    def __init__(self, gateway_url: str, session: Any, region_name: str, tool_name: str) -> None:
        parts = urlsplit(gateway_url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("The gateway URL must be an https URL")
        self._gateway_url = gateway_url
        self._host = parts.hostname
        self._port = parts.port or 443
        self._path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self._session = session
        self._region = region_name
        self._tool_name = tool_name

    def _signed_headers(self, body_bytes: bytes) -> dict[str, str]:
        """Return request headers carrying a SigV4 signature for exactly ``body_bytes``."""
        credentials = self._session.get_credentials()
        if credentials is None:
            logger.error("Gateway call refused: no AWS credentials available to sign the request")
            raise ToolFailureError()
        sigv4 = SigV4Auth(credentials.get_frozen_credentials(), _SIGV4_SERVICE, self._region)
        aws_request = AWSRequest(
            method="POST",
            url=self._gateway_url,
            data=body_bytes,
            headers={"Content-Type": "application/json", "Accept": _ACCEPT},
        )
        sigv4.add_auth(aws_request)
        return {str(k): str(v) for k, v in aws_request.headers.items()}

    def _post(
        self, body_bytes: bytes, headers: dict[str, str], deadline: Deadline
    ) -> tuple[bytes, str]:
        """POST over TLS with a connect timeout, a read timeout and a response size cap."""
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=deadline.timeout_for(_CONNECT_TIMEOUT_SECONDS)
        )
        try:
            connection.connect()
            if connection.sock is not None:
                connection.sock.settimeout(deadline.timeout_for(_READ_TIMEOUT_SECONDS))
            connection.request("POST", self._path, body=body_bytes, headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                raise ToolFailureError()
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ToolFailureError()
            return raw, str(response.getheader("Content-Type", ""))
        finally:
            connection.close()

    def execute_calculate(self, a: str, b: str, operation: str, deadline: Deadline) -> str:
        """Call the calculator tool via AgentCore Gateway.

        Args:
            a: First operand as string.
            b: Second operand as string.
            operation: Operation string ('add', 'sub', 'mul', 'div').
            deadline: Request deadline; no call starts or waits beyond it.

        Returns:
            Result decimal string.

        Raises:
            DivisionByZeroError: If tool returns DIVISION_BY_ZERO code.
            InvalidOperandError: If tool returns INVALID_OPERAND code.
            ResultOutOfRangeError: If tool returns RESULT_OUT_OF_RANGE code.
            UpstreamTimeoutError: If the deadline passed before or during the call.
            ToolFailureError: If HTTP error, timeout, missing credentials or an unexpected
                gateway failure occurs.
        """
        payload = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": self._tool_name,
                "arguments": {"a": str(a), "b": str(b), "operation": str(operation)},
            },
            "id": 1,
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = self._signed_headers(body_bytes)
        try:
            raw, content_type = self._post(body_bytes, headers, deadline)
            data = _decode_body(raw, content_type)
        except TimeoutError as exc:
            logger.error("Gateway tool call timed out")
            raise UpstreamTimeoutError() from exc
        except (OSError, http.client.HTTPException, ValueError) as exc:
            logger.error("Gateway tool call failed: %s", type(exc).__name__)
            raise ToolFailureError() from exc

        if "error" in data:
            _raise_tool_error(data["error"])

        return self._extract_result(data)

    @staticmethod
    def _extract_result(data: dict[str, Any]) -> str:
        """Extract the result string from an MCP ``tools/call`` reply."""
        result_content = data.get("result")
        if isinstance(result_content, dict):
            content = result_content.get("content")
            if isinstance(content, list):
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text":
                        return GatewayToolAdapter._parse_text(
                            str(item.get("text", "")), bool(result_content.get("isError"))
                        )
            if result_content.get("isError"):
                raise ToolFailureError()
            if "result" in result_content:
                return str(result_content["result"])

        if result_content is not None and not isinstance(result_content, dict):
            return str(result_content).strip()

        logger.error("Malformed Gateway tool response")
        raise ToolFailureError()

    @staticmethod
    def _parse_text(text: str, is_error: bool) -> str:
        """Interpret the text block of an MCP result: calculator JSON or plain text."""
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if "error" in parsed:
                _raise_tool_error(parsed["error"])
            if "result" in parsed:
                return str(parsed["result"])
        if is_error:
            logger.error("Gateway tool reported an error")
            raise ToolFailureError()
        return text.strip()

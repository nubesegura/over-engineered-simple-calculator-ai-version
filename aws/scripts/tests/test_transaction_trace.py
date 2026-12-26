"""Unit tests for verify_transaction_trace.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from verify_transaction_trace import main, parse_transaction_log_lines


def test_parse_transaction_flow_a_success() -> None:
    """Test parsing a valid Flow A transaction log trace."""
    req_id = "req-12345-abc"
    lines = [
        json.dumps(
            {
                "message": "Request received",
                "request_id": req_id,
                "method": "POST",
                "path": "/calculate",
                "body_snippet": '{"sentence": "2 plus 3", "mode": "tool"}',
            }
        ),
        json.dumps(
            {
                "message": "Transaction",
                "request_id": req_id,
                "mode": "tool",
                "operation": "add",
                "a": "2",
                "b": "3",
                "result": "5",
                "status_code": 200,
                "source": "tool",
            }
        ),
        json.dumps(
            {
                "message": "Response sent",
                "request_id": req_id,
                "status_code": 200,
            }
        ),
    ]

    trace = parse_transaction_log_lines(lines, req_id)
    assert trace["request_received"] is not None
    assert trace["transaction"] is not None
    assert trace["response_sent"] is not None
    assert trace["transaction"]["result"] == "5"


def test_parse_transaction_flow_b_success() -> None:
    """Test parsing a valid Flow B transaction log trace."""
    req_id = "req-67890-def"
    lines = [
        json.dumps(
            {
                "message": "Transaction",
                "request_id": req_id,
                "mode": "model",
                "operation": "mul",
                "a": "10",
                "b": "5",
                "result": "50",
                "status_code": 200,
                "source": "model",
            }
        )
    ]

    trace = parse_transaction_log_lines(lines, req_id)
    assert trace["transaction"]["source"] == "model"


def test_parse_transaction_missing_entry_raises() -> None:
    """Test missing transaction raises ValueError."""
    lines = [json.dumps({"message": "Some other message", "request_id": "req-999"})]
    with pytest.raises(ValueError, match="No transaction log entry found"):
        parse_transaction_log_lines(lines, "req-999")


def test_parse_transaction_missing_fields_raises() -> None:
    """Test incomplete transaction fields on 200 raises ValueError."""
    req_id = "req-incomplete"
    lines = [
        json.dumps(
            {
                "message": "Transaction",
                "request_id": req_id,
                "mode": "tool",
                "operation": "add",
                "a": "2",
                "status_code": 200,
            }
        )
    ]
    with pytest.raises(ValueError, match="missing field 'b'"):
        parse_transaction_log_lines(lines, req_id)


def test_parse_transaction_flow_b_invalid_source_raises() -> None:
    """Test Flow B without source: model raises ValueError."""
    req_id = "req-bad-source"
    lines = [
        json.dumps(
            {
                "message": "Transaction",
                "request_id": req_id,
                "mode": "model",
                "operation": "add",
                "a": "1",
                "b": "1",
                "result": "2",
                "status_code": 200,
                "source": "tool",
            }
        )
    ]
    with pytest.raises(ValueError, match="Flow B transaction must declare source: 'model'"):
        parse_transaction_log_lines(lines, req_id)


def test_cli_main_with_log_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test CLI main invocation with local log file."""
    log_file = tmp_path / "test.log"
    req_id = "req-cli-test"
    log_file.write_text(
        json.dumps(
            {
                "message": "Transaction",
                "request_id": req_id,
                "mode": "tool",
                "operation": "sub",
                "a": "10",
                "b": "3",
                "result": "7",
                "status_code": 200,
                "source": "tool",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "sys.argv",
        ["verify_transaction_trace.py", "--request-id", req_id, "--log-file", str(log_file)],
    )
    exit_code = main()
    assert exit_code == 0

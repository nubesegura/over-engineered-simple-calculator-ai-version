"""Error-path, bounded-loop and CLI tests for ensure_nat and verify_transaction_trace."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

import ensure_nat as nat
import verify_transaction_trace as trace
from iac_common import ScriptError


def _client_error(code: str, op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "m"}}, op)


def _gw(state: str, nat_id: str = "nat-1") -> dict[str, Any]:
    return {"NatGateways": [{"NatGatewayId": nat_id, "State": state}]}


def _lambda_ok() -> MagicMock:
    lam = MagicMock()
    payload = MagicMock()
    payload.read.return_value = b"{}"
    lam.invoke.return_value = {"StatusCode": 200, "Payload": payload}
    return lam


# ---------------------------------------------------------------- ensure_nat


def test_get_active_nat_reraises_client_error() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.side_effect = _client_error("UnauthorizedOperation")
    with pytest.raises(ScriptError, match="UnauthorizedOperation"):
        nat.get_active_nat(ec2, "nat-x")


def test_get_active_nat_filters_by_state_and_name() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = {"NatGateways": []}
    nat.get_active_nat(ec2, "nat-x")
    filters = ec2.describe_nat_gateways.call_args.kwargs["Filters"]
    assert {"Name": "tag:Name", "Values": ["nat-x"]} in filters
    assert {"Name": "state", "Values": ["pending", "available"]} in filters


def test_turn_on_sends_on_action_to_named_function() -> None:
    lam = _lambda_ok()
    nat.turn_on_via_lambda(lam, "fn")
    kwargs = lam.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "fn"
    assert json.loads(kwargs["Payload"]) == {"action": "on"}


def test_turn_on_rejects_non_200_status() -> None:
    lam = MagicMock()
    lam.invoke.return_value = {"StatusCode": 500, "Payload": MagicMock(read=lambda: b"err")}
    with pytest.raises(ScriptError, match=r"status 500"):
        nat.turn_on_via_lambda(lam, "fn")


def test_wait_raises_when_gateway_disappears() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = {"NatGateways": []}
    with pytest.raises(ScriptError, match="not found while waiting"):
        nat.wait_for_nat_available(ec2, "nat-1", timeout_seconds=10)


def test_wait_polls_until_available(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]

    def fake_sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr("ensure_nat.time.time", lambda: clock[0])
    monkeypatch.setattr("ensure_nat.time.sleep", fake_sleep)
    ec2 = MagicMock()
    ec2.describe_nat_gateways.side_effect = [_gw("pending"), _gw("pending"), _gw("available")]
    nat.wait_for_nat_available(ec2, "nat-1", timeout_seconds=600)
    assert ec2.describe_nat_gateways.call_count == 3
    assert clock[0] == 30.0


def test_ensure_nat_waits_when_existing_gateway_is_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    waited: list[tuple[str, int]] = []
    monkeypatch.setattr(nat, "wait_for_nat_available", lambda _ec2, nid, t: waited.append((nid, t)))
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = _gw("pending", "nat-9")
    lam = MagicMock()
    nat.ensure_nat(env="prod", timeout_seconds=42, ec2_client=ec2, lambda_client=lam)
    assert waited == [("nat-9", 42)]
    lam.invoke.assert_not_called()
    filters = ec2.describe_nat_gateways.call_args.kwargs["Filters"]
    assert {"Name": "tag:Name", "Values": ["nat-useast2-oecalc-ai-prod"]} in filters


def test_ensure_nat_rejects_gateway_record_without_id() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = {"NatGateways": [{"State": "pending"}]}
    with pytest.raises(ScriptError, match="no NatGatewayId"):
        nat.ensure_nat(env="dev", ec2_client=ec2, lambda_client=MagicMock())


def test_ensure_nat_reraises_other_lambda_client_errors() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = {"NatGateways": []}
    lam = MagicMock()
    lam.invoke.side_effect = _client_error("AccessDeniedException", "Invoke")
    with pytest.raises(ScriptError, match="AccessDeniedException"):
        nat.ensure_nat(env="dev", ec2_client=ec2, lambda_client=lam)


def test_ensure_nat_fails_when_gateway_still_missing_after_invoke() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = {"NatGateways": []}
    with pytest.raises(ScriptError, match="was not created after"):
        nat.ensure_nat(env="dev", ec2_client=ec2, lambda_client=_lambda_ok())


def test_ensure_nat_invokes_the_environment_function() -> None:
    ec2 = MagicMock()
    ec2.describe_nat_gateways.side_effect = [{"NatGateways": []}, _gw("available"), _gw("available")]
    lam = _lambda_ok()
    nat.ensure_nat(env="prod", ec2_client=ec2, lambda_client=lam)
    assert lam.invoke.call_args.kwargs["FunctionName"] == "fnc-useast2-oecalc-ai-nat-scheduler-prod"


def test_ensure_nat_creates_clients_in_requested_region(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []
    ec2 = MagicMock()
    ec2.describe_nat_gateways.return_value = _gw("available")

    def fake_client(service: str, region_name: str) -> MagicMock:
        calls.append((service, region_name))
        return ec2

    monkeypatch.setattr("ensure_nat.boto3.client", fake_client)
    nat.ensure_nat(env="dev", region="eu-west-1")
    assert calls == [("ec2", "eu-west-1"), ("lambda", "eu-west-1")]


def test_nat_main_returns_zero_and_passes_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(nat, "ensure_nat", lambda **kw: seen.update(kw))
    monkeypatch.setattr(sys, "argv", ["ensure_nat", "--env", "prod", "--region", "us-west-2", "--timeout", "5"])
    assert nat.main() == 0
    assert seen == {"env": "prod", "region": "us-west-2", "timeout_seconds": 5}


def test_nat_main_returns_one_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(**_kw: Any) -> None:
        raise TimeoutError("late")

    monkeypatch.setattr(nat, "ensure_nat", boom)
    monkeypatch.setattr(sys, "argv", ["ensure_nat"])
    assert nat.main() == 1


def test_nat_main_rejects_unknown_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["ensure_nat", "--env", "staging"])
    with pytest.raises(SystemExit) as exc:
        nat.main()
    assert exc.value.code == 2


# ------------------------------------------------------ verify_transaction_trace

REQ = "req-1"


def _txn(**over: Any) -> str:
    base = {
        "message": "Transaction",
        "request_id": REQ,
        "status_code": 200,
        "mode": "tool",
        "source": "tool",
        "a": "1",
        "b": "2",
        "operation": "add",
        "result": "3",
    }
    base.update(over)
    return json.dumps(base)


def test_parse_ignores_blank_nonjson_nondict_and_other_requests() -> None:
    lines = ["", "   ", "START RequestId: x", "[1, 2]", _txn(request_id="other", result="99"), _txn()]
    result = trace.parse_transaction_log_lines(lines, REQ)
    assert result["transaction"]["result"] == "3"
    assert result["request_received"] is None


def test_parse_non_200_status_does_not_require_operands() -> None:
    line = json.dumps({"message": "Transaction", "request_id": REQ, "status_code": 400, "mode": "tool"})
    assert trace.parse_transaction_log_lines([line], REQ)["transaction"]["status_code"] == 400


def test_parse_collects_all_three_stages() -> None:
    lines = [
        json.dumps({"message": "Request received", "request_id": REQ}),
        _txn(),
        json.dumps({"message": "Response sent", "request_id": REQ}),
    ]
    result = trace.parse_transaction_log_lines(lines, REQ)
    assert result["request_received"] is not None
    assert result["response_sent"] is not None


def _stub_logs(monkeypatch: pytest.MonkeyPatch, results: list[dict[str, Any]]) -> tuple[MagicMock, list[float]]:
    sleeps: list[float] = []
    monkeypatch.setattr("verify_transaction_trace.time.sleep", sleeps.append)
    logs = MagicMock()
    logs.start_query.return_value = {"queryId": "q1"}
    logs.get_query_results.side_effect = results
    session = MagicMock()
    session.client.return_value = logs
    import boto3  # type: ignore[import-untyped]

    monkeypatch.setattr(boto3, "Session", MagicMock(return_value=session))
    return logs, sleeps


def test_query_returns_only_message_cells(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [
        [{"field": "@timestamp", "value": "t"}, {"field": "@message", "value": "line-1"}],
        [{"field": "@message", "value": "line-2"}],
    ]
    logs, sleeps = _stub_logs(monkeypatch, [{"status": "Running"}, {"status": "Complete", "results": rows}])
    lines = trace.query_cloudwatch_insights(REQ, "/aws/lambda/x", region="us-west-2", profile="p")
    assert lines == ["line-1", "line-2"]
    assert len(sleeps) == 2
    kwargs = logs.start_query.call_args.kwargs
    assert kwargs["logGroupName"] == "/aws/lambda/x"
    assert f"request_id = '{REQ}'" in kwargs["queryString"]


@pytest.mark.parametrize("status", ["Failed", "Cancelled"])
def test_query_terminal_failure_status_raises(monkeypatch: pytest.MonkeyPatch, status: str) -> None:
    _stub_logs(monkeypatch, [{"status": status}])
    with pytest.raises(RuntimeError, match=f"ended with status: {status}"):
        trace.query_cloudwatch_insights(REQ, "g")


def test_query_polls_at_most_fifteen_times_then_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    logs, sleeps = _stub_logs(monkeypatch, [{"status": "Running"}] * 15)
    with pytest.raises(TimeoutError, match="timed out"):
        trace.query_cloudwatch_insights(REQ, "g")
    assert logs.get_query_results.call_count == 15
    assert len(sleeps) == 15


def test_trace_main_requires_a_source(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["v", "--request-id", REQ])
    assert trace.main() == 1
    assert "Specify either --log-file or --log-group" in capsys.readouterr().err


def test_trace_main_log_group_success(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    seen: dict[str, Any] = {}

    def fake_query(**kw: Any) -> list[str]:
        seen.update(kw)
        return [_txn()]

    monkeypatch.setattr(trace, "query_cloudwatch_insights", fake_query)
    monkeypatch.setattr(sys, "argv", ["v", "--request-id", REQ, "--log-group", "g", "--profile", "p"])
    assert trace.main() == 0
    assert seen == {"request_id": REQ, "log_group_name": "g", "region": "us-east-2", "profile": "p"}
    assert f"PASS: Transaction trace verified for request_id: {REQ}" in capsys.readouterr().out


def test_trace_main_maps_errors_to_fail_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(sys, "argv", ["v", "--request-id", REQ, "--log-file", str(tmp_path / "none.log")])
    assert trace.main() == 1
    assert capsys.readouterr().err.startswith("FAIL: FileNotFoundError")


def test_trace_main_reports_missing_transaction(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    log = tmp_path / "t.log"
    log.write_text("START\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["v", "--request-id", REQ, "--log-file", str(log)])
    assert trace.main() == 1
    assert f"FAIL: ValueError: No transaction log entry found for request_id '{REQ}'" in capsys.readouterr().err

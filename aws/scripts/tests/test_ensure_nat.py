"""Unit tests for aws/scripts/ensure_nat.py."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from ensure_nat import (
    ensure_nat,
    get_active_nat,
    turn_on_via_lambda,
    wait_for_nat_available,
)
from iac_common import ScriptError


def test_get_active_nat_found() -> None:
    """Test get_active_nat returns first matching gateway."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": [{"NatGatewayId": "nat-123", "State": "available"}]}

    result = get_active_nat(mock_ec2, "nat-test")
    assert result == {"NatGatewayId": "nat-123", "State": "available"}


def test_get_active_nat_none() -> None:
    """Test get_active_nat returns None when none match."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": []}

    result = get_active_nat(mock_ec2, "nat-test")
    assert result is None


def test_turn_on_via_lambda_success() -> None:
    """Test successful invocation of NAT scheduler Lambda."""
    mock_lam = MagicMock()
    mock_payload = MagicMock()
    mock_payload.read.return_value = b'{"status": "active"}'
    mock_lam.invoke.return_value = {"StatusCode": 200, "Payload": mock_payload}

    turn_on_via_lambda(mock_lam, "fnc-nat-scheduler")
    mock_lam.invoke.assert_called_once()


def test_turn_on_via_lambda_failure() -> None:
    """Test error raised when Lambda fails."""
    mock_lam = MagicMock()
    mock_payload = MagicMock()
    mock_payload.read.return_value = b'{"errorMessage": "boom"}'
    mock_lam.invoke.return_value = {
        "StatusCode": 200,
        "FunctionError": "Unhandled",
        "Payload": mock_payload,
    }

    with pytest.raises(ScriptError, match="NAT scheduler Lambda invocation failed"):
        turn_on_via_lambda(mock_lam, "fnc-nat-scheduler")


def test_wait_for_nat_available_success() -> None:
    """Test wait_for_nat_available returns when state is available."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": [{"NatGatewayId": "nat-123", "State": "available"}]}

    wait_for_nat_available(mock_ec2, "nat-123", timeout_seconds=10)


def test_wait_for_nat_available_failure_state() -> None:
    """Test wait_for_nat_available raises on failed state."""
    mock_ec2 = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": [{"NatGatewayId": "nat-123", "State": "failed"}]}

    with pytest.raises(ScriptError, match="unexpected state: failed"):
        wait_for_nat_available(mock_ec2, "nat-123", timeout_seconds=10)


def test_wait_for_nat_available_times_out_after_a_bounded_number_of_polls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The wait loop ends with TimeoutError and never polls more often than the timeout allows."""
    clock = [0.0]
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr("ensure_nat.time.time", lambda: clock[0])
    monkeypatch.setattr("ensure_nat.time.sleep", fake_sleep)
    mock_ec2 = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": [{"NatGatewayId": "nat-123", "State": "pending"}]}

    with pytest.raises(ScriptError, match="timed out waiting"):
        wait_for_nat_available(mock_ec2, "nat-123", timeout_seconds=60)

    assert len(sleeps) == 4
    assert mock_ec2.describe_nat_gateways.call_count == 4


def test_ensure_nat_already_available() -> None:
    """Test ensure_nat exits early when NAT is already available."""
    mock_ec2 = MagicMock()
    mock_lam = MagicMock()
    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": [{"NatGatewayId": "nat-123", "State": "available"}]}

    ensure_nat(env="dev", ec2_client=mock_ec2, lambda_client=mock_lam)
    mock_lam.invoke.assert_not_called()


def test_ensure_nat_invokes_and_waits() -> None:
    """Test ensure_nat triggers Lambda when NAT missing then waits."""
    mock_ec2 = MagicMock()
    mock_lam = MagicMock()

    # First describe: no NAT
    # Second describe (after invoke): pending -> available
    mock_ec2.describe_nat_gateways.side_effect = [
        {"NatGateways": []},
        {"NatGateways": [{"NatGatewayId": "nat-new", "State": "available"}]},
        {"NatGateways": [{"NatGatewayId": "nat-new", "State": "available"}]},
    ]
    mock_payload = MagicMock()
    mock_payload.read.return_value = b'{"status": "active"}'
    mock_lam.invoke.return_value = {"StatusCode": 200, "Payload": mock_payload}

    ensure_nat(env="dev", ec2_client=mock_ec2, lambda_client=mock_lam)
    mock_lam.invoke.assert_called_once()


def test_ensure_nat_skips_when_lambda_not_yet_created() -> None:
    """Test ensure_nat gracefully skips when scheduler Lambda does not exist on first deployment."""
    mock_ec2 = MagicMock()
    mock_lam = MagicMock()

    mock_ec2.describe_nat_gateways.return_value = {"NatGateways": []}
    mock_lam.invoke.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "Function not found"}},
        "Invoke",
    )

    ensure_nat(env="dev", ec2_client=mock_ec2, lambda_client=mock_lam)
    with pytest.raises(ScriptError, match="ResourceNotFoundException"):
        ensure_nat(env="dev", ec2_client=mock_ec2, lambda_client=mock_lam, required=True)


def test_check_nat_margin_refuses_a_dev_start_inside_the_margin() -> None:
    from datetime import UTC, datetime

    from ensure_nat import check_nat_margin
    from iac_common import ScriptError

    with pytest.raises(ScriptError, match="start more than 90 minutes before"):
        check_nat_margin("dev", clock=lambda: datetime(2026, 12, 22, 2, 0, tzinfo=UTC))


def test_check_nat_margin_accepts_prod_and_a_dev_start_outside_the_margin() -> None:
    from datetime import UTC, datetime

    from ensure_nat import check_nat_margin

    check_nat_margin("prod", clock=lambda: datetime(2026, 12, 22, 2, 0, tzinfo=UTC))
    check_nat_margin("dev", clock=lambda: datetime(2026, 12, 21, 17, 0, tzinfo=UTC))


def test_main_prints_the_error_code_only_never_the_message_or_ids(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import ensure_nat

    secret = "arn:aws:iam::123456789012:role/x nat-0abc"
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": secret}}, "DescribeNatGateways")
    monkeypatch.setattr(ensure_nat, "check_nat_margin", lambda env: None)
    monkeypatch.setattr(ensure_nat, "ensure_nat", MagicMock(side_effect=error))
    monkeypatch.setattr("sys.argv", ["ensure_nat.py", "--env", "dev"])
    assert ensure_nat.main() == 1
    output = capsys.readouterr().out
    assert "AccessDenied" in output
    assert "123456789012" not in output
    assert "nat-0abc" not in output

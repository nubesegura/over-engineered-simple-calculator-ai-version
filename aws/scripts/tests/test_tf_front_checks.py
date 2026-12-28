"""Terraform rules of the front checks and of the NAT margins (no network)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from test_front_checks import ENVIRON, NOON, factory, run

import front_checks
from ensure_nat import check_destroy_margin, check_nat_margin
from fakes import FakeFactory, client_error
from iac_common import ScriptError

TERRAFORM = {**ENVIRON, "IAC_TOOL": "terraform"}


class FakeVpcs:
    def __init__(self, used: int, network: bool = False) -> None:
        self.used, self.network = used, network

    def describe_vpcs(self, **kwargs: Any) -> dict[str, Any]:
        if "Filters" in kwargs:
            assert kwargs["Filters"] == [{"Name": "tag:Name", "Values": ["vpc-useast2-oecalc-ai-dev"]}]
            return {"Vpcs": [{}] if self.network else []}
        return {"Vpcs": [{}] * self.used}


class FakeQuotas:
    def __init__(self, error: str | None = None) -> None:
        self.error = error

    def get_service_quota(self, **kwargs: Any) -> dict[str, Any]:
        if self.error:
            raise client_error(self.error, operation="GetServiceQuota")
        return {"Quota": {"Value": 5.0}}


def clients(ec2: FakeVpcs, quotas: FakeQuotas | None = None) -> FakeFactory:
    fake = factory()
    fake.clients |= {"ec2": ec2, "service-quotas": quotas or FakeQuotas()}
    return fake


def terraform(fake: FakeFactory, **kwargs: Any) -> front_checks.Report:
    return run(fake=fake, environ=TERRAFORM, tool="terraform", **kwargs)


@pytest.mark.parametrize("ec2", [FakeVpcs(4), FakeVpcs(5, network=True)])
def test_a_free_slot_or_an_existing_network_passes(ec2: FakeVpcs) -> None:
    assert terraform(clients(ec2)).failures == []


def test_no_free_slot_without_the_network_stops() -> None:
    report = terraform(clients(FakeVpcs(5)))
    assert ["no free VPC slot" in message for message in report.failures] == [True]


def test_no_free_slot_only_warns_in_review_only() -> None:
    report = terraform(clients(FakeVpcs(5)), review_only=True)
    assert (report.failures, len(report.warnings)) == ([], 1)


def test_a_quota_read_error_stops_even_in_review_only() -> None:
    report = terraform(clients(FakeVpcs(1), FakeQuotas("AccessDenied")), review_only=True)
    assert any("AccessDenied" in message for message in report.failures)


@pytest.mark.parametrize(
    ("env", "value", "tool", "ok"),
    [
        ("dev", "terraform", "terraform", True),
        ("dev", "cloudformation", "terraform", False),
        ("dev", "", "terraform", False),
        ("prod", "terraform", "terraform", False),
        ("prod", "terraform", "cloudformation", False),
        ("prod", "", "cloudformation", True),
        ("dev", "secret-value", "terraform", False),
    ],
)
def test_the_tool_rule_never_shows_the_value(env: str, value: str, tool: str, ok: bool) -> None:
    try:
        front_checks.check_iac_tool({"IAC_TOOL": value}, env, tool)
    except front_checks.FrontCheckError as exc:
        assert not ok
        assert "secret-value" not in str(exc)
    else:
        assert ok


def test_main_accepts_the_terraform_tool_and_review_only() -> None:
    argv = ["--env", "dev", "--tool", "terraform", "--mode", "review-only"]
    assert front_checks.main(argv, clients(FakeVpcs(5)), environ=TERRAFORM, clock=lambda: NOON) == 0


def panama(hour: int, minute: int) -> datetime:
    return datetime(2026, 12, 22, (hour + 5) % 24, minute, tzinfo=UTC)


@pytest.mark.parametrize(
    ("check", "tool", "hour", "minute", "refused"),
    [
        (check_nat_margin, "terraform", 19, 59, False),
        (check_nat_margin, "terraform", 20, 0, True),
        (check_nat_margin, "cloudformation", 20, 0, False),
        (check_destroy_margin, "terraform", 3, 29, False),
        (check_destroy_margin, "terraform", 3, 30, True),
        (check_destroy_margin, "cloudformation", 3, 30, False),
    ],
)
def test_margins_per_tool(check: Any, tool: str, hour: int, minute: int, refused: bool) -> None:
    try:
        check("dev", clock=lambda: panama(hour, minute), tool=tool)
    except ScriptError:
        assert refused
    else:
        assert not refused

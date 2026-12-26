"""Tests of the read-only front checks (secrets, certificate, NAT margin and prod gates)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import front_checks
from deploy_fakes import FakeAcm
from fakes import FakeFactory, FakeSsm, Output, client_error
from iac_common import AWS_ROOT
from mask import Masker
from support import FAKE_ACCOUNT

CERT_POINTER = "/oecalc/dev/ai-certificate-arn"
CERT_ARN = f"arn:aws:acm:us-east-2:{FAKE_ACCOUNT}:certificate/abc-123"
ENVIRON = {
    "ROLE_ARN": f"arn:aws:iam::{FAKE_ACCOUNT}:role/deploy",
    "AWS_ACCOUNT_ID": FAKE_ACCOUNT,
    "COGNITO_USER_POOL_ID": "us-east-2_AbCdEf123",
    "COGNITO_APP_CLIENT_ID": "client123456789",
}
NOON = datetime(2026, 12, 21, 17, 0, tzinfo=UTC)  # 12:00 in Panama
EVENING = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)  # 21:00 in Panama, 60 minutes before the off time


class FakeSts:
    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": FAKE_ACCOUNT}


class FakeIam:
    def __init__(self, missing: bool = False) -> None:
        self.missing = missing

    def get_policy(self, **kwargs: Any) -> dict[str, Any]:
        if self.missing:
            raise client_error("NoSuchEntity", operation="GetPolicy")
        return {}


class FakeS3Bucket:
    def head_bucket(self, **kwargs: Any) -> dict[str, Any]:
        return {}

    def get_bucket_location(self, **kwargs: Any) -> dict[str, Any]:
        return {"LocationConstraint": "us-east-2"}


def factory(ssm: dict[str, str] | None = None, acm: str = "ISSUED", iam_missing: bool = False) -> FakeFactory:
    values = {
        CERT_POINTER: CERT_ARN,
        "/oecalc/prod/ai-certificate-arn": CERT_ARN,
        "/addons/org/sam-artifacts/bucket-name": "bucket-x-1",
    }
    return FakeFactory(
        sts=FakeSts(),
        iam=FakeIam(iam_missing),
        ssm=FakeSsm(ssm if ssm is not None else values),
        acm=FakeAcm(acm),
        s3=FakeS3Bucket(),
    )


def run(
    env: str = "dev", fake: FakeFactory | None = None, environ: dict[str, str] | None = None, **kwargs: Any
) -> front_checks.Report:
    masker = Masker(Output())
    return front_checks.run_checks(
        env,
        fake or factory(),
        environ=environ or ENVIRON,
        masker=masker,
        aws_root=kwargs.pop("aws_root", AWS_ROOT),
        clock=kwargs.pop("clock", lambda: NOON),
        **kwargs,
    )


@pytest.mark.parametrize("secret", ["ROLE_ARN", "AWS_ACCOUNT_ID"])
def test_empty_secret_stops_before_any_aws_call(secret: str) -> None:
    fake = factory()
    report = run(fake=fake, environ={**ENVIRON, secret: " "}, require_secrets=True)
    assert (report.failures, fake.requested) == (
        [f"empty or missing secrets: {secret}; pass them by name from the caller"],
        [],
    )


def test_all_checks_pass_in_dev() -> None:
    assert run(bucket=True, require_secrets=True).failures == []


def test_missing_certificate_pointer_names_the_owner_action() -> None:
    report = run(fake=factory(ssm={}))
    assert any(m.startswith("owner action: apply shared-resources for dev") for m in report.failures)


def test_certificate_that_is_not_issued_fails() -> None:
    report = run(fake=factory(acm="PENDING_VALIDATION"))
    assert "the certificate is not ISSUED (status PENDING_VALIDATION)" in report.failures[0]


def test_nat_margin_refuses_a_dev_start_within_90_minutes_of_the_off_time() -> None:
    assert any("switched off at 22:00" in m for m in run(clock=lambda: EVENING).failures)


def test_prod_has_no_nat_margin() -> None:
    environ = {**ENVIRON, "PROD_FINOPS_BUDGET_RECORD": "recorded", "PROD_NESTED_POLICY_REHEARSAL": "passed"}
    assert run("prod", environ=environ, clock=lambda: EVENING).failures == []


PROD_OK = {"PROD_FINOPS_BUDGET_RECORD": "recorded", "PROD_NESTED_POLICY_REHEARSAL": "passed"}


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"PROD_FINOPS_BUDGET_RECORD": ""}, "PROD_FINOPS_BUDGET_RECORD is empty"),
        ({"PROD_NESTED_POLICY_REHEARSAL": "failed"}, "PROD_NESTED_POLICY_REHEARSAL is not 'passed'"),
    ],
)
def test_each_prod_gate_refuses(overrides: dict[str, str], message: str) -> None:
    report = run("prod", environ={**ENVIRON, **PROD_OK, **overrides})
    assert message in report.failures[0]


def test_prod_gates_pass_when_recorded_and_the_web_acl_date_has_not_come() -> None:
    assert run("prod", environ={**ENVIRON, **PROD_OK}).failures == []


def test_web_acl_date_gate_refuses_an_empty_pointer_after_the_deadline() -> None:
    late = datetime(2027, 4, 1, 17, 0, tzinfo=UTC)
    report = run("prod", environ={**ENVIRON, **PROD_OK}, clock=lambda: late)
    assert "WebAclArn is empty after 2027-03-31" in report.failures[0]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"IAC_TOOL": "terraform"}, "IAC_TOOL must be cloudformation"),
        ({"COGNITO_APP_CLIENT_ID": ""}, "empty or missing variables: COGNITO_APP_CLIENT_ID"),
        ({"AWS_ACCOUNT_ID": "999999999999"}, "do not point to the account configured"),
    ],
)
def test_other_checks_fail_with_their_message(change: dict[str, str], message: str) -> None:
    assert any(message in m for m in run(environ={**ENVIRON, **change}).failures)


def test_missing_boundary_names_the_baseline_action() -> None:
    assert any(m.startswith("owner action: account baseline") for m in run(fake=factory(iam_missing=True)).failures)


def test_missing_artifacts_bucket_names_the_addons_action() -> None:
    fake = factory(ssm={CERT_POINTER: CERT_ARN})
    assert any(m.startswith("owner action: account add-ons") for m in run(fake=fake, bucket=True).failures)


def test_main_returns_zero_when_every_check_passes_and_never_prints_a_value(capsys: pytest.CaptureFixture[str]) -> None:
    code = front_checks.main(["--env", "dev", "--bucket"], factory(), environ=ENVIRON, clock=lambda: NOON)
    printed = capsys.readouterr()
    shown = [line for line in (printed.out + printed.err).splitlines() if FAKE_ACCOUNT in line]
    assert (code, [line for line in shown if not line.startswith("::add-mask::")]) == (0, [])


def test_main_returns_one_on_a_failure() -> None:
    assert front_checks.main(["--env", "dev"], factory(acm="FAILED"), environ=ENVIRON, clock=lambda: NOON) == 1


def test_main_names_an_unexpected_error_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise IndexError("arn:aws:s3:::bucket-x")

    monkeypatch.setattr(front_checks, "run_checks", boom)
    code = front_checks.main(["--env", "dev"], factory(), environ=ENVIRON)
    assert (code, "unexpected IndexError" in capsys.readouterr().err) == (1, True)


def test_main_rejects_an_unknown_environment() -> None:
    assert front_checks.main(["--env", "qa"], factory(), environ=ENVIRON) == 2


def test_parameter_file_without_a_boundary_is_reported(tmp_path: Path, aws_tree: Path) -> None:
    path = aws_tree / "cloudformation" / "parameters" / "dev-us-east-2.json"
    path.write_text(path.read_text(encoding="utf-8").replace("PermissionsBoundaryName", "Other"), encoding="utf-8")
    report = run(aws_root=aws_tree)
    assert any("PermissionsBoundaryName must be a non-empty string" in m for m in report.failures)

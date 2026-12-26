"""Root parameters: file values, run-time values, masking first, and nothing echoed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import cfn_params
from fakes import FakeEc2, FakeFactory, FakeSsm, Output
from iac_common import ScriptError
from mask import Masker
from support import FAKE_ACCOUNT

COGNITO_POOL = "us-east-2_FakePool1"
COGNITO_CLIENT = "fakeclientid0123456789abcd"
EMAIL = "owner-fake@example.org"
ORIGIN = "https://web.example.org"
API_HOST = "ai.web.example.org"
CERTIFICATE = f"arn:aws:acm:us-east-2:{FAKE_ACCOUNT}:certificate/0fake-cert-0001"
WEB_ACL = f"arn:aws:wafv2:us-east-2:{FAKE_ACCOUNT}:regional/webacl/fake/abc"
PREFIX_LIST = "pl-0a1b2c3d4e5f60718"
CERT_POINTER = "/oecalc/dev/ai-certificate-arn"
SENSITIVE = (EMAIL, ORIGIN, API_HOST, COGNITO_POOL, COGNITO_CLIENT, CERTIFICATE, WEB_ACL, "web.example.org")


def env_vars(**overrides: str) -> dict[str, str]:
    values = {
        "AWS_REGION": "us-east-2",
        "SUPPORT_EMAIL": EMAIL,
        "WEB_ORIGIN": ORIGIN,
        "COGNITO_USER_POOL_ID": COGNITO_POOL,
        "COGNITO_APP_CLIENT_ID": COGNITO_CLIENT,
    }
    values.update(overrides)
    return values


def assemble(
    aws_tree: Path,
    *,
    env: str = "dev",
    environ: dict[str, str] | None = None,
    out: Output | None = None,
    ssm: FakeSsm | None = None,
    ec2: FakeEc2 | None = None,
) -> cfn_params.Assembly:
    ssm = ssm or FakeSsm({CERT_POINTER.replace("dev", env): CERTIFICATE})
    ec2 = ec2 or FakeEc2([{"PrefixListId": PREFIX_LIST}])
    return cfn_params.assemble(
        env,
        environ=environ or env_vars(),
        factory=FakeFactory(ssm=ssm, ec2=ec2),
        masker=Masker(out or Output()),
        aws_root=aws_tree,
    )


def test_every_root_parameter_gets_a_value_and_the_deploy_role_name_is_kept(aws_tree: Path) -> None:
    result = assemble(aws_tree)
    declared = cfn_params.declared_parameters(aws_tree / "cloudformation" / "templates" / "root.yaml")
    assert set(declared) <= set(result.parameters)
    assert result.parameters["DeployRoleName"] == "iamr-useast2-baseline-githubdeploy-org"
    assert result.parameters["S3PrefixListId"] == PREFIX_LIST
    assert result.parameters["ApiDomainName"] == API_HOST
    assert result.parameters["CertificateArn"] == CERTIFICATE
    assert result.tags["env-type"] == "dev"


def test_values_are_masked_first_and_never_reach_the_summary(aws_tree: Path) -> None:
    out = Output()
    ssm = FakeSsm({"/oecalc/prod/ai-certificate-arn": CERTIFICATE})
    result = assemble(aws_tree, env="prod", out=out, ssm=ssm)
    assert out.lines[0] == f"::add-mask::{COGNITO_POOL}"
    assert all(line.startswith("::add-mask::") for line in out.lines)
    masked = "\n".join(out.lines)
    assert all(value in masked for value in (EMAIL, ORIGIN, API_HOST, COGNITO_CLIENT, CERTIFICATE))
    assert not any(value in line for value in SENSITIVE for line in result.summary)
    assert result.summary == [cfn_params.NO_WAF_SUMMARY]


def test_an_error_names_the_variable_and_never_a_value(aws_tree: Path) -> None:
    bad = {"SUPPORT_EMAIL": "not an address", "WEB_ORIGIN": "http://web.example.org"}
    for name, value in bad.items():
        with pytest.raises(ScriptError, match=name) as raised:
            assemble(aws_tree, env="prod", environ=env_vars(**{name: value}))
        assert value not in str(raised.value)


def test_prod_requires_the_address_dev_does_not(aws_tree: Path) -> None:
    assert assemble(aws_tree, environ=env_vars(SUPPORT_EMAIL="")).parameters["SupportEmail"] == ""
    with pytest.raises(ScriptError, match="SUPPORT_EMAIL"):
        assemble(aws_tree, env="prod", environ=env_vars(SUPPORT_EMAIL=""))


@pytest.mark.parametrize("name", ["COGNITO_USER_POOL_ID", "COGNITO_APP_CLIENT_ID", "WEB_ORIGIN"])
def test_a_missing_run_time_variable_stops_the_run(aws_tree: Path, name: str) -> None:
    with pytest.raises(ScriptError, match=name):
        assemble(aws_tree, environ=env_vars(**{name: " "}))


def test_the_region_must_match_the_samconfig_region(aws_tree: Path) -> None:
    with pytest.raises(ScriptError, match="region mismatch"):
        assemble(aws_tree, environ=env_vars(AWS_REGION="us-west-2"))
    with pytest.raises(ScriptError, match="AWS_REGION is empty"):
        assemble(aws_tree, environ=env_vars(AWS_REGION=""))


@pytest.mark.parametrize(
    ("ssm", "message"),
    [
        (FakeSsm(), "owner action"),
        (FakeSsm({CERT_POINTER: " "}), "owner action"),
        (FakeSsm({CERT_POINTER: "arn:aws:acm:us-west-2:123456789012:certificate/0fake"}), "Region"),
        (FakeSsm(errors={CERT_POINTER: "AccessDenied"}), "AccessDenied"),
    ],
)
def test_a_missing_or_wrong_certificate_pointer_stops_before_any_change_set(
    aws_tree: Path, ssm: FakeSsm, message: str
) -> None:
    with pytest.raises(ScriptError, match=message) as raised:
        assemble(aws_tree, ssm=ssm)
    assert FAKE_ACCOUNT not in str(raised.value)


def test_the_domain_inputs_are_empty_when_the_custom_domain_is_off(aws_tree: Path) -> None:
    path = aws_tree / "cloudformation" / "parameters" / "dev-us-east-2.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["Parameters"]["CustomDomainEnabled"] = "false"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = assemble(aws_tree, ssm=FakeSsm())
    assert (result.parameters["ApiDomainName"], result.parameters["CertificateArn"]) == ("", "")


def test_the_web_acl_is_read_and_checked_when_the_registry_names_it(aws_tree: Path) -> None:
    path = aws_tree / "cloudformation" / "templates" / "stacks.json"
    registry = json.loads(path.read_text(encoding="utf-8"))
    registry["webAclArnParameter"]["prod"] = "/addons/waf/regional-arn"
    path.write_text(json.dumps(registry), encoding="utf-8")
    cert = {"/oecalc/prod/ai-certificate-arn": CERTIFICATE}
    result = assemble(aws_tree, env="prod", ssm=FakeSsm({**cert, "/addons/waf/regional-arn": WEB_ACL}))
    assert result.parameters["WebAclArn"] == WEB_ACL and result.summary == []
    with pytest.raises(ScriptError, match="WebAclArn is not"):
        assemble(aws_tree, env="prod", ssm=FakeSsm({**cert, "/addons/waf/regional-arn": "arn:bad"}))
    absent = assemble(aws_tree, env="prod", ssm=FakeSsm(cert))
    assert absent.parameters["WebAclArn"] == "" and absent.summary == [cfn_params.NO_WAF_SUMMARY]


@pytest.mark.parametrize(
    "ec2",
    [
        FakeEc2([]),
        FakeEc2([{"PrefixListId": "pl-1"}, {"PrefixListId": "pl-2"}]),
        FakeEc2(error="UnauthorizedOperation"),
    ],
)
def test_the_s3_prefix_list_must_be_found_exactly_once(aws_tree: Path, ec2: FakeEc2) -> None:
    with pytest.raises(ScriptError, match="S3 prefix list"):
        assemble(aws_tree, ec2=ec2)


def test_the_prefix_list_is_looked_up_by_name_for_the_region(aws_tree: Path) -> None:
    ec2 = FakeEc2([{"PrefixListId": PREFIX_LIST}])
    assemble(aws_tree, ec2=ec2)
    assert ec2.calls[0]["Filters"] == [{"Name": "prefix-list-name", "Values": ["com.amazonaws.us-east-2.s3"]}]


def test_tags_and_file_errors_are_named(aws_tree: Path) -> None:
    path = aws_tree / "cloudformation" / "parameters" / "dev-us-east-2.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["Tags"]["env-type"] = "prod"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScriptError, match="env-type"):
        assemble(aws_tree)
    del data["Tags"]["repo-name"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScriptError, match="repo-name"):
        assemble(aws_tree)
    del data["Tags"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScriptError, match="Tags"):
        assemble(aws_tree)


def test_a_parameter_without_a_value_is_named(aws_tree: Path) -> None:
    path = aws_tree / "cloudformation" / "parameters" / "dev-us-east-2.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["Parameters"]["DeployRoleName"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ScriptError, match="DeployRoleName"):
        assemble(aws_tree)

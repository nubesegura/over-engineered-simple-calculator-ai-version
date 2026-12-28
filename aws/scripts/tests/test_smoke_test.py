"""Tests of the smoke test: retry, status checks and the output of the root stack."""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from test_tf_harness import Harness
from test_tf_state_checks import BUCKET, FakeState

import smoke_test
from deploy_fakes import FakeDeployCfn
from fakes import FakeFactory, FakeSsm, Output
from iac_common import AWS_ROOT, ScriptError
from mask import Masker
from smoke_test import CurlResult, SmokeTestError
from tf_state_checks import BUCKET_PARAMETER

ORIGIN = "https://web.example.org"
HOST = "ai.web.example.org"
TARGET = "d-abc123.execute-api.us-east-2.amazonaws.com"


def reply(status: int, origin: str | None = None) -> CurlResult:
    headers = f"HTTP/2 {status}\r\n" + (f"Access-Control-Allow-Origin: {origin}\r\n" if origin else "")
    return CurlResult(0, headers, "")


class ScriptedCurl:
    """Answers in order; the last answer repeats. Records the commands."""

    def __init__(self, *answers: CurlResult) -> None:
        self.answers = list(answers)
        self.commands: list[Sequence[str]] = []

    def __call__(self, command: Sequence[str]) -> CurlResult:
        self.commands.append(command)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def passing() -> list[CurlResult]:
    return [reply(401), reply(204, ORIGIN)]


def test_the_first_tls_failure_is_retried_and_the_second_try_passes() -> None:
    curl = ScriptedCurl(CurlResult(35, "", ""), *passing())
    waits: list[float] = []
    smoke_test.run_smoke_test(HOST, TARGET, ORIGIN, curl=curl, sleep=waits.append, tries=3, interval=7)
    assert waits == [7]


def test_the_command_connects_to_the_endpoint_with_the_api_host_and_path() -> None:
    curl = ScriptedCurl(*passing())
    smoke_test.run_smoke_test(HOST, TARGET, ORIGIN, curl=curl, sleep=lambda _: None, tries=1)
    assert f"{HOST}:443:{TARGET}:443" in curl.commands[0] and curl.commands[0][-1] == f"https://{HOST}/calculate"


def test_a_post_that_does_not_answer_401_fails_after_the_tries() -> None:
    curl = ScriptedCurl(reply(200))
    with pytest.raises(SmokeTestError, match="failed after 2 tries: POST answered 200, expected exactly 401"):
        smoke_test.run_smoke_test(HOST, TARGET, ORIGIN, curl=curl, sleep=lambda _: None, tries=2)


def test_a_preflight_without_the_allowed_origin_fails() -> None:
    curl = ScriptedCurl(reply(401), reply(204, "https://other.example.org"))
    with pytest.raises(SmokeTestError, match="without the allowed origin"):
        smoke_test.run_smoke_test(HOST, TARGET, ORIGIN, curl=curl, sleep=lambda _: None, tries=1)


@pytest.mark.parametrize(("code", "meaning"), [(6, "domain does not resolve"), (28, "request timed out")])
def test_curl_failures_state_their_meaning(code: int, meaning: str) -> None:
    with pytest.raises(SmokeTestError, match=meaning):
        smoke_test.parse_response(CurlResult(code, "", ""))


def test_a_response_without_a_status_is_an_error() -> None:
    with pytest.raises(SmokeTestError, match="no HTTP status"):
        smoke_test.parse_response(CurlResult(0, "x-header: 1\r\n", ""))


@pytest.mark.parametrize("value", ["", "None", "a/b"])
def test_an_unusable_name_is_refused(value: str) -> None:
    with pytest.raises(SmokeTestError, match="empty, 'None' or not a bare host name"):
        smoke_test.validate_name("name", value)


def test_the_host_and_origin_come_from_the_first_web_origin() -> None:
    masker = Masker(Output())
    assert smoke_test.api_host_and_origin({"WEB_ORIGIN": f"{ORIGIN},https://b.example.org"}, masker) == (HOST, ORIGIN)


def test_a_web_origin_that_is_not_https_is_refused() -> None:
    with pytest.raises(ScriptError, match="not an https origin"):
        smoke_test.api_host_and_origin({"WEB_ORIGIN": "http://web.example.org"}, Masker(Output()))


def test_the_root_output_is_missing() -> None:
    cfn = FakeDeployCfn("CREATE_COMPLETE")
    with pytest.raises(ScriptError, match="has no output ApiRegionalDomainName"):
        smoke_test.regional_target("dev", FakeFactory(cloudformation=_Outputless(cfn)), Masker(Output()), AWS_ROOT)


class _Outputless:
    def __init__(self, cfn: FakeDeployCfn) -> None:
        self.cfn = cfn

    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        stack = self.cfn.describe_stacks(**kwargs)["Stacks"][0]
        return {"Stacks": [{**stack, "Outputs": []}]}


def test_main_passes_and_masks_the_endpoint_before_any_other_line(capsys: pytest.CaptureFixture[str]) -> None:
    code = smoke_test.main(
        ["--env", "dev", "--tries", "1"],
        factory=FakeFactory(cloudformation=FakeDeployCfn("CREATE_COMPLETE")),
        curl=ScriptedCurl(*passing()),
        environ={"WEB_ORIGIN": ORIGIN},
    )
    lines = capsys.readouterr().out.splitlines()
    assert (
        code,
        lines[0].startswith("::add-mask::"),
        TARGET in "\n".join(line for line in lines if not line.startswith("::add-mask::")),
    ) == (0, True, False)


def test_main_returns_one_with_the_failure_and_two_for_bad_input(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    bad = smoke_test.main(["--env", "dev", "--tries", "0"])
    failed = smoke_test.main(
        ["--env", "dev"], factory=FakeFactory(cloudformation=FakeDeployCfn("CREATE_COMPLETE")), environ={}
    )
    assert (bad, failed, "WEB_ORIGIN is empty" in capsys.readouterr().err) == (2, 1, True)


def test_with_terraform_the_smoke_test_compares_the_harness_versions(capsys: pytest.CaptureFixture[str]) -> None:
    class NoHarness:
        def list_harnesses(self, **kwargs: Any) -> dict[str, Any]:
            return {"harnesses": []}

    curl = ScriptedCurl(*passing())
    code = smoke_test.main(
        ["--env", "dev"],
        factory=FakeFactory(**{"bedrock-agentcore-control": NoHarness()}),
        curl=curl,
        environ={"WEB_ORIGIN": ORIGIN, "IAC_TOOL": "terraform"},
    )
    assert (code, curl.commands) == (1, [])
    assert "the harness is not found" in capsys.readouterr().err


class UnitState(FakeState):
    """The state of the API unit: only its outputs are read."""

    def __init__(self, outputs: dict[str, Any]) -> None:
        key = "over-engineered-simple-calculator-ai-version/dev/us-east-2/edge/api/terraform.tfstate"
        super().__init__({key: []})
        self.outputs = outputs

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        return {"Body": io.BytesIO(json.dumps({"outputs": self.outputs, "resources": []}).encode())}


def terraform_target(state: FakeState) -> str:
    factory = FakeFactory(ssm=FakeSsm({BUCKET_PARAMETER: BUCKET}), s3=state)
    return smoke_test.regional_target("dev", factory, Masker(print), AWS_ROOT, tool="terraform")


def test_with_terraform_the_target_is_the_masked_unit_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert terraform_target(UnitState({"api_regional_domain_name": {"value": TARGET, "sensitive": True}})) == TARGET
    shown = [line for line in capsys.readouterr().out.splitlines() if TARGET in line or BUCKET in line]
    assert shown == [f"::add-mask::{BUCKET}", f"::add-mask::{TARGET}"]


@pytest.mark.parametrize("state", [FakeState(), UnitState({})])
def test_with_terraform_a_missing_output_fails(state: FakeState) -> None:
    with pytest.raises(ScriptError, match="has no output api_regional_domain_name"):
        terraform_target(state)


def test_with_terraform_main_reaches_curl_with_the_unit_output() -> None:
    state = UnitState({"api_regional_domain_name": {"value": TARGET}})
    factory = FakeFactory(**{"bedrock-agentcore-control": Harness()}, ssm=FakeSsm({BUCKET_PARAMETER: BUCKET}), s3=state)
    curl = ScriptedCurl(*passing())
    environ = {"WEB_ORIGIN": ORIGIN, "IAC_TOOL": "terraform"}
    assert smoke_test.main(["--env", "dev"], factory=factory, curl=curl, environ=environ) == 0
    assert f"{HOST}:443:{TARGET}:443" in curl.commands[0]


def test_a_domain_that_is_off_is_refused_before_it_is_masked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(SmokeTestError, match="empty, 'None' or not a bare host name"):
        terraform_target(UnitState({"api_regional_domain_name": {"value": "none"}}))
    assert "::add-mask::none" not in capsys.readouterr().out

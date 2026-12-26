"""Shared helpers: redaction of tool output, registry lookups and the scratch folder."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

import iac_common
from iac_common import ScriptError, redact


@pytest.mark.parametrize(
    "text",
    [
        "arn:aws:iam::123456789012:role/fake-role",
        "s3://fake-bucket/fake/key.yaml",
        "https://fake-bucket.s3.us-east-2.amazonaws.com/fake/key.yaml",
        "https://s3.us-east-2.amazonaws.com/fake-bucket/fake/key.yaml",
    ],
)
def test_sensitive_patterns_are_masked(text: str) -> None:
    result = redact(f"failed on {text} please retry")
    assert "fake" not in result
    assert result.startswith("failed on ***")
    assert result.endswith("please retry")


def test_known_values_and_account_ids_are_masked() -> None:
    assert redact("bucket fake-artifacts and 123456789012", ("fake-artifacts", "")) == "bucket *** and ************"


def test_registry_and_environment_entry() -> None:
    entry = iac_common.environment_entry(iac_common.read_registry(), "prod")
    assert entry["rootStack"] == "stk-useast2-oecalc-ai-prod"
    with pytest.raises(ScriptError, match="staging"):
        iac_common.environment_entry(iac_common.read_registry(), "staging")


def test_work_dir_needs_runner_temp(tmp_path: Path) -> None:
    assert iac_common.work_dir({"RUNNER_TEMP": str(tmp_path)}, "dev") == tmp_path / "oecalc-ai-dev"
    with pytest.raises(ScriptError, match="RUNNER_TEMP"):
        iac_common.work_dir({}, "dev")


def test_json_and_template_readers_name_the_file_not_its_content(tmp_path: Path) -> None:
    (tmp_path / "bad.json").write_text("[1]", encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("- 1\n", encoding="utf-8")
    with pytest.raises(ScriptError, match=r"bad\.json"):
        iac_common.read_json_object(tmp_path / "bad.json", "file")
    with pytest.raises(ScriptError, match=r"bad\.yaml"):
        iac_common.load_template(tmp_path / "bad.yaml")
    assert "Resources" in iac_common.load_template(iac_common.TEMPLATES_DIR / "root.yaml")


def test_runner_errors_name_the_tool_only(monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(["/x/sam", "--s3-bucket", "fake-bucket"], 1)

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(ScriptError, match="sam timed out") as raised:
        iac_common.default_runner(["/x/sam", "--s3-bucket", "fake-bucket"])
    assert "fake-bucket" not in str(raised.value)
    assert iac_common.aws_error(ClientError({"Error": {"Code": "Denied"}}, "Op")) == "Denied"
    assert iac_common.aws_error(ValueError()) == "ValueError"


def test_append_lines_writes_only_when_a_file_is_given(tmp_path: Path) -> None:
    target = tmp_path / "summary.md"
    iac_common.append_lines(None, ["x"])
    iac_common.append_lines(str(target), ["a", "b"])
    assert target.read_text(encoding="utf-8") == "a\nb\n"

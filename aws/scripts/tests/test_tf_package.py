"""Terraform packages: deterministic build and upload (no network)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import tf_package
from fakes import FakeFactory, FakeSsm, Output, client_error
from iac_common import ScriptError

BUCKET = "bucket-x-1"
PARAMETER = "/addons/org/sam-artifacts/bucket-name"


class FakeBucket:
    def __init__(self, head_error: str | None = None) -> None:
        self.objects: dict[str, bytes] = {}
        self.head_error = head_error

    def head_object(self, **kwargs: Any) -> dict[str, Any]:
        if self.head_error:
            raise client_error(self.head_error, operation="HeadObject")
        if kwargs["Key"] not in self.objects:
            raise client_error("404", operation="HeadObject")
        checksum = base64.b64encode(hashlib.sha256(self.objects[kwargs["Key"]]).digest()).decode()
        return {"ChecksumSHA256": checksum, "ChecksumType": "FULL_OBJECT"}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects[kwargs["Key"]] = kwargs["Body"]
        return {}


@pytest.fixture
def tree(aws_tree: Path) -> Path:
    for service in tf_package.SERVICES:
        folder = aws_tree / ".build" / "lambdas" / service / "pkg"
        folder.mkdir(parents=True)
        (folder / "handler.py").write_text(f"NAME = '{service}'\n", encoding="utf-8")
    return aws_tree


def upload(tree: Path, s3: FakeBucket, output: Output) -> dict[str, Any]:
    factory = FakeFactory(ssm=FakeSsm({PARAMETER: BUCKET}), s3=s3)
    return tf_package.upload("dev", factory=factory, emit=output, aws_root=tree)


def test_same_input_gives_the_same_hash_and_bytes(tree: Path) -> None:
    first = {
        package.name: (package.digest, package.zip_path.read_bytes()) for package in tf_package.build(aws_root=tree)
    }
    second = {
        package.name: (package.digest, package.zip_path.read_bytes()) for package in tf_package.build(aws_root=tree)
    }
    assert first == second
    assert sorted(first) == sorted(tf_package.SERVICES)


def test_build_stops_when_a_function_folder_is_missing(aws_tree: Path) -> None:
    with pytest.raises(ScriptError, match="no files to package"):
        tf_package.build(aws_root=aws_tree)


def test_upload_stores_once_writes_the_manifest_and_masks_the_bucket(tree: Path) -> None:
    tf_package.build(aws_root=tree)
    s3, output = FakeBucket(), Output()
    first = upload(tree, s3, output)
    second = upload(tree, s3, output)
    assert [item["result"] for item in first["artifacts"].values()] == ["uploaded"] * 3
    assert [item["result"] for item in second["artifacts"].values()] == ["reused"] * 3
    stored = json.loads((tree / ".build" / "terraform" / "artifacts-dev.json").read_text(encoding="utf-8"))
    assert stored == second
    assert {line for line in output.lines if BUCKET in line} == {f"::add-mask::{BUCKET}"}


def test_a_read_error_stops_the_upload(tree: Path) -> None:
    tf_package.build(aws_root=tree)
    with pytest.raises(ScriptError, match="AccessDenied"):
        upload(tree, FakeBucket(head_error="AccessDenied"), Output())


def test_main_returns_one_without_built_packages(aws_tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = tf_package.main(["upload", "--env", "dev"], FakeFactory(), aws_root=aws_tree)
    assert (code, "run build first" in capsys.readouterr().err) == (1, True)

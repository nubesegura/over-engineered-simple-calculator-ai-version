"""Terraform state bucket checks (no network)."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

import tf_state_checks
from fakes import FakeFactory, FakeSsm, client_error

BUCKET = "bucket-state-1"


class FakeState:
    """A state bucket: key -> list of resources; `errors` maps a method name to an error code."""

    def __init__(self, states: dict[str, list[dict[str, str]]] | None = None, **errors: str) -> None:
        self.states = states or {}
        self.errors = errors

    def _fail(self, method: str) -> None:
        if method in self.errors:
            raise client_error(self.errors[method], f"arn:aws:s3:::{BUCKET}", method)

    def head_bucket(self, **kwargs: Any) -> dict[str, Any]:
        self._fail("head_bucket")
        return {}

    def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]:
        self._fail("list_objects_v2")
        keys = sorted(key for key in self.states if key.startswith(kwargs["Prefix"]))
        start = int(kwargs.get("ContinuationToken", 0))
        page: dict[str, Any] = {"Contents": [{"Key": key} for key in keys[start : start + 1]]}
        if start + 1 < len(keys):
            page |= {"IsTruncated": True, "NextContinuationToken": str(start + 1)}
        return page

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        self._fail("get_object")
        return {"Body": io.BytesIO(json.dumps({"resources": self.states[kwargs["Key"]]}).encode())}


def factory(state: FakeState, parameter: str | None = BUCKET) -> FakeFactory:
    values = {tf_state_checks.BUCKET_PARAMETER: parameter} if parameter else {}
    return FakeFactory(ssm=FakeSsm(values), s3=state)


def run(fake: FakeFactory) -> int:
    return tf_state_checks.main(["check-state-bucket", "--env", "dev"], fake)


def test_a_readable_bucket_passes_and_its_name_is_only_in_the_mask_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(factory(FakeState())) == 0
    shown = [line for line in capsys.readouterr().out.splitlines() if BUCKET in line]
    assert shown == [f"::add-mask::{BUCKET}"]


@pytest.mark.parametrize(
    ("state", "parameter"),
    [
        (FakeState(), None),
        (FakeState(head_bucket="404"), BUCKET),
        (FakeState(list_objects_v2="AccessDenied"), BUCKET),
    ],
)
def test_a_missing_or_unreadable_bucket_stops(
    state: FakeState, parameter: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(factory(state, parameter)) == 1
    printed = capsys.readouterr()
    assert "owner action: account baseline" in printed.err
    assert BUCKET not in printed.err

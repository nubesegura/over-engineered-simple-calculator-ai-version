"""Which tool owns dev (no network)."""

from __future__ import annotations

from typing import Any

import pytest
from test_tf_state_checks import FakeState, factory

import tf_coexistence
from fakes import FakeFactory, client_error

KEY = "over-engineered-simple-calculator-ai-version/dev/us-east-2/platform/{}/terraform.tfstate"
MANAGED = {KEY.format("data"): [], KEY.format("network"): [{"mode": "managed"}]}
EMPTY = {KEY.format("data"): [{"mode": "data"}], KEY.format("network") + ".tflock": [{"mode": "managed"}]}


class FakeStacks:
    def __init__(self, status: str | None = None, error: str | None = None) -> None:
        self.status, self.error = status, error

    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        if self.error:
            raise client_error(self.error, operation="DescribeStacks")
        if self.status is None:
            raise client_error("ValidationError", "Stack does not exist", "DescribeStacks")
        return {"Stacks": [{"StackStatus": self.status}]}


def clients(status: str | None, state: FakeState) -> FakeFactory:
    fake = factory(state)
    fake.clients["cloudformation"] = FakeStacks(status)
    return fake


def run(fake: FakeFactory, tool: str, mode: str = "deploy", env: str = "dev") -> int:
    return tf_coexistence.main(["check", "--env", env, "--tool", tool, "--mode", mode], fake)


OWNERS = {
    "none": (None, EMPTY),
    "deleted stack": ("DELETE_COMPLETE", {}),
    "cloudformation": ("ROLLBACK_COMPLETE", EMPTY),
    "terraform": (None, MANAGED),
    "both": ("CREATE_COMPLETE", MANAGED),
}


@pytest.mark.parametrize(
    ("owner", "tool", "mode", "code"),
    [
        ("none", "cloudformation", "deploy", 0),
        ("none", "terraform", "deploy", 0),
        ("deleted stack", "terraform", "deploy", 0),
        ("cloudformation", "cloudformation", "deploy", 0),
        ("cloudformation", "terraform", "deploy", 1),
        ("terraform", "terraform", "deploy", 0),
        ("terraform", "cloudformation", "deploy", 1),
        ("both", "terraform", "deploy", 1),
        ("both", "cloudformation", "destroy", 1),
        ("cloudformation", "cloudformation", "destroy", 0),
        ("cloudformation", "terraform", "destroy", 1),
        ("terraform", "terraform", "destroy", 0),
        ("terraform", "cloudformation", "destroy", 1),
        ("none", "terraform", "destroy", 1),
        ("none", "cloudformation", "destroy", 0),
        ("cloudformation", "terraform", "review-only", 0),
        ("terraform", "cloudformation", "review-only", 0),
    ],
)
def test_each_owner_with_each_tool(owner: str, tool: str, mode: str, code: int) -> None:
    status, states = OWNERS[owner]
    assert run(clients(status, FakeState(states)), tool, mode) == code


def test_the_refusal_names_the_owning_tool(capsys: pytest.CaptureFixture[str]) -> None:
    run(clients(None, FakeState(MANAGED)), "cloudformation")
    assert "terraform owns dev" in capsys.readouterr().err


@pytest.mark.parametrize("broken", ["stack", "list", "object", "parameter"])
def test_any_read_error_stops_even_in_review_only(broken: str) -> None:
    errors = {"list": {"list_objects_v2": "AccessDenied"}, "object": {"get_object": "AccessDenied"}}
    fake = clients(None, FakeState(MANAGED, **errors.get(broken, {})))
    if broken == "stack":
        fake.clients["cloudformation"] = FakeStacks(error="AccessDenied")
    if broken == "parameter":
        fake.clients["ssm"].values.clear()
    assert run(fake, "cloudformation", "review-only") == 1


def test_prod_is_not_checked_and_refuses_terraform() -> None:
    fake = FakeFactory()
    assert (run(fake, "cloudformation", env="prod"), run(fake, "terraform", env="prod"), fake.requested) == (0, 1, [])

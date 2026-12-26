"""Tests for the token claims re-check, the request deadline and the body schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from nl_api.domain.claims import authenticated_sub
from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import InvalidInputError, UnauthorizedError, UpstreamTimeoutError
from nl_api.domain.request import MAX_BODY_CHARS, MODES, REQUIRED_FIELDS, parse_calculate_request
from nl_api.domain.sentence_validator import MAX_SENTENCE_LENGTH

CLIENT = "client-id-test"
GOOD = {"sub": "user-1", "token_use": "id", "aud": CLIENT}


def test_valid_id_token_claims_return_the_sub() -> None:
    assert authenticated_sub(GOOD, CLIENT) == "user-1"


@pytest.mark.parametrize(
    "claims",
    [
        None,
        "claims",
        {},
        {**GOOD, "token_use": "access"},
        {**GOOD, "token_use": None},
        {**GOOD, "aud": "another-client"},
        {**GOOD, "aud": [CLIENT]},
        {**GOOD, "aud": None},
        {**GOOD, "sub": " "},
        {**GOOD, "sub": 7},
        {"token_use": "id", "aud": CLIENT},
    ],
)
def test_claims_that_do_not_match_are_unauthorized(claims: Any) -> None:
    with pytest.raises(UnauthorizedError):
        authenticated_sub(claims, CLIENT)


def test_empty_expected_client_id_fails_closed_even_for_an_empty_audience() -> None:
    with pytest.raises(UnauthorizedError):
        authenticated_sub(GOOD, "")
    with pytest.raises(UnauthorizedError):
        authenticated_sub({**GOOD, "aud": ""}, "")


class _Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


def test_deadline_counts_down_and_caps_each_call() -> None:
    clock = _Clock()
    deadline = Deadline(25.0, clock)
    assert deadline.timeout_for(5.0) == 5.0
    clock.now = 22.0
    assert deadline.remaining() == 3.0
    assert deadline.timeout_for(5.0) == 3.0
    deadline.check()


def test_deadline_expires_at_the_budget() -> None:
    clock = _Clock()
    deadline = Deadline(25.0, clock)
    clock.now = 25.0
    assert deadline.remaining() == 0.0
    with pytest.raises(UpstreamTimeoutError):
        deadline.check()
    with pytest.raises(UpstreamTimeoutError):
        deadline.timeout_for(2.0)


def test_default_budget_is_below_the_function_timeout() -> None:
    assert pytest.approx(Deadline().remaining(), abs=0.5) == 25.0


def test_valid_body_is_parsed() -> None:
    request = parse_calculate_request('{"sentence": "2 plus 3", "mode": "tool"}')
    assert (request.sentence, request.mode) == ("2 plus 3", "tool")


@pytest.mark.parametrize(
    "body",
    [
        None,
        {"sentence": "x", "mode": "tool"},
        "",
        "not json",
        "[]",
        '"text"',
        '{"sentence": "x"}',
        '{"mode": "tool"}',
        '{"sentence": "x", "mode": "tool", "extra": 1}',
        '{"sentence": 5, "mode": "tool"}',
        '{"sentence": null, "mode": "tool"}',
        '{"sentence": "x", "mode": "TOOL"}',
        '{"sentence": "x", "mode": " tool"}',
        '{"sentence": "x", "mode": ["tool"]}',
        '{"sentence": "x", "mode": null}',
        "[" * 5000,
        '{"sentence": "' + "x" * MAX_BODY_CHARS + '", "mode": "tool"}',
    ],
)
def test_invalid_bodies_are_rejected(body: Any) -> None:
    with pytest.raises(InvalidInputError):
        parse_calculate_request(body)


def test_request_rules_match_the_published_schema() -> None:
    schema_path = (
        Path(__file__).parents[1] / "src" / "nl_api" / "schemas" / "calculate_request.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert set(schema["required"]) == REQUIRED_FIELDS == set(schema["properties"])
    assert schema["additionalProperties"] is False
    assert tuple(schema["properties"]["mode"]["enum"]) == MODES
    assert schema["properties"]["sentence"]["maxLength"] == MAX_SENTENCE_LENGTH

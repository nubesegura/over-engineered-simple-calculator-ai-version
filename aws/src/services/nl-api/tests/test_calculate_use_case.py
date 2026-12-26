"""Use case tests with in-memory fakes: both flows, guardrail stages, failures, deadline."""

from __future__ import annotations

import json
from typing import Any

import pytest

from nl_api.application.calculate_use_case import CalculateUseCase, Transaction
from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import (
    DivisionByZeroError,
    ExtractionFailureError,
    GuardrailInterventionError,
    GuardrailStage,
    InvalidInputError,
    ThrottledError,
    ToolFailureError,
    UnsupportedRequestError,
    UpstreamTimeoutError,
)
from nl_api.domain.request import CalculateRequest


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeQuota:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[str] = []
        self.error = error

    def check_and_consume_quota(self, user_sub: str) -> None:
        self.calls.append(user_sub)
        if self.error:
            raise self.error


class FakeHarness:
    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.events: list[str] = []
        self.blocked: GuardrailStage | None = None
        self.extraction = json.dumps({"a": "2", "b": "3", "operation": "add", "language": "en"})
        self.wording = "2 plus 3 is 5."
        self.flow_b = json.dumps(
            {
                "answer": "12 por 3 es 36.",
                "language": "es",
                "a": 12,
                "b": 3,
                "operation": "mul",
                "result": 36,
            }
        )
        self.advance_in: str | None = None
        self.guarded: list[tuple[str, GuardrailStage]] = []

    def _step(self, name: str) -> None:
        self.events.append(name)
        if self.advance_in == name:
            self.clock.now = 100.0

    def apply_guardrail(self, text: str, stage: GuardrailStage, deadline: Deadline) -> None:
        self._step(f"guardrail-{stage.value}")
        self.guarded.append((text, stage))
        if self.blocked is stage:
            raise GuardrailInterventionError(stage)

    def invoke_flow_a_extraction(self, sentence: str, deadline: Deadline) -> str:
        self._step("extract")
        return self.extraction

    def invoke_flow_a_wording(
        self, a: str, b: str, operation: str, result: str, language: str, deadline: Deadline
    ) -> str:
        self._step("wording")
        return self.wording

    def invoke_flow_b(self, sentence: str, deadline: Deadline) -> str:
        self._step("flow-b")
        return self.flow_b


class FakeTool:
    def __init__(self, harness: FakeHarness) -> None:
        self.harness = harness
        self.result: str = "5"
        self.error: Exception | None = None
        self.calls: list[tuple[str, str, str]] = []

    def execute_calculate(self, a: str, b: str, operation: str, deadline: Deadline) -> str:
        self.harness._step("tool")
        self.calls.append((a, b, operation))
        if self.error:
            raise self.error
        return self.result


class Rig:
    def __init__(self) -> None:
        self.clock = Clock()
        self.deadline = Deadline(25.0, self.clock)
        self.quota = FakeQuota()
        self.harness = FakeHarness(self.clock)
        self.tool = FakeTool(self.harness)
        self.use_case = CalculateUseCase(self.quota, self.harness, self.tool)

    def run(self, sentence: str = "2 plus 3", mode: str = "tool") -> tuple[Any, Transaction]:
        txn = Transaction(mode=mode, source=mode)
        outcome = self.use_case.execute(
            CalculateRequest(sentence, mode), "sub-1", self.deadline, txn
        )
        return outcome, txn


@pytest.fixture
def rig() -> Rig:
    return Rig()


def test_flow_a_follows_the_documented_order_and_uses_the_tool_result(rig: Rig) -> None:
    outcome, txn = rig.run()
    assert rig.harness.events == [
        "guardrail-input",
        "extract",
        "tool",
        "wording",
        "guardrail-output",
    ]
    assert rig.quota.calls == ["sub-1"]
    assert rig.tool.calls == [("2", "3", "add")]
    assert outcome.answer == "2 plus 3 is 5."
    assert outcome.answer_source == "model"
    assert outcome.calculation == {"a": "2", "b": "3", "operation": "add", "result": "5"}
    assert not outcome.is_mismatch
    assert (txn.language, txn.result) == ("en", "5")


def test_flow_a_mismatch_returns_the_tool_value_and_the_template(rig: Rig) -> None:
    rig.harness.wording = "It is 999."
    outcome, _ = rig.run()
    assert outcome.is_mismatch
    assert outcome.answer_source == "template"
    assert outcome.answer == "2 plus 3 is 5."
    assert outcome.calculation is not None and outcome.calculation["result"] == "5"


def test_flow_a_missing_number_in_the_wording_is_a_mismatch(rig: Rig) -> None:
    rig.harness.wording = "Done."
    outcome, _ = rig.run()
    assert outcome.is_mismatch and outcome.answer_source == "template"


def test_flow_a_never_lets_the_model_compute_when_the_tool_fails(rig: Rig) -> None:
    rig.tool.error = ToolFailureError()
    with pytest.raises(ToolFailureError):
        rig.run()
    assert "wording" not in rig.harness.events


def test_flow_a_tool_domain_error_is_propagated_with_the_parsed_operands(rig: Rig) -> None:
    rig.harness.extraction = json.dumps({"a": 1, "b": 0, "operation": "div", "language": "es"})
    rig.tool.error = DivisionByZeroError()
    txn = Transaction(mode="tool", source="tool")
    with pytest.raises(DivisionByZeroError):
        rig.use_case.execute(CalculateRequest("1 entre 0", "tool"), "s", rig.deadline, txn)
    assert (txn.a, txn.b, txn.operation, txn.language) == ("1", "0", "div", "es")


@pytest.mark.parametrize("bad", ["abc", "", "NaN", "Infinity", "1e30", "-1e30", "1e999999999999"])
def test_tool_result_that_is_not_a_bounded_decimal_is_a_tool_failure(rig: Rig, bad: str) -> None:
    rig.tool.result = bad
    with pytest.raises(ToolFailureError):
        rig.run()
    assert "wording" not in rig.harness.events


@pytest.mark.parametrize(
    "extraction",
    [
        "",
        "not json",
        "[1]",
        '{"a": 1}',
        '{"a":1,"b":2,"operation":"pow","language":"en"}',
        '{"a":1,"b":2,"operation":"add"}',
    ],
)
def test_flow_a_unextractable_model_output_is_an_extraction_failure(
    rig: Rig, extraction: str
) -> None:
    rig.harness.extraction = extraction
    with pytest.raises(ExtractionFailureError):
        rig.run()
    assert rig.tool.calls == []


def test_flow_a_language_other_gets_the_bilingual_refusal_and_no_tool_call(rig: Rig) -> None:
    rig.harness.extraction = json.dumps({"a": 1, "b": 2, "operation": "add", "language": "other"})
    with pytest.raises(UnsupportedRequestError) as info:
        rig.run()
    assert (
        "Only English and Spanish" in info.value.message and "Solo se admiten" in info.value.message
    )
    assert rig.tool.calls == []


def test_flow_b_returns_the_model_answer_without_tool_or_calculation(rig: Rig) -> None:
    outcome, txn = rig.run("12 por 3", mode="model")
    assert rig.harness.events == ["guardrail-input", "flow-b", "guardrail-output"]
    assert rig.tool.calls == []
    assert outcome.answer == "12 por 3 es 36."
    assert outcome.calculation is None
    assert (outcome.language, outcome.answer_source, outcome.mode) == ("es", "model", "model")
    assert (txn.a, txn.b, txn.operation, txn.result) == ("12", "3", "mul", "36")


def test_flow_b_wrong_arithmetic_is_returned_unchanged(rig: Rig) -> None:
    rig.harness.flow_b = json.dumps({"answer": "12 times 3 is 37.", "language": "en", "result": 37})
    outcome, _ = rig.run("12 times 3", mode="model")
    assert outcome.answer == "12 times 3 is 37."
    assert not outcome.is_mismatch


@pytest.mark.parametrize("flow_b", ["", "oops", '{"language": "en"}', '{"answer": "x"}'])
def test_flow_b_unextractable_model_output_is_an_extraction_failure(rig: Rig, flow_b: str) -> None:
    rig.harness.flow_b = flow_b
    with pytest.raises(ExtractionFailureError):
        rig.run("12 times 3", mode="model")


@pytest.mark.parametrize("mode", ["tool", "model"])
@pytest.mark.parametrize("stage", list(GuardrailStage))
def test_guardrail_blocks_on_both_stages_in_both_flows(
    rig: Rig, mode: str, stage: GuardrailStage
) -> None:
    rig.harness.blocked = stage
    with pytest.raises(GuardrailInterventionError) as info:
        rig.run(mode=mode)
    assert info.value.stage is stage
    if stage is GuardrailStage.INPUT:
        assert rig.harness.events == ["guardrail-input"]
        assert rig.tool.calls == []


def test_flow_a_guards_the_wording_text_and_flow_b_the_answer_text(rig: Rig) -> None:
    rig.run()
    assert rig.harness.guarded[-1] == ("2 plus 3 is 5.", GuardrailStage.OUTPUT)
    rig.harness.guarded.clear()
    rig.run("12 por 3", mode="model")
    assert rig.harness.guarded[-1] == ("12 por 3 es 36.", GuardrailStage.OUTPUT)


def test_invalid_sentence_stops_before_quota_and_model(rig: Rig) -> None:
    with pytest.raises(InvalidInputError):
        rig.run("   ")
    assert rig.quota.calls == [] and rig.harness.events == []


def test_unsupported_number_format_stops_before_quota(rig: Rig) -> None:
    from nl_api.domain.errors import UnparseableSentenceError

    with pytest.raises(UnparseableSentenceError) as info:
        rig.run("suma 3,5 más 2")
    assert "coma decimal" in info.value.message
    assert rig.quota.calls == []


def test_throttled_user_never_reaches_the_model(rig: Rig) -> None:
    rig.quota.error = ThrottledError()
    with pytest.raises(ThrottledError):
        rig.run()
    assert rig.harness.events == []


@pytest.mark.parametrize("step", ["guardrail-input", "extract", "tool", "wording"])
def test_deadline_passing_during_a_step_stops_the_flow_before_the_next_one(
    rig: Rig, step: str
) -> None:
    rig.harness.advance_in = step
    with pytest.raises(UpstreamTimeoutError):
        rig.run()
    assert rig.harness.events[-1] == step


def test_deadline_passing_in_flow_b_stops_before_the_output_guardrail(rig: Rig) -> None:
    rig.harness.advance_in = "flow-b"
    with pytest.raises(UpstreamTimeoutError):
        rig.run("12 por 3", mode="model")
    assert rig.harness.events == ["guardrail-input", "flow-b"]


def test_deadline_already_expired_before_quota_check_is_a_timeout(rig: Rig) -> None:
    rig.clock.now = 30.0
    with pytest.raises(UpstreamTimeoutError):
        rig.run()
    assert rig.harness.events == []

"""Use case behind ``POST /calculate``: validate, quota, guardrail, then Flow A or Flow B.

Flow A lets the model only parse and word; the number comes from the calculation tool and the
wording is checked against it. Flow B asks the model for everything and returns its answer as
it is. Both flows pass the same guardrail on the input and on the answer text.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from calculator_core.domain.formatting import format_decimal
from calculator_core.domain.models import MAX_RESULT_MAGNITUDE
from nl_api.application.model_parser import parse_flow_a_output, parse_flow_b_output
from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import GuardrailStage, ToolFailureError
from nl_api.domain.messages import guess_language
from nl_api.domain.mismatch_detector import check_flow_a_mismatch
from nl_api.domain.request import CalculateRequest
from nl_api.domain.sentence_validator import validate_sentence
from nl_api.ports.gateways import HarnessPort, QuotaPort, ToolPort

MODE_TOOL = "tool"
MODE_MODEL = "model"


@dataclass
class Transaction:
    """What a request learned so far; the caller logs it whether the request succeeds or not."""

    mode: str
    source: str
    language: str | None = None
    operation: str | None = None
    a: str | None = None
    b: str | None = None
    result: str | None = None


@dataclass(frozen=True)
class CalculationOutcome:
    """Successful result, ready to be serialized by the entry point."""

    answer: str
    answer_source: str
    language: str
    mode: str
    calculation: dict[str, str] | None
    is_mismatch: bool


def _parse_tool_result(raw: str) -> Decimal:
    """The tool is trusted to calculate, not to answer in the right shape: check it."""
    try:
        value = Decimal(raw.strip())
    except (ArithmeticError, ValueError, AttributeError) as exc:
        raise ToolFailureError() from exc
    if not value.is_finite() or value.copy_abs() > MAX_RESULT_MAGNITUDE:
        raise ToolFailureError()
    return value


class CalculateUseCase:
    """Coordinates one calculation request through the quota, guardrail, model and tool ports."""

    def __init__(self, quota: QuotaPort, harness: HarnessPort, tool: ToolPort) -> None:
        self._quota = quota
        self._harness = harness
        self._tool = tool

    def execute(
        self, request: CalculateRequest, user_sub: str, deadline: Deadline, txn: Transaction
    ) -> CalculationOutcome:
        """Run the request; ``txn`` is filled as far as the request got, also when it fails."""
        validate_sentence(request.sentence, language=guess_language(request.sentence))
        self._quota.check_and_consume_quota(user_sub=user_sub)
        deadline.check()
        self._harness.apply_guardrail(request.sentence, GuardrailStage.INPUT, deadline)
        if request.mode == MODE_TOOL:
            return self._flow_a(request.sentence, deadline, txn)
        return self._flow_b(request.sentence, deadline, txn)

    def _flow_a(self, sentence: str, deadline: Deadline, txn: Transaction) -> CalculationOutcome:
        deadline.check()
        parsed = parse_flow_a_output(self._harness.invoke_flow_a_extraction(sentence, deadline))
        txn.language = parsed.language
        txn.a, txn.b = format_decimal(parsed.a), format_decimal(parsed.b)
        txn.operation = parsed.operation.value

        deadline.check()
        raw_result = self._tool.execute_calculate(txn.a, txn.b, txn.operation, deadline)
        tool_result = _parse_tool_result(raw_result)
        txn.result = format_decimal(tool_result)

        deadline.check()
        wording = self._harness.invoke_flow_a_wording(
            txn.a, txn.b, txn.operation, txn.result, parsed.language, deadline
        )
        deadline.check()
        self._harness.apply_guardrail(wording, GuardrailStage.OUTPUT, deadline)
        checked = check_flow_a_mismatch(
            model_answer=wording,
            tool_result=tool_result,
            a=parsed.a,
            b=parsed.b,
            operation=parsed.operation,
            language=parsed.language,
        )
        return CalculationOutcome(
            answer=checked.answer,
            answer_source=checked.answer_source,
            language=parsed.language,
            mode=MODE_TOOL,
            calculation={"a": txn.a, "b": txn.b, "operation": txn.operation, "result": txn.result},
            is_mismatch=checked.is_mismatch,
        )

    def _flow_b(self, sentence: str, deadline: Deadline, txn: Transaction) -> CalculationOutcome:
        deadline.check()
        parsed = parse_flow_b_output(self._harness.invoke_flow_b(sentence, deadline))
        txn.language = parsed.language
        deadline.check()
        self._harness.apply_guardrail(parsed.answer, GuardrailStage.OUTPUT, deadline)
        txn.a = format_decimal(parsed.a) if parsed.a is not None else None
        txn.b = format_decimal(parsed.b) if parsed.b is not None else None
        txn.operation = parsed.operation.value if parsed.operation else None
        txn.result = format_decimal(parsed.result) if parsed.result is not None else None
        return CalculationOutcome(
            answer=parsed.answer,
            answer_source="model",
            language=parsed.language,
            mode=MODE_MODEL,
            calculation=None,
            is_mismatch=False,
        )

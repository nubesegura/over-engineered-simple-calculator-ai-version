"""Ports the request use case depends on; the adapters implement them."""

from __future__ import annotations

from typing import Protocol

from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import GuardrailStage


class QuotaPort(Protocol):
    """Per-user rate limit and daily quota."""

    def check_and_consume_quota(self, user_sub: str) -> None:
        """Consume one request of the user's allowance or raise ThrottledError."""
        ...


class HarnessPort(Protocol):
    """Guardrail and model harness; every call is bound by the request deadline."""

    def apply_guardrail(self, text: str, stage: GuardrailStage, deadline: Deadline) -> None:
        """Raise GuardrailInterventionError when blocked, ModelFailureError when unavailable."""
        ...

    def invoke_flow_a_extraction(self, sentence: str, deadline: Deadline) -> str:
        """Return the raw model text that should hold the parse of the sentence."""
        ...

    def invoke_flow_a_wording(
        self, a: str, b: str, operation: str, result: str, language: str, deadline: Deadline
    ) -> str:
        """Return the raw model text that words the tool result."""
        ...

    def invoke_flow_b(self, sentence: str, deadline: Deadline) -> str:
        """Return the raw model text that parses, calculates and words the answer."""
        ...


class ToolPort(Protocol):
    """Deterministic calculation tool behind the AgentCore Gateway."""

    def execute_calculate(self, a: str, b: str, operation: str, deadline: Deadline) -> str:
        """Return the decimal string result or raise the matching taxonomy error."""
        ...

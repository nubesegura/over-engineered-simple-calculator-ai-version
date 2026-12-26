"""Adapter for Amazon Bedrock AgentCore Harness and Bedrock Guardrails.

The harness is configured by the stack (model, tools, skills, limits); every call only supplies a
fresh session id, a versioned system prompt and the user text. It never sends a model, tools,
skills or additional parameters.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any, Final

from botocore.exceptions import (  # type: ignore[import-untyped]
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    ReadTimeoutError,
)

from nl_api.domain.deadline import Deadline
from nl_api.domain.errors import (
    GuardrailInterventionError,
    GuardrailStage,
    ModelFailureError,
    ModelThrottledError,
    NlApiError,
    UpstreamTimeoutError,
)

logger = logging.getLogger(__name__)

_PROMPTS_DIR = Path(__file__).resolve().parents[1] / "prompts"

_STREAM_ERROR_EVENTS: Final = (
    "internalServerException",
    "validationException",
    "runtimeClientError",
)
_THROTTLE_CODES: Final = frozenset({"ThrottlingException", "TooManyRequestsException"})
_TIMEOUT_CODES: Final = frozenset({"RequestTimeout", "TimeoutException", "ClientTimeout"})
_GUARDRAIL_SOURCE: Final = {GuardrailStage.INPUT: "INPUT", GuardrailStage.OUTPUT: "OUTPUT"}
_MAX_MODEL_TEXT_CHARS: Final = 16384


def _load_prompt(filename: str) -> str:
    """Load a system prompt packaged with nl_api; fail fast if missing or empty."""
    path = _PROMPTS_DIR / filename
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"System prompt file not found or unreadable: {filename}") from exc
    if not text:
        raise RuntimeError(f"System prompt file is empty: {filename}")
    return text


def _translate_failure(exc: Exception) -> NlApiError:
    """Map an SDK failure to the error taxonomy without carrying any SDK text into it."""
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        if code in _THROTTLE_CODES:
            return ModelThrottledError()
        if code in _TIMEOUT_CODES:
            return UpstreamTimeoutError()
    elif isinstance(exc, ConnectTimeoutError | ReadTimeoutError | TimeoutError):
        return UpstreamTimeoutError()
    return ModelFailureError()


class BedrockHarnessAdapter:
    """Coordinates invocation of Bedrock AgentCore Harness and Guardrail."""

    def __init__(
        self,
        harness_arn: str,
        harness_endpoint_name: str,
        guardrail_id: str,
        guardrail_version: str,
        agentcore_client: Any,
        bedrock_runtime_client: Any,
    ) -> None:
        self._harness_arn = harness_arn
        self._harness_endpoint_name = harness_endpoint_name
        self._guardrail_id = guardrail_id
        self._guardrail_version = guardrail_version
        self._agentcore = agentcore_client
        self._bedrock_runtime = bedrock_runtime_client
        self._prompt_flow_a = _load_prompt("system_prompt_flow_a.txt")
        self._prompt_flow_b = _load_prompt("system_prompt_flow_b.txt")
        self._prompts_wording = {
            "en": _load_prompt("system_prompt_flow_a_wording_en.txt"),
            "es": _load_prompt("system_prompt_flow_a_wording_es.txt"),
        }

    def apply_guardrail(self, text: str, stage: GuardrailStage, deadline: Deadline) -> None:
        """Apply the Bedrock Guardrail to text at the input or output stage.

        Raises:
            GuardrailInterventionError: If the guardrail blocks the content.
            ModelThrottledError: If the guardrail service is throttled.
            UpstreamTimeoutError: If the deadline passed or the service did not answer in time.
            ModelFailureError: If the guardrail service fails or answers with an unknown action
                (fails closed).
        """
        deadline.check()
        try:
            response = self._bedrock_runtime.apply_guardrail(
                guardrailIdentifier=self._guardrail_id,
                guardrailVersion=self._guardrail_version,
                source=_GUARDRAIL_SOURCE[stage],
                content=[{"text": {"text": text}}],
            )
        except (ClientError, BotoCoreError, TimeoutError) as exc:
            logger.error("Bedrock apply_guardrail failed: %s", type(exc).__name__)
            raise _translate_failure(exc) from exc
        action = response.get("action") if isinstance(response, dict) else None
        if action == "GUARDRAIL_INTERVENED":
            logger.info("Bedrock Guardrail intervened at the %s stage", stage.value)
            raise GuardrailInterventionError(stage)
        if action != "NONE":
            logger.error("Bedrock Guardrail returned an unknown action")
            raise ModelFailureError()

    def invoke_harness(self, user_message: str, system_prompt: str, deadline: Deadline) -> str:
        """Invoke the harness in a fresh session and return the streamed text.

        Raises:
            ModelThrottledError: On upstream service throttling.
            UpstreamTimeoutError: On the request deadline or an upstream timeout.
            ModelFailureError: On model invocation failure or an empty answer.
        """
        deadline.check()
        try:
            response = self._agentcore.invoke_harness(
                harnessArn=self._harness_arn,
                qualifier=self._harness_endpoint_name,
                runtimeSessionId=str(uuid.uuid4()),
                systemPrompt=[{"text": system_prompt}],
                messages=[{"role": "user", "content": [{"text": user_message}]}],
            )
            return self._accumulate_stream(response.get("stream"), deadline)
        except NlApiError:
            raise
        except (ClientError, BotoCoreError, TimeoutError) as exc:
            logger.error("Harness invocation failed: %s", type(exc).__name__)
            raise _translate_failure(exc) from exc

    def invoke_flow_a_extraction(self, sentence: str, deadline: Deadline) -> str:
        """Flow A call 1: extract operands, operation and language."""
        return self.invoke_harness(sentence, self._prompt_flow_a, deadline)

    def invoke_flow_a_wording(
        self, a: str, b: str, operation: str, result: str, language: str, deadline: Deadline
    ) -> str:
        """Flow A call 2: word the calculated result in the input language."""
        if language == "es":
            message = f"Operación: {operation}, a: {a}, b: {b}, resultado: {result}"
        else:
            message = f"Operation: {operation}, a: {a}, b: {b}, result: {result}"
        prompt = self._prompts_wording["es" if language == "es" else "en"]
        return self.invoke_harness(message, prompt, deadline)

    def invoke_flow_b(self, sentence: str, deadline: Deadline) -> str:
        """Flow B: parse, calculate and word the answer with the model alone."""
        return self.invoke_harness(sentence, self._prompt_flow_b, deadline)

    @staticmethod
    def _accumulate_stream(stream: Any, deadline: Deadline) -> str:
        """Accumulate text from InvokeHarness stream events, checking the deadline per event.

        Raises:
            ModelFailureError: On an error event, an oversized answer or no text at all.
            UpstreamTimeoutError: When the request deadline passes while streaming.
        """
        chunks: list[str] = []
        size = 0
        for event in stream or []:
            deadline.check()
            if not isinstance(event, dict):
                continue
            for name in _STREAM_ERROR_EVENTS:
                if name in event:
                    logger.error("Harness stream returned %s", name)
                    raise ModelFailureError()
            delta = event.get("contentBlockDelta", {}).get("delta", {})
            if isinstance(delta, dict) and isinstance(delta.get("text"), str):
                size += len(delta["text"])
                if size > _MAX_MODEL_TEXT_CHARS:
                    raise ModelFailureError()
                chunks.append(delta["text"])
        text = "".join(chunks).strip()
        if not text:
            raise ModelFailureError()
        return text

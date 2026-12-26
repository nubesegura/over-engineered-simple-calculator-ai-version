# 0003: Two flows behind one guardrail; the tool is the source of numbers

## Status

Accepted.

## Context

The project compares a model that only understands the sentence with a model that also calculates. The comparison is fair
only if both receive the same input rules and the same safety filter.

## Decision

- One endpoint; the `mode` field selects the flow.
- Both flows share the input validation, the per-user quota and one Bedrock guardrail, applied to the sentence and to the
  answer text. A guardrail failure fails the request.
- Flow A (`tool`): the model extracts the operands, the operation and the language; the function validates them; only the
  calculation tool, reached through AgentCore Gateway, produces the result; the model words it. When the wording does not
  match the result, a fixed template answer replaces it. A tool failure is an error, never a model calculation.
- Flow B (`model`): no tool and no calculation code; a wrong number is returned unchanged, so it can be measured.
- Each model call starts a new session, and no sentence or answer is stored outside the logs.

## Consequences

- A number returned by flow A is exact decimal arithmetic on the operands the model extracted.
- Flow A costs two model calls and one tool call; flow B costs one model call.
- Misreading the sentence remains possible in both flows.

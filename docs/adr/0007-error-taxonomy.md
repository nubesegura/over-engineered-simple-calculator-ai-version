# 0007: Error taxonomy and messages

## Status

Accepted.

## Context

Clients must tell apart a bad request, a sentence that cannot be calculated, a safety refusal, a limit and a failure of a
service behind the API, in English or Spanish.

## Decision

Errors have the shape `{"error": {"code", "message", "request_id"}}`, as described in [openapi.yaml](../openapi.yaml).

| Status | Codes |
|---|---|
| 400 | `INVALID_INPUT` |
| 401 | `UNAUTHORIZED` |
| 413 | `INVALID_INPUT` (raised by API Gateway) |
| 422 | `UNPARSEABLE_SENTENCE`, `UNSUPPORTED_REQUEST`, `INVALID_OPERAND`, `DIVISION_BY_ZERO`, `RESULT_OUT_OF_RANGE`, `GUARDRAIL_INTERVENED` |
| 429 | `THROTTLED` |
| 500 | `INTERNAL_ERROR` |
| 502 | `TOOL_FAILURE`, `MODEL_FAILURE` |
| 503 | `MODEL_THROTTLED` |
| 504 | `UPSTREAM_TIMEOUT` |

- Messages of the function come from a fixed English and Spanish catalogue and carry no text from the model or from AWS services.
- A guardrail refusal always has the same English message and does not say which side or which filter triggered it.
- A request has a budget of 25 seconds, inside the limits of the function and of API Gateway.
- Errors raised by API Gateway itself use the same shape, with a fixed English message.
  Any other gateway rejection keeps its 4xx status with `INVALID_INPUT`; any other gateway failure is `INTERNAL_ERROR`.

## Consequences

- Clients can act on the code, and support can find a request by `request_id`.
- A new code needs both languages.

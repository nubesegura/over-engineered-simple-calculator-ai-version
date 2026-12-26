# Functional description

The natural-language calculator answers one arithmetic sentence with two operands, in English or Spanish. It runs the
same sentence in one of two ways so they can be compared: with the calculation done by code, or with the calculation
done by the model alone.

## Who uses it

- **Signed-in users of the calculator web page.** The page belongs to another repository and calls this API with the
  ID token of its Cognito user pool. All users have the same rights. There are no accounts, roles or profiles in this
  repository.
- **Whoever runs the evaluation.** A runner sends a fixed set of sentences to both flows and compares the answers
  (see [technical.md](technical.md#evaluation-runner)).

No history of requests is stored for the user. The only data kept are per-user counters for the quota and the logs.

## The two flows

The request chooses the flow with the field `mode`.

| `mode` | Flow | What the model does | Who calculates | What the answer carries |
|---|---|---|---|---|
| `tool` | Tool flow | Reads the operands, the operation and the language; writes the answer sentence | A function with exact decimal arithmetic, reached through the AgentCore gateway | Sentence, `answer_source` and the structured `calculation` |
| `model` | Model flow | Reads, calculates and writes the sentence | The model | Sentence and `answer_source` (always `model`), no `calculation` |

In the tool flow the sentence written by the model is checked against the calculated result, with a tolerance of
0.000001. When the sentence does not state that result, it is replaced by a fixed template such as
`12 times 7 is 84.`, and `answer_source` is `template` instead of `model`.

In the model flow the sentence of the model is returned as it is, so the number in it can be wrong. That is the point
of the comparison. For a division by zero the model is asked to explain it in the sentence.

## Languages and sentences

- English and Spanish. A request in any other language, or one that is not a two-operand calculation, is refused with
  a message in both languages.
- Operations: add, subtract, multiply and divide.
- Numbers in digits or in words.
- Number format of the input: dot for decimals (`3.5`) and comma for thousands (`1,000`), in both languages.

## What it refuses

These are refused before any model call, so they use no quota:

- Empty sentences, sentences over 200 characters and control characters.
- Percentages, fractions written as words, scientific notation, constants such as pi and Roman numerals.
- A comma used as the decimal separator (`3,5`) or a dot used as a thousands separator (`1.200`). The message says
  which format to use. A nonzero number followed by a dot and exactly three digits (`1.125`) is treated as ambiguous
  and refused the same way.

A content guardrail then checks the sentence and, later, the answer. It blocks harmful content, attempts to override
the instructions and personal data (e-mail addresses, phone numbers, names, postal addresses and card numbers).

## Contract

One operation, `POST /calculate`, described in [openapi.yaml](openapi.yaml). It is served on `ai.<web domain>`.

Request:

```json
{"sentence": "What is 12.5 times 4?", "mode": "tool"}
```

Response of the tool flow:

```json
{
  "answer": "12.5 times 4 is 50.",
  "answer_source": "model",
  "language": "en",
  "mode": "tool",
  "request_id": "<request id>",
  "calculation": {"a": "12.5", "b": "4", "operation": "mul", "result": "50"}
}
```

Both fields of the request are required and no other field is accepted. Numbers in the response are decimal strings.

## Errors

Every error has the same shape: `{"error": {"code": "...", "message": "...", "request_id": "..."}}`.

| Status | Code | When |
|---|---|---|
| 400 | `INVALID_INPUT` | The body does not match the contract, or the sentence is empty or too long |
| 401 | `UNAUTHORIZED` | No token, an expired or invalid token, a token that is not an ID token, or one for another app client |
| 413 | `INVALID_INPUT` | The payload is over the API Gateway size limit |
| 422 | `UNPARSEABLE_SENTENCE` | Number format not accepted |
| 422 | `UNSUPPORTED_REQUEST` | Unsupported concept or language |
| 422 | `INVALID_OPERAND` | Operand over the limits |
| 422 | `DIVISION_BY_ZERO` | Division by zero (tool flow) |
| 422 | `RESULT_OUT_OF_RANGE` | Result over the limit (tool flow) |
| 422 | `GUARDRAIL_INTERVENED` | The guardrail blocked the sentence or the answer |
| 429 | `THROTTLED` | Stage limit, per-user limit, or the quota could not be checked |
| 500 | `INTERNAL_ERROR` | Unexpected failure |
| 502 | `TOOL_FAILURE` | The calculation function or the gateway failed |
| 502 | `MODEL_FAILURE` | The model call failed or its answer could not be read |
| 503 | `MODEL_THROTTLED` | The model service is at capacity |
| 504 | `UPSTREAM_TIMEOUT` | The answer did not arrive in time |

Error messages are in English or Spanish when the language is already known (number format hints, and errors after
the model has read the language); otherwise they are in English.

## Limits and quota

| Limit | Value |
|---|---|
| Sentence length | 200 characters |
| Operand magnitude | 1e15 |
| Operand decimal places | 15 |
| Result magnitude | 1e15 |
| Requests per user in the same second | 3 |
| Requests per user per day (UTC) | 100 |
| Requests to the whole API | 1 per second, burst of 2 |

## Availability

The development environment has no internet path at night (22:00 to 08:00, America/Panama): requests in that window
end in `UPSTREAM_TIMEOUT`. The production environment is designed to stay available all day.

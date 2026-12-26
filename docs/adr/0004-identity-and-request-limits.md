# 0004: Cognito identity and request limits without API keys

## Status

Accepted.

## Context

Callers are signed-in users of the web page. API Gateway usage plans apply only to requests that carry an API key, so a
plan without keys enforces nothing, and a key shared by a browser application identifies nobody.

## Decision

- A Cognito authorizer on `POST /calculate`; the function re-checks the token type and the audience and fails closed.
- No API key and no usage plan.
- A stage throttle of 1 request per second with a burst of 2.
- A per-user quota in DynamoDB, keyed by a hash of the user id: at most 3 requests in one second and 100 per UTC day,
  consumed before any model call.
- No reserved concurrency on any function.

## Consequences

- Limits follow the user, not a key, and are changed by parameter.
- The functions share the account concurrency limit with other applications; throttling is possible and the API function
  has an alarm on it.

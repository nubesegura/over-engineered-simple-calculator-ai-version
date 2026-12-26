# 0008: Contract for the `ai` host name

## Status

Accepted.

## Context

The API answers on `ai.<web domain>`. The certificate and the DNS record are managed by other repositories, and none of
them should need to read this stack.

## Decision

Values are exchanged through SSM Parameter Store, per environment:

- Read at deploy time: `/oecalc/<env>/ai-certificate-arn`, the certificate of the host name, which must be issued before
  a change set is created.
- Published by this stack: `/oecalc/<env>/api-backends/ai/dns-name` and `.../hosted-zone-id`, the regional target of the
  custom domain (`none` while the custom domain is off).

The custom domain uses TLS 1.2 and the default `execute-api` endpoint is disabled. `prod` requires the custom domain.

## Consequences

- Each repository deploys on its own schedule; the parameter names are the contract.
- The API is reachable by name only after the DNS record is published by its owner.

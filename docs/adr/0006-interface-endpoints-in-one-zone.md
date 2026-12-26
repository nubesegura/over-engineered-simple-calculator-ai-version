# 0006: Interface endpoints in one availability zone

## Status

Accepted.

## Context

The harness has no internet access, so the image pull, the model, the guardrail and the logs go through interface
endpoints (`ecr.api`, `ecr.dkr`, `bedrock-runtime`, `logs`). Each endpoint is billed per availability zone and per hour.

## Decision

Create the interface endpoints in one private subnet, in `dev` and in `prod`. `EndpointAzCount` is a parameter, so a second
zone is a value change. S3 and DynamoDB use gateway endpoints, which have no hourly charge. Subnets, functions and harness
network interfaces use two zones.

## Consequences

- About half the endpoint cost of two zones.
- If that zone fails, the calls that depend on the endpoints fail, even though the functions run in two zones.

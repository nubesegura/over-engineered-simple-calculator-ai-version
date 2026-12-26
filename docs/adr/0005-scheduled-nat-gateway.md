# 0005: Scheduled NAT gateway

## Status

Accepted.

## Context

The API function runs in private subnets and reaches the AgentCore data plane and gateway through a NAT gateway, which is
billed by the hour. A development environment does not need it at night.

## Decision

- The templates keep the Elastic IP and the route table; a function creates and deletes the NAT gateway and the private
  default route.
- EventBridge Scheduler turns it off at 22:00 and on at 08:00 (America/Panama) in `dev`.
- In `prod` both schedules are disabled, the function refuses to remove the gateway and the gateway stays on all day.
- A deployment turns the gateway on first and does not start in `dev` within 90 minutes of the off time.

## Consequences

- Lower fixed cost in `dev`, where requests that need the gateway fail at night.
- The NAT gateway is not a CloudFormation resource, so destroying an environment removes it in a separate step.
- One NAT gateway in one availability zone.

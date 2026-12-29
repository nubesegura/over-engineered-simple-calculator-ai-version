# 0005: Scheduled NAT gateway

## Status

Accepted.

## Context

The API function runs in private subnets and reaches the AgentCore data plane and gateway through a NAT gateway, which is
billed by the hour. A development environment does not need it at night.

## Decision

- The infrastructure code (CloudFormation templates or Terraform) keeps the Elastic IP and the route table; a function
  creates and deletes the NAT gateway and the private default route.
- EventBridge Scheduler turns it off at 22:00 and on at 08:00 (America/Panama) in `dev`.
- In `prod` both schedules are disabled, the function refuses to remove the gateway and the gateway stays on all day.
- A deployment turns the gateway on and does not start in `dev` in the 90 minutes before the off time with
  CloudFormation, or in the 120 minutes before it with Terraform.

## Consequences

- Lower fixed cost in `dev`, where requests that need the gateway fail at night.
- The NAT gateway is managed neither by CloudFormation nor by Terraform, so destroying an environment removes it in a
  separate step.
- One NAT gateway in one availability zone.

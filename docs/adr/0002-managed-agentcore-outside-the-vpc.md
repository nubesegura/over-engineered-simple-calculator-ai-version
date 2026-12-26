# 0002: Managed AgentCore harness and gateway outside the VPC

## Status

Accepted.

## Context

The model loop and the tool protocol are provided by Amazon Bedrock AgentCore. Its gateway, the control and data planes of
the harness, the model and the guardrail are services managed by AWS outside the VPC, while the project keeps its own
workloads inside it. The harness resource has no property for a customer managed key.

## Decision

Use the managed AgentCore harness with Amazon Nova 2 Lite (through the `us.` inference profile; both ids are parameters)
and an AgentCore gateway with one Lambda target, and compensate for what stays outside:

- The harness runs in VPC mode: its network interfaces are in the private subnets and its security group reaches only the
  interface endpoints and the S3 prefix list, not the internet.
- The gateway accepts only IAM-signed calls, and its resource policy allows only the API function role.
- The calculation tool has no URL and no event source; the gateway role invokes it.
- Calls use TLS. The harness declares no tools, keeps no memory and limits a session to 60 seconds idle and 300 seconds
  in total.
- The customer managed key covers the guardrail, the gateway, the queue, the topic, the table and the log groups.

## Consequences

- No model loop or tool server to run and patch.
- Part of the request path depends on AWS-managed endpoints, and the API function needs the NAT gateway to reach the
  harness and the gateway.
- Harness session data is encrypted with keys managed by AWS.

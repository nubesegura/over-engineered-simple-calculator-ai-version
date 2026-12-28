output "guardrail_id" {
  description = "Id of the guardrail."
  value       = aws_bedrock_guardrail.this.guardrail_id
}

output "guardrail_arn" {
  description = "ARN of the guardrail."
  value       = aws_bedrock_guardrail.this.guardrail_arn
}

output "guardrail_version" {
  description = "Guardrail version of the current content."
  value       = aws_bedrock_guardrail_version.this.version
}

output "guardrail_version_description" {
  description = "Description of that version; it carries the hash of the content."
  value       = aws_bedrock_guardrail_version.this.description
}

output "gateway_arn" {
  description = "ARN of the gateway."
  value       = aws_bedrockagentcore_gateway.this.gateway_arn
}

output "gateway_url" {
  description = "URL of the gateway (SigV4)."
  value       = aws_bedrockagentcore_gateway.this.gateway_url
}

output "gateway_tool_name" {
  description = "Name of the calculate tool as the gateway lists it."
  value       = "${aws_bedrockagentcore_gateway_target.this.name}___calculate"
}

output "harness_id" {
  description = "Id of the harness."
  value       = aws_bedrockagentcore_harness.this.harness_id
}

output "harness_arn" {
  description = "ARN of the harness."
  value       = aws_bedrockagentcore_harness.this.arn
}

output "harness_endpoint_arn" {
  description = "ARN of the live endpoint, as the service reports it."
  value       = awscc_bedrockagentcore_harness_endpoint.this.arn
}

output "harness_endpoint_name" {
  description = "Name of the live endpoint."
  value       = awscc_bedrockagentcore_harness_endpoint.this.endpoint_name
}

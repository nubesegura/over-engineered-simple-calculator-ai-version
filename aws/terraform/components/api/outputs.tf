# The domain outputs are sensitive so that no apply log prints the web domain; `terraform output -json` returns them.
output "api_base_url" {
  description = "Base URL of the API on the custom domain (none while the custom domain is off)."
  value       = var.custom_domain_enabled ? "https://${var.api_domain_name}" : "none"
  sensitive   = true
}

output "api_regional_domain_name" {
  description = "Regional endpoint name of the custom domain (none while the custom domain is off)."
  value       = var.custom_domain_enabled ? aws_api_gateway_domain_name.this[0].regional_domain_name : "none"
  sensitive   = true
}

output "api_id" {
  description = "Id of the REST API."
  value       = aws_api_gateway_rest_api.this.id
}

output "api_function_name" {
  description = "Name of the API function."
  value       = aws_lambda_function.api.function_name
}

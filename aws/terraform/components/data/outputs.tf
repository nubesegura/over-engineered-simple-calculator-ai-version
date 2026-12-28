output "table_name" {
  description = "Name of the quota table."
  value       = module.quota_table.table_name
}

output "table_arn" {
  description = "ARN of the quota table."
  value       = module.quota_table.table_arn
}

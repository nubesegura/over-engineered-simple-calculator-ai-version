output "kms_key_arn" {
  description = "ARN of the environment key."
  value       = module.kms_key.key_arn
}

output "kms_key_id" {
  description = "Id of the environment key."
  value       = module.kms_key.key_id
}

output "kms_alias_name" {
  description = "Alias of the environment key."
  value       = module.kms_key.alias_name
}

output "alert_topic_arn" {
  description = "ARN of the alerts topic."
  value       = module.sns_topic.topic_arn
}

output "dead_letter_queue_arn" {
  description = "ARN of the dead-letter queue."
  value       = module.dead_letter_queue.queue_arn
}

output "dead_letter_queue_name" {
  description = "Name of the dead-letter queue (alarm dimension)."
  value       = module.dead_letter_queue.queue_name
}

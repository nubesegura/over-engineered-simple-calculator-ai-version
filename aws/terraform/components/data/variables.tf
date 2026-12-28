variable "context" {
  type        = string
  description = "Workload context acronym (naming segment)."
}

variable "descriptor" {
  type        = string
  description = "Backend descriptor (naming segment)."
}

variable "region_code" {
  type        = string
  description = "Region code without dashes (naming segment)."
}

variable "env_type" {
  type        = string
  description = "Environment type, last segment of every name."
}

variable "kms_key_arn" {
  type        = string
  description = "ARN of the environment key (platform/security)."
}

variable "point_in_time_recovery" {
  type        = bool
  description = "Continuous backups of the quota table."
}

variable "deletion_protection" {
  type        = bool
  description = "Deletion protection of the quota table."
}

variable "contributor_insights" {
  type        = bool
  description = "Contributor Insights on the quota table."
}

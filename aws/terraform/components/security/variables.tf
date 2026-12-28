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

variable "deploy_role_name" {
  type        = string
  description = "Name of the baseline deploy role (creator of the table, the guardrail and the gateway)."

  validation {
    condition     = can(regex("^iamr-[a-z0-9]+-baseline-githubdeploy-org$", var.deploy_role_name))
    error_message = "deploy_role_name must be the baseline deploy role."
  }
}

variable "kms_deletion_window_days" {
  type        = number
  description = "Pending deletion window of the key in days."
}

variable "support_email" {
  type        = string
  description = "Recipient of the alerts topic subscription; empty creates none."
  default     = ""
  sensitive   = true
}

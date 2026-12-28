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

variable "mandatory_tags" {
  type        = map(string)
  description = "The five mandatory tags, for the endpoint: its provider has no default tags."
}

variable "permissions_boundary_name" {
  type        = string
  description = "Name of the baseline permissions boundary attached to every role."

  validation {
    condition     = can(regex("^iamp-[a-z0-9]+-baseline-boundary-org$", var.permissions_boundary_name))
    error_message = "permissions_boundary_name must be the baseline boundary."
  }
}

variable "log_retention_days" {
  type        = number
  description = "Retention of the log groups in days."
}

variable "kms_key_arn" {
  type        = string
  description = "Environment key: guardrail, gateway and log groups."
}

variable "alert_topic_arn" {
  type        = string
  description = "Alerts topic notified by the tool alarm."
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "Private subnets of the tool function and the harness sessions."
}

variable "harness_security_group_id" {
  type        = string
  description = "Security group of the harness sessions."
}

variable "tool_security_group_id" {
  type        = string
  description = "Security group of the tool function."
}

variable "artifact" {
  type        = object({ bucket = string, key = string, sha256_b64 = string })
  description = "Stored package of the calculation tool and its SHA-256 (base64)."
}

variable "model_id" {
  type        = string
  description = "Foundation model behind the inference profile (IAM scope in the Regions of the profile)."
}

variable "inference_profile_id" {
  type        = string
  description = "Inference profile the harness calls."
}

variable "harness_max_tokens_per_call" {
  type        = number
  description = "Maximum output tokens of one model call of the harness."
}

variable "harness_max_tokens_per_invocation" {
  type        = number
  description = "Maximum output tokens of one harness invocation."
}

variable "blocked_messages" {
  type        = object({ input = string, output = string })
  description = "Fixed answers of the guardrail. No environment sets them: the defaults are the reference texts."
  default = {
    input  = "The supplied input violates the content policies and therefore will not be processed."
    output = "The supplied output violates the content policies and therefore will not be returned."
  }
}

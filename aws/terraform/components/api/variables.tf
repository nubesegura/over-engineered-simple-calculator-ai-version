variable "context" {
  type        = string
  description = "Context."
}

variable "descriptor" {
  type        = string
  description = "Descriptor."
}

variable "region_code" {
  type        = string
  description = "Region code."
}

variable "env_type" {
  type        = string
  description = "Env type."
}

variable "permissions_boundary_name" {
  type        = string
  description = "Permissions boundary name."
}

variable "kms_key_arn" {
  type        = string
  description = "Kms key arn."
}

variable "alert_topic_arn" {
  type        = string
  description = "Alert topic arn."
}

variable "api_security_group_id" {
  type        = string
  description = "Api security group id."
}

variable "table_name" {
  type        = string
  description = "Table name."
}

variable "table_arn" {
  type        = string
  description = "Table arn."
}

variable "harness_arn" {
  type        = string
  description = "Harness arn."
}

variable "harness_endpoint_arn" {
  type        = string
  description = "Harness endpoint arn."
}

variable "harness_endpoint_name" {
  type        = string
  description = "Harness endpoint name."
}

variable "guardrail_id" {
  type        = string
  description = "Guardrail id."
}

variable "guardrail_arn" {
  type        = string
  description = "Guardrail arn."
}

variable "guardrail_version" {
  type        = string
  description = "Guardrail version."
}

variable "gateway_url" {
  type        = string
  description = "Gateway url."
}

variable "gateway_arn" {
  type        = string
  description = "Gateway arn."
}

variable "gateway_tool_name" {
  type        = string
  description = "Gateway tool name."
}

variable "api_domain_name" {
  type        = string
  description = "Api domain name."
}

variable "log_retention_days" {
  type        = number
  description = "Log retention days."
}

variable "api_throttling_rate_limit" {
  type        = number
  description = "Api throttling rate limit."
}

variable "api_throttling_burst_limit" {
  type        = number
  description = "Api throttling burst limit."
}

variable "quota_burst_limit" {
  type        = number
  description = "Quota burst limit."
}

variable "quota_daily_limit" {
  type        = number
  description = "Quota daily limit."
}

variable "enable_xray" {
  type        = bool
  description = "Active tracing of the stage and the function."
}

variable "custom_domain_enabled" {
  type        = bool
  description = "Custom domain on the API; the execute-api endpoint is always disabled."
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "Private subnets of the function."
}

variable "artifact" {
  type        = object({ bucket = string, key = string, sha256_b64 = string })
  description = "Stored package of the API function and its SHA-256."
}

variable "web_origin" {
  type        = string
  description = "Allowed https origins, comma separated; the first answers the preflight and gateway errors."

  validation {
    condition     = can(regex("^https://[a-z0-9.-]+(:[0-9]+)?(,https://[a-z0-9.-]+(:[0-9]+)?)*$", var.web_origin))
    error_message = "web_origin is empty or malformed."
  }
}

variable "cognito_user_pool_id" {
  type        = string
  description = "Cognito user pool of the web page."

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]+$", var.cognito_user_pool_id))
    error_message = "cognito_user_pool_id is empty or malformed."
  }
}

variable "cognito_app_client_id" {
  type        = string
  description = "App client id, audience of the ID token."

  validation {
    condition     = can(regex("^[A-Za-z0-9]+$", var.cognito_app_client_id))
    error_message = "cognito_app_client_id is empty or malformed."
  }
}

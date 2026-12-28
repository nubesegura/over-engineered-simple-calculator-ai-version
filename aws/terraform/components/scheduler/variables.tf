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
  description = "The five mandatory tags; the function puts them on the NAT gateway and its role requires them."
}

variable "permissions_boundary_name" {
  type        = string
  description = "Name of the baseline permissions boundary."
}

variable "artifact" {
  type        = object({ bucket = string, key = string, sha256_b64 = string })
  description = "Stored package of the NAT function and the SHA-256 that S3 holds for it."
}

variable "log_retention_days" {
  type        = number
  description = "Retention of the function log group."
}

variable "enable_xray" {
  type        = bool
  description = "Active tracing of the function."
}

variable "schedule_enabled" {
  type        = bool
  description = "Nightly NAT shutdown; false disables both schedules and the function refuses to remove the gateway."
}

variable "off_schedule" {
  type        = string
  description = "Expression that removes the NAT gateway."
}

variable "on_schedule" {
  type        = string
  description = "Expression that creates the NAT gateway."
}

variable "time_zone" {
  type        = string
  description = "IANA time zone of both schedules."
}

variable "kms_key_arn" {
  type        = string
  description = "Environment key (platform/security)."
}

variable "alert_topic_arn" {
  type        = string
  description = "Alerts topic (platform/security)."
}

variable "dead_letter_queue_arn" {
  type        = string
  description = "Dead-letter queue of the schedules and the function (platform/security)."
}

variable "dead_letter_queue_name" {
  type        = string
  description = "Queue name, dimension of its alarm (platform/security)."
}

variable "nat_public_subnet_id" {
  type        = string
  description = "Public subnet of the NAT gateway (platform/network)."
}

variable "private_route_table_id" {
  type        = string
  description = "Route table whose default route the function manages (platform/network)."
}

variable "nat_eip_allocation_id" {
  type        = string
  description = "Elastic IP of the NAT gateway (platform/network)."
}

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

variable "vpc_cidr" {
  type        = string
  description = "CIDR block of the VPC, a /24."

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && endswith(var.vpc_cidr, "/24")
    error_message = "vpc_cidr must be a /24 IPv4 block: the subnets are carved from it."
  }
}

variable "endpoint_az_count" {
  type        = number
  description = "Number of zones of the interface endpoints."

  validation {
    condition     = contains([1, 2], var.endpoint_az_count)
    error_message = "endpoint_az_count must be 1 or 2."
  }
}

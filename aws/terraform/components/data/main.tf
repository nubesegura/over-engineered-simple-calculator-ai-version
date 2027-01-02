# Quota table of aws/cloudformation/templates/nested/api.yaml.

locals {
  hash_key      = "user_hash"
  ttl_attribute = "ttl"
}

module "quota_table" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/dynamodb-table?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-quota"

  hash_key      = local.hash_key
  attributes    = [{ name = local.hash_key, type = "S" }]
  ttl_attribute = local.ttl_attribute
  kms_key_arn   = var.kms_key_arn

  point_in_time_recovery = var.point_in_time_recovery
  deletion_protection    = var.deletion_protection
  contributor_insights   = var.contributor_insights
  # The reference has no throttle alarms.
  throttle_alarms = false
}

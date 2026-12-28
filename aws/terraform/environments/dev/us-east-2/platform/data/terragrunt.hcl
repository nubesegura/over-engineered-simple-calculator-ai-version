# Data unit: the per-user quota table.
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals

  # A preview (review-only) sets TG_ALLOW_MOCKS=true to plan units whose dependency is not applied yet.
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? ["validate", "plan", "show"] : ["validate"]
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/data"
}

dependency "security" {
  config_path = "../security"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    kms_key_arn = format("arn:aws:kms:%s:%012d:key/mock-key", local.env.aws_region, 0)
  }
}

inputs = {
  kms_key_arn            = dependency.security.outputs.kms_key_arn
  point_in_time_recovery = local.env.table_point_in_time_recovery
  deletion_protection    = local.env.table_deletion_protection
  contributor_insights   = local.env.table_contributor_insights
}

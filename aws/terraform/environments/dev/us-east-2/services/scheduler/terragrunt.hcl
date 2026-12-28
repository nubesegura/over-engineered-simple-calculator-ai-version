# Scheduler unit: NAT function, its two schedules and two alarms (nested/scheduler.yaml).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals

  # A preview (review-only) sets TG_ALLOW_MOCKS=true to plan units whose dependency is not applied yet.
  preview       = get_env("TG_ALLOW_MOCKS", "false") == "true"
  mock_commands = local.preview ? ["validate", "plan", "show"] : ["validate"]

  # The unit reads the manifest that aws/scripts/tf_package.py writes after the upload. A destroy (TG_DESTROY) builds no
  # package, so it, a preview, an init and a validate use a placeholder when the manifest is missing; a deploy stops.
  # S3 refuses a bucket name with two adjacent periods, so nothing can ever be deployed from the placeholder.
  manifest         = "${get_repo_root()}/aws/.build/terraform/artifacts-${local.env.env}.json"
  placeholder_used = local.preview || get_env("TG_DESTROY", "false") == "true" || contains(["init", "validate"], get_terraform_command())
  package = fileexists(local.manifest) ? jsondecode(file(local.manifest)).artifacts["nat-scheduler"] : (
    local.placeholder_used ? { bucket = "no..package", key = "none.zip", object_sha256 = base64sha256("none") } :
    tonumber("package manifest missing: run aws/scripts/tf_package.py before the deploy")
  )
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/scheduler"
}

dependency "security" {
  config_path = "../../platform/security"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    kms_key_arn            = format("arn:aws:kms:%s:%012d:key/mock-key", local.env.aws_region, 0)
    alert_topic_arn        = format("arn:aws:sns:%s:%012d:mock-topic", local.env.aws_region, 0)
    dead_letter_queue_arn  = format("arn:aws:sqs:%s:%012d:mock-queue", local.env.aws_region, 0)
    dead_letter_queue_name = "mock-queue"
  }
}

dependency "network" {
  config_path = "../../platform/network"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    nat_public_subnet_id   = "subnet-mock"
    private_route_table_id = "rtb-mock"
    nat_eip_allocation_id  = "eipalloc-mock"
  }
}

inputs = {
  permissions_boundary_name = local.env.permissions_boundary_name
  log_retention_days        = local.env.log_retention_days
  enable_xray               = local.env.enable_xray
  schedule_enabled          = local.env.nat_schedule_enabled
  off_schedule              = local.env.nat_off_schedule
  on_schedule               = local.env.nat_on_schedule
  time_zone                 = local.env.nat_time_zone

  artifact = {
    bucket     = local.package.bucket
    key        = local.package.key
    sha256_b64 = local.package.object_sha256
  }

  kms_key_arn            = dependency.security.outputs.kms_key_arn
  alert_topic_arn        = dependency.security.outputs.alert_topic_arn
  dead_letter_queue_arn  = dependency.security.outputs.dead_letter_queue_arn
  dead_letter_queue_name = dependency.security.outputs.dead_letter_queue_name
  nat_public_subnet_id   = dependency.network.outputs.nat_public_subnet_id
  private_route_table_id = dependency.network.outputs.private_route_table_id
  nat_eip_allocation_id  = dependency.network.outputs.nat_eip_allocation_id
}

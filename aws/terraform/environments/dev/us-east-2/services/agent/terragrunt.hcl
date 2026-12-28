# Agent unit: guardrail, calculation tool, gateway, harness and its `live` endpoint (nested/agent.yaml).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals

  # A preview (review-only) sets TG_ALLOW_MOCKS=true to plan units whose dependency is not applied yet.
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? ["validate", "plan", "show"] : ["validate"]

  # Stored packages, written by tf_package.py. A destroy builds none: with TG_DESTROY=true (or in validate) a missing
  # manifest gives a placeholder, which no destroy plan uses (`output` reads no input). Any other run without it fails.
  manifest_path = "${get_repo_root()}/aws/.build/terraform/artifacts-${local.env.env}.json"
  placeholder   = !fileexists(local.manifest_path) && (get_env("TG_DESTROY", "false") == "true" || contains(["validate", "output"], get_terraform_command()))
  package = jsondecode(local.placeholder ? jsonencode({
    bucket = "placeholder-artifacts", key = "placeholder/calc-tool.zip", object_sha256 = "${format("%043d", 0)}="
  }) : jsonencode(jsondecode(file(local.manifest_path)).artifacts["calc-tool"]))
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/agent"
}

# Only for the endpoint. No default tags: the component writes them. The account is checked by the `aws` provider.
generate "provider_awscc" {
  path      = "provider_awscc.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "awscc" {
  region = "${local.env.aws_region}"
}
EOF
}

dependency "security" {
  config_path = "../../platform/security"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    kms_key_arn     = format("arn:aws:kms:%s:%012d:key/mock-key", local.env.aws_region, 0)
    alert_topic_arn = format("arn:aws:sns:%s:%012d:mock-topic", local.env.aws_region, 0)
  }
}

# The whole network unit (endpoints, routes, rules) is applied first: without it the harness creation fails.
dependency "network" {
  config_path = "../../platform/network"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    private_subnet_ids        = ["subnet-mocka", "subnet-mockb"]
    harness_security_group_id = "sg-mockharness"
    tool_security_group_id    = "sg-mocktool"
  }
}

inputs = {
  permissions_boundary_name = local.env.permissions_boundary_name
  log_retention_days        = local.env.log_retention_days

  kms_key_arn               = dependency.security.outputs.kms_key_arn
  alert_topic_arn           = dependency.security.outputs.alert_topic_arn
  private_subnet_ids        = dependency.network.outputs.private_subnet_ids
  harness_security_group_id = dependency.network.outputs.harness_security_group_id
  tool_security_group_id    = dependency.network.outputs.tool_security_group_id

  artifact = { bucket = local.package.bucket, key = local.package.key, sha256_b64 = local.package.object_sha256 }

  model_id                          = local.env.model_id
  inference_profile_id              = local.env.inference_profile_id
  harness_max_tokens_per_call       = local.env.harness_max_tokens_per_call
  harness_max_tokens_per_invocation = local.env.harness_max_tokens_per_invocation
}

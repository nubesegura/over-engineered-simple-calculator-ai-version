# Common configuration of every unit: state, `aws` provider, mandatory tags and naming.

locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))
  env      = local.env_vars.locals.env
  region   = local.env_vars.locals.aws_region

  # Names are <acronym>-<region_code>-<context>-<descriptor>[-<name>]-<env>.
  context     = "oecalc"
  descriptor  = "ai"
  region_code = replace(local.region, "-", "")

  # State bucket and account come from the environment of the run, with no default.
  state_bucket = get_env("TG_STATE_BUCKET")
  checked_state_bucket = (
    local.state_bucket != "" ? local.state_bucket :
    tonumber("owner action: account baseline (the state bucket name TG_STATE_BUCKET is empty)")
  )
  account_id = get_env("AWS_ACCOUNT_ID")

  mandatory_tags = {
    "team-owner"   = "nube-segura"
    "project-name" = "over-engineered-calculator"
    "app-name"     = "ai-calculator"
    "repo-name"    = "over-engineered-simple-calculator-ai-version"
    "env-type"     = local.env
  }
}

generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "aws" {
  region              = "${local.region}"
  allowed_account_ids = ["${local.account_id}"]

  default_tags {
    tags = {
      "team-owner"   = "${local.mandatory_tags["team-owner"]}"
      "project-name" = "${local.mandatory_tags["project-name"]}"
      "app-name"     = "${local.mandatory_tags["app-name"]}"
      "repo-name"    = "${local.mandatory_tags["repo-name"]}"
      "env-type"     = "${local.mandatory_tags["env-type"]}"
    }
  }
}
EOF
}

# The bucket belongs to the account baseline and is never created or tagged here. There is deliberately no
# `encrypt` argument: without a key it asks for SSE-S3 and would override the SSE-KMS default of the bucket.
generate "backend" {
  path      = "backend.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
terraform {
  backend "s3" {
    bucket       = "${local.checked_state_bucket}"
    key          = "over-engineered-simple-calculator-ai-version/${path_relative_to_include()}/terraform.tfstate"
    region       = "${local.region}"
    use_lockfile = true
  }
}
EOF
}

# Inputs shared by every unit. `mandatory_tags` is for what the provider default tags do not reach.
inputs = {
  context        = local.context
  descriptor     = local.descriptor
  region_code    = local.region_code
  env_type       = local.env
  mandatory_tags = local.mandatory_tags
}

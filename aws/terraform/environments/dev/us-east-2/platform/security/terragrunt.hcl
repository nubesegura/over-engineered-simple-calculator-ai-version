# Security unit: customer managed key, alerts topic and dead-letter queue (nested/security.yaml).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/security"
}

inputs = {
  deploy_role_name         = local.env.deploy_role_name
  kms_deletion_window_days = local.env.kms_deletion_window_days

  # Recipient of the alerts, from the environment secret of the run. Empty means no subscription.
  support_email = get_env("SUPPORT_EMAIL", "")
}

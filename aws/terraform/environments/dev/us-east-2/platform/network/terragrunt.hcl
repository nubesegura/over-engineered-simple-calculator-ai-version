# Network unit: VPC, gateway and interface endpoints, security groups, NAT address (nested/network.yaml).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/network"
}

inputs = {
  vpc_cidr          = local.env.vpc_cidr
  endpoint_az_count = local.env.endpoint_az_count
}

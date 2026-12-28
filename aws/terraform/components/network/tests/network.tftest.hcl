# Network component against nested/network.yaml with the dev values. Every provider value is mocked. The
# resources inside the blocks cannot be read here, so ranges and rules are checked as the component passes them.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-2" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-2a", "us-east-2b", "us-east-2c"] }
  }
  mock_data "aws_ec2_managed_prefix_list" {
    defaults = { id = "pl-0123456789abcdef0" }
  }
}

variables {
  context           = "oecalc"
  descriptor        = "ai"
  region_code       = "useast2"
  env_type          = "dev"
  vpc_cidr          = "10.22.0.0/24"
  endpoint_az_count = 1
}

run "network_matches_the_reference" {
  command = apply

  assert {
    condition = (
      jsonencode([for n in local.private_netnums : cidrsubnet(var.vpc_cidr, local.subnet_newbits, n)]) == jsonencode(["10.22.0.0/27", "10.22.0.64/27"]) &&
      jsonencode([for n in local.public_netnums : cidrsubnet(var.vpc_cidr, local.subnet_newbits, n)]) == jsonencode(["10.22.0.128/27", "10.22.0.160/27"])
    )
    error_message = "Subnet ranges"
  }

  assert {
    condition = jsonencode(jsondecode(aws_vpc_endpoint_policy.s3.policy).Statement) == jsonencode([{
      Action   = "s3:GetObject", Effect = "Allow", Principal = "*",
      Resource = "arn:aws:s3:::prod-us-east-2-starport-layer-bucket/*", Sid = "ImageLayersOfTheRegion"
    }])
    error_message = "S3 endpoint policy"
  }

  assert {
    condition = jsonencode(jsondecode(aws_vpc_endpoint.dynamodb.policy).Statement) == jsonencode([{
      Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"], Effect = "Allow", Principal = "*",
      Resource = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ai-quota-dev", Sid = "QuotaTableOnly"
    }])
    error_message = "DynamoDB endpoint policy"
  }

  assert {
    condition = (
      jsonencode(sort([for e in aws_vpc_endpoint.interface : e.service_name])) == jsonencode([
        for s in ["bedrock-runtime", "ecr.api", "ecr.dkr", "logs"] : "com.amazonaws.us-east-2.${s}"
      ]) &&
      alltrue([for e in aws_vpc_endpoint.interface : (
        e.private_dns_enabled && length(e.subnet_ids) == 1 &&
        jsonencode(tolist(e.security_group_ids)) == jsonencode([module.endpoint_security_group.security_group_id])
      )]) &&
      aws_vpc_endpoint.interface["ecr-api"].tags.Name == "vpce-useast2-oecalc-ai-ecr-api-dev" &&
      aws_vpc_endpoint.dynamodb.tags.Name == "vpce-useast2-oecalc-ai-dynamodb-dev"
    )
    error_message = "Interface endpoints and endpoint names"
  }

  assert {
    condition = jsonencode([
      module.api_security_group.security_group_name,
      module.harness_security_group.security_group_name,
      module.tool_security_group.security_group_name,
      module.endpoint_security_group.security_group_name,
    ]) == jsonencode([for g in ["api-fnc", "harness", "tool-fnc", "vpce"] : "sgp-useast2-oecalc-ai-${g}-dev"])
    error_message = "Security group names"
  }

  # Every rule as "<target> <protocol> <port>"; the workload groups have no ingress.
  assert {
    condition = jsonencode({
      for group, rules in {
        api = local.api_egress, harness = local.harness_egress, none = local.no_egress, endpoints = local.endpoint_ingress
        } : group => {
        for key, r in rules : key => join(" ", [
          try(r.cidr_ipv4, r.prefix_list_id, r.referenced_security_group_id),
          try(r.ip_protocol, "tcp"),
          try("${r.from_port}-${r.to_port}", "all"),
        ])
      }
      }) == jsonencode({
      api = {
        endpoints = "${module.endpoint_security_group.security_group_id} tcp 443-443"
        https     = "0.0.0.0/0 tcp 443-443"
      }
      harness = {
        endpoints = "${module.endpoint_security_group.security_group_id} tcp 443-443"
        s3        = "pl-0123456789abcdef0 tcp 443-443"
      }
      none = { loopback = "127.0.0.1/32 -1 all" }
      endpoints = {
        api     = "${module.api_security_group.security_group_id} tcp 443-443"
        harness = "${module.harness_security_group.security_group_id} tcp 443-443"
      }
    })
    error_message = "Security group rules"
  }

  # What the blocks receive: the rule keys that come back, and the expression of each call for the values.
  assert {
    condition = jsonencode({
      api     = keys(module.api_security_group.egress_rule_ids)
      harness = keys(module.harness_security_group.egress_rule_ids)
      tool    = keys(module.tool_security_group.egress_rule_ids)
      vpce    = keys(module.endpoint_security_group.egress_rule_ids)
      ingress = [for g in [
        module.api_security_group, module.harness_security_group, module.tool_security_group, module.endpoint_security_group,
      ] : keys(g.ingress_rule_ids)]
      }) == jsonencode({
      api     = ["endpoints", "https"]
      harness = ["endpoints", "s3"]
      tool    = ["loopback"]
      vpce    = ["loopback"]
      ingress = [[], [], [], ["api", "harness"]]
    })
    error_message = "Rules that the security groups create"
  }

  assert {
    condition = var.env_type == "dev" && jsonencode(regexall("(?m)^\\s*((?:in|e)gress_rules)\\s*=\\s*(.*?)\\s*$", file("main.tf"))) == jsonencode([
      ["egress_rules", "local.api_egress"],
      ["egress_rules", "local.harness_egress"],
      ["egress_rules", "local.no_egress"],
      ["ingress_rules", "local.endpoint_ingress"],
      ["egress_rules", "local.no_egress"],
    ])
    error_message = "Each security group must receive its own rules, unchanged"
  }
}

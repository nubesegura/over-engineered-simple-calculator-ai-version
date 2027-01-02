# Counterpart of aws/cloudformation/templates/nested/network.yaml. The flow logs are prod only and not written.
#
# The NAT gateway and the private default route belong to the NAT scheduler and the scripts, never to Terraform:
# no gateway is declared here and the private route table has no `route` argument, so the provider ignores the
# routes it finds. A plan shows no change with the NAT on or off. Never add an inline route or a private
# `aws_route` for 0.0.0.0/0.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_ec2_managed_prefix_list" "s3" {
  name = "com.amazonaws.${data.aws_region.current.region}.s3"
}

locals {
  region     = data.aws_region.current.region
  name_scope = "${var.region_code}-${var.context}-${var.descriptor}"

  # A /24 split in /27: private a and b, then public a and b.
  subnet_newbits  = 3
  private_netnums = [0, 2]
  public_netnums  = [4, 5]

  quota_table_arn = "arn:${data.aws_partition.current.partition}:dynamodb:${local.region}:${data.aws_caller_identity.current.account_id}:table/tb-${local.name_scope}-quota-${var.env_type}"

  interface_services = {
    "ecr-api"         = "ecr.api"
    "ecr-dkr"         = "ecr.dkr"
    "bedrock-runtime" = "bedrock-runtime"
    "logs"            = "logs"
  }

  # Replaces the default egress rule of a group without usable egress (loopback only, no traffic).
  no_egress = {
    loopback = {
      description = "Placeholder that removes the default egress rule (loopback only, no traffic)"
      ip_protocol = "-1"
      cidr_ipv4   = "127.0.0.1/32"
    }
  }

  api_egress = {
    https = {
      description = "HTTPS to the AgentCore data plane and gateway (NAT path), the table and the Region services"
      from_port   = 443
      to_port     = 443
      cidr_ipv4   = "0.0.0.0/0"
    }
    endpoints = {
      description                  = "Api function to the interface endpoints"
      from_port                    = 443
      to_port                      = 443
      referenced_security_group_id = module.endpoint_security_group.security_group_id
    }
  }

  harness_egress = {
    s3 = {
      description    = "HTTPS to the S3 gateway endpoint (image layers) through the managed prefix list"
      from_port      = 443
      to_port        = 443
      prefix_list_id = data.aws_ec2_managed_prefix_list.s3.id
    }
    endpoints = {
      description                  = "Harness sessions to the interface endpoints"
      from_port                    = 443
      to_port                      = 443
      referenced_security_group_id = module.endpoint_security_group.security_group_id
    }
  }

  endpoint_ingress = {
    api = {
      description                  = "HTTPS from the api function"
      from_port                    = 443
      to_port                      = 443
      referenced_security_group_id = module.api_security_group.security_group_id
    }
    harness = {
      description                  = "HTTPS from the harness sessions"
      from_port                    = 443
      to_port                      = 443
      referenced_security_group_id = module.harness_security_group.security_group_id
    }
  }
}

module "vpc" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/vpc?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = var.descriptor

  cidr_block             = var.vpc_cidr
  subnet_newbits         = local.subnet_newbits
  private_subnet_netnums = local.private_netnums
  public_subnet_netnums  = local.public_netnums
  create_nat_eip         = true
}

# The S3 endpoint of the block has the default open policy: this limits it to the image layers of the Region.
resource "aws_vpc_endpoint_policy" "s3" {
  vpc_endpoint_id = module.vpc.s3_endpoint_id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ImageLayersOfTheRegion"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      # The layer bucket is owned by AWS, one per Region.
      Resource = "arn:${data.aws_partition.current.partition}:s3:::prod-${local.region}-starport-layer-bucket/*"
    }]
  })
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = module.vpc.vpc_id
  service_name      = "com.amazonaws.${local.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [module.vpc.private_route_table_id]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "QuotaTableOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
      Resource  = local.quota_table_arn
    }]
  })

  tags = { Name = "vpce-${local.name_scope}-dynamodb-${var.env_type}" }
}

# No endpoint policy: access is bounded by the security group and the IAM policies of the callers.
resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_services

  vpc_id              = module.vpc.vpc_id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = slice(module.vpc.private_subnet_ids, 0, var.endpoint_az_count)
  security_group_ids  = [module.endpoint_security_group.security_group_id]

  tags = { Name = "vpce-${local.name_scope}-${each.key}-${var.env_type}" }
}

# A new description replaces a group.
module "api_security_group" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/security-group?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-api-fnc"
  description = "Api function: no ingress, egress 443 to the AgentCore data plane and gateway through the NAT and to the endpoints"
  vpc_id      = module.vpc.vpc_id

  egress_rules = local.api_egress
}

module "harness_security_group" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/security-group?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-harness"
  description = "Harness sessions: no ingress, egress 443 only to the endpoint group and the S3 prefix list, no internet"
  vpc_id      = module.vpc.vpc_id

  egress_rules = local.harness_egress
}

module "tool_security_group" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/security-group?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-tool-fnc"
  description = "Calculation tool function: no ingress and no usable egress"
  vpc_id      = module.vpc.vpc_id

  egress_rules = local.no_egress
}

module "endpoint_security_group" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/security-group?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-vpce"
  description = "Interface endpoints: 443 from the api and harness groups only, no usable egress"
  vpc_id      = module.vpc.vpc_id

  ingress_rules = local.endpoint_ingress
  egress_rules  = local.no_egress
}

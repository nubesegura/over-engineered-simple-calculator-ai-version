# Counterpart of aws/cloudformation/templates/nested/security.yaml.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  suffix     = data.aws_partition.current.dns_suffix

  name_scope = "${var.region_code}-${var.context}-${var.descriptor}"
  key_name   = "kms-${local.name_scope}-${var.env_type}"

  role_arns = {
    for role in ["api", "gateway", "harness", "nat-fnc", "nat-schedules"] :
    role => "arn:${local.partition}:iam::${local.account_id}:role/iamr-${local.name_scope}-${role}-${var.env_type}"
  }
  deploy_role_arn = "arn:${local.partition}:iam::${local.account_id}:role/${var.deploy_role_name}"

  caller_account = { "kms:CallerAccount" = [local.account_id] }

  agentcore_via   = "bedrock-agentcore.${local.region}.${local.suffix}"
  bedrock_via     = "bedrock.${local.region}.${local.suffix}"
  dynamodb_via    = "dynamodb.${local.region}.${local.suffix}"
  gateway_name    = "agcg-${local.name_scope}-*-${var.env_type}-*"
  gateway_arn     = "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account_id}:gateway/${local.gateway_name}"
  gateway_context = "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn"

  # The block writes KeyAdministration first; these follow it, in the order of the template.
  key_statements = [
    {
      sid                = "DeployRoleCreatorUse"
      actions            = ["kms:Decrypt", "kms:GenerateDataKey"]
      service_principals = []
      condition = {
        StringEquals = merge(local.caller_account, { "kms:ViaService" = [local.bedrock_via, local.agentcore_via] })
        ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn] }
      }
    },
    {
      sid                = "DeployRoleTableCreate"
      actions            = ["kms:Decrypt"]
      service_principals = []
      condition = {
        StringEquals = merge(local.caller_account, { "kms:ViaService" = [local.dynamodb_via] })
        ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn] }
      }
    },
    {
      sid                = "AlarmsPublishToTopic"
      actions            = ["kms:GenerateDataKey*", "kms:Decrypt"]
      service_principals = ["cloudwatch.${local.suffix}"]
      condition = {
        StringEquals = { "aws:SourceAccount" = [local.account_id] }
        ArnLike = {
          "aws:SourceArn" = ["arn:${local.partition}:cloudwatch:${local.region}:${local.account_id}:alarm:alrm-${local.name_scope}-*-${var.env_type}"]
        }
      }
    },
    {
      sid                = "LogsEncryptLogGroups"
      actions            = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
      service_principals = ["logs.${local.region}.${local.suffix}"]
      condition = {
        ArnLike = { "kms:EncryptionContext:aws:logs:arn" = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"] }
      }
    },
    {
      sid                = "DeadLetterProducers"
      actions            = ["kms:GenerateDataKey", "kms:Decrypt"]
      service_principals = []
      condition = {
        StringEquals = merge(local.caller_account, { "kms:ViaService" = ["sqs.${local.region}.${local.suffix}"] })
        ArnEquals    = { "aws:PrincipalArn" = [local.role_arns["nat-schedules"], local.role_arns["nat-fnc"]] }
      }
    },
    {
      sid                = "GuardrailUsers"
      actions            = ["kms:Decrypt"]
      service_principals = []
      condition = {
        StringEquals = merge(local.caller_account, { "kms:ViaService" = [local.bedrock_via] })
        ArnEquals    = { "aws:PrincipalArn" = [local.role_arns["api"], local.role_arns["harness"]] }
      }
    },
    {
      sid                = "GatewayDataKey"
      actions            = ["kms:Decrypt", "kms:GenerateDataKey"]
      service_principals = []
      condition = {
        StringEquals         = local.caller_account
        StringEqualsIfExists = { "kms:ViaService" = [local.agentcore_via] }
        ArnEquals            = { "aws:PrincipalArn" = [local.role_arns["gateway"]] }
        StringLike           = { "kms:EncryptionContext:gatewayId" = [local.gateway_name] }
      }
    },
    {
      sid                = "GatewayDataKeyByArn"
      actions            = ["kms:Decrypt", "kms:GenerateDataKey"]
      service_principals = []
      condition = {
        StringEquals         = local.caller_account
        StringEqualsIfExists = { "kms:ViaService" = [local.agentcore_via] }
        ArnEquals            = { "aws:PrincipalArn" = [local.role_arns["gateway"]] }
        StringLike           = { (local.gateway_context) = [local.gateway_arn] }
      }
    },
    {
      sid                = "GatewayKeyDescribeAndGrant"
      actions            = ["kms:DescribeKey"]
      service_principals = []
      condition = {
        StringEquals         = local.caller_account
        StringEqualsIfExists = { "kms:ViaService" = [local.agentcore_via] }
        ArnEquals            = { "aws:PrincipalArn" = [local.role_arns["gateway"]] }
      }
    },
    {
      sid                = "GatewayKeyGrant"
      actions            = ["kms:CreateGrant"]
      service_principals = []
      condition = {
        StringEquals                = merge(local.caller_account, { "kms:GrantConstraintType" = ["EncryptionContextSubset"] })
        StringEqualsIfExists        = { "kms:ViaService" = [local.agentcore_via] }
        ArnEquals                   = { "aws:PrincipalArn" = [local.role_arns["gateway"]] }
        "ForAllValues:StringEquals" = { "kms:GrantOperations" = ["Decrypt", "GenerateDataKey"] }
        StringLike                  = { (local.gateway_context) = [local.gateway_arn] }
      }
    },
    {
      sid                = "QuotaTableUsers"
      actions            = ["kms:Decrypt", "kms:GenerateDataKey"]
      service_principals = []
      condition = {
        StringEquals = merge(local.caller_account, { "kms:ViaService" = [local.dynamodb_via] })
        ArnEquals    = { "aws:PrincipalArn" = [local.role_arns["api"]] }
      }
    },
  ]
}

module "kms_key" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/kms-key?ref=v1.0.0"

  context          = var.context
  region_code      = var.region_code
  env_type         = var.env_type
  alias_descriptor = var.descriptor
  name_tag         = true

  description          = "Main CMK of ${var.context} ${var.descriptor} backend (${var.env_type})"
  deletion_window_days = var.kms_deletion_window_days
  policy_id            = local.key_name
  custom_statements    = local.key_statements
  via_services         = []
  service_producers    = []
}

# The key policy limits publishing to the alarms of this backend; the topic policy allows the account alarms.
module "sns_topic" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/sns-topic?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-alerts"

  kms_key_id           = module.kms_key.key_arn
  policy_id            = "AlertsTopicPolicy"
  allow_account_alarms = true
  email_endpoint       = var.support_email == "" ? null : var.support_email
}

# No alarm here: the scheduler unit creates it, with both the alarm and the OK actions.
module "dead_letter_queue" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/sqs-queue?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${var.descriptor}-dlq"

  kms_key_id        = module.kms_key.key_arn
  retention_seconds = 1209600
  policy_id         = "DeadLetterQueuePolicy"
}

# Counterpart of aws/cloudformation/templates/nested/agent.yaml: guardrail, calculation tool and gateway. The harness
# and its endpoint are in harness.tf.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  suffix     = data.aws_partition.current.dns_suffix

  name_scope      = "${var.region_code}-${var.context}-${var.descriptor}"
  boundary_arn    = "arn:${local.partition}:iam::${local.account_id}:policy/${var.permissions_boundary_name}"
  api_role_arn    = "arn:${local.partition}:iam::${local.account_id}:role/iamr-${local.name_scope}-api-${var.env_type}"
  agentcore_arn   = "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account_id}"
  tool_name       = "fnc-${local.name_scope}-calc-tool-${var.env_type}"
  service_account = { "aws:SourceAccount" = local.account_id }

  # Guardrail content. A change of the messages or of these publishes a new version (see its description).
  content_filters = {
    SEXUAL        = { input = "HIGH", output = "HIGH" }
    VIOLENCE      = { input = "HIGH", output = "HIGH" }
    HATE          = { input = "HIGH", output = "HIGH" }
    INSULTS       = { input = "HIGH", output = "HIGH" }
    MISCONDUCT    = { input = "HIGH", output = "HIGH" }
    PROMPT_ATTACK = { input = "HIGH", output = "NONE" }
  }
  blocked_pii_types  = ["EMAIL", "PHONE", "NAME", "ADDRESS", "CREDIT_DEBIT_CARD_NUMBER", "AWS_ACCESS_KEY"]
  blocked_pii_action = "BLOCK"
  guardrail_hash = substr(sha256(jsonencode({
    messages = var.blocked_messages
    content  = local.content_filters
    pii      = local.blocked_pii_types
    action   = local.blocked_pii_action
  })), 0, 12)
}

resource "aws_bedrock_guardrail" "this" {
  name                      = "bdrg-${local.name_scope}-${var.env_type}"
  description               = "Content filters, prompt attack filter and personal data blocking of the calculator"
  blocked_input_messaging   = var.blocked_messages.input
  blocked_outputs_messaging = var.blocked_messages.output
  kms_key_arn               = var.kms_key_arn

  content_policy_config {
    dynamic "filters_config" {
      for_each = local.content_filters
      content {
        type            = filters_config.key
        input_strength  = filters_config.value.input
        output_strength = filters_config.value.output
      }
    }
  }

  sensitive_information_policy_config {
    dynamic "pii_entities_config" {
      for_each = local.blocked_pii_types
      content {
        type   = pii_entities_config.value
        action = local.blocked_pii_action
      }
    }
  }
}

# A version is immutable and its description forces a new one. The hash is in the description, not in
# `replace_triggered_by`, so a run cut after the guardrail update still plans the version in the next run. The old
# version stays in AWS (the API uses it until its unit is applied) and goes with the guardrail.
resource "aws_bedrock_guardrail_version" "this" {
  guardrail_arn = aws_bedrock_guardrail.this.guardrail_arn
  description   = "Calculator guardrail, content ${local.guardrail_hash}"
  skip_destroy  = true

  lifecycle {
    create_before_destroy = true
  }
}

# Calculation tool: invoked only by the gateway role. No URL, event source, permission or reserved concurrency.
resource "aws_cloudwatch_log_group" "tool" {
  name              = "/aws/lambda/${local.tool_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

resource "aws_iam_role" "tool" {
  name                 = "iamr-${local.name_scope}-calc-tool-${var.env_type}"
  description          = "Execution role of the calculation tool function (${var.env_type})"
  max_session_duration = 3600
  permissions_boundary = local.boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = local.service_account }
    }]
  })
}

resource "aws_iam_role_policy" "tool" {
  name = "iamp-${local.name_scope}-calc-tool-${var.env_type}"
  role = aws_iam_role.tool.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteOwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${aws_cloudwatch_log_group.tool.name}:*"
      },
      # The network interface actions of a function in a VPC have no resource-level scope.
      {
        Sid    = "ManageNetworkInterfaces"
        Effect = "Allow"
        Action = [
          "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
          "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_lambda_function" "tool" {
  function_name    = local.tool_name
  description      = "Deterministic calculation tool called by the AgentCore gateway"
  role             = aws_iam_role.tool.arn
  runtime          = "python3.14"
  architectures    = ["arm64"]
  handler          = "calc_tool.handler.lambda_handler"
  memory_size      = 128
  timeout          = 5
  s3_bucket        = var.artifact.bucket
  s3_key           = var.artifact.key
  source_code_hash = var.artifact.sha256_b64

  tracing_config {
    mode = "PassThrough"
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.tool.name
  }

  vpc_config {
    subnet_ids         = var.private_subnet_ids
    security_group_ids = [var.tool_security_group_id]
  }

  depends_on = [aws_iam_role_policy.tool]
}

module "tool_alarm" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/cloudwatch-alarm?ref=v0.11.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type

  alarms = {
    tool_errors = {
      descriptor          = "${var.descriptor}-tool-errors"
      description         = "The calculation tool function returned errors"
      comparison_operator = "GreaterThanThreshold"
      threshold           = 0
      evaluation_periods  = 1
      treat_missing_data  = "notBreaching"
      metric = {
        namespace   = "AWS/Lambda"
        metric_name = "Errors"
        statistic   = "Sum"
        period      = 300
        dimensions  = { FunctionName = aws_lambda_function.tool.function_name }
      }
    }
  }
  alarm_action_arns = [var.alert_topic_arn]
  ok_action_arns    = [var.alert_topic_arn]
}

# Gateway: IAM authorization, key-encrypted, one Lambda target.
resource "aws_iam_role" "gateway" {
  name                 = "iamr-${local.name_scope}-gateway-${var.env_type}"
  description          = "Service role of the AgentCore gateway (${var.env_type})"
  max_session_duration = 3600
  permissions_boundary = local.boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "bedrock-agentcore.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = local.service_account
        ArnLike      = { "aws:SourceArn" = "${local.agentcore_arn}:gateway/*" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "gateway" {
  name = "iamp-${local.name_scope}-gateway-${var.env_type}"
  role = aws_iam_role.gateway.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InvokeToolFunction"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.tool.arn
      },
      # The service calls the key with this role, without kms:ViaService (bounded by the key policy).
      {
        Sid       = "UseKeyForGateway"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = var.kms_key_arn
        Condition = { StringEqualsIfExists = { "kms:ViaService" = "bedrock-agentcore.${local.region}.${local.suffix}" } }
      },
      {
        Sid      = "GrantKeyToGateway"
        Effect   = "Allow"
        Action   = "kms:CreateGrant"
        Resource = var.kms_key_arn
        Condition = {
          StringEquals         = { "kms:GrantConstraintType" = "EncryptionContextSubset" }
          StringEqualsIfExists = { "kms:ViaService" = "bedrock-agentcore.${local.region}.${local.suffix}" }
          # CreateGrant requires Operations, so ForAllValues cannot match an empty set.
          "ForAllValues:StringEquals" = { "kms:GrantOperations" = ["Decrypt", "GenerateDataKey"] }
          StringLike = {
            "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn" = "${local.agentcore_arn}:gateway/agcg-${local.name_scope}-*-${var.env_type}-*"
          }
        }
      },
    ]
  })
}

# `CreateGateway` uses the key with the new role and the provider does not retry that refusal. Built in, so no new
# provider, and it only runs when the resource is created. A failed sleep does not taint it: the plan guard would
# refuse the replacement.
resource "terraform_data" "gateway_iam_wait" {
  provisioner "local-exec" {
    command    = "sleep 60"
    on_failure = continue
  }

  depends_on = [aws_iam_role_policy.gateway]
}

resource "aws_bedrockagentcore_gateway" "this" {
  name            = "agcg-${local.name_scope}-calc-${var.env_type}"
  description     = "Gateway of the deterministic calculation tool"
  protocol_type   = "MCP"
  authorizer_type = "AWS_IAM"
  role_arn        = aws_iam_role.gateway.arn
  kms_key_arn     = var.kms_key_arn

  depends_on = [terraform_data.gateway_iam_wait]
}

resource "aws_bedrockagentcore_gateway_target" "this" {
  gateway_identifier = aws_bedrockagentcore_gateway.this.gateway_id
  name               = "agct-${local.name_scope}-calc-${var.env_type}"
  description        = "Lambda target with the calculate tool"

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.tool.arn

        tool_schema {
          inline_payload {
            name        = "calculate"
            description = "Exact decimal arithmetic with the operations add, sub, mul and div"

            input_schema {
              type = "object"

              property {
                name        = "a"
                type        = "string"
                description = "First operand as a decimal string"
                required    = true
              }
              property {
                name        = "b"
                type        = "string"
                description = "Second operand as a decimal string"
                required    = true
              }
              property {
                name        = "operation"
                type        = "string"
                description = "Operation: add, sub, mul or div"
                required    = true
              }
            }
          }
        }
      }
    }
  }

  depends_on = [aws_iam_role_policy.gateway]
}

# The api role belongs to the next unit, so the Allow names the account narrowed to that role, and the Deny closes
# the gateway to every other principal, the deploy role included.
resource "aws_bedrockagentcore_resource_policy" "gateway" {
  resource_arn = aws_bedrockagentcore_gateway.this.gateway_arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "InvokeGatewayOnlyForTheApiRole"
        Effect    = "Allow"
        Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
        Action    = "bedrock-agentcore:InvokeGateway"
        Resource  = aws_bedrockagentcore_gateway.this.gateway_arn
        Condition = { ArnEquals = { "aws:PrincipalArn" = local.api_role_arn } }
      },
      {
        Sid       = "DenyInvokeGatewayToEveryoneElse"
        Effect    = "Deny"
        Principal = "*"
        Action    = "bedrock-agentcore:InvokeGateway"
        Resource  = aws_bedrockagentcore_gateway.this.gateway_arn
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.api_role_arn } }
      },
    ]
  })
}

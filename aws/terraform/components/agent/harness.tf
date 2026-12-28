# AgentCore harness in VPC mode (no tools, memory off) and its `live` endpoint. The unit is applied after
# platform/network, so the image endpoints, routes and rules exist when the harness is created.

locals {
  harness_name  = "agch_${var.region_code}_${var.context}_${var.descriptor}_${var.env_type}"
  endpoint_name = "live"
  runtime_id    = aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].agent_runtime_id
  runtime_logs  = "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/aws/bedrock-agentcore/runtimes/${local.runtime_id}-*"
}

resource "aws_iam_role" "harness" {
  name                 = "iamr-${local.name_scope}-harness-${var.env_type}"
  description          = "Execution role of the AgentCore harness (${var.env_type})"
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
        ArnLike      = { "aws:SourceArn" = ["${local.agentcore_arn}:harness/*", "${local.agentcore_arn}:runtime/*"] }
      }
    }]
  })
}

resource "aws_iam_role_policy" "harness" {
  name = "iamp-${local.name_scope}-harness-${var.env_type}"
  role = aws_iam_role.harness.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "InvokeModel"
        Effect = "Allow"
        Action = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
        Resource = concat(
          ["arn:${local.partition}:bedrock:${local.region}:${local.account_id}:inference-profile/${var.inference_profile_id}"],
          # The Regions of the geographic profile.
          [for r in ["us-east-1", local.region, "us-west-2"] : "arn:${local.partition}:bedrock:${r}::foundation-model/${var.model_id}"],
        )
      },
      {
        Sid      = "ApplyGuardrail"
        Effect   = "Allow"
        Action   = "bedrock:ApplyGuardrail"
        Resource = aws_bedrock_guardrail.this.guardrail_arn
      },
      {
        Sid       = "DecryptGuardrailThroughBedrock"
        Effect    = "Allow"
        Action    = "kms:Decrypt"
        Resource  = var.kms_key_arn
        Condition = { StringEquals = { "kms:ViaService" = "bedrock.${local.region}.${local.suffix}" } }
      },
      {
        Sid      = "PullHarnessImage"
        Effect   = "Allow"
        Action   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
        Resource = "arn:${local.partition}:ecr:${local.region}:*:repository/harness-*"
      },
      # No resource type exists for the authorization token.
      {
        Sid      = "GetRegistryToken"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
      # PutMetricData has no resource type; the namespace condition is the scope.
      {
        Sid       = "PublishRuntimeMetrics"
        Effect    = "Allow"
        Action    = "cloudwatch:PutMetricData"
        Resource  = "*"
        Condition = { StringEquals = { "cloudwatch:namespace" = "bedrock-agentcore" } }
      },
      {
        Sid      = "DenyAssumeRole"
        Effect   = "Deny"
        Action   = "sts:AssumeRole"
        Resource = "*"
      },
    ]
  })
}

resource "aws_bedrockagentcore_harness" "this" {
  # Underscores are imposed by the service; a name change replaces the harness.
  harness_name       = local.harness_name
  execution_role_arn = aws_iam_role.harness.arn

  model {
    bedrock_model_config {
      model_id    = var.inference_profile_id
      api_format  = "converse_stream"
      temperature = 0
      max_tokens  = var.harness_max_tokens_per_call
      # The guardrail on every model call.
      additional_params = jsonencode({
        guardrailConfig = {
          guardrailIdentifier = aws_bedrock_guardrail.this.guardrail_id
          guardrailVersion    = aws_bedrock_guardrail_version.this.version
        }
      })
    }
  }

  # Required by the provider; the application sends its own prompt on every call.
  system_prompt {
    text = "This agent supports the calculator service."
  }

  environment {
    agentcore_runtime_environment {
      lifecycle_configuration = [{
        idle_runtime_session_timeout = 60
        max_lifetime                 = 300
      }]

      network_configuration {
        network_mode = "VPC"

        network_mode_config {
          security_groups = [var.harness_security_group_id]
          subnets         = var.private_subnet_ids
        }
      }
    }
  }

  # "false" keeps prompts and answers out of the runtime log group.
  environment_variables = {
    OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT = "false"
  }

  memory {
    disabled {}
  }

  # No tools are declared: the allow list holds only an inert name, so it names no built-in tool.
  allowed_tools   = ["none"]
  max_iterations  = 2
  max_tokens      = var.harness_max_tokens_per_invocation
  timeout_seconds = 12

  # The provider does not retry for missing permissions.
  depends_on = [aws_iam_role_policy.harness]
}

# Created before the endpoint, so the service never creates this group without the key or a retention.
resource "aws_cloudwatch_log_group" "harness" {
  name              = "/aws/bedrock-agentcore/runtimes/${local.runtime_id}-${local.endpoint_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

# After the harness: the runtime id exists only then.
resource "aws_iam_role_policy" "harness_logs" {
  name = "iamp-${local.name_scope}-harness-logs-${var.env_type}"
  role = aws_iam_role.harness.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteRuntimeLogs"
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = [local.runtime_logs, "${local.runtime_logs}:log-stream:*"]
    }]
  })
}

# `aws` exports no harness version: it is read through Cloud Control. With pending changes the read waits until the
# apply, after the harness update.
data "aws_cloudcontrolapi_resource" "harness" {
  type_name  = "AWS::BedrockAgentCore::Harness"
  identifier = aws_bedrockagentcore_harness.this.arn

  depends_on = [aws_bedrockagentcore_harness.this]
}

resource "awscc_bedrockagentcore_harness_endpoint" "this" {
  harness_id    = aws_bedrockagentcore_harness.this.harness_id
  endpoint_name = local.endpoint_name
  description   = "Live endpoint of the harness"
  # Always written: an omitted value keeps the previous version.
  target_version = tostring(jsondecode(data.aws_cloudcontrolapi_resource.harness.properties).Version)

  # This provider has no default tags. It does not read the target version back: the scripts compare it.
  tags = [for k in sort(keys(var.mandatory_tags)) : { key = k, value = var.mandatory_tags[k] }]

  depends_on = [aws_cloudwatch_log_group.harness, aws_iam_role_policy.harness_logs]
}

# Counterpart of aws/cloudformation/templates/nested/api.yaml: function, role, logs, alarms and saved queries. The REST
# API, the domain and the DNS contract are in rest_api.tf. The quota table belongs to platform/data.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  suffix     = data.aws_partition.current.dns_suffix

  name_scope    = "${var.region_code}-${var.context}-${var.descriptor}"
  function_name = "fnc-${local.name_scope}-api-${var.env_type}"
  api_name      = "apig-${local.name_scope}-${var.env_type}"
}

resource "aws_cloudwatch_log_group" "function" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

# A raw role: the function block adds ec2:DescribeSubnets to a function in a VPC.
resource "aws_iam_role" "api" {
  name                 = "iamr-${local.name_scope}-api-${var.env_type}"
  description          = "Execution role of the API function (${var.env_type})"
  max_session_duration = 3600
  permissions_boundary = "arn:${local.partition}:iam::${local.account_id}:policy/${var.permissions_boundary_name}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "api" {
  name = "iamp-${local.name_scope}-api-${var.env_type}"
  role = aws_iam_role.api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "InvokeHarness"
          Effect   = "Allow"
          Action   = ["bedrock-agentcore:InvokeHarness", "bedrock-agentcore:InvokeAgentRuntime"]
          Resource = [var.harness_arn, var.harness_endpoint_arn]
        },
        {
          Sid      = "InvokeGateway"
          Effect   = "Allow"
          Action   = "bedrock-agentcore:InvokeGateway"
          Resource = var.gateway_arn
        },
        {
          Sid      = "ApplyGuardrail"
          Effect   = "Allow"
          Action   = "bedrock:ApplyGuardrail"
          Resource = var.guardrail_arn
        },
        {
          Sid      = "ReadAndWriteQuotaTable"
          Effect   = "Allow"
          Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
          Resource = var.table_arn
        },
        {
          Sid       = "UseKeyForQuotaTable"
          Effect    = "Allow"
          Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
          Resource  = var.kms_key_arn
          Condition = { StringEquals = { "kms:ViaService" = "dynamodb.${local.region}.${local.suffix}" } }
        },
        {
          Sid       = "UseKeyForGuardrail"
          Effect    = "Allow"
          Action    = "kms:Decrypt"
          Resource  = var.kms_key_arn
          Condition = { StringEquals = { "kms:ViaService" = "bedrock.${local.region}.${local.suffix}" } }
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
        {
          Sid      = "WriteOwnLogs"
          Effect   = "Allow"
          Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
          Resource = "arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${aws_cloudwatch_log_group.function.name}:*"
        },
      ],
      [for statement in [{
        Sid      = "XRayTracing"
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      }] : statement if var.enable_xray],
    )
  })
}

# Private subnets, no reserved concurrency (bounded by the stage throttle and the per-user quota), invoked only by the
# API. The environment holds names and ids only.
resource "aws_lambda_function" "api" {
  function_name    = local.function_name
  role             = aws_iam_role.api.arn
  runtime          = "python3.14"
  architectures    = ["arm64"]
  handler          = "nl_api.handler.lambda_handler"
  memory_size      = 512
  timeout          = 28
  s3_bucket        = var.artifact.bucket
  s3_key           = var.artifact.key
  source_code_hash = var.artifact.sha256_b64

  tracing_config {
    mode = var.enable_xray ? "Active" : "PassThrough"
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.function.name
  }

  vpc_config {
    subnet_ids         = var.private_subnet_ids
    security_group_ids = [var.api_security_group_id]
  }

  environment {
    variables = {
      ENV_TYPE              = var.env_type
      QUOTA_TABLE_NAME      = var.table_name
      HARNESS_ARN           = var.harness_arn
      HARNESS_ENDPOINT_NAME = var.harness_endpoint_name
      GUARDRAIL_ID          = var.guardrail_id
      GUARDRAIL_VERSION     = var.guardrail_version
      GATEWAY_URL           = var.gateway_url
      GATEWAY_TOOL_NAME     = var.gateway_tool_name
      CORS_ALLOWED_ORIGIN   = var.web_origin
      COGNITO_APP_CLIENT_ID = var.cognito_app_client_id
      QUOTA_BURST_LIMIT     = tostring(var.quota_burst_limit)
      QUOTA_DAILY_LIMIT     = tostring(var.quota_daily_limit)
    }
  }

  depends_on = [aws_iam_role_policy.api]
}

# Seven alarms. Every custom metric, dimension set and value is one the function emits.
locals {
  namespace     = "OECalc/NL"
  env_dimension = { EnvType = var.env_type }

  # name, description, namespace, metric and dimensions of the alarms on one metric.
  plain_alarms = {
    api_5xx            = ["api-5xx", "API Gateway returned server errors", "AWS/ApiGateway", "5XXError", { ApiName = aws_api_gateway_rest_api.this.name, Stage = var.env_type }]
    function_errors    = ["api-fnc-errors", "The nl-api function failed", "AWS/Lambda", "Errors", { FunctionName = aws_lambda_function.api.function_name }]
    function_throttles = ["api-fnc-throttles", "The nl-api function was throttled (no reserved concurrency; the account limit is shared)", "AWS/Lambda", "Throttles", { FunctionName = aws_lambda_function.api.function_name }]
    model_throttles    = ["model-throttles", "The model service throttled the calls", local.namespace, "ModelThrottled", local.env_dimension]
    flow_a_mismatch    = ["flow-a-mismatch", "The tool flow answer did not match the tool result", local.namespace, "FlowAMismatch", local.env_dimension]
  }

  # Alarms on the sum of several custom metrics: query id => metric name and dimensions.
  summed_alarms = {
    model_failures = {
      descriptor  = "model-failures"
      description = "The model call failed or its answer could not be extracted"
      threshold   = 1
      label       = "Model failures plus failed extractions"
      result_id   = "failures"
      ids         = ["model", "extraction"]
      queries = {
        model      = { name = "ModelFailure", dimensions = local.env_dimension }
        extraction = { name = "ExtractionFailure", dimensions = local.env_dimension }
      }
    }
    guardrail_spike = {
      descriptor  = "guardrail-spike"
      description = "Many requests were stopped by the guardrail in five minutes"
      threshold   = 10
      label       = "Guardrail interventions"
      result_id   = "interventions"
      ids         = ["tool_input", "tool_output", "model_input", "model_output"]
      queries = {
        for pair in setproduct(["tool", "model"], ["input", "output"]) : "${pair[0]}_${pair[1]}" => {
          name       = "GuardrailInterventions"
          dimensions = merge(local.env_dimension, { Mode = pair[0], Stage = pair[1] })
        }
      }
    }
  }
}

# A local, so the tests read what the alarm block receives (its outputs hold names only).
locals {
  alarm_definitions = merge(
    {
      for key, alarm in local.plain_alarms : key => {
        descriptor          = "${var.descriptor}-${alarm[0]}"
        description         = alarm[1]
        comparison_operator = "GreaterThanOrEqualToThreshold"
        threshold           = 1
        evaluation_periods  = 1
        treat_missing_data  = "notBreaching"
        metric = {
          namespace   = alarm[2]
          metric_name = alarm[3]
          statistic   = "Sum"
          period      = 300
          dimensions  = alarm[4]
        }
        metric_queries = null
      }
    },
    {
      for key, alarm in local.summed_alarms : key => {
        descriptor          = "${var.descriptor}-${alarm.descriptor}"
        description         = alarm.description
        comparison_operator = "GreaterThanOrEqualToThreshold"
        threshold           = alarm.threshold
        evaluation_periods  = 1
        treat_missing_data  = "notBreaching"
        metric              = null
        metric_queries = concat(
          [{
            id          = alarm.result_id
            label       = alarm.label
            return_data = true
            expression  = join(" + ", [for id in alarm.ids : "FILL(${id}, 0)"])
            metric      = null
          }],
          [for id in alarm.ids : {
            id          = id
            label       = null
            return_data = false
            expression  = null
            metric = {
              namespace   = local.namespace
              metric_name = alarm.queries[id].name
              statistic   = "Sum"
              period      = 300
              dimensions  = alarm.queries[id].dimensions
            }
          }],
        )
      }
    },
  )
}

module "alarms" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/cloudwatch-alarm?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type

  alarm_action_arns = [var.alert_topic_arn]
  ok_action_arns    = [var.alert_topic_arn]

  alarms = local.alarm_definitions
}

# Saved Logs Insights queries over the function log group.
resource "aws_cloudwatch_query_definition" "by_request_id" {
  name            = "${var.context}-${var.descriptor}-${var.env_type}/by-request-id"
  log_group_names = [aws_cloudwatch_log_group.function.name]
  query_string    = <<-EOT
    fields @timestamp, level, message, request_id, mode, status_code, error_code
    | filter request_id = "PASTE-THE-REQUEST-ID"
    | sort @timestamp asc
    | limit 200
  EOT
}

resource "aws_cloudwatch_query_definition" "by_mode" {
  name            = "${var.context}-${var.descriptor}-${var.env_type}/by-mode"
  log_group_names = [aws_cloudwatch_log_group.function.name]
  query_string    = <<-EOT
    fields @timestamp, mode, status_code, error_code
    | filter ispresent(mode)
    | stats count(*) as calls by mode, status_code, error_code
    | sort calls desc
  EOT
}

# API component against nested/api.yaml with the dev values. Every provider value is mocked.
# fixtures/api_body.json is the offline SAM output of the template and fixtures/api_policy.json the reference policy of
# the function role, both with fake ids. The body differs from the raw SAM output in two SAM artefacts: the title (SAM
# writes the stack name, which the Name of the API replaces) and the `schema` wrappers it repeats in the preflight.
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
  mock_data "aws_ssm_parameter" {
    defaults = { value = "arn:aws:acm:us-east-2:111122223333:certificate/mocked" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mocked" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-2:111122223333:log-group:mocked" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ai-api-dev" }
  }
  mock_resource "aws_api_gateway_rest_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-2:111122223333:mockedapi" }
  }
  mock_resource "aws_api_gateway_domain_name" {
    defaults = { regional_domain_name = "d-mocked.execute-api.us-east-2.amazonaws.com", regional_zone_id = "ZMOCKED" }
  }
}

variables {
  context                    = "oecalc"
  descriptor                 = "ai"
  region_code                = "useast2"
  env_type                   = "dev"
  permissions_boundary_name  = "iamp-useast2-baseline-boundary-org"
  log_retention_days         = 14
  enable_xray                = false
  api_throttling_rate_limit  = 1
  api_throttling_burst_limit = 2
  quota_burst_limit          = 3
  quota_daily_limit          = 100
  custom_domain_enabled      = true
  web_origin                 = "https://web.example.com,https://alt.example.com"
  api_domain_name            = "ai.web.example.com"
  cognito_user_pool_id       = "us-east-2_mocked"
  cognito_app_client_id      = "mockedclient"
  artifact                   = { bucket = "mocked-bucket", key = "mocked.zip", sha256_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  kms_key_arn                = "arn:aws:kms:us-east-2:111122223333:key/mocked"
  alert_topic_arn            = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ai-alerts-dev"
  private_subnet_ids         = ["subnet-a", "subnet-b"]
  api_security_group_id      = "sg-api"
  table_name                 = "tb-useast2-oecalc-ai-quota-dev"
  table_arn                  = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ai-quota-dev"
  harness_arn                = "arn:aws:bedrock-agentcore:us-east-2:111122223333:harness/agch_mock-0000000000"
  harness_endpoint_arn       = "arn:aws:bedrock-agentcore:us-east-2:111122223333:harness/agch_mock-0000000000/harness-endpoint/live"
  harness_endpoint_name      = "live"
  guardrail_id               = "gr1234567890"
  guardrail_arn              = "arn:aws:bedrock:us-east-2:111122223333:guardrail/gr1234567890"
  guardrail_version          = "2"
  gateway_url                = "https://agcg-calc-mock.gateway.bedrock-agentcore.us-east-2.amazonaws.com/mcp"
  gateway_arn                = "arn:aws:bedrock-agentcore:us-east-2:111122223333:gateway/agcg-calc-mock"
  gateway_tool_name          = "agct-useast2-oecalc-ai-calc-dev___calculate"
}

run "function_matches_the_reference" {
  command = apply

  # Same statements as the reference role, order ignored: nothing more (no ec2:DescribeSubnets, no logs:CreateLogGroup).
  assert {
    condition = jsonencode({ for s in jsondecode(aws_iam_role_policy.api.policy).Statement : s.Sid => s }) == jsonencode(
      { for s in jsondecode(file("tests/fixtures/api_policy.json")).Statement : s.Sid => s }
    )
    error_message = "The function role policy differs from the CloudFormation dev role"
  }

  assert {
    condition = (
      aws_iam_role.api.name == "iamr-useast2-oecalc-ai-api-dev" &&
      aws_iam_role.api.permissions_boundary == "arn:aws:iam::111122223333:policy/iamp-useast2-baseline-boundary-org" &&
      jsondecode(aws_iam_role.api.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "111122223333" &&
      aws_lambda_function.api.role == aws_iam_role.api.arn
    )
    error_message = "Role, boundary and trust"
  }

  assert {
    condition = (
      aws_lambda_function.api.function_name == "fnc-${var.region_code}-${var.context}-${var.descriptor}-api-${var.env_type}" &&
      aws_lambda_function.api.memory_size == 512 &&
      aws_lambda_function.api.timeout == 28 &&
      toset(aws_lambda_function.api.vpc_config[0].subnet_ids) == toset(["subnet-a", "subnet-b"]) &&
      toset(aws_lambda_function.api.vpc_config[0].security_group_ids) == toset(["sg-api"]) &&
      aws_lambda_function.api.environment[0].variables.GUARDRAIL_VERSION == "2" &&
      aws_lambda_function.api.environment[0].variables.CORS_ALLOWED_ORIGIN == var.web_origin &&
      length(aws_lambda_function.api.environment[0].variables) == 12
    )
    error_message = "Function, subnets, security group and environment"
  }

  assert {
    condition = jsonencode(jsondecode(aws_iam_role.api.assume_role_policy)) == jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Action    = "sts:AssumeRole"
        Condition = { StringEquals = { "aws:SourceAccount" = "111122223333" } }
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
      }]
    }) && aws_iam_role.api.max_session_duration == 3600 && aws_iam_role_policy.api.role == aws_iam_role.api.id
    error_message = "Trust, session length and the role that gets the policy"
  }

  assert {
    condition = jsonencode(aws_lambda_function.api.environment[0].variables) == jsonencode({
      CORS_ALLOWED_ORIGIN   = var.web_origin
      COGNITO_APP_CLIENT_ID = "mockedclient"
      ENV_TYPE              = "dev"
      GATEWAY_TOOL_NAME     = "agct-useast2-oecalc-ai-calc-dev___calculate"
      GATEWAY_URL           = var.gateway_url
      GUARDRAIL_ID          = "gr1234567890"
      GUARDRAIL_VERSION     = "2"
      HARNESS_ARN           = var.harness_arn
      HARNESS_ENDPOINT_NAME = "live"
      QUOTA_BURST_LIMIT     = "3"
      QUOTA_DAILY_LIMIT     = "100"
      QUOTA_TABLE_NAME      = "tb-useast2-oecalc-ai-quota-dev"
      }) && (
      aws_lambda_function.api.runtime == "python3.14" &&
      jsonencode(aws_lambda_function.api.architectures) == jsonencode(["arm64"]) &&
      aws_lambda_function.api.handler == "nl_api.handler.lambda_handler" &&
      aws_lambda_function.api.s3_bucket == "mocked-bucket" && aws_lambda_function.api.s3_key == "mocked.zip" &&
      aws_lambda_function.api.source_code_hash == var.artifact.sha256_b64 &&
      aws_lambda_function.api.tracing_config[0].mode == "PassThrough" &&
      aws_lambda_function.api.logging_config[0].log_format == "JSON" &&
      aws_lambda_function.api.logging_config[0].log_group == aws_cloudwatch_log_group.function.name
    )
    error_message = "Environment, runtime, package, tracing and logging of the function"
  }

  assert {
    condition = (
      aws_cloudwatch_log_group.function.name == "/aws/lambda/fnc-useast2-oecalc-ai-api-dev" &&
      aws_cloudwatch_log_group.access.name == "/aws/apigateway/apig-useast2-oecalc-ai-dev" &&
      aws_cloudwatch_log_group.execution.name == "API-Gateway-Execution-Logs_${aws_api_gateway_rest_api.this.id}/dev"
    )
    error_message = "Log group names"
  }

  # Saved queries: the text of each one is in the reference template.
  assert {
    condition = alltrue([
      for query in [aws_cloudwatch_query_definition.by_request_id, aws_cloudwatch_query_definition.by_mode] :
      jsonencode(query.log_group_names) == jsonencode([aws_cloudwatch_log_group.function.name]) && strcontains(
        replace(file("../../../cloudformation/templates/nested/api.yaml"), "/(?m)^ +/", ""),
        trimspace(query.query_string)
      )
      ]) && (
      aws_cloudwatch_query_definition.by_request_id.name == "oecalc-ai-dev/by-request-id" &&
      aws_cloudwatch_query_definition.by_mode.name == "oecalc-ai-dev/by-mode"
    )
    error_message = "Saved queries"
  }

  assert {
    condition = alltrue([
      for group in [aws_cloudwatch_log_group.function, aws_cloudwatch_log_group.access, aws_cloudwatch_log_group.execution] :
      group.kms_key_id == var.kms_key_arn && group.retention_in_days == 14
    ])
    error_message = "Every log group uses the environment key and 14 days"
  }

  assert {
    condition = jsonencode(sort(values(module.alarms.alarm_names))) == jsonencode([
      for name in ["api-5xx", "api-fnc-errors", "api-fnc-throttles", "flow-a-mismatch", "guardrail-spike", "model-failures", "model-throttles"] :
      "alrm-useast2-oecalc-ai-${name}-dev"
    ])
    error_message = "Seven alarms with the reference names"
  }

  # Alarms on one metric: threshold, namespace, metric and dimensions.
  assert {
    condition = jsonencode({
      for key, a in local.alarm_definitions : key => [a.threshold, a.metric.namespace, a.metric.metric_name, a.metric.dimensions]
      if a.metric != null
      }) == jsonencode({
      api_5xx            = [1, "AWS/ApiGateway", "5XXError", { ApiName = "apig-useast2-oecalc-ai-dev", Stage = "dev" }]
      flow_a_mismatch    = [1, "OECalc/NL", "FlowAMismatch", { EnvType = "dev" }]
      function_errors    = [1, "AWS/Lambda", "Errors", { FunctionName = "fnc-useast2-oecalc-ai-api-dev" }]
      function_throttles = [1, "AWS/Lambda", "Throttles", { FunctionName = "fnc-useast2-oecalc-ai-api-dev" }]
      model_throttles    = [1, "OECalc/NL", "ModelThrottled", { EnvType = "dev" }]
    })
    error_message = "Alarms on one metric"
  }

  # Summed alarms: threshold, expression and every summed metric with its dimensions.
  assert {
    condition = jsonencode({
      for key, a in local.alarm_definitions : key => concat(
        [a.threshold, one([for q in a.metric_queries : q.expression if q.return_data])],
        [for q in a.metric_queries : [q.id, q.metric.namespace, q.metric.metric_name, q.metric.dimensions] if !q.return_data],
      )
      if a.metric == null
      }) == jsonencode({
      guardrail_spike = concat(
        [10, "FILL(tool_input, 0) + FILL(tool_output, 0) + FILL(model_input, 0) + FILL(model_output, 0)"],
        [for pair in [["tool", "input"], ["tool", "output"], ["model", "input"], ["model", "output"]] :
        ["${pair[0]}_${pair[1]}", "OECalc/NL", "GuardrailInterventions", { EnvType = "dev", Mode = pair[0], Stage = pair[1] }]],
      )
      model_failures = [
        1, "FILL(model, 0) + FILL(extraction, 0)",
        ["model", "OECalc/NL", "ModelFailure", { EnvType = "dev" }],
        ["extraction", "OECalc/NL", "ExtractionFailure", { EnvType = "dev" }],
      ]
    })
    error_message = "Summed alarms"
  }

  assert {
    condition = alltrue([
      for a in values(local.alarm_definitions) :
      a.comparison_operator == "GreaterThanOrEqualToThreshold" && a.evaluation_periods == 1 && a.treat_missing_data == "notBreaching" &&
      (a.metric == null ? alltrue([for q in a.metric_queries : q.metric == null ? true : q.metric.statistic == "Sum" && q.metric.period == 300]) :
      a.metric.statistic == "Sum" && a.metric.period == 300)
    ])
    error_message = "Sum over 300 seconds, one period, missing data is not breaching"
  }

  # The block returns names only, so this reads the call: the definitions above and both actions.
  assert {
    condition = var.env_type == "dev" && jsonencode([
      for pair in regexall("(?m)^\\s*([a-z_]+)\\s*=\\s*(.*?)\\s*$", regex("(?ms)^module \"alarms\" \\{(.*?)^\\}", file("main.tf"))[0]) :
      join("=", pair) if pair[0] != "source"
      ]) == jsonencode([
      "context=var.context",
      "region_code=var.region_code",
      "env_type=var.env_type",
      "alarm_action_arns=[var.alert_topic_arn]",
      "ok_action_arns=[var.alert_topic_arn]",
      "alarms=local.alarm_definitions",
    ])
    error_message = "The alarm block must receive these definitions and the alerts topic"
  }
}

run "rest_api_and_contract" {
  command = apply

  assert {
    condition     = jsonencode(jsondecode(aws_api_gateway_rest_api.this.body)) == jsonencode(jsondecode(file("tests/fixtures/api_body.json")))
    error_message = "The body differs from the SAM output of nested/api.yaml"
  }

  assert {
    condition = alltrue(flatten([
      for path, item in jsondecode(aws_api_gateway_rest_api.this.body).paths : [
        for method, operation in item :
        method == "options" ? !can(operation.security) : jsonencode(try(operation.security, null)) == jsonencode([{ CognitoAuth = [] }])
      ]
    ]))
    error_message = "Every method except the preflight needs the Cognito authorizer"
  }

  assert {
    condition     = length(jsondecode(aws_api_gateway_rest_api.this.body)["x-amazon-apigateway-gateway-responses"]) == 8
    error_message = "Eight gateway responses"
  }

  assert {
    condition = (
      aws_api_gateway_rest_api.this.name == "apig-${var.region_code}-${var.context}-${var.descriptor}-${var.env_type}" &&
      jsonencode(aws_api_gateway_rest_api.this.endpoint_configuration[0].types) == jsonencode(["REGIONAL"]) &&
      aws_api_gateway_deployment.this.rest_api_id == aws_api_gateway_rest_api.this.id &&
      aws_api_gateway_stage.this.deployment_id == aws_api_gateway_deployment.this.id &&
      !aws_api_gateway_stage.this.xray_tracing_enabled &&
      aws_api_gateway_stage.this.access_log_settings[0].destination_arn == aws_cloudwatch_log_group.access.arn &&
      strcontains(file("../../../cloudformation/templates/nested/api.yaml"), "Format: '${aws_api_gateway_stage.this.access_log_settings[0].format}'")
    )
    error_message = "API name and type, deployment of the stage, access log"
  }

  assert {
    condition = (
      aws_api_gateway_method_settings.all.method_path == "*/*" &&
      aws_api_gateway_method_settings.all.settings[0].logging_level == "ERROR" &&
      aws_api_gateway_method_settings.all.settings[0].metrics_enabled &&
      aws_api_gateway_method_settings.all.settings[0].throttling_burst_limit == 2 &&
      aws_lambda_permission.api.principal == "apigateway.amazonaws.com" &&
      aws_lambda_permission.api.action == "lambda:InvokeFunction" &&
      aws_lambda_permission.api.function_name == "fnc-${var.region_code}-${var.context}-${var.descriptor}-api-${var.env_type}" &&
      aws_api_gateway_domain_name.this[0].domain_name == "ai.web.example.com" &&
      nonsensitive(aws_api_gateway_domain_name.this[0].regional_certificate_arn) == "arn:aws:acm:us-east-2:111122223333:certificate/mocked" &&
      jsonencode(aws_api_gateway_domain_name.this[0].endpoint_configuration[0].types) == jsonencode(["REGIONAL"]) &&
      aws_api_gateway_base_path_mapping.this[0].api_id == aws_api_gateway_rest_api.this.id &&
      aws_api_gateway_base_path_mapping.this[0].stage_name == "dev"
    )
    error_message = "Method settings, permission, domain and mapping"
  }

  assert {
    condition = (
      aws_api_gateway_rest_api.this.disable_execute_api_endpoint &&
      aws_api_gateway_stage.this.stage_name == "dev" &&
      aws_api_gateway_method_settings.all.settings[0].throttling_rate_limit == 1 &&
      !aws_api_gateway_method_settings.all.settings[0].data_trace_enabled &&
      aws_lambda_permission.api.source_arn == "arn:aws:execute-api:us-east-2:111122223333:mockedapi/*/POST/calculate" &&
      aws_api_gateway_domain_name.this[0].security_policy == "TLS_1_2" &&
      data.aws_ssm_parameter.certificate[0].name == "/oecalc/dev/ai-certificate-arn"
    )
    error_message = "Stage, throttle, permission and domain"
  }

  assert {
    condition = (
      aws_ssm_parameter.dns_name.name == "/oecalc/dev/api-backends/ai/dns-name" &&
      aws_ssm_parameter.dns_name.type == "String" &&
      nonsensitive(aws_ssm_parameter.dns_name.value) == "d-mocked.execute-api.us-east-2.amazonaws.com" &&
      aws_ssm_parameter.hosted_zone_id.name == "/oecalc/dev/api-backends/ai/hosted-zone-id" &&
      nonsensitive(aws_ssm_parameter.hosted_zone_id.value) == "ZMOCKED"
    )
    error_message = "DNS contract parameters"
  }

  # Order is not visible in a plan: read from the sources.
  assert {
    condition     = aws_api_gateway_stage.this.stage_name != "" && can(regex("(?m)^  depends_on = \\[aws_cloudwatch_log_group\\.execution\\]$", regex("(?ms)^resource \"aws_api_gateway_stage\" \"this\" \\{(.*?)^\\}", file("rest_api.tf"))[0]))
    error_message = "The stage must wait for the execution log group"
  }

  assert {
    condition     = aws_api_gateway_stage.this.stage_name != "" && can(regex("(?m)^  depends_on = \\[aws_api_gateway_method_settings\\.all\\]$", regex("(?ms)^resource \"aws_api_gateway_base_path_mapping\" \"this\" \\{(.*?)^\\}", file("rest_api.tf"))[0]))
    error_message = "The domain mapping must wait for the throttle settings"
  }
}

# A mocked provider never replaces a resource, so these read the trigger that the real provider replaces on: the hash
# of the body and nothing else, with the new deployment created before the old one is deleted.
run "a_new_guardrail_version_keeps_the_body" {
  command = apply

  variables {
    guardrail_version = "3"
  }

  assert {
    condition = (
      jsonencode(jsondecode(aws_api_gateway_rest_api.this.body)) == jsonencode(jsondecode(file("tests/fixtures/api_body.json"))) &&
      jsonencode(aws_api_gateway_deployment.this.triggers) == jsonencode({ body = sha1(aws_api_gateway_rest_api.this.body) })
    )
    error_message = "A change outside the body must not change the body or the trigger"
  }
}

run "a_body_change_changes_the_trigger" {
  command = apply

  variables {
    web_origin = "https://other.example.com"
  }

  assert {
    condition = (
      jsonencode(jsondecode(aws_api_gateway_rest_api.this.body)) != jsonencode(jsondecode(file("tests/fixtures/api_body.json"))) &&
      jsonencode(aws_api_gateway_deployment.this.triggers) == jsonencode({ body = sha1(aws_api_gateway_rest_api.this.body) }) &&
      can(regex("(?ms)^resource \"aws_api_gateway_deployment\" \"this\" \\{[^}]*\\}\\s*lifecycle \\{\\s*create_before_destroy = true", file("rest_api.tf")))
    )
    error_message = "The trigger must follow the body, new deployment first"
  }
}

run "empty_run_values_are_refused" {
  command = plan

  variables {
    web_origin            = ""
    cognito_user_pool_id  = ""
    cognito_app_client_id = ""
  }

  expect_failures = [var.web_origin, var.cognito_user_pool_id, var.cognito_app_client_id]
}

run "without_the_custom_domain_the_contract_says_none" {
  command = apply

  variables {
    custom_domain_enabled = false
    api_domain_name       = ""
  }

  assert {
    condition = (
      length(aws_api_gateway_domain_name.this) == 0 && length(aws_api_gateway_base_path_mapping.this) == 0 &&
      nonsensitive(aws_ssm_parameter.dns_name.value) == "none" && nonsensitive(aws_ssm_parameter.hosted_zone_id.value) == "none"
    )
    error_message = "No domain and both parameters say none"
  }
}

# Agent component against nested/agent.yaml and the saved dev settings. Every provider is mocked.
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
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  override_resource {
    target = aws_iam_role.tool
    values = { arn = "arn:aws:iam::111122223333:role/tool" }
  }
  override_resource {
    target = aws_iam_role.gateway
    values = { arn = "arn:aws:iam::111122223333:role/gateway" }
  }
  override_resource {
    target = aws_iam_role.harness
    values = { arn = "arn:aws:iam::111122223333:role/harness" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ai-calc-tool-dev" }
  }
  mock_resource "aws_bedrock_guardrail" {
    defaults = { guardrail_id = "gr1234567890", guardrail_arn = "arn:aws:bedrock:us-east-2:111122223333:guardrail/gr1234567890" }
  }
  mock_resource "aws_bedrock_guardrail_version" {
    defaults = { version = "7" }
  }
  mock_resource "aws_bedrockagentcore_gateway" {
    defaults = {
      gateway_id  = "agcg-calc-abc"
      gateway_arn = "arn:aws:bedrock-agentcore:us-east-2:111122223333:gateway/agcg-calc-abc"
      gateway_url = "https://agcg-calc-abc.gateway.bedrock-agentcore.us-east-2.amazonaws.com/mcp"
    }
  }
  mock_resource "aws_bedrockagentcore_harness" {
    defaults = {
      arn         = "arn:aws:bedrock-agentcore:us-east-2:111122223333:harness/agch_abc-abcde12345"
      harness_id  = "agch_abc-abcde12345"
      environment = { agentcore_runtime_environment = { agent_runtime_id = "harness_agch-xyz" } }
    }
  }
  mock_data "aws_cloudcontrolapi_resource" {
    defaults = { properties = "{\"Version\":\"3\"}" }
  }
}

mock_provider "awscc" {}

variables {
  context                           = "oecalc"
  descriptor                        = "ai"
  region_code                       = "useast2"
  env_type                          = "dev"
  mandatory_tags                    = { "team-owner" = "nube-segura", "project-name" = "over-engineered-calculator", "app-name" = "ai-calculator", "repo-name" = "over-engineered-simple-calculator-ai-version", "env-type" = "dev" }
  permissions_boundary_name         = "iamp-useast2-baseline-boundary-org"
  log_retention_days                = 14
  kms_key_arn                       = "arn:aws:kms:us-east-2:111122223333:key/mock"
  alert_topic_arn                   = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ai-alerts-dev"
  private_subnet_ids                = ["subnet-a", "subnet-b"]
  harness_security_group_id         = "sg-harness"
  tool_security_group_id            = "sg-tool"
  artifact                          = { bucket = "mock-bucket", key = "mock.zip", sha256_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  model_id                          = "amazon.nova-2-lite-v1:0"
  inference_profile_id              = "us.amazon.nova-2-lite-v1:0"
  harness_max_tokens_per_call       = 256
  harness_max_tokens_per_invocation = 512
}

run "tool_and_gateway_match_the_reference" {
  command = apply

  assert {
    condition = jsonencode(jsondecode(aws_iam_role_policy.tool.policy).Statement) == jsonencode([
      { Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Effect = "Allow", Resource = "arn:aws:logs:us-east-2:111122223333:log-group:/aws/lambda/fnc-useast2-oecalc-ai-calc-tool-dev:*", Sid = "WriteOwnLogs" },
      { Action = ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"], Effect = "Allow", Resource = "*", Sid = "ManageNetworkInterfaces" },
    ])
    error_message = "Tool role policy"
  }

  assert {
    condition = jsonencode(jsondecode(aws_iam_role_policy.gateway.policy).Statement) == jsonencode([
      { Action = "lambda:InvokeFunction", Effect = "Allow", Resource = "arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ai-calc-tool-dev", Sid = "InvokeToolFunction" },
      { Action = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Condition = { StringEqualsIfExists = { "kms:ViaService" = "bedrock-agentcore.us-east-2.amazonaws.com" } }, Effect = "Allow", Resource = var.kms_key_arn, Sid = "UseKeyForGateway" },
      { Action = "kms:CreateGrant", Condition = {
        "ForAllValues:StringEquals" = { "kms:GrantOperations" = ["Decrypt", "GenerateDataKey"] }
        StringEquals                = { "kms:GrantConstraintType" = "EncryptionContextSubset" }
        StringEqualsIfExists        = { "kms:ViaService" = "bedrock-agentcore.us-east-2.amazonaws.com" }
        StringLike                  = { "kms:EncryptionContext:aws:bedrock-agentcore-gateway:arn" = "arn:aws:bedrock-agentcore:us-east-2:111122223333:gateway/agcg-useast2-oecalc-ai-*-dev-*" }
      }, Effect = "Allow", Resource = var.kms_key_arn, Sid = "GrantKeyToGateway" },
    ])
    error_message = "Gateway role policy"
  }

  assert {
    condition = (
      jsonencode(jsondecode(aws_iam_role.tool.assume_role_policy).Statement) == jsonencode([{ Action = "sts:AssumeRole", Condition = { StringEquals = { "aws:SourceAccount" = "111122223333" } }, Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" } }]) &&
      jsonencode(jsondecode(aws_iam_role.gateway.assume_role_policy).Statement) == jsonencode([{ Action = "sts:AssumeRole", Condition = { ArnLike = { "aws:SourceArn" = "arn:aws:bedrock-agentcore:us-east-2:111122223333:gateway/*" }, StringEquals = { "aws:SourceAccount" = "111122223333" } }, Effect = "Allow", Principal = { Service = "bedrock-agentcore.amazonaws.com" } }]) &&
      alltrue([for r in [aws_iam_role.tool, aws_iam_role.gateway] : r.permissions_boundary == "arn:aws:iam::111122223333:policy/iamp-useast2-baseline-boundary-org" && r.max_session_duration == 3600]) &&
      aws_iam_role.tool.name == "iamr-useast2-oecalc-ai-calc-tool-dev" && aws_iam_role.gateway.name == "iamr-useast2-oecalc-ai-gateway-dev"
    )
    error_message = "Trust, boundary and names of the tool and gateway roles"
  }

  assert {
    condition = (
      aws_bedrockagentcore_gateway.this.name == "agcg-useast2-oecalc-ai-calc-dev" && aws_bedrockagentcore_gateway.this.protocol_type == "MCP" &&
      aws_bedrockagentcore_gateway.this.authorizer_type == "AWS_IAM" && aws_bedrockagentcore_gateway.this.kms_key_arn == var.kms_key_arn &&
      aws_bedrockagentcore_gateway_target.this.name == "agct-useast2-oecalc-ai-calc-dev" &&
      length(aws_bedrockagentcore_gateway_target.this.credential_provider_configuration[0].gateway_iam_role) == 1 &&
      aws_bedrockagentcore_gateway_target.this.target_configuration[0].mcp[0].lambda[0].tool_schema[0].inline_payload[0].name == "calculate" &&
      jsonencode(sort([for p in aws_bedrockagentcore_gateway_target.this.target_configuration[0].mcp[0].lambda[0].tool_schema[0].inline_payload[0].input_schema[0].property : "${p.name}:${p.type}:${p.required}"])) == jsonencode(["a:string:true", "b:string:true", "operation:string:true"])
    )
    error_message = "Gateway, target and tool schema"
  }

  assert {
    condition = jsonencode(jsondecode(aws_bedrockagentcore_resource_policy.gateway.policy).Statement) == jsonencode([
      { Action = "bedrock-agentcore:InvokeGateway", Condition = { ArnEquals = { "aws:PrincipalArn" = "arn:aws:iam::111122223333:role/iamr-useast2-oecalc-ai-api-dev" } }, Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:root" }, Resource = aws_bedrockagentcore_gateway.this.gateway_arn, Sid = "InvokeGatewayOnlyForTheApiRole" },
      { Action = "bedrock-agentcore:InvokeGateway", Condition = { ArnNotEquals = { "aws:PrincipalArn" = "arn:aws:iam::111122223333:role/iamr-useast2-oecalc-ai-api-dev" } }, Effect = "Deny", Principal = "*", Resource = aws_bedrockagentcore_gateway.this.gateway_arn, Sid = "DenyInvokeGatewayToEveryoneElse" },
    ])
    error_message = "Gateway resource policy"
  }

  assert {
    condition = (
      aws_bedrock_guardrail.this.name == "bdrg-useast2-oecalc-ai-dev" && aws_bedrock_guardrail.this.kms_key_arn == var.kms_key_arn &&
      jsonencode(sort([for f in aws_bedrock_guardrail.this.content_policy_config[0].filters_config : "${f.type}:${f.input_strength}:${f.output_strength}"])) == jsonencode(["HATE:HIGH:HIGH", "INSULTS:HIGH:HIGH", "MISCONDUCT:HIGH:HIGH", "PROMPT_ATTACK:HIGH:NONE", "SEXUAL:HIGH:HIGH", "VIOLENCE:HIGH:HIGH"]) &&
      jsonencode([for p in aws_bedrock_guardrail.this.sensitive_information_policy_config[0].pii_entities_config : "${p.type}:${p.action}"]) == jsonencode(["EMAIL:BLOCK", "PHONE:BLOCK", "NAME:BLOCK", "ADDRESS:BLOCK", "CREDIT_DEBIT_CARD_NUMBER:BLOCK", "AWS_ACCESS_KEY:BLOCK"]) &&
      can(regex("^Calculator guardrail, content [0-9a-f]{12}$", aws_bedrock_guardrail_version.this.description)) &&
      aws_bedrock_guardrail_version.this.skip_destroy
    )
    error_message = "Guardrail and version"
  }
}

run "harness_and_endpoint_match_the_reference" {
  command = apply

  assert {
    condition = jsonencode(jsondecode(aws_iam_role_policy.harness.policy).Statement) == jsonencode([
      { Action = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"], Effect = "Allow", Resource = [
        "arn:aws:bedrock:us-east-2:111122223333:inference-profile/us.amazon.nova-2-lite-v1:0",
        "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-2-lite-v1:0",
        "arn:aws:bedrock:us-east-2::foundation-model/amazon.nova-2-lite-v1:0",
        "arn:aws:bedrock:us-west-2::foundation-model/amazon.nova-2-lite-v1:0",
      ], Sid = "InvokeModel" },
      { Action = "bedrock:ApplyGuardrail", Effect = "Allow", Resource = aws_bedrock_guardrail.this.guardrail_arn, Sid = "ApplyGuardrail" },
      { Action = "kms:Decrypt", Condition = { StringEquals = { "kms:ViaService" = "bedrock.us-east-2.amazonaws.com" } }, Effect = "Allow", Resource = var.kms_key_arn, Sid = "DecryptGuardrailThroughBedrock" },
      { Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Effect = "Allow", Resource = "arn:aws:ecr:us-east-2:*:repository/harness-*", Sid = "PullHarnessImage" },
      { Action = "ecr:GetAuthorizationToken", Effect = "Allow", Resource = "*", Sid = "GetRegistryToken" },
      { Action = "cloudwatch:PutMetricData", Condition = { StringEquals = { "cloudwatch:namespace" = "bedrock-agentcore" } }, Effect = "Allow", Resource = "*", Sid = "PublishRuntimeMetrics" },
      { Action = "sts:AssumeRole", Effect = "Deny", Resource = "*", Sid = "DenyAssumeRole" },
    ])
    error_message = "Harness role policy"
  }

  assert {
    condition = (
      jsonencode(jsondecode(aws_iam_role_policy.harness_logs.policy).Statement) == jsonencode([{ Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Effect = "Allow", Resource = [
        "arn:aws:logs:us-east-2:111122223333:log-group:/aws/bedrock-agentcore/runtimes/harness_agch-xyz-*",
        "arn:aws:logs:us-east-2:111122223333:log-group:/aws/bedrock-agentcore/runtimes/harness_agch-xyz-*:log-stream:*",
      ], Sid = "WriteRuntimeLogs" }]) &&
      jsonencode(jsondecode(aws_iam_role.harness.assume_role_policy).Statement) == jsonencode([{ Action = "sts:AssumeRole", Condition = { ArnLike = { "aws:SourceArn" = ["arn:aws:bedrock-agentcore:us-east-2:111122223333:harness/*", "arn:aws:bedrock-agentcore:us-east-2:111122223333:runtime/*"] }, StringEquals = { "aws:SourceAccount" = "111122223333" } }, Effect = "Allow", Principal = { Service = "bedrock-agentcore.amazonaws.com" } }]) &&
      aws_iam_role.harness.permissions_boundary == aws_iam_role.tool.permissions_boundary && aws_iam_role.harness.name == "iamr-useast2-oecalc-ai-harness-dev"
    )
    error_message = "Harness logs policy, trust and name"
  }

  assert {
    condition = (
      aws_bedrockagentcore_harness.this.harness_name == "agch_useast2_oecalc_ai_dev" &&
      one(aws_bedrockagentcore_harness.this.system_prompt).text == "This agent supports a calculator service." &&
      aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].model_id == "us.amazon.nova-2-lite-v1:0" &&
      aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].api_format == "converse_stream" &&
      aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].temperature == 0 &&
      aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].max_tokens == 256 &&
      jsondecode(aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].additional_params).guardrailConfig.guardrailIdentifier == "gr1234567890" &&
      jsondecode(aws_bedrockagentcore_harness.this.model[0].bedrock_model_config[0].additional_params).guardrailConfig.guardrailVersion == aws_bedrock_guardrail_version.this.version &&
      jsonencode(aws_bedrockagentcore_harness.this.allowed_tools) == jsonencode(["none"]) &&
      aws_bedrockagentcore_harness.this.max_iterations == 2 && aws_bedrockagentcore_harness.this.max_tokens == 512 &&
      aws_bedrockagentcore_harness.this.timeout_seconds == 12 && length(aws_bedrockagentcore_harness.this.memory[0].disabled) == 1 &&
      aws_bedrockagentcore_harness.this.environment_variables["OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"] == "false" &&
      aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].network_configuration[0].network_mode == "VPC" &&
      aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].lifecycle_configuration[0].idle_runtime_session_timeout == 60 &&
      aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].lifecycle_configuration[0].max_lifetime == 300
    )
    error_message = "Harness settings"
  }

  assert {
    condition = (
      aws_cloudwatch_log_group.harness.name == "/aws/bedrock-agentcore/runtimes/harness_agch-xyz-live" &&
      aws_cloudwatch_log_group.harness.retention_in_days == 14 && aws_cloudwatch_log_group.harness.kms_key_id == var.kms_key_arn &&
      awscc_bedrockagentcore_harness_endpoint.this.endpoint_name == "live" && awscc_bedrockagentcore_harness_endpoint.this.target_version == "3" &&
      jsonencode({ for t in awscc_bedrockagentcore_harness_endpoint.this.tags : t.key => t.value }) == jsonencode(var.mandatory_tags) &&
      length(awscc_bedrockagentcore_harness_endpoint.this.tags) == 5
    )
    error_message = "Log group and endpoint"
  }

  # What the resources receive: network, roles and their policies, keys, guardrail.
  assert {
    condition = (
      jsonencode(aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].network_configuration[0].network_mode_config[0].security_groups) == jsonencode(["sg-harness"]) &&
      jsonencode(aws_bedrockagentcore_harness.this.environment[0].agentcore_runtime_environment[0].network_configuration[0].network_mode_config[0].subnets) == jsonencode(["subnet-a", "subnet-b"]) &&
      jsonencode(aws_lambda_function.tool.vpc_config[0].security_group_ids) == jsonencode(["sg-tool"]) &&
      jsonencode(aws_lambda_function.tool.vpc_config[0].subnet_ids) == jsonencode(["subnet-a", "subnet-b"])
    )
    error_message = "Security groups or subnets of the harness or the tool"
  }

  assert {
    condition = (
      aws_iam_role_policy.tool.role == aws_iam_role.tool.id && aws_lambda_function.tool.role == aws_iam_role.tool.arn &&
      aws_iam_role_policy.gateway.role == aws_iam_role.gateway.id && aws_bedrockagentcore_gateway.this.role_arn == aws_iam_role.gateway.arn &&
      aws_iam_role_policy.harness.role == aws_iam_role.harness.id && aws_iam_role_policy.harness_logs.role == aws_iam_role.harness.id &&
      aws_bedrockagentcore_harness.this.execution_role_arn == aws_iam_role.harness.arn &&
      # No other policy reaches a role.
      jsonencode(sort(flatten([for f in fileset(".", "*.tf") : regexall("(?m)^resource \"aws_iam_[a-z_]*polic[a-z_]*\" \"([a-z_]+)\"", file(f))]))) == jsonencode(["gateway", "harness", "harness_logs", "tool"]) &&
      length(flatten([for f in fileset(".", "*.tf") : regexall("(?m)^\\s*(?:managed_policy_arns|inline_policy|resource \"aws_iam_[a-z_]*attachment\")", file(f))])) == 0
    )
    error_message = "Roles and the policies attached to them"
  }

  assert {
    condition = (
      aws_bedrockagentcore_resource_policy.gateway.resource_arn == aws_bedrockagentcore_gateway.this.gateway_arn &&
      aws_bedrockagentcore_gateway_target.this.gateway_identifier == aws_bedrockagentcore_gateway.this.gateway_id &&
      aws_cloudwatch_log_group.tool.kms_key_id == var.kms_key_arn && aws_cloudwatch_log_group.tool.retention_in_days == 14 &&
      aws_lambda_function.tool.logging_config[0].log_group == aws_cloudwatch_log_group.tool.name &&
      aws_lambda_function.tool.timeout == 5 &&
      aws_bedrock_guardrail_version.this.guardrail_arn == aws_bedrock_guardrail.this.guardrail_arn
    )
    error_message = "Gateway resource policy and target, tool log group key or guardrail of the version"
  }

  # The alarm block does not return topic or threshold, so these read the call.
  assert {
    condition = var.env_type == "dev" && jsonencode(regexall("(?m)^\\s*(threshold|alarm_action_arns|ok_action_arns)\\s*=\\s*(.*?)\\s*$", regex("(?ms)^module \"tool_alarm\" \\{(.*?)^\\}", file("main.tf"))[0])) == jsonencode([
      ["threshold", "0"],
      ["alarm_action_arns", "[var.alert_topic_arn]"],
      ["ok_action_arns", "[var.alert_topic_arn]"],
    ])
    error_message = "Threshold or topic of the tool alarm"
  }

  # Order and provider scope are not visible in a plan: read from the sources.
  assert {
    condition = aws_iam_role_policy.harness.name != "" && (
      can(regex("depends_on = \\[aws_iam_role_policy\\.harness\\]", file("harness.tf"))) &&
      can(regex("depends_on = \\[aws_cloudwatch_log_group\\.harness, aws_iam_role_policy\\.harness_logs\\]", file("harness.tf"))) &&
      jsonencode(flatten([for f in fileset(".", "*.tf") : regexall("(?m)^(?:resource|data) \"(awscc_[a-z_]+)\"", file(f))])) == jsonencode(["awscc_bedrockagentcore_harness_endpoint"])
    )
    error_message = "Explicit dependencies, or awscc used beyond the endpoint"
  }

  # A creation from zero fails without the wait between the gateway role policy and the gateway.
  assert {
    condition = terraform_data.gateway_iam_wait.id != "" && (
      can(regex("command += \"sleep 60\"[^}]*\\}\\s*depends_on = \\[aws_iam_role_policy\\.gateway\\]", regex("(?ms)^resource \"terraform_data\" \"gateway_iam_wait\" \\{(.*?)^\\}", file("main.tf"))[0])) &&
      can(regex("depends_on = \\[terraform_data\\.gateway_iam_wait\\]", regex("(?ms)^resource \"aws_bedrockagentcore_gateway\" \"this\" \\{(.*?)^\\}", file("main.tf"))[0]))
    )
    error_message = "The IAM wait must stay between the gateway role policy and the gateway"
  }
}

# The description is what replaces the version (the provider marks it "requires replace").
run "a_tag_change_keeps_the_version_description" {
  command = plan

  variables {
    mandatory_tags = { "env-type" = "other" }
  }

  assert {
    condition     = aws_bedrock_guardrail_version.this.description == run.tool_and_gateway_match_the_reference.guardrail_version_description
    error_message = "A tag change must not publish a version"
  }
}

# A run cut after the guardrail update: only the guardrail changes, the state keeps the old version description.
run "cut_after_the_guardrail_update" {
  command = apply

  plan_options {
    target = [aws_bedrock_guardrail.this]
  }

  variables {
    blocked_messages = { input = "Changed input message.", output = "Changed output message." }
  }

  assert {
    condition     = aws_bedrock_guardrail.this.blocked_input_messaging == "Changed input message."
    error_message = "The guardrail was not updated"
  }
}

run "the_next_run_still_plans_the_version" {
  command = plan

  variables {
    blocked_messages = { input = "Changed input message.", output = "Changed output message." }
  }

  assert {
    condition     = aws_bedrock_guardrail_version.this.description != run.tool_and_gateway_match_the_reference.guardrail_version_description
    error_message = "A content change must change the version description"
  }
}

# API unit: the nl-api function, the REST API with its custom domain, the DNS contract and the alarms (nested/api.yaml).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  env = read_terragrunt_config(find_in_parent_folders("env.hcl")).locals

  # A preview (review-only) sets TG_ALLOW_MOCKS=true to plan units whose dependency is not applied yet.
  preview       = get_env("TG_ALLOW_MOCKS", "false") == "true"
  mock_commands = local.preview ? ["validate", "plan", "show"] : ["validate"]

  # A preview, a destroy (TG_DESTROY), an init, a validate and an output use placeholders for what the run did not
  # supply: the package manifest and the three run values. Any other run without them stops.
  placeholder_allowed = local.preview || get_env("TG_DESTROY", "false") == "true" || contains(["init", "validate", "output"], get_terraform_command())

  manifest = "${get_repo_root()}/aws/.build/terraform/artifacts-${local.env.env}.json"
  package = fileexists(local.manifest) ? jsondecode(file(local.manifest)).artifacts["nl-api"] : (
    local.placeholder_allowed ? { bucket = "no..package", key = "none.zip", object_sha256 = base64sha256("none") } :
    tonumber("package manifest missing: run aws/scripts/tf_package.py before the deploy")
  )

  # Spaces around each origin are dropped, as the CloudFormation path does (cfn_params.py).
  web_origin = local.env.web_origin != "" ? join(",", [for origin in split(",", local.env.web_origin) : trimspace(origin)]) : (
    local.placeholder_allowed ? "https://placeholder.invalid" : tonumber("WEB_ORIGIN is empty")
  )
  cognito_user_pool_id = local.env.cognito_user_pool_id != "" ? local.env.cognito_user_pool_id : (
    local.placeholder_allowed ? "placeholder" : tonumber("COGNITO_USER_POOL_ID is empty")
  )
  cognito_app_client_id = local.env.cognito_app_client_id != "" ? local.env.cognito_app_client_id : (
    local.placeholder_allowed ? "placeholder" : tonumber("COGNITO_APP_CLIENT_ID is empty")
  )

  # The API host is `ai.` plus the host of the first origin, as in the CloudFormation path.
  api_domain_name = "ai.${regex("^https://([a-z0-9.-]+)", local.web_origin)[0]}"
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/api"
}

dependency "security" {
  config_path = "../../platform/security"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    kms_key_arn     = format("arn:aws:kms:%s:%012d:key/mock-key", local.env.aws_region, 0)
    alert_topic_arn = format("arn:aws:sns:%s:%012d:mock-topic", local.env.aws_region, 0)
  }
}

dependency "network" {
  config_path = "../../platform/network"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    private_subnet_ids    = ["subnet-mocka", "subnet-mockb"]
    api_security_group_id = "sg-mockapi"
  }
}

dependency "data" {
  config_path = "../../platform/data"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    table_name = "mock-table"
    table_arn  = format("arn:aws:dynamodb:%s:%012d:table/mock-table", local.env.aws_region, 0)
  }
}

dependency "agent" {
  config_path = "../../services/agent"

  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs = {
    harness_arn           = format("arn:aws:bedrock-agentcore:%s:%012d:harness/mock", local.env.aws_region, 0)
    harness_endpoint_arn  = format("arn:aws:bedrock-agentcore:%s:%012d:harness/mock/harness-endpoint/live", local.env.aws_region, 0)
    harness_endpoint_name = "live"
    guardrail_id          = "mockguardrail"
    guardrail_arn         = format("arn:aws:bedrock:%s:%012d:guardrail/mockguardrail", local.env.aws_region, 0)
    guardrail_version     = "1"
    gateway_url           = "https://mock.invalid/mcp"
    gateway_arn           = format("arn:aws:bedrock-agentcore:%s:%012d:gateway/mock", local.env.aws_region, 0)
    gateway_tool_name     = "mock___calculate"
  }
}

inputs = {
  permissions_boundary_name  = local.env.permissions_boundary_name
  log_retention_days         = local.env.log_retention_days
  enable_xray                = local.env.enable_xray
  api_throttling_rate_limit  = local.env.api_throttling_rate_limit
  api_throttling_burst_limit = local.env.api_throttling_burst_limit
  quota_burst_limit          = local.env.quota_burst_limit
  quota_daily_limit          = local.env.quota_daily_limit
  custom_domain_enabled      = local.env.custom_domain_enabled
  web_origin                 = local.web_origin
  api_domain_name            = local.env.custom_domain_enabled ? local.api_domain_name : ""
  cognito_user_pool_id       = local.cognito_user_pool_id
  cognito_app_client_id      = local.cognito_app_client_id

  artifact = {
    bucket     = local.package.bucket
    key        = local.package.key
    sha256_b64 = local.package.object_sha256
  }

  kms_key_arn           = dependency.security.outputs.kms_key_arn
  alert_topic_arn       = dependency.security.outputs.alert_topic_arn
  private_subnet_ids    = dependency.network.outputs.private_subnet_ids
  api_security_group_id = dependency.network.outputs.api_security_group_id
  table_name            = dependency.data.outputs.table_name
  table_arn             = dependency.data.outputs.table_arn
  harness_arn           = dependency.agent.outputs.harness_arn
  harness_endpoint_arn  = dependency.agent.outputs.harness_endpoint_arn
  harness_endpoint_name = dependency.agent.outputs.harness_endpoint_name
  guardrail_id          = dependency.agent.outputs.guardrail_id
  guardrail_arn         = dependency.agent.outputs.guardrail_arn
  guardrail_version     = dependency.agent.outputs.guardrail_version
  gateway_url           = dependency.agent.outputs.gateway_url
  gateway_arn           = dependency.agent.outputs.gateway_arn
  gateway_tool_name     = dependency.agent.outputs.gateway_tool_name
}

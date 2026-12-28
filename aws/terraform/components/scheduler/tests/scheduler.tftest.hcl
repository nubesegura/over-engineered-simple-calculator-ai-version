# Scheduler component against nested/scheduler.yaml with the dev values. Every provider value is mocked.
# fixtures/nat_fnc_policy.json is the reference policy of the function role, with fake ids.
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
    defaults = { arn = "arn:aws:iam::111122223333:role/mocked" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-2:111122223333:log-group:mocked" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ai-nat-scheduler-dev" }
  }
}

variables {
  context     = "oecalc"
  descriptor  = "ai"
  region_code = "useast2"
  env_type    = "dev"
  mandatory_tags = {
    "team-owner"   = "nube-segura"
    "project-name" = "over-engineered-calculator"
    "app-name"     = "ai-calculator"
    "repo-name"    = "over-engineered-simple-calculator-ai-version"
    "env-type"     = "dev"
  }
  permissions_boundary_name = "iamp-useast2-baseline-boundary-org"
  artifact                  = { bucket = "mocked-bucket", key = "mocked.zip", sha256_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  log_retention_days        = 14
  enable_xray               = false
  schedule_enabled          = true
  off_schedule              = "cron(0 22 * * ? *)"
  on_schedule               = "cron(0 8 * * ? *)"
  time_zone                 = "America/Panama"
  kms_key_arn               = "arn:aws:kms:us-east-2:111122223333:key/mocked"
  alert_topic_arn           = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ai-alerts-dev"
  dead_letter_queue_arn     = "arn:aws:sqs:us-east-2:111122223333:sqs-useast2-oecalc-ai-dlq-dev"
  dead_letter_queue_name    = "sqs-useast2-oecalc-ai-dlq-dev"
  nat_public_subnet_id      = "subnet-mocked"
  private_route_table_id    = "rtb-mocked"
  nat_eip_allocation_id     = "eipalloc-mocked"
}

# The role of the schedules is inside the nat-scheduler block and cannot be read here.
run "scheduler_matches_the_reference" {
  command = apply

  # Same statements as the reference, order ignored.
  assert {
    condition = jsonencode({ for s in module.nat_function.effective_settings.policy_document.Statement : s.Sid => s }) == jsonencode(
      { for s in jsondecode(file("tests/fixtures/nat_fnc_policy.json")).Statement : s.Sid => s }
    )
    error_message = "The function role policy differs from the CloudFormation dev role"
  }

  assert {
    condition = (
      module.nat_function.function_name == "fnc-useast2-oecalc-ai-nat-scheduler-dev" &&
      module.nat_function.effective_settings.role_name == "iamr-useast2-oecalc-ai-nat-fnc-dev" &&
      module.nat_function.effective_settings.policy_name == "iamp-useast2-oecalc-ai-nat-fnc-dev" &&
      endswith(module.nat_function.effective_settings.role_boundary, ":policy/iamp-useast2-baseline-boundary-org") &&
      module.nat_function.effective_settings.role_session_seconds == 3600 &&
      !module.nat_function.effective_settings.publish &&
      module.nat_function.effective_settings.memory_size == 128 &&
      module.nat_function.effective_settings.timeout == 600 &&
      module.nat_function.effective_settings.tracing_mode == "PassThrough" &&
      module.nat_function.effective_settings.log_group_retention == 14 &&
      module.nat_function.effective_settings.log_group_kms_key_id == var.kms_key_arn &&
      module.nat_function.effective_settings.environment.NAT_NAME == "nat-useast2-oecalc-ai-dev" &&
      module.nat_function.effective_settings.environment.PUBLIC_SUBNET_ID == "subnet-mocked"
    )
    error_message = "Function, role and log group settings"
  }

  assert {
    condition = (
      jsonencode(module.nat_schedules.schedule_names) == jsonencode({ off = "evs-useast2-oecalc-ai-nat-off-dev", on = "evs-useast2-oecalc-ai-nat-on-dev" }) &&
      jsonencode(module.alarms.alarm_names) == jsonencode({
        dlq_not_empty = "alrm-useast2-oecalc-ai-dlq-not-empty-dev"
        nat_errors    = "alrm-useast2-oecalc-ai-nat-scheduler-errors-dev"
      }) &&
      aws_lambda_function_event_invoke_config.nat.maximum_retry_attempts == 2 &&
      aws_lambda_function_event_invoke_config.nat.maximum_event_age_in_seconds == 3600
    )
    error_message = "Schedules, alarms and retry settings"
  }

  # The alarm block does not return the threshold, so this reads the call.
  assert {
    condition     = var.env_type == "dev" && regex("(?s)nat_errors = \\{.*?\\n\\s*threshold\\s*=\\s*([0-9]+)", file("main.tf"))[0] == "1"
    error_message = "Threshold of the NAT errors alarm"
  }

  # The schedules role and the alarm actions are not returned by the blocks, so these read the calls.
  assert {
    condition = var.env_type == "dev" && jsonencode([
      for pair in regexall("(?m)^\\s*([a-z_]+)\\s*=\\s*(.*?)\\s*$", regex("(?ms)^module \"nat_schedules\" \\{(.*?)^\\}", file("main.tf"))[0]) :
      join("=", pair) if pair[0] != "source"
      ]) == jsonencode([
      "context=var.context",
      "region_code=var.region_code",
      "env_type=var.env_type",
      "descriptor=var.descriptor",
      "function_arn=module.nat_function.function_arn",
      "enabled=var.schedule_enabled",
      "off_schedule=var.off_schedule",
      "on_schedule=var.on_schedule",
      "time_zone=var.time_zone",
      "dead_letter_queue_arn=var.dead_letter_queue_arn",
      "kms_key_arn=var.kms_key_arn",
      "permissions_boundary_name=var.permissions_boundary_name",
      "public_subnet_id=var.nat_public_subnet_id",
      "eip_allocation_id=var.nat_eip_allocation_id",
      "private_route_table_id=var.private_route_table_id",
      "nat_gateway_tags=var.mandatory_tags",
    ])
    error_message = "The schedules block must receive only the NAT function and the environment values"
  }

  assert {
    condition = var.env_type == "dev" && jsonencode(regexall("(?m)^\\s*(statements|trust_source_account|alarm_action_arns|ok_action_arns)\\s*=\\s*(.*?)\\s*$", file("main.tf"))) == jsonencode([
      ["statements", "module.nat_schedules.function_statements"],
      ["trust_source_account", "true"],
      ["alarm_action_arns", "[var.alert_topic_arn]"],
      ["ok_action_arns", "[var.alert_topic_arn]"],
    ])
    error_message = "Function statements, trust condition and alarm actions"
  }
}

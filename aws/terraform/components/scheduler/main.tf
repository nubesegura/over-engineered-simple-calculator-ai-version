# Counterpart of aws/cloudformation/templates/nested/scheduler.yaml. The function runs outside the VPC and creates
# and deletes the NAT gateway and the private default route, which Terraform never declares.

locals {
  service = "${var.descriptor}-nat-scheduler"
}

# Both schedules and their role. It also gives the NAT statements of the function role.
module "nat_schedules" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/nat-scheduler?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = var.descriptor

  function_arn = module.nat_function.function_arn
  enabled      = var.schedule_enabled
  off_schedule = var.off_schedule
  on_schedule  = var.on_schedule
  time_zone    = var.time_zone

  dead_letter_queue_arn     = var.dead_letter_queue_arn
  kms_key_arn               = var.kms_key_arn
  permissions_boundary_name = var.permissions_boundary_name

  public_subnet_id       = var.nat_public_subnet_id
  eip_allocation_id      = var.nat_eip_allocation_id
  private_route_table_id = var.private_route_table_id
  nat_gateway_tags       = var.mandatory_tags
}

module "nat_function" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-function?ref=v1.0.0"

  context         = var.context
  region_code     = var.region_code
  env_type        = var.env_type
  service         = local.service
  role_descriptor = "${var.descriptor}-nat-fnc"

  runtime      = "python3.14"
  architecture = "arm64"
  handler      = "nat_scheduler.handler.lambda_handler"
  memory_mb    = 128
  timeout_s    = 600
  artifact     = var.artifact
  create_alias = false
  alarms       = {}
  tracing      = var.enable_xray

  environment = {
    PUBLIC_SUBNET_ID       = var.nat_public_subnet_id
    NAT_EIP_ALLOCATION_ID  = var.nat_eip_allocation_id
    PRIVATE_ROUTE_TABLE_ID = var.private_route_table_id
    NAT_NAME               = module.nat_schedules.nat_gateway_name
    REPO_NAME              = var.mandatory_tags["repo-name"]
    TEAM_OWNER             = var.mandatory_tags["team-owner"]
    PROJECT_NAME           = var.mandatory_tags["project-name"]
    APP_NAME               = var.mandatory_tags["app-name"]
    ENV_TYPE               = var.env_type
    NAT_SCHEDULE_ENABLED   = tostring(var.schedule_enabled)
  }

  statements                = module.nat_schedules.function_statements
  permissions_boundary_name = var.permissions_boundary_name
  trust_source_account      = true
  dead_letter               = { queue_arn = var.dead_letter_queue_arn, kms_key_arn = var.kms_key_arn }

  log_retention_days    = var.log_retention_days
  log_group_kms_key_arn = var.kms_key_arn
  alarm_topic_arn       = var.alert_topic_arn
}

# A run that still fails after the retries lands in the dead-letter queue of the function.
resource "aws_lambda_function_event_invoke_config" "nat" {
  function_name                = module.nat_function.function_name
  qualifier                    = "$LATEST"
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}

module "alarms" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/cloudwatch-alarm?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type

  alarm_action_arns = [var.alert_topic_arn]
  ok_action_arns    = [var.alert_topic_arn]

  alarms = {
    nat_errors = {
      descriptor          = "${local.service}-errors"
      description         = "The NAT function failed; the NAT gateway and the private default route may be inconsistent"
      comparison_operator = "GreaterThanOrEqualToThreshold"
      threshold           = 1
      evaluation_periods  = 1
      treat_missing_data  = "notBreaching"
      metric = {
        namespace   = "AWS/Lambda"
        metric_name = "Errors"
        statistic   = "Sum"
        period      = 300
        dimensions  = { FunctionName = module.nat_function.function_name }
      }
    }
    dlq_not_empty = {
      descriptor          = "${var.descriptor}-dlq-not-empty"
      description         = "A failed NAT schedule delivery or a failed NAT function run is waiting in the dead-letter queue"
      comparison_operator = "GreaterThanOrEqualToThreshold"
      threshold           = 1
      evaluation_periods  = 1
      treat_missing_data  = "notBreaching"
      metric = {
        namespace   = "AWS/SQS"
        metric_name = "ApproximateNumberOfMessagesVisible"
        statistic   = "Maximum"
        period      = 300
        dimensions  = { QueueName = var.dead_letter_queue_name }
      }
    }
  }
}

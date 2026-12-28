# Every dev value. Same values as aws/cloudformation/parameters/dev-us-east-2.json; change both together
# (the NAT and night margins of the scripts read the schedules from that file).
locals {
  env        = "dev"
  aws_region = "us-east-2"

  # Account baseline (owned by another repository)
  permissions_boundary_name = "iamp-useast2-baseline-boundary-org"
  deploy_role_name          = "iamr-useast2-baseline-githubdeploy-org"

  # Security and observability
  kms_deletion_window_days = 7
  log_retention_days       = 14
  enable_xray              = false

  # Network
  vpc_cidr          = "10.22.0.0/24"
  endpoint_az_count = 1
  enable_flow_logs  = false

  # Scheduler
  nat_schedule_enabled = true
  nat_off_schedule     = "cron(0 22 * * ? *)"
  nat_on_schedule      = "cron(0 8 * * ? *)"
  nat_time_zone        = "America/Panama"

  # Agent
  model_id                          = "amazon.nova-2-lite-v1:0"
  inference_profile_id              = "us.amazon.nova-2-lite-v1:0"
  harness_max_tokens_per_call       = 256
  harness_max_tokens_per_invocation = 512

  # API and quota table
  api_throttling_rate_limit    = 1
  api_throttling_burst_limit   = 2
  quota_burst_limit            = 3
  quota_daily_limit            = 100
  table_point_in_time_recovery = false
  table_deletion_protection    = false
  table_contributor_insights   = false
  custom_domain_enabled        = true

  # Supplied by the run, never written here. The units that need them refuse an empty value.
  web_origin            = get_env("WEB_ORIGIN", "")
  cognito_user_pool_id  = get_env("COGNITO_USER_POOL_ID", "")
  cognito_app_client_id = get_env("COGNITO_APP_CLIENT_ID", "")
}

# Security component against the CloudFormation dev reference. Every provider value is mocked; no AWS calls.
# fixtures/key_policy.json is the reference key policy of the CloudFormation stack, with a fake account id.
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
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-2:111122223333:mocked" }
  }
}

variables {
  context                  = "oecalc"
  descriptor               = "ai"
  region_code              = "useast2"
  env_type                 = "dev"
  deploy_role_name         = "iamr-useast2-baseline-githubdeploy-org"
  kms_deletion_window_days = 7
}

run "names_and_wiring" {
  command = apply

  assert {
    condition     = module.kms_key.alias_name == "alias/kms-useast2-oecalc-ai-dev"
    error_message = "Key alias by formula"
  }
  assert {
    condition = (
      module.kms_key.effective_settings.description == "Main CMK of oecalc ai backend (dev)" &&
      module.kms_key.effective_settings.deletion_window_days == 7 &&
      module.kms_key.effective_settings.rotation
    )
    error_message = "Key description, deletion window and rotation"
  }
  assert {
    condition = (
      module.sns_topic.topic_name == "sns-useast2-oecalc-ai-alerts-dev" &&
      module.sns_topic.effective_settings.policy_id == "AlertsTopicPolicy" &&
      jsonencode(module.sns_topic.effective_settings.policy_sids) == jsonencode(["AllowCloudWatchAlarms", "DenyInsecureTransport"]) &&
      !module.sns_topic.effective_settings.has_subscription
    )
    error_message = "Alerts topic name, policy and no subscription without a recipient"
  }
  assert {
    condition = (
      module.dead_letter_queue.queue_name == "sqs-useast2-oecalc-ai-dlq-dev" &&
      module.dead_letter_queue.effective_settings.retention_seconds == 1209600 &&
      module.dead_letter_queue.effective_settings.visibility_timeout == 30 &&
      module.dead_letter_queue.effective_settings.kms_reuse_seconds == 300 &&
      module.dead_letter_queue.effective_settings.alarm_name == null &&
      jsonencode(module.dead_letter_queue.effective_settings.policy_sids) == jsonencode(["DenyInsecureTransport"])
    )
    error_message = "Dead-letter queue name, settings, policy and no block alarm"
  }
}

# A test cannot read the policy inside the kms-key block, so this compares the statements handed to it. The
# first statement of the reference, KeyAdministration, is written by the block at its pinned commit.
run "key_statements_equal_the_reference" {
  command = plan

  assert {
    condition = jsonencode(local.key_statements) == jsonencode([
      for s in jsondecode(file("tests/fixtures/key_policy.json")).Statement : {
        sid                = s.Sid
        actions            = flatten([s.Action])
        service_principals = flatten([try(s.Principal.Service, [])])
        condition          = { for op, pairs in s.Condition : op => { for k, v in pairs : k => flatten([v]) } }
      } if s.Sid != "KeyAdministration"
    ])
    error_message = "The key statements differ from the CloudFormation dev key"
  }
  assert {
    condition = (
      length(jsondecode(file("tests/fixtures/key_policy.json")).Statement) == 12 &&
      length(local.key_statements) == 11 &&
      local.key_name == jsondecode(file("tests/fixtures/key_policy.json")).Id
    )
    error_message = "Eleven statements after KeyAdministration and the policy id of the reference"
  }

  # Every argument of the key block, as written: other inputs of the block can also grant use of the key.
  assert {
    condition = var.env_type == "dev" && jsonencode([
      for pair in regexall("(?m)^\\s*([a-z_]+)\\s*=\\s*(.*?)\\s*$", regex("(?ms)^module \"kms_key\" \\{(.*?)^\\}", file("main.tf"))[0]) :
      join("=", pair) if pair[0] != "source"
      ]) == jsonencode([
      "context=var.context",
      "region_code=var.region_code",
      "env_type=var.env_type",
      "alias_descriptor=var.descriptor",
      "name_tag=true",
      "description=\"Main CMK of $${var.context} $${var.descriptor} backend ($${var.env_type})\"",
      "deletion_window_days=var.kms_deletion_window_days",
      "policy_id=local.key_name",
      "custom_statements=local.key_statements",
      "via_services=[]",
      "service_producers=[]",
    ])
    error_message = "The key block must receive exactly the reference statements and no other grant"
  }

  # The blocks do not return the key of the topic or the queue, so this reads the calls.
  assert {
    condition     = var.env_type == "dev" && jsonencode(regexall("(?m)^\\s*kms_key_id\\s*=\\s*(.*?)\\s*$", file("main.tf"))) == jsonencode([["module.kms_key.key_arn"], ["module.kms_key.key_arn"]])
    error_message = "The topic and the queue must use the environment key"
  }
}

# The mandatory tags and the backend are written by the root configuration, read here as text.
run "root_configuration" {
  command = plan

  assert {
    condition = var.env_type == "dev" && alltrue([
      for pair in [
        "\"team-owner\"\\s+= \"nube-segura\"",
        "\"project-name\"\\s+= \"over-engineered-calculator\"",
        "\"app-name\"\\s+= \"ai-calculator\"",
        "\"repo-name\"\\s+= \"over-engineered-simple-calculator-ai-version\"",
        "\"env-type\"\\s+= local\\.env",
      ] : can(regex(pair, file("../../environments/root.hcl")))
    ])
    error_message = "The five mandatory tags of the default tags"
  }
  assert {
    condition     = var.env_type == "dev" && !can(regex("(?m)^\\s*encrypt\\s*=", file("../../environments/root.hcl")))
    error_message = "The backend must not set encrypt: it would replace the SSE-KMS default of the state bucket"
  }
}

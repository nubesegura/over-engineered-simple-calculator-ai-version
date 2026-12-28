# Quota table against nested/api.yaml with the dev values. Every provider value is mocked.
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
}

variables {
  context                = "oecalc"
  descriptor             = "ai"
  region_code            = "useast2"
  env_type               = "dev"
  kms_key_arn            = "arn:aws:kms:us-east-2:111122223333:key/mocked"
  point_in_time_recovery = false
  deletion_protection    = false
  contributor_insights   = false
}

run "quota_table_matches_the_reference" {
  command = apply

  assert {
    condition = (
      module.quota_table.table_name == "tb-useast2-oecalc-ai-quota-dev" &&
      local.hash_key == "user_hash" && local.ttl_attribute == "ttl"
    )
    error_message = "Table name, key and expiry attribute"
  }
  assert {
    condition = jsonencode(module.quota_table.effective_settings) == jsonencode({
      alarm_names         = []
      billing_mode        = "PAY_PER_REQUEST"
      contributor_indexes = 0
      contributor_tables  = 0
      deletion_protection = false
      pitr                = false
    })
    error_message = "Table settings and no alarms"
  }

  # The block does not return the key, so this reads the call.
  assert {
    condition     = var.env_type == "dev" && jsonencode(regexall("(?m)^\\s*kms_key_arn\\s*=\\s*(.*?)\\s*$", file("main.tf"))) == jsonencode([["var.kms_key_arn"]])
    error_message = "The table must use the environment key"
  }
}

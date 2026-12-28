terraform {
  required_version = "~> 1.16"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
    # Only for the harness endpoint: `aws` cannot move one.
    awscc = {
      source  = "hashicorp/awscc"
      version = "1.112.0"
    }
  }
}

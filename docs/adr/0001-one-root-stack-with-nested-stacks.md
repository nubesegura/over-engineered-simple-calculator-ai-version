# 0001: One root stack with nested stacks, CloudFormation and SAM

## Status

Accepted. Replaces an earlier layout of five separately deployed stacks with its own budget resource.
Amended for `dev` by [0009](0009-two-iac-tools-for-dev.md), which also allows Terraform and Terragrunt there.

## Context

The system has layers with different lifetimes: keys and alerts, network, NAT scheduler, model resources and the API.
Deploying them as separate stacks needs an ordered sequence of deployments and passes values between stacks by hand.

## Decision

- One root stack per environment, `stk-useast2-oecalc-ai-<env>`, with nested stacks `security`, `network`, `scheduler`,
  `agent` and `api`.
- CloudFormation, with SAM for the functions and for packaging. No second infrastructure tool.
- Values move between nested stacks as root parameters and outputs, without exports or imports.
- Values that differ per environment live in one parameter file each; production invariants are root template rules.
- The deploy script creates a change set, and a guard refuses removals and replacements outside a closed allow-list.
  Production adds stack policies and termination protection.

## Consequences

- One deployment and one rollback boundary for the whole environment.
- A change in one layer goes through the root change set.
- Budgets, certificates, DNS records, user pools and account-level roles are not created here.

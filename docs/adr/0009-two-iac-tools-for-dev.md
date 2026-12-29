# 0009: CloudFormation or Terraform for dev

## Status

Accepted. Amends [0001](0001-one-root-stack-with-nested-stacks.md), which allows no second infrastructure tool, for
`dev` only.

## Context

The calculator repositories are reference implementations, and the same application is wanted with Terraform too, to
compare both tools. Production already has its protections designed around CloudFormation.

## Decision

- `dev` is deployed with CloudFormation (default) or with Terraform and Terragrunt, selected by the variable `IAC_TOOL`
  of the `dev` GitHub environment. `prod` stays on CloudFormation.
- Only one tool owns `dev` at a time. The workflows check it and stop; changing tool means destroying first.
- Terraform uses six units with one state each, central modules at a pinned version, and a guard on every saved plan.
- Both tools create the same resource names and settings, apart from small differences.
- Because a Terraform deployment proves nothing about the CloudFormation templates, every production deployment needs
  the same code verified first in `dev` with CloudFormation.

## Consequences

- A change to a resource is written twice, in the templates and in the Terraform components, including the dev values.
- Terraform has no automatic rollback: a failed run is continued or the environment is destroyed.
- The NAT time margins are longer with Terraform: 120 minutes for a deployment and 270 for a destroy.
- Using Terraform for `prod` would need a new decision and the protections it lacks (retained key, flow logs, web ACL
  association, deletion protection of the whole environment).

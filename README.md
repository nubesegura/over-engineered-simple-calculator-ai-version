# Over-engineered simple calculator - AI version

A deliberately over-engineered calculator that takes a sentence in English or Spanish ("What is 12.5 times 4?"), built to
compare two ways of answering it with a foundation model (Amazon Nova 2 Lite on Amazon Bedrock AgentCore). One endpoint,
`POST /calculate`, takes `{"sentence", "mode"}` and needs a Cognito ID token:

- `mode: "tool"` (flow A): the model reads the sentence and words the answer; the number comes from a deterministic
  calculation tool behind AgentCore Gateway, and the wording is checked against it.
- `mode: "model"` (flow B): the model reads, calculates and words the answer by itself; its number is returned as it is.

Both flows pass the same Bedrock guardrail on the input and on the answer.

## Status

`dev` has been deployed and tested with both infrastructure tools, CloudFormation and Terraform with Terragrunt. `prod` has
not been deployed.

## What is here

- A REST API with a Cognito authorizer, a request validator, a stage throttle and a per-user quota in DynamoDB.
- Three Python Lambda functions: the API, the calculation tool and a scheduler that removes the NAT gateway at night in `dev`.
- An AgentCore harness and gateway, a guardrail and a private network with VPC endpoints.
- Encryption with a customer managed key where the services allow one, encrypted logs, alarms to an SNS topic.
- An evaluation set and runner that compare both flows ([details](aws/evaluation/README.md)).

## Layout

| Path | Content |
|---|---|
| `aws/src/calculator_core/` | Calculation domain, one source copied into the Lambda packages at build time |
| `aws/src/services/` | Lambda functions: `nl-api`, `calc-tool`, `nat-scheduler` |
| `aws/cloudformation/` | Root template, nested templates, stack registry and parameter files per environment |
| `aws/terraform/` | Terraform components, Terragrunt units for `dev`, plan guard lists and block pins |
| `aws/scripts/` | Build, package, deploy, destroy, change set guard and smoke test scripts, with their tests |
| `aws/evaluation/` | Evaluation data set and runner |
| `.github/workflows/` | CI, custom rules scan, security scan, deploy and destroy workflows |
| `scripts/` | CI commands, helper scripts and their tests |
| `azure/` | Placeholder for a future Azure port |
| `docs/` | Product documentation, listed below |

## Documentation

- [Functional](docs/functional.md), [technical](docs/technical.md), [architecture](docs/architecture.md) (resource
  inventory) and [runbook](docs/runbook.md).
- [IaC resource mapping](docs/iac-resource-mapping.md): CloudFormation and Terraform side by side.
- [API contract](docs/openapi.yaml) and [decision records](docs/adr/README.md).
- Diagrams: [layers](docs/architect_layers.png), [components](docs/architect_components.png),
  [architecture scenarios](docs/architecture-scenarios.html) and
  [workflows animation](docs/workflows-flow-animation.html).

## Deployment

Two tools describe the same application. The variable `IAC_TOOL` of the `dev` GitHub environment selects one of them, and
only one owns `dev` at a time.

| Tool | Environments | What it deploys |
|---|---|---|
| CloudFormation with SAM (default) | `dev`, `prod` | One root stack with nested stacks (security, network, scheduler, agent, api) |
| Terraform with Terragrunt (`IAC_TOOL` = `terraform`) | `dev` | Six units with their own state |

GitHub workflows deploy with OIDC credentials: `dev` from `develop`, `prod` from `main`. A push deploys only when the
repository variable `DEPLOY_ON_PUSH` is `true`; otherwise a deployment is started by hand. `dev` has a destroy workflow;
`prod` does not. Steps: [runbook](docs/runbook.md).

The values each run needs are GitHub environment secrets and variables; [`.env.example`](.env.example) lists the names used
for local runs.

## Checks

```bash
bash scripts/ci_local.sh            # every job
bash scripts/ci_local.sh python     # one or more jobs
```

Jobs: `governance`, `actionlint`, `docs`, `python`, `cloudformation`, `terraform`, `scripts`, `azure`. CI calls the same script, so both
run the same commands. It needs Python 3.14, `git`, `curl` and `jq`, downloads its pinned tools and uses no AWS credentials.
The scan with the organization's Checkov rules runs in its own workflow.

## What belongs to other repositories

The web page and its Cognito user pool; the deploy roles, permissions boundary, artifacts bucket and other account-level
pieces; the certificate of the API host name; and the DNS records. This repository publishes the target of its
[`ai` host name](docs/adr/0008-ai-host-name-contract.md) in SSM Parameter Store.

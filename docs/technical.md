# Technical description

What the code, the templates and the workflows define. Resources and names are in
[architecture.md](architecture.md), operating procedures in [runbook.md](runbook.md) and decisions in
[adr/README.md](adr/README.md).

## Components

| Component | Source | Role |
|---|---|---|
| `calculator_core` | `aws/src/calculator_core` | Exact decimal arithmetic and its limits, without AWS dependencies |
| `nl-api` function | `aws/src/services/nl-api` | Entry point: identity re-check, validation, quota, guardrail, both flows, answer check |
| `calc-tool` function | `aws/src/services/calc-tool` | Runs `calculator_core` for the gateway; accepts exactly `a`, `b` and `operation` |
| `nat-scheduler` function | `aws/src/services/nat-scheduler` | Creates and deletes the NAT gateway and the private default route |
| Templates | `aws/cloudformation` | One root stack with five nested stacks (CloudFormation and SAM) |
| Terraform | `aws/terraform` | The same resources for dev, as six Terragrunt units ([below](#terraform-path-dev-only)) |
| Delivery scripts | `aws/scripts` | Build, package, change set guard, deploy, smoke test, destroy and leftover check |
| Evaluation | `aws/evaluation` | Dataset and runner that compare the two flows |

The Python code follows a ports-and-adapters layout; import rules are checked in CI. The runtime is Python 3.14 on
arm64. The model is Amazon Nova 2 Lite through its `us.` inference profile (a parameter), called through an AgentCore
harness with no tools and no memory. `azure/` is a placeholder folder without code.

## Request path

1. API Gateway (Regional, custom domain, `execute-api` endpoint disabled) applies the stage throttle, validates the
   Cognito token and validates the body against the request model.
2. `nl-api` re-checks the claims (`token_use` is `id`, the audience is the expected app client, `sub` is present) and
   parses the body (at most 4096 characters).
3. It validates the sentence, then consumes the per-user quota in DynamoDB. If the table cannot be read or written the
   request is refused.
4. It applies the guardrail to the sentence.
5. Tool flow: a first model call extracts operands, operation and language; the gateway runs `calc-tool`; a second
   model call writes the sentence; the guardrail checks it; the sentence is compared with the result.
   Model flow: one model call returns the answer; the guardrail checks it.

Each model call uses a new session and a versioned system prompt stored with the function.

### Timeouts

| Step | Limit |
|---|---|
| Whole request (deadline shared by every outbound call) | 25 s |
| `nl-api` function timeout | 28 s, below the API Gateway integration default of 29 s |
| Connection to any AWS endpoint | 2 s |
| Quota table | 2 s read, 2 attempts; up to 3 tries on concurrent updates |
| Guardrail check | 4 s read, 1 attempt |
| Harness call | 9 s read, 1 attempt |
| Harness invocation (server side) | 12 s, 2 iterations, temperature 0, 256 output tokens per model call, 512 per invocation |
| Harness session | 60 s idle, 300 s maximum |
| Gateway call | 2 s connect, 5 s read, response capped at 64 KB |
| `calc-tool` function | 5 s |
| `nat-scheduler` function | 600 s (it waits for the gateway to be available) |

## Security controls

**Identity and input**

- Cognito user pool authorizer on `POST /calculate`, plus the claim re-check in the function. The preflight is
  anonymous. There is no API key and no usage plan.
- Body validator, sentence rules and per-user quota, all before any model cost. The quota table stores a SHA-256 hash
  of the user id and expires items after two days.
- Guardrail on the sentence, on the answer and on every model call inside the harness.
- CORS for the configured web origins only; a wildcard is refused by the template rules.

**Network**

- Functions and harness network interfaces in private subnets. No workload security group has an ingress rule. The
  harness has no internet route; the calculation function has no usable egress.
- AWS endpoints for the image registry, the model runtime, logs, S3 and DynamoDB stay inside the VPC. The harness and
  gateway calls of `nl-api` leave through the NAT gateway over TLS.
- The default security group of the VPC is emptied by every deployment.

**Access and data**

- One IAM role per workload, all with the account permissions boundary.
- The gateway uses IAM authorization and a resource policy that allows the `nl-api` role and denies every other
  principal. The calculation function has no URL, event source or resource policy.
- One customer managed key per environment for log groups, the alerts topic, the dead-letter queue, the guardrail,
  the gateway and the quota table. The harness has no key setting; it keeps no memory.
- TLS 1.2 on the custom domain; the topic and the queue refuse calls without TLS.
- No secret is stored in the templates or in the functions; environment variables carry names and identifiers.

**Logs and pipeline**

- JSON logs. The function logs the first 200 characters of each request body and, per transaction, the user `sub`,
  mode, language, operation, operands, result, status and error code. Bearer tokens and token-like strings are
  redacted. The access log records no headers. Logs can therefore hold what a user typed.
- Metric dimensions accept only short codes, never free text.
- Workflows use OpenID Connect, pin actions by commit SHA, install deploy tools from hash-locked files and mask
  account-dependent values.
- Deployments go through one reviewed change set with a closed allow-list guard and an integrity check of the packaged
  nested templates.

## Observability

Log groups are created by the templates, with 14 days of retention in dev and 90 in prod. Their names are in
[architecture.md](architecture.md#nested-stacks). Two saved Logs Insights queries exist:
`oecalc-ai-<env>/by-request-id` and `oecalc-ai-<env>/by-mode`. X-Ray tracing of the API stage and the three functions
is on in prod only.

### Metrics

Namespace `OECalc/NL`, written as embedded metric format by `nl-api`.

| Metric | Dimensions |
|---|---|
| `Requests`, `Latency` (successful requests) | `Mode`, `EnvType` |
| `Errors` | `ErrorCode`, `EnvType` |
| `GuardrailInterventions` | `Mode`, `Stage`, `EnvType` |
| `FlowAMismatch`, `ExtractionFailure`, `ToolFailure`, `ModelFailure`, `ModelThrottled` | `EnvType` |

### Alarms

Names are `alrm-useast2-oecalc-ai-<alarm>-<env>`. Each one evaluates one period of 5 minutes, treats missing data as
not breaching and notifies the alerts topic on alarm and on recovery. First response:
[runbook.md](runbook.md#alarms).

| Alarm | Condition |
|---|---|
| `api-5xx` | `AWS/ApiGateway` `5XXError` 1 or more |
| `api-fnc-errors` | `nl-api` `Errors` 1 or more |
| `api-fnc-throttles` | `nl-api` `Throttles` 1 or more |
| `model-failures` | `ModelFailure` plus `ExtractionFailure` 1 or more |
| `model-throttles` | `ModelThrottled` 1 or more |
| `guardrail-spike` | `GuardrailInterventions` of both modes and stages 10 or more |
| `flow-a-mismatch` | `FlowAMismatch` 1 or more |
| `tool-errors` | `calc-tool` `Errors` above 0 |
| `nat-scheduler-errors` | `nat-scheduler` `Errors` 1 or more |
| `dlq-not-empty` | Visible messages in the dead-letter queue 1 or more |

## Continuous integration

Every check is a job of `scripts/ci_local.sh`; the workflows only set up tools and call it, so a local run on Linux
executes the same commands.

| Job | Checks |
|---|---|
| `governance` | No sensitive or ignored files tracked; no account ids, ARNs, addresses or domains |
| `actionlint` | Workflow lint |
| `docs` | Lint and tests of the scripts folder |
| `python` | Lint, format, types, layer rules and tests (coverage 85 % or more) of the application |
| `cloudformation` | `cfn-lint`, `sam validate --lint`, package build (no AWS call), `sam build` and `repo-name` tag check |
| `terraform` | Block pins, format, `validate` and mocked tests of each component, and checks of the units without backend or credentials |
| `scripts` | Lint, types and tests of the delivery scripts and the evaluation, including template and workflow tests |
| `azure` | The placeholder folder exists |

`CI` runs on pull requests to `develop` and `main` and as the first job of both deploy workflows; it has no push
trigger of its own. `Custom rules scan` runs on pushes and pull requests to both branches: it applies the
organization's Checkov rules, always the newest version, to `aws/cloudformation` and `aws/terraform` with the controls of the target environment. It is skipped
for pull requests from forks and from Dependabot, which have no access to the token. The repository variable
`RUN_CI_ON_GITHUB` set to `false` skips the pull request and push runs; a manual deployment always runs the checks.

`security-scan` (generated from the rules repository template, never edited by hand) runs on pushes and pull requests
to both branches, weekly and on manual start: template drift, pip-audit, gitleaks, Dependabot coverage, and Snyk only
when `SKIP_SNYK` is `false`. `RUN_CI_ON_GITHUB` does not skip it, and its drift job needs `CHECKOV_RULES_READ_TOKEN`.

## Delivery

Branches: `develop` deploys dev and `main` deploys prod.

| Workflow | Trigger | What it does |
|---|---|---|
| `Deploy DEV` | Push to `develop` when `DEPLOY_ON_PUSH` is `true`, or manual | CI, then the reusable deploy for `dev` |
| `Deploy PROD` | Push to `main` when `DEPLOY_ON_PUSH` is `true`, or manual from `main` | CI, then the reusable deploy for `prod` |
| `Destroy DEV` | Manual, from `develop` | Plan (default) or destroy of the dev environment |

In dev, the variable `IAC_TOOL` selects the tool of `Deploy DEV` and `Destroy DEV`: unset or `cloudformation`, or
`terraform`. Prod accepts CloudFormation only. Before any write, both workflows check which tool owns dev
(CloudFormation: the root stack exists; Terraform: a state file holds a managed resource) and stop if it is the other
one (a review only reports the owner).

Modes of a manual dev deployment: `deploy` (default), and `review-only` or `evidence`, which behave the same: they
create the change set, check it, delete it and execute nothing. With Terraform both plan and check each unit and apply
nothing; the packages are still uploaded, because a plan reads them. Prod has no mode input.

With CloudFormation, the deploy job runs, in order: build of the Lambda packages; front checks (configuration names, account, permissions
boundary, certificate, artifacts bucket, Cognito values, night window in dev and the prod gates); packaging and one
root change set with its nested change sets; the guard and the template integrity check; execution; in prod,
termination protection and stack policies; emptying of the default security group; NAT gateway on; smoke test (401
without a token and a CORS preflight, directly against the regional endpoint); in dev, a rehearsal of the prod nested
stack policies that restores the open policy afterwards.

Guards:

- **Change set guard.** Additions and in-place modifications pass. Removals and replacements are refused, except the
  paired replacement of API deployments and guardrail versions, the replacement of the web ACL association and, in dev
  only, the replacement of the harness, its endpoint and the gateway target. In every environment, a conditional
  replacement of the harness endpoint or log group passes when the only property that could force it is the listed one
  (`HarnessId` or `LogGroupName`, compared by name) and the same change set updates the harness in place.
- **One change at a time** per environment: deploy and destroy share a concurrency group.
- **Night window (dev):** no deployment starts within 90 minutes (Terraform: 120) before the NAT off time, and no
  destroy within 150 minutes (Terraform: 270) before the NAT on time.
- **Prod gates:** a recorded cost estimate and budget decision, a passed policy rehearsal and, after 2027-03-31, a web
  ACL.
- **Failed first creation:** in dev a root stack in `ROLLBACK_COMPLETE` is deleted and created again; in prod it is
  left for a person.

## Terraform path (dev only)

The components in `aws/terraform/components` are run by Terragrunt from `aws/terraform/environments/dev`. Dev values are
in `env.hcl` there; they repeat the dev parameter file of CloudFormation, so both change together.

| Order | Unit | Group and limit | Content | Central modules |
|---|---|---|---|---|
| 1 | `platform/security` | `platform`, 25 min | Key, alerts topic, dead-letter queue | `kms-key`, `sns-topic`, `sqs-queue` |
| 2 | `platform/network` | `platform` | VPC, endpoints, security groups, NAT address | `vpc`, `security-group` |
| 3 | `platform/data` | `platform` | Quota table | `dynamodb-table` |
| 4 | `services/scheduler` | `platform` | NAT function, schedules, two alarms | `lambda-function`, `nat-scheduler`, `cloudwatch-alarm` |
| 5 | `services/agent` | `agent`, 50 min | Guardrail, tool, gateway, harness, `live` endpoint | `cloudwatch-alarm` |
| 6 | `edge/api` | `edge`, 25 min | NAT on, then function, REST API, domain, alarms | `cloudwatch-alarm` |

- **Modules.** The central modules come from the organization's shared Terraform modules repository at one pinned
  version. `aws/terraform/block-pins.txt` records the tag and its commit, and CI fails if a source does not match. They
  provide 54 of the 96 managed resources; the rest is written in the components.
- **Pins.** Terraform and Terragrunt versions and checksums are in `scripts/ci/versions.env`. Components require
  Terraform `~> 1.16` and `hashicorp/aws` 6.75.0, with committed lock files. `hashicorp/awscc` 1.112.0 is used only for
  the harness endpoint, which the `aws` provider cannot move.
- **State.** One state per unit in the S3 bucket of the account baseline, whose name is read from SSM and masked, with
  the S3 lock file. Encryption is the default of the bucket. A state holds deployment values, so it is never copied out.
- **Packages.** Built as for CloudFormation, zipped deterministically and stored in the artifacts bucket under a key
  named by their content.
- **Plan guard.** Each unit is planned to a file, checked by `aws/scripts/tf_guard.py` against
  `aws/terraform/guard/`, and that same file is applied. Deletes, replacements and forgets are refused. The exceptions
  are the API deployment and the guardrail version (the old guardrail versions stay in AWS), and the gateway, its
  target, the harness and its endpoint when their creation failed. A destroy plan may only delete what the state holds.
  The plan itself is never printed or kept: the log shows action, address and type.
- **No rollback.** A failed run leaves a partial state and the next run continues. If the apply of `services/agent`
  fails and 15 minutes of the group are left, it is planned, checked and applied once more.
- **`live` endpoint.** Terraform does not read back the harness version that `live` serves, so a plan cannot see a
  difference. After each apply of `services/agent` the script compares both in AWS and, if they differ, repairs `live`
  with one update call. The smoke test fails if they still differ. A `live` endpoint that exists in AWS and not in the
  state stops the deployment.
- **Time limits.** Each group uses its own one-hour session. Five minutes before its limit Terraform is interrupted so
  that it saves the state and releases the lock. A locked state stops the next run; nothing is unlocked automatically.

After the units, the workflow runs the same smoke test. The rehearsal of the prod stack policies runs only with
CloudFormation. A Terraform destroy runs the groups in the order `edge`, `agent`, `platform` (scheduler, data,
security) and `network`; the network is retried up to three times while AWS releases the network interfaces of the
harness.

## Configuration names

Static values per environment: `aws/cloudformation/parameters/<env>-us-east-2.json`. Stack registry (stack names,
pointers and policy files): `aws/cloudformation/templates/stacks.json`. GitHub variables and secrets:
[runbook.md](runbook.md#github-configuration).

Parameters resolved at deployment time, never stored in a file: `WebOrigin`, `ApiDomainName` (`ai.` plus the web
domain), `CertificateArn`, `CognitoUserPoolId`, `CognitoAppClientId`, `SupportEmail`, `WebAclArn` and `S3PrefixListId`.

| SSM parameter | Direction |
|---|---|
| `/addons/org/sam-artifacts/bucket-name` | Read: artifacts bucket |
| `/addons/org/tfstate/bucket-name` | Read in dev: Terraform state bucket (ownership check and Terraform runs) |
| `/oecalc/<env>/ai-certificate-arn` | Read: certificate of the custom domain |
| `/oecalc/<env>/api-backends/ai/dns-name`, `.../hosted-zone-id` | Written: alias target for the DNS record |
| `/oecalc/<env>/dns-contract/records/alias-ai` | Read by destroy: refuses while the record points at this API |

Function environment variables of `nl-api`: `ENV_TYPE`, `QUOTA_TABLE_NAME`, `QUOTA_BURST_LIMIT`, `QUOTA_DAILY_LIMIT`,
`HARNESS_ARN`, `HARNESS_ENDPOINT_NAME`, `GUARDRAIL_ID`, `GUARDRAIL_VERSION`, `GATEWAY_URL`, `GATEWAY_TOOL_NAME`,
`CORS_ALLOWED_ORIGIN` and `COGNITO_APP_CLIENT_ID`. A missing value stops the function.

## Evaluation runner

`aws/evaluation/runner.py` sends the rows of `dataset.json` (181 sentences in 20 categories) to both flows and reports
accuracy, refusals and latency percentiles under `aws/evaluation/results/`, which is not versioned. See
[`aws/evaluation/README.md`](../aws/evaluation/README.md).

```bash
python aws/evaluation/runner.py --dry-run                # estimate only
python aws/evaluation/runner.py --mode reduced           # offline double
python aws/evaluation/runner.py --live --mode reduced    # deployed API, asks for confirmation
```

`reduced` uses the first row of each category once; `full` uses every row four times. A live run reads `EVAL_ENDPOINT`
and `EVAL_ID_TOKEN` from the local `.env` file. The daily quota of 100 requests per user applies to it. Numeric results
are scored from `calculation.result`, which only tool-flow responses carry.

## Operating limits

- One request per second for the whole API and 100 requests per user per day.
- No reserved concurrency: the functions share the account limit, and throttling appears as server errors and an alarm.
- One NAT gateway, in one availability zone. Dev has no egress at night; prod keeps it on all day.
- Interface endpoints in one availability zone in both environments: a failure of that zone stops model, guardrail and
  image calls, although subnets and functions span two zones.
- No web ACL unless the account add-ons publish one and the stack registry names its parameter.
- Best-effort availability, no recovery objectives. No state needs restoring; recovery is a redeployment.

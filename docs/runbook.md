# Runbook

Procedures for the two environments. Each environment is its own AWS account, in `us-east-2`. Deployments run from the
GitHub workflows. Design background: [technical.md](technical.md) and [architecture.md](architecture.md).

## Prerequisites

### Account and neighbouring repositories

Before the first deployment of an environment:

- The account baseline is in place: deployment role trusted through OpenID Connect for this repository and
  environment, permissions boundary `iamp-useast2-baseline-boundary-org`, API Gateway CloudWatch role, and the SAM
  artifacts bucket published in `/addons/org/sam-artifacts/bucket-name`.
- The certificate of `ai.<web domain>` is issued and published in `/oecalc/<env>/ai-certificate-arn`
  (shared-resources repository).
- The web page has its Cognito user pool and app client.
- Amazon Nova 2 Lite is usable in the account through its `us.` inference profile.
- The account Lambda concurrency quota fits the expected load (there is no reserved concurrency).

### GitHub configuration

Create the GitHub environments `dev` and `prod` and limit them to the branches `develop` and `main`. The control of
a prod deployment is the authorized merge into `main`; `DEPLOY_ON_PUSH` stays `false`, so a merge alone deploys
nothing. Names only; never write a value in a file of the repository.

| Name | Kind | Where |
|---|---|---|
| `ROLE_ARN` | Secret | `dev`, `prod` |
| `AWS_ACCOUNT_ID` | Secret | `dev`, `prod` |
| `SUPPORT_EMAIL` | Secret | `dev`, `prod` |
| `AWS_REGION` (`us-east-2`) | Variable | `dev`, `prod` |
| `WEB_ORIGIN` (https origin of the web page, comma separated if several) | Variable | `dev`, `prod` |
| `COGNITO_USER_POOL_ID`, `COGNITO_APP_CLIENT_ID` | Variable | `dev`, `prod` |
| `PROD_FINOPS_BUDGET_RECORD`, `PROD_NESTED_POLICY_REHEARSAL` | Variable | `prod` |
| `DEPLOY_ON_PUSH`, `RUN_CI_ON_GITHUB` | Variable | Repository |
| `IAC_TOOL` (unset or `cloudformation`, or `terraform`; see [Infrastructure tool](#infrastructure-tool-of-dev)) | Variable | `dev` only |
| `CHECKOV_RULES_READ_TOKEN` | Secret | Repository |
| `SKIP_SNYK` (`true` skips the Snyk scan) | Variable | Repository |
| `SNYK_TOKEN` (needed only when `SKIP_SNYK` is `false`) | Secret | Repository |

The API name is derived from the first origin of `WEB_ORIGIN`: `ai.` plus its host.

## Infrastructure tool of dev

`IAC_TOOL` in the `dev` environment selects the tool; do not set it at repository level, because `Deploy PROD` refuses
any value other than `cloudformation`. Only one tool owns dev at a time, and both workflows stop when the other one
does.

To change tool:

1. With `IAC_TOOL` still naming the current tool, [destroy dev](#destroy-dev) and wait for the leftover check.
2. Set or unset the variable:

   ```bash
   gh variable set IAC_TOOL --env dev --body terraform
   gh variable delete IAC_TOOL --env dev        # back to CloudFormation
   ```

3. [Deploy dev](#deploy-dev).

## Deploy dev

The commands are the same for both tools; `IAC_TOOL` decides which one runs.

1. Run the checks locally on Linux: `bash scripts/ci_local.sh`.
2. Choose the time. No run starts in the 90 minutes before 22:00 America/Panama with CloudFormation, or in the 120
   minutes before it with Terraform.
3. Review without changes, if wanted:

   ```bash
   gh workflow run deploy-dev.yml --ref develop -f mode=review-only
   ```

   With CloudFormation the run creates, checks and deletes the change set. With Terraform it plans and checks each unit;
   values of units that do not exist yet are placeholders. A Terraform `review-only` is designed to run while
   CloudFormation owns dev; `IAC_TOOL` must be `terraform` for that run, restore it afterwards. A CloudFormation review
   while Terraform owns dev has not been tried.

4. Deploy:

   ```bash
   gh workflow run deploy-dev.yml --ref develop -f mode=deploy
   ```

   With `DEPLOY_ON_PUSH` set to `true`, a push to `develop` does the same.

5. The run ends with the smoke test and, with CloudFormation only, the rehearsal of the prod stack policies.
6. Confirm the subscription from the e-mail sent by the alerts topic.
7. The record `ai.<web domain>` is created by the DNS side from the parameters under
   `/oecalc/dev/api-backends/ai/`.
8. Send one signed-in request per flow from the web page, or run the reduced evaluation
   ([technical.md](technical.md#evaluation-runner)).

### When a Terraform deployment fails

There is no rollback. Read the summary of the run and:

| Message | Action |
|---|---|
| A group reached its time limit, or an apply failed | Run `Deploy DEV` again; it continues from the saved state |
| The guard refused a plan | Do not force it: fix the change. If the refusal follows a failed creation, run `Destroy DEV` and deploy again |
| `live` exists in AWS and is not in the state | Run `Destroy DEV`, which deletes it, and deploy again |
| The state is locked | Confirm that no run is active. Only the repository owner approves `terraform force-unlock` |

### The `live` endpoint of the harness

With Terraform, a change made to `live` outside the deployment does not show in a plan. To read it, with credentials of
the dev account:

```bash
aws bedrock-agentcore-control list-harnesses --region us-east-2 --profile <dev-profile> \
  --query "harnesses[?harnessName=='agch_useast2_oecalc_ai_dev'].[harnessId,harnessVersion]"
aws bedrock-agentcore-control get-harness-endpoint --harness-id <harness-id> --endpoint-name live \
  --region us-east-2 --profile <dev-profile> --query "endpoint.[status,liveVersion]"
```

`status` must be `READY` and `liveVersion` equal to the harness version. To repair it, run `Deploy DEV` with
`mode=deploy`: the summary shows a line that starts with `repaired`. `review-only` changes nothing.

### Dev window of 36 hours

Dev is a verification environment: plan to destroy it within 36 hours of the deployment. No schedule or workflow does
it for you. Record the rehearsal result before destroying.

## Deploy prod

Prerequisites, in addition to those above:

- Before **each** `Deploy PROD`, the code to be released is deployed and verified in dev **with CloudFormation**, in a
  dev window of its own, from a `develop` commit whose content is the same as what `main` will have. A deployment with
  Terraform does not count. If Terraform owns dev, [change the tool](#infrastructure-tool-of-dev) first.
- The commit ids of `develop` and `main` differ and no workflow compares their content: the operator does. After the
  merge into `main` and before starting `Deploy PROD`, this must print nothing:

  ```bash
  git fetch origin
  git diff <verified-develop-commit> origin/main
  ```

- Only after that verification, and with the rehearsal of the nested stack policies printed by that deployment, set
  `PROD_NESTED_POLICY_REHEARSAL` to `passed`.
- Clear `PROD_NESTED_POLICY_REHEARSAL` when the code to deploy changes.
- The cost estimate and budget decision are recorded in `PROD_FINOPS_BUDGET_RECORD` (any non-empty text).
- After 2027-03-31, a regional web ACL is published and `webAclArnParameter.prod` in
  `aws/cloudformation/templates/stacks.json` names its SSM parameter. The front checks refuse the deployment
  otherwise.

Steps:

1. Merge the release into `main`.
2. Start the workflow:

   ```bash
   gh workflow run deploy-prod.yml --ref main
   ```

3. Confirm the alerts subscription e-mail.
4. Verify that a request without a token answers 401 on `ai.<web domain>` and that one signed-in request per flow
   answers.

Prod has termination protection and stack policies that deny replacing or deleting protected resources. If the guard
refuses the change set, or the root stack is in `ROLLBACK_COMPLETE`, read the stack events and decide by hand; the
workflow does not override it.

## NAT window

| Environment | Behaviour |
|---|---|
| dev | The NAT gateway is removed at 22:00 and created at 08:00, America/Panama. Every executed deployment turns it on |
| prod | Always on: the schedules are disabled and the function refuses to switch it off |

With Terraform the margin of a deployment is 120 minutes, not 90; the schedules are the same.

Without the NAT gateway, requests pass validation and the guardrail and then end in `UPSTREAM_TIMEOUT`. To have it on
outside the schedule in dev, with credentials of the dev account:

```bash
AWS_PROFILE=<dev-profile> python aws/scripts/ensure_nat.py --env dev
```

The script refuses within 90 minutes before the off time. The next scheduled run removes the gateway again.

## Alarms

The alarms and their conditions are listed in [technical.md](technical.md#alarms). Start with the `request_id` of a
failing response and the saved query `oecalc-ai-<env>/by-request-id`, or:

```bash
python aws/scripts/verify_transaction_trace.py --request-id <request-id> \
  --log-group /aws/lambda/fnc-useast2-oecalc-ai-api-<env> --profile <profile>
```

| Alarm | First response |
|---|---|
| `api-5xx` | Group errors with `oecalc-ai-<env>/by-mode`; follow the alarm of the failing part. In dev, check the hour against the NAT window |
| `api-fnc-errors` | Read the exceptions in the `nl-api` log group; a configuration error names the missing variable. If it followed a deployment, revert the change and deploy again |
| `api-fnc-throttles` | Compare concurrent executions with the account quota, shared with other applications; ask for an increase |
| `model-failures` | Read the error name logged by the adapter; check model availability in the account and the answers that could not be parsed |
| `model-throttles` | Check the model quota of the account; wait or ask for an increase |
| `guardrail-spike` | Count by `Mode` and `Stage`; a burst on input usually means one user probing. The per-user quota bounds it |
| `flow-a-mismatch` | Find the `Flow A mismatch` warning and compare the operands and result of that transaction. The user received the template answer |
| `tool-errors` | Read the `calc-tool` log group |
| `nat-scheduler-errors` | Read the function log. Check the NAT gateway and the default route of the private route table; run `ensure_nat.py` in dev, or redeploy |
| `dlq-not-empty` | Read the message in `sqs-useast2-oecalc-ai-dlq-<env>`: it is a failed schedule or function run. Fix the cause, confirm the NAT state, then delete the message |

## Destroy dev

Only dev can be destroyed, with the tool that owns it (`IAC_TOOL`). No destroy starts in the 150 minutes before 08:00
America/Panama with CloudFormation, or in the 270 minutes before it with Terraform (start between 08:00 and 03:30).

1. If `ai.<web domain>` already has an alias to this API, ask for its removal in the shared contract first; the
   destroy refuses while it points here.
2. Plan:

   ```bash
   gh workflow run destroy-dev.yml --ref develop -f mode=plan
   ```

3. Destroy:

   ```bash
   gh workflow run destroy-dev.yml --ref develop -f mode=destroy \
     -f confirm=over-engineered-simple-calculator-ai-version
   ```

With CloudFormation the workflow switches the NAT gateway off, waits for the Elastic IP to be released, deletes the root
stack (up to two hours: the harness releases its network interfaces late) and runs the leftover check.

With Terraform, `plan` lists the deletions of each unit and changes nothing. `destroy` checks the NAT gateway before
each step and then removes `edge/api`, `services/agent` (with the runtime log groups of the harness), the scheduler,
data and security units and, last, the network, which it retries up to three times while AWS releases the harness
interfaces.

The one Terraform destroy of a deployed dev environment observed so far was interrupted on purpose between two steps and
run again. The second run continued from the saved state, finished in about 23 minutes without retrying the network, and
the leftover check found nothing left. Approximate times:

| Group | Removes | Time |
|---|---|---|
| `edge` | NAT gateway off, then `edge/api` | 2 minutes |
| `agent` | `services/agent` | 8 minutes |
| `platform` | Scheduler, data and security | 2 minutes |
| `network` | Network | 13 minutes |

`edge` was removed by the first run; the second one passed over it in a few seconds. A `plan` run took about 2 minutes.
The job limit of 270 minutes leaves room for the time limits of the groups and the network retries; it is not the usual
duration. A cancelled run still runs the leftover check, which then fails and lists what remains.

An interrupted Terraform destroy is run again: it skips the units that are already empty and turns the NAT gateway off
again if the morning schedule created it. Avoid cancelling a run during an apply, which can leave the state locked. If
the network step still fails, the run lists what is left; run it again later.

If it stops because GuardDuty added endpoints or security groups to the VPC, remove them, or turn off its automated
agent management, and run it again.

### Leftover check

It is the last step of the destroy and can be run again, read-only:

```bash
python aws/scripts/post_destroy_check.py --repo-name over-engineered-simple-calculator-ai-version \
  --env dev --region us-east-2 --retries 4 --wait 60 --profile <dev-profile>
```

Exit code 0 means nothing is left. A KMS key pending deletion (7 days) and the account-wide AgentCore network
service-linked role are expected and not counted.

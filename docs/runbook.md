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
| `IAC_TOOL` (leave unset) | Variable | Repository or environment |
| `CHECKOV_RULES_READ_TOKEN` | Secret | Repository |
| `SKIP_SNYK` (`true` skips the Snyk scan) | Variable | Repository |
| `SNYK_TOKEN` (needed only when `SKIP_SNYK` is `false`) | Secret | Repository |

The API name is derived from the first origin of `WEB_ORIGIN`: `ai.` plus its host.

## Deploy dev

1. Run the checks locally on Linux: `bash scripts/ci_local.sh`.
2. Choose a time more than 90 minutes before 22:00 America/Panama, or after it.
3. Review without changes, if wanted:

   ```bash
   gh workflow run deploy-dev.yml --ref develop -f mode=review-only
   ```

4. Deploy:

   ```bash
   gh workflow run deploy-dev.yml --ref develop -f mode=deploy
   ```

   With `DEPLOY_ON_PUSH` set to `true`, a push to `develop` does the same.

5. The run ends with the smoke test and the rehearsal of the prod stack policies.
6. Confirm the subscription from the e-mail sent by the alerts topic.
7. The record `ai.<web domain>` is created by the DNS side from the parameters under
   `/oecalc/dev/api-backends/ai/`.
8. Send one signed-in request per flow from the web page, or run the reduced evaluation
   ([technical.md](technical.md#evaluation-runner)).

### Dev window of 36 hours

Dev is a verification environment: plan to destroy it within 36 hours of the deployment. No schedule or workflow does
it for you. Record the rehearsal result before destroying.

## Deploy prod

Prerequisites, in addition to those above:

- Dev deployed and verified from the same code.
- The dev deployment printed the rehearsal of the nested stack policies; then set `PROD_NESTED_POLICY_REHEARSAL` to
  `passed`.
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

Only dev can be destroyed. Do not start in the 150 minutes before 08:00 America/Panama.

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

The workflow switches the NAT gateway off, waits for the Elastic IP to be released, deletes the root stack (up to two
hours: the harness releases its network interfaces late) and runs the leftover check.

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

# Architecture

One root CloudFormation stack per environment, with five nested stacks, serves the natural-language calculator API. In
`dev` the same application can instead be deployed with Terraform and Terragrunt
([correspondence](#terraform-version-of-dev)).
The diagrams [architect_components.png](architect_components.png) and [architect_layers.png](architect_layers.png) show
the AWS components and the code layers. Behaviour is described in [technical.md](technical.md), procedures in
[runbook.md](runbook.md) and decisions in [adr/README.md](adr/README.md).

Animated views: [architecture scenarios](architecture-scenarios.html) and [workflows](workflows-flow-animation.html). Open the
files in a browser; they need no network access.

## Resource inventory

The inventory is what the templates declare. SAM also generates the Lambda function, the API deployment and stage and
the invoke permission behind the serverless resources.

Naming convention: `<acronym>-useast2-oecalc-ai[-<descriptor>]-<env>`, where `useast2` is the Region without dashes, `oecalc` the context, `ai` the backend descriptor and `<env>` is `dev` or `prod`; every part comes from root parameters (`StrippedRegion`, `Context`, `Descriptor`, `EnvironmentType`), never from literals. AWS-imposed formats keep their form: Lambda log groups `/aws/lambda/<function>`, the harness name uses underscores (`^[a-zA-Z][a-zA-Z0-9_]{0,39}$`), KMS aliases start with `alias/`, SSM names are paths. Account-dependent values use placeholders (`<account-id>`, `<web domain>`). Every stack and taggable resource carries the five mandatory tags from `aws/cloudformation/parameters/<env>-us-east-2.json`: `team-owner` = `nube-segura`, `project-name` = `over-engineered-calculator`, `app-name` = `ai-calculator`, `repo-name` = the repository name, `env-type` = `<env>`. Every IAM role carries the baseline permissions boundary `iamp-useast2-baseline-boundary-org` (parameter `PermissionsBoundaryName`).

### Root stack

| Root stack | Nested stacks, type `AWS::CloudFormation::Stack` (deploy order) | Deployed |
|---|---|---|
| `stk-useast2-oecalc-ai-<env>` (`templates/root.yaml`) | `SecurityStack`, `NetworkStack`, `SchedulerStack` (SAM), `AgentStack` (SAM), `ApiStack` (SAM) | dev (verification window, then destroyed) and prod (long-lived) |

Templates: `aws/cloudformation/templates/` (environment-agnostic, no `Fn::ForEach`); values per environment only in `aws/cloudformation/parameters/<env>-us-east-2.json`; stack registry `aws/cloudformation/templates/stacks.json`. Nested templates and Lambda code are packaged by `sam package` to the account artifacts bucket (name read from SSM `/addons/org/sam-artifacts/bucket-name`), prefix `<repository>/<env>/`.

### Nested stacks

| Nested stack | Resource (logical id) | CloudFormation type | Name (pattern) | Purpose | dev vs prod |
|---|---|---|---|---|---|
| `SecurityStack` | `KeyDev` and `KeyAliasDev`, or `KeyProd` and `KeyAliasProd` | `AWS::KMS::Key`, `AWS::KMS::Alias` | `alias/kms-useast2-oecalc-ai-<env>` | Customer managed key for log groups, topic, DLQ, guardrail, gateway and quota table; annual rotation | one pair per environment: deletion window 7 d and deleted with the stack in dev, 30 d and retained in prod |
| `SecurityStack` | `AlertsTopic`, `AlertsTopicPolicy`, `AlertsEmailSubscription` | `AWS::SNS::Topic`, `AWS::SNS::TopicPolicy`, `AWS::SNS::Subscription` | `sns-useast2-oecalc-ai-alerts-<env>` | Alarm notifications by e-mail (address from a deploy-time secret, `NoEcho`); TLS required; CloudWatch alarms publish, and the key policy limits the use of the topic key to the alarms of this application | dev, prod; the subscription needs an address |
| `SecurityStack` | `DeadLetterQueue`, `DeadLetterQueuePolicy` | `AWS::SQS::Queue`, `AWS::SQS::QueuePolicy` | `sqs-useast2-oecalc-ai-dlq-<env>` | Failed NAT schedule deliveries and failed asynchronous NAT function runs | dev, prod |
| `NetworkStack` | `Vpc` | `AWS::EC2::VPC` | `vpc-useast2-oecalc-ai-<env>` | `10.22.0.0/24` dev, `10.23.0.0/24` prod; DNS support and hostnames on | dev, prod |
| `NetworkStack` | `PublicSubnetA`, `PublicSubnetB`, `PrivateSubnetA`, `PrivateSubnetB` | `AWS::EC2::Subnet` | `snet-useast2-oecalc-ai-{public,private}-{a,b}-<env>` | Public: NAT gateway only (`/27`); private: Lambdas and harness ENIs (`/26`, or `/27` in dev with Terraform); no public IP on launch | dev, prod |
| `NetworkStack` | `InternetGateway`, `InternetGatewayAttachment` | `AWS::EC2::InternetGateway`, `AWS::EC2::VPCGatewayAttachment` | `igw-useast2-oecalc-ai-<env>` | Internet access of the public subnets | dev, prod |
| `NetworkStack` | `PublicRouteTable`, `PrivateRouteTable`, `PublicInternetRoute`, `PublicSubnetARouteTableAssociation`, `PublicSubnetBRouteTableAssociation`, `PrivateSubnetARouteTableAssociation`, `PrivateSubnetBRouteTableAssociation` | `AWS::EC2::RouteTable`, `AWS::EC2::Route`, `AWS::EC2::SubnetRouteTableAssociation` | `rtb-useast2-oecalc-ai-{public,private}-<env>` | Routing; the private default route is added and removed by the NAT function | dev, prod |
| `NetworkStack` | `NatEip` | `AWS::EC2::EIP` | `eip-useast2-oecalc-ai-nat-<env>` | Kept address of the scheduled NAT gateway | dev, prod |
| `NetworkStack` | `S3Endpoint`, `DynamoDbEndpoint` | `AWS::EC2::VPCEndpoint` (gateway) | `vpce-useast2-oecalc-ai-{s3,dynamodb}-<env>` | Harness image layers (policy: `s3:GetObject` on the Region ECR layer bucket only); quota table (policy: the table only) | dev, prod |
| `NetworkStack` | `EcrApiEndpoint`, `EcrDkrEndpoint`, `BedrockRuntimeEndpoint`, `LogsEndpoint`, `EndpointSecurityGroup` | `AWS::EC2::VPCEndpoint` (interface, private DNS), `AWS::EC2::SecurityGroup` | `vpce-useast2-oecalc-ai-{ecr-api,ecr-dkr,bedrock-runtime,logs}-<env>`, `sgp-useast2-oecalc-ai-vpce-<env>` | Harness image pull, model calls and session logs without the NAT; guardrail calls of the api function; ingress 443 from the api and harness groups only | `EndpointAzCount`: one AZ in dev and prod |
| `NetworkStack` | `ApiSecurityGroup`, `HarnessSecurityGroup`, `ToolSecurityGroup`, `ApiToEndpointsEgress`, `HarnessToEndpointsEgress`, `EndpointsFromApiIngress`, `EndpointsFromHarnessIngress` | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupEgress`, `AWS::EC2::SecurityGroupIngress` | `sgp-useast2-oecalc-ai-{api-fnc,harness,tool-fnc}-<env>` | No ingress. api: egress 443 to the internet through the NAT, to the endpoint group and the DynamoDB prefix list. harness: egress 443 only to the endpoint group and the S3 prefix list (no internet). tool: no egress | dev, prod |
| `NetworkStack` | `FlowLog`, `FlowLogGroup`, `FlowLogRole` | `AWS::EC2::FlowLog`, `AWS::Logs::LogGroup`, `AWS::IAM::Role` | `flog-useast2-oecalc-ai-prod`, `lg-useast2-oecalc-ai-vpc-flow-prod`, `iamr-useast2-oecalc-ai-flowlog-prod` | VPC flow logs | prod only |
| `SchedulerStack` | `NatSchedulerFunction`, `NatSchedulerRole`, `NatSchedulerLogGroup`, `NatSchedulerEventInvokeConfig` | `AWS::Serverless::Function` (python3.14, arm64, outside the VPC), `AWS::IAM::Role`, `AWS::Logs::LogGroup`, `AWS::Lambda::EventInvokeConfig` | `fnc-useast2-oecalc-ai-nat-scheduler-<env>`, `iamr-useast2-oecalc-ai-nat-fnc-<env>`, `/aws/lambda/fnc-useast2-oecalc-ai-nat-scheduler-<env>` | Creates (on its own subnet and Elastic IP, with the five mandatory tags) and deletes the NAT gateway `nat-useast2-oecalc-ai-<env>`, which lives outside CloudFormation, and the private default route; idempotent; on-failure destination the DLQ; refuses to switch the NAT off when the schedules are disabled | dev, prod; X-Ray in prod |
| `SchedulerStack` | `OffSchedule`, `OnSchedule`, `SchedulesRole`, `NatSchedulerErrorsAlarm`, `DlqNotEmptyAlarm` | `AWS::Scheduler::Schedule`, `AWS::IAM::Role`, `AWS::CloudWatch::Alarm` | `evs-useast2-oecalc-ai-nat-{off,on}-<env>`, `iamr-useast2-oecalc-ai-nat-schedules-<env>`, `alrm-useast2-oecalc-ai-{nat-scheduler-errors,dlq-not-empty}-<env>` | Off 22:00, on 08:00 America/Panama (parameters), retry 2, DLQ | parameter `NatScheduleEnabled`: `true` in dev; `false` in prod (schedules disabled, NAT on 24 h, created by the deploy NAT-on step) |
| `AgentStack` | `Guardrail`, `GuardrailVersion` | `AWS::Bedrock::Guardrail`, `AWS::Bedrock::GuardrailVersion` | `bdrg-useast2-oecalc-ai-<env>` | Content filters HIGH, prompt attack HIGH (input), PII block, CMK; versioned by the stack (a change to the guardrail needs a renamed version resource) | dev, prod |
| `AgentStack` | `CalcToolFunction`, `CalcToolRole`, `CalcToolLogGroup` | `AWS::Serverless::Function` (python3.14, arm64, private subnets), `AWS::IAM::Role`, `AWS::Logs::LogGroup` | `fnc-useast2-oecalc-ai-calc-tool-<env>`, `iamr-useast2-oecalc-ai-calc-tool-<env>` | Deterministic calculation tool; no URL, no event source; invoked only by the gateway role | dev, prod |
| `AgentStack` | `Gateway`, `GatewayRole`, `GatewayTarget`, `GatewayResourcePolicy` | `AWS::BedrockAgentCore::Gateway`, `AWS::IAM::Role`, `AWS::BedrockAgentCore::GatewayTarget`, `AWS::BedrockAgentCore::ResourcePolicy` | `agcg-useast2-oecalc-ai-calc-<env>`, `iamr-useast2-oecalc-ai-gateway-<env>`, `agct-useast2-oecalc-ai-calc-<env>` | MCP gateway, IAM authorization, CMK; one Lambda target with the `calculate` tool schema; policy allows only the api role | dev, prod |
| `AgentStack` | `Harness`, `HarnessEndpoint`, `HarnessRole`, `HarnessLogGroup`, `HarnessLogsPolicy` | `AWS::BedrockAgentCore::Harness`, `AWS::BedrockAgentCore::HarnessEndpoint`, `AWS::IAM::Role`, `AWS::Logs::LogGroup`, `AWS::IAM::Policy` | `agch_useast2_oecalc_ai_<env>`, endpoint `live`, `iamr-useast2-oecalc-ai-harness-<env>`, `iamp-useast2-oecalc-ai-harness-logs-<env>`, `/aws/bedrock-agentcore/runtimes/<runtime-id>-live` | Nova 2 Lite (`us.` inference profile, parameter), guardrail on every call, no tools, memory disabled, VPC mode in the private subnets. X-Ray on the tool function in prod | dev, prod |
| `AgentStack` | `ToolErrorsAlarm` | `AWS::CloudWatch::Alarm` | `alrm-useast2-oecalc-ai-tool-errors-<env>` | Tool function errors | dev, prod |
| `ApiStack` | `QuotaTable` | `AWS::DynamoDB::Table` | `tb-useast2-oecalc-ai-quota-<env>` | Per-user rate and daily counters (hashed sub), TTL, on-demand, CMK | PITR, deletion protection and Contributor Insights prod only |
| `ApiStack` | `ApiFunction`, `ApiRole`, `ApiLogGroup` | `AWS::Serverless::Function` (python3.14, arm64, private subnets, 512 MB, 28 s), `AWS::IAM::Role`, `AWS::Logs::LogGroup` | `fnc-useast2-oecalc-ai-api-<env>`, `iamr-useast2-oecalc-ai-api-<env>` | Entry point: validation, claims re-check, quota, guardrail, harness and gateway calls, mismatch check | no reserved concurrency in any environment; X-Ray (function and API stage) in prod |
| `ApiStack` | `RestApi` (with authorizer, request model, gateway responses, deployment and stage) | `AWS::Serverless::Api` | `apig-useast2-oecalc-ai-<env>`, stage `<env>` | REST Regional, Cognito user pool authorizer (webpage pool), POST and OPTIONS `/calculate`, stage throttle 1 rps / burst 2, no API key or usage plan (per-user limits in the quota table), access log JSON without headers, execution log ERROR | execute-api endpoint disabled in both environments |
| `ApiStack` | `ApiAccessLogGroup`, `ApiExecutionLogGroup` | `AWS::Logs::LogGroup` | `/aws/apigateway/apig-useast2-oecalc-ai-<env>`, `API-Gateway-Execution-Logs_<rest-api-id>/<env>` | Access and execution logs (14 d dev, 90 d prod, CMK) | dev, prod |
| `ApiStack` | `CustomDomain`, `BasePathMapping` | `AWS::ApiGateway::DomainName`, `AWS::ApiGateway::BasePathMapping` | `ai.<web domain>` | Regional custom domain, `TLS_1_2`, certificate from `/oecalc/<env>/ai-certificate-arn`; mapping on the generated Stage | dev, prod |
| `ApiStack` | `DnsNameParameter`, `HostedZoneIdParameter` | `AWS::SSM::Parameter` | `/oecalc/<env>/api-backends/ai/dns-name`, `/oecalc/<env>/api-backends/ai/hosted-zone-id` | Alias target contract read by shared-resources; literal `none` while the custom domain is off | dev, prod |
| `ApiStack` | `WebAclAssociation` | `AWS::WAFv2::WebACLAssociation` | - | Regional web ACL of the account add-ons when `WebAclArn` is set | prod, when the stack registry names an add-ons web ACL |
| `ApiStack` | `Api5xxAlarm`, `ApiFunctionErrorsAlarm`, `ApiFunctionThrottlesAlarm`, `ModelFailuresAlarm`, `ModelThrottlesAlarm`, `GuardrailSpikeAlarm`, `FlowAMismatchAlarm` | `AWS::CloudWatch::Alarm` | `alrm-useast2-oecalc-ai-{api-5xx,api-fnc-errors,api-fnc-throttles,model-failures,model-throttles,guardrail-spike,flow-a-mismatch}-<env>` | Alarms to the alerts topic (with the tool, NAT and DLQ alarms: 10 in total) | dev, prod |
| `ApiStack` | `QueryByRequestId`, `QueryByMode` | `AWS::Logs::QueryDefinition` | `oecalc-ai-<env>/by-request-id`, `oecalc-ai-<env>/by-mode` | Saved Logs Insights queries | dev, prod |

### Declared resources per stack

| Stack | dev | prod |
|---|---|---|
| root | 5 nested stacks | 5 nested stacks |
| security | 7 | 7 |
| network | 29 | 32 (flow log, its role and log group) |
| scheduler | 9 | 9 |
| agent | 15 | 15 |
| api | 20 | 20, or 21 with the web ACL association |

Each environment has 10 alarms: 7 in the api stack, 2 in the scheduler stack and 1 in the agent stack.

### Terraform version of dev

The inventory above is what the CloudFormation templates declare, and it keeps the same names with Terraform. In dev,
with the generated resources and without the nested stack entries, 83 CloudFormation resources correspond to 96 managed
Terraform resources:

| Nested stack | Terraform unit | CloudFormation | Terraform |
|---|---|---|---|
| `SecurityStack` | `platform/security` | 7 | 7 |
| `NetworkStack` | `platform/network` | 29 | 34 |
| `SchedulerStack` | `services/scheduler` | 9 | 11 |
| `AgentStack` | `services/agent` | 15 | 19 |
| `ApiStack` | `platform/data` and `edge/api` | 23 | 25 |
| Total | | 83 | 96 |

| Difference in count | Resources |
|---|---|
| The internet gateway attachment is an argument of the gateway | -1 |
| Security group rules written inside four groups are separate resources | +4 |
| Inline policies of six roles are separate resources | +6 |
| The S3 endpoint policy and the API stage method settings are separate resources | +2 |
| The default security group, emptied by a deployment step in CloudFormation, is managed | +1 |
| A wait for IAM propagation before the gateway is created (no AWS resource) | +1 |

Accepted differences are small: smaller private subnets, the text of some descriptions and statement ids, how some
resource policies are written, tags on a few more or fewer resources, the harness default system prompt and the fact
that earlier guardrail versions are kept. Terraform covers dev only: it has no retained key, flow logs or web ACL
association, which prod needs.

One permission is wider with Terraform: the alerts topic policy accepts publications from any CloudWatch alarm of the
account, where the CloudFormation topic policy names the alarms of this application. In both tools the key policy limits
the use of the topic key to the alarms of this application.

### Values between nested stacks

The root template passes every value as a parameter; there are no exports in this repository.

| From | Output | To |
|---|---|---|
| security | `KmsKeyArn` | network, scheduler, agent, api |
| security | `AlertTopicArn` | scheduler, agent, api |
| security | `DeadLetterQueueArn`, `DeadLetterQueueName` | scheduler |
| network | `NatPublicSubnetId`, `PrivateRouteTableId`, `NatEipAllocationId` | scheduler |
| network | `PrivateSubnetIds` | agent, api |
| network | `HarnessSecurityGroupId`, `ToolSecurityGroupId` | agent |
| network | `ApiSecurityGroupId` | api |
| agent | `HarnessArn`, `HarnessEndpointArn`, `GuardrailId`, `GuardrailArn`, `GuardrailVersion`, `GatewayUrl` | api |

The root also outputs, for the delivery scripts: `ApiRegionalDomainName` (smoke test), `DefaultSecurityGroupId` (lock
step), `NatFunctionName` (NAT step and destroy) and `VpcId` (destroy), plus `ApiBaseUrl`, `ApiId`, `KmsKeyArn`,
`AlertTopicArn`, `HarnessArn` and `GatewayArn`.

### Not created by this repository

| Provider | Provides |
|---|---|
| Shared resources repository | Certificate of `ai.<web domain>` and its pointer `/oecalc/<env>/ai-certificate-arn`; the DNS record contract |
| DNS repository | The alias record of `ai.<web domain>`, from the parameters this stack writes |
| Web page repository | Cognito user pool and app client; the page that calls the API |
| Account baseline | Deployment role and OpenID Connect provider, permissions boundary, API Gateway CloudWatch role, account budget |
| Account add-ons | SAM artifacts bucket and, optionally, the regional web ACL |

The NAT gateway itself is created and deleted by the NAT function at run time.

### Prod protections

- Stack policies deny replacement and deletion of the five nested stacks (root), of `KeyProd` and `KeyAliasProd`
  (security) and of `QuotaTable` and `CustomDomain` (api); termination protection on the root stack.
- The root template rules require for prod: custom domain, NAT schedule disabled, flow logs, table deletion
  protection, point-in-time recovery and contributor insights, X-Ray, a 30-day key window, log retention of 90 days or
  more and an alert address.
- `Deploy PROD` runs only from `main`. The change set guard is described in [technical.md](technical.md#delivery).

### Dev and prod

| Setting | dev | prod |
|---|---|---|
| Lifetime | Verification window, then destroyed | Long-lived |
| VPC range | `10.22.0.0/24` | `10.23.0.0/24` |
| Deployment tool | CloudFormation or Terraform | CloudFormation |
| Interface endpoint zones | 1 | 1 |
| NAT gateway | Off 22:00 to 08:00 | Always on |
| Flow logs, X-Ray | Off | On |
| Log retention, key deletion window | 14 d, 7 d | 90 d, 30 d |
| Table recovery, protection, insights | Off | On |
| Web ACL | None | Optional |

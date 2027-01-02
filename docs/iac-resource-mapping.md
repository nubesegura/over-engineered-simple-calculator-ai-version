# IaC resource mapping - CloudFormation and Terraform

The AWS infrastructure of this repository is written twice: CloudFormation with the SAM transform (`aws/cloudformation/`)
and Terraform with Terragrunt (`aws/terraform/`, **dev only**). This page shows where each piece of one tool is in the
other, so a change can be carried across. The deploy workflow picks the tool from the `IAC_TOOL` variable of the GitHub
environment; when it is unset, CloudFormation deploys. Prod accepts CloudFormation only.

The 83 CloudFormation resources of dev correspond to 96 Terraform resources: Terraform writes some properties as
separate resources (**Split** below).

## Units and stacks

| Terragrunt unit (`aws/terraform/environments/dev/us-east-2/`) | Terraform component (`components/`) | CloudFormation stack (`templates/`) |
|---|---|---|
| `platform/security` | `security` | `nested/security.yaml` (`SecurityStack`) |
| `platform/network` | `network` | `nested/network.yaml` (`NetworkStack`) |
| `platform/data` | `data` | `nested/api.yaml` (`ApiStack`), quota table |
| `services/scheduler` | `scheduler` | `nested/scheduler.yaml` (`SchedulerStack`) |
| `services/agent` | `agent` | `nested/agent.yaml` (`AgentStack`) |
| `edge/api` | `api` | `nested/api.yaml` (`ApiStack`), the rest |
| `root.hcl` and the `dependency` blocks | - | `root.yaml` (five `AWS::CloudFormation::Stack` resources, wired by `Outputs` and `Parameters`) |

## Shared blocks

Blocks come from the organization's shared Terraform modules repository. The release tag and its commit are recorded in
`aws/terraform/block-pins.txt`.

| Block | Module names (component) |
|---|---|
| `cloudwatch-alarm` | `alarms` (scheduler), `tool_alarm` (agent), `alarms` (api) |
| `dynamodb-table` | `quota_table` (data) |
| `kms-key` | `kms_key` (security) |
| `lambda-function` | `nat_function` (scheduler) |
| `nat-scheduler` | `nat_schedules` (scheduler) |
| `security-group` | `api_security_group` (network), `harness_security_group` (network), `tool_security_group` (network), `endpoint_security_group` (network) |
| `sns-topic` | `sns_topic` (security) |
| `sqs-queue` | `dead_letter_queue` (security) |
| `vpc` | `vpc` (network) |

The Bedrock and AgentCore resources, the API, its function, the calculation tool and the VPC endpoints other than S3 are
written in this repository.

## Resources

How to read the **Kind** column:

- **1:1** - one resource in each tool.
- **Split** - one CloudFormation resource, several in Terraform.
- **Property** - a resource in CloudFormation, a property of another resource in Terraform.
- **SAM** - declared as, or created from, a SAM resource (`AWS::Serverless::*`).

**Source** is the shared block, or "here" when the resource is written in this repository.

### security

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `KeyDev` `AWS::KMS::Key` | `module.kms_key.aws_kms_key.this` | `kms-key` | 1:1 |
| `KeyAliasDev` `AWS::KMS::Alias` | `module.kms_key.aws_kms_alias.this` | `kms-key` | 1:1 |
| `AlertsTopic` `AWS::SNS::Topic` | `module.sns_topic.aws_sns_topic.this` | `sns-topic` | 1:1 |
| `AlertsTopicPolicy` `AWS::SNS::TopicPolicy` | `module.sns_topic.aws_sns_topic_policy.this` | `sns-topic` | 1:1 |
| `AlertsEmailSubscription` `AWS::SNS::Subscription` | `module.sns_topic.aws_sns_topic_subscription.email[0]` | `sns-topic` | 1:1 |
| `DeadLetterQueue` `AWS::SQS::Queue` | `module.dead_letter_queue.aws_sqs_queue.this` | `sqs-queue` | 1:1 |
| `DeadLetterQueuePolicy` `AWS::SQS::QueuePolicy` | `module.dead_letter_queue.aws_sqs_queue_policy.this` | `sqs-queue` | 1:1 |

### network

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `Vpc` `AWS::EC2::VPC` | `module.vpc.aws_vpc.this` | `vpc` | 1:1 |
| `InternetGateway` `AWS::EC2::InternetGateway` | `module.vpc.aws_internet_gateway.this` | `vpc` | 1:1 |
| `InternetGatewayAttachment` `AWS::EC2::VPCGatewayAttachment` | `vpc_id` of `module.vpc.aws_internet_gateway.this` | - | Property |
| `PrivateSubnetA` `AWS::EC2::Subnet` | `module.vpc.aws_subnet.private["a"]` | `vpc` | 1:1 |
| `PrivateSubnetB` `AWS::EC2::Subnet` | `module.vpc.aws_subnet.private["b"]` | `vpc` | 1:1 |
| `PublicSubnetA` `AWS::EC2::Subnet` | `module.vpc.aws_subnet.public["a"]` | `vpc` | 1:1 |
| `PublicSubnetB` `AWS::EC2::Subnet` | `module.vpc.aws_subnet.public["b"]` | `vpc` | 1:1 |
| `PublicRouteTable` `AWS::EC2::RouteTable` | `module.vpc.aws_route_table.public` | `vpc` | 1:1 |
| `PrivateRouteTable` `AWS::EC2::RouteTable` | `module.vpc.aws_route_table.private` | `vpc` | 1:1 |
| `PublicInternetRoute` `AWS::EC2::Route` | `module.vpc.aws_route.public_default` | `vpc` | 1:1 |
| `PublicSubnetARouteTableAssociation` `AWS::EC2::SubnetRouteTableAssociation` | `module.vpc.aws_route_table_association.public["a"]` | `vpc` | 1:1 |
| `PublicSubnetBRouteTableAssociation` `AWS::EC2::SubnetRouteTableAssociation` | `module.vpc.aws_route_table_association.public["b"]` | `vpc` | 1:1 |
| `PrivateSubnetARouteTableAssociation` `AWS::EC2::SubnetRouteTableAssociation` | `module.vpc.aws_route_table_association.private["a"]` | `vpc` | 1:1 |
| `PrivateSubnetBRouteTableAssociation` `AWS::EC2::SubnetRouteTableAssociation` | `module.vpc.aws_route_table_association.private["b"]` | `vpc` | 1:1 |
| `NatEip` `AWS::EC2::EIP` | `module.vpc.aws_eip.nat[0]` | `vpc` | 1:1 |
| `S3Endpoint` `AWS::EC2::VPCEndpoint` | `module.vpc.aws_vpc_endpoint.s3`<br>`aws_vpc_endpoint_policy.s3` | `vpc` and here | Split |
| `DynamoDbEndpoint` `AWS::EC2::VPCEndpoint` | `aws_vpc_endpoint.dynamodb` | here | 1:1 |
| `EcrApiEndpoint` `AWS::EC2::VPCEndpoint` | `aws_vpc_endpoint.interface["ecr-api"]` | here | 1:1 |
| `EcrDkrEndpoint` `AWS::EC2::VPCEndpoint` | `aws_vpc_endpoint.interface["ecr-dkr"]` | here | 1:1 |
| `BedrockRuntimeEndpoint` `AWS::EC2::VPCEndpoint` | `aws_vpc_endpoint.interface["bedrock-runtime"]` | here | 1:1 |
| `LogsEndpoint` `AWS::EC2::VPCEndpoint` | `aws_vpc_endpoint.interface["logs"]` | here | 1:1 |
| `ApiSecurityGroup` `AWS::EC2::SecurityGroup` | `module.api_security_group.aws_security_group.this`<br>`module.api_security_group.aws_vpc_security_group_egress_rule.this["https"]` | `security-group` | Split |
| `HarnessSecurityGroup` `AWS::EC2::SecurityGroup` | `module.harness_security_group.aws_security_group.this`<br>`module.harness_security_group.aws_vpc_security_group_egress_rule.this["s3"]` | `security-group` | Split |
| `ToolSecurityGroup` `AWS::EC2::SecurityGroup` | `module.tool_security_group.aws_security_group.this`<br>`module.tool_security_group.aws_vpc_security_group_egress_rule.this["loopback"]` | `security-group` | Split |
| `EndpointSecurityGroup` `AWS::EC2::SecurityGroup` | `module.endpoint_security_group.aws_security_group.this`<br>`module.endpoint_security_group.aws_vpc_security_group_egress_rule.this["loopback"]` | `security-group` | Split |
| `ApiToEndpointsEgress` `AWS::EC2::SecurityGroupEgress` | `module.api_security_group.aws_vpc_security_group_egress_rule.this["endpoints"]` | `security-group` | 1:1 |
| `HarnessToEndpointsEgress` `AWS::EC2::SecurityGroupEgress` | `module.harness_security_group.aws_vpc_security_group_egress_rule.this["endpoints"]` | `security-group` | 1:1 |
| `EndpointsFromApiIngress` `AWS::EC2::SecurityGroupIngress` | `module.endpoint_security_group.aws_vpc_security_group_ingress_rule.this["api"]` | `security-group` | 1:1 |
| `EndpointsFromHarnessIngress` `AWS::EC2::SecurityGroupIngress` | `module.endpoint_security_group.aws_vpc_security_group_ingress_rule.this["harness"]` | `security-group` | 1:1 |

### data

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `QuotaTable` `AWS::DynamoDB::Table` | `module.quota_table.aws_dynamodb_table.this` | `dynamodb-table` | 1:1 |

### scheduler

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `NatSchedulerLogGroup` `AWS::Logs::LogGroup` | `module.nat_function.aws_cloudwatch_log_group.this` | `lambda-function` | 1:1 |
| `NatSchedulerRole` `AWS::IAM::Role` | `module.nat_function.aws_iam_role.this`<br>`module.nat_function.aws_iam_role_policy.this` | `lambda-function` | Split |
| `NatSchedulerFunction` `AWS::Serverless::Function` | `module.nat_function.aws_lambda_function.this` | `lambda-function` | SAM |
| `NatSchedulerEventInvokeConfig` `AWS::Lambda::EventInvokeConfig` | `aws_lambda_function_event_invoke_config.nat` | here | 1:1 |
| `SchedulesRole` `AWS::IAM::Role` | `module.nat_schedules.aws_iam_role.schedules`<br>`module.nat_schedules.aws_iam_role_policy.schedules` | `nat-scheduler` | Split |
| `OffSchedule` `AWS::Scheduler::Schedule` | `module.nat_schedules.aws_scheduler_schedule.this["off"]` | `nat-scheduler` | 1:1 |
| `OnSchedule` `AWS::Scheduler::Schedule` | `module.nat_schedules.aws_scheduler_schedule.this["on"]` | `nat-scheduler` | 1:1 |
| `NatSchedulerErrorsAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["nat_errors"]` | `cloudwatch-alarm` | 1:1 |
| `DlqNotEmptyAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["dlq_not_empty"]` | `cloudwatch-alarm` | 1:1 |

### agent

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `Guardrail` `AWS::Bedrock::Guardrail` | `aws_bedrock_guardrail.this` | here | 1:1 |
| `GuardrailVersion` `AWS::Bedrock::GuardrailVersion` | `aws_bedrock_guardrail_version.this` | here | 1:1 |
| `CalcToolLogGroup` `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group.tool` | here | 1:1 |
| `CalcToolRole` `AWS::IAM::Role` | `aws_iam_role.tool`<br>`aws_iam_role_policy.tool` | here | Split |
| `CalcToolFunction` `AWS::Serverless::Function` | `aws_lambda_function.tool` | here | SAM |
| `ToolErrorsAlarm` `AWS::CloudWatch::Alarm` | `module.tool_alarm.aws_cloudwatch_metric_alarm.this["tool_errors"]` | `cloudwatch-alarm` | 1:1 |
| `GatewayRole` `AWS::IAM::Role` | `aws_iam_role.gateway`<br>`aws_iam_role_policy.gateway` | here | Split |
| `Gateway` `AWS::BedrockAgentCore::Gateway` | `aws_bedrockagentcore_gateway.this` | here | 1:1 |
| `GatewayTarget` `AWS::BedrockAgentCore::GatewayTarget` | `aws_bedrockagentcore_gateway_target.this` | here | 1:1 |
| `GatewayResourcePolicy` `AWS::BedrockAgentCore::ResourcePolicy` | `aws_bedrockagentcore_resource_policy.gateway` | here | 1:1 |
| `HarnessRole` `AWS::IAM::Role` | `aws_iam_role.harness`<br>`aws_iam_role_policy.harness` | here | Split |
| `Harness` `AWS::BedrockAgentCore::Harness` | `aws_bedrockagentcore_harness.this` | here | 1:1 |
| `HarnessEndpoint` `AWS::BedrockAgentCore::HarnessEndpoint` | `awscc_bedrockagentcore_harness_endpoint.this` | here | 1:1 |
| `HarnessLogGroup` `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group.harness` | here | 1:1 |
| `HarnessLogsPolicy` `AWS::IAM::Policy` | `aws_iam_role_policy.harness_logs` | here | 1:1 |

### api

| CloudFormation logical id and type | Terraform address | Source | Kind |
|---|---|---|---|
| `ApiLogGroup` `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group.function` | here | 1:1 |
| `ApiAccessLogGroup` `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group.access` | here | 1:1 |
| `ApiExecutionLogGroup` `AWS::Logs::LogGroup` | `aws_cloudwatch_log_group.execution` | here | 1:1 |
| `ApiRole` `AWS::IAM::Role` | `aws_iam_role.api`<br>`aws_iam_role_policy.api` | here | Split |
| `ApiFunction` `AWS::Serverless::Function` | `aws_lambda_function.api` | here | SAM |
| `ApiFunctionPostCalculatePermissionStage` `AWS::Lambda::Permission` | `aws_lambda_permission.api` | here | SAM |
| `RestApi` `AWS::Serverless::Api` | `aws_api_gateway_rest_api.this` | here | SAM |
| `RestApiDeployment<hash>` `AWS::ApiGateway::Deployment` | `aws_api_gateway_deployment.this` | here | SAM |
| `RestApiStage` `AWS::ApiGateway::Stage` | `aws_api_gateway_stage.this`<br>`aws_api_gateway_method_settings.all` | here | SAM |
| `CustomDomain` `AWS::ApiGateway::DomainName` | `aws_api_gateway_domain_name.this[0]` | here | 1:1 |
| `BasePathMapping` `AWS::ApiGateway::BasePathMapping` | `aws_api_gateway_base_path_mapping.this[0]` | here | 1:1 |
| `DnsNameParameter` `AWS::SSM::Parameter` | `aws_ssm_parameter.dns_name` | here | 1:1 |
| `HostedZoneIdParameter` `AWS::SSM::Parameter` | `aws_ssm_parameter.hosted_zone_id` | here | 1:1 |
| `Api5xxAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["api_5xx"]` | `cloudwatch-alarm` | 1:1 |
| `ApiFunctionErrorsAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["function_errors"]` | `cloudwatch-alarm` | 1:1 |
| `ApiFunctionThrottlesAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["function_throttles"]` | `cloudwatch-alarm` | 1:1 |
| `ModelFailuresAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["model_failures"]` | `cloudwatch-alarm` | 1:1 |
| `ModelThrottlesAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["model_throttles"]` | `cloudwatch-alarm` | 1:1 |
| `GuardrailSpikeAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["guardrail_spike"]` | `cloudwatch-alarm` | 1:1 |
| `FlowAMismatchAlarm` `AWS::CloudWatch::Alarm` | `module.alarms.aws_cloudwatch_metric_alarm.this["flow_a_mismatch"]` | `cloudwatch-alarm` | 1:1 |
| `QueryByRequestId` `AWS::Logs::QueryDefinition` | `aws_cloudwatch_query_definition.by_request_id` | here | 1:1 |
| `QueryByMode` `AWS::Logs::QueryDefinition` | `aws_cloudwatch_query_definition.by_mode` | here | 1:1 |

## Only in one tool

| Item | Tool | Why |
|---|---|---|
| The five nested `AWS::CloudFormation::Stack` resources | CloudFormation | Terragrunt units take their place |
| `KeyProd`, `KeyAliasProd`, `FlowLogGroup`, `FlowLogRole`, `FlowLog`, `WebAclAssociation` | CloudFormation | Off in dev by condition; Terraform does not deploy prod |
| `module.vpc.aws_default_security_group.this` (network) | Terraform | With CloudFormation a deploy script empties the default group |
| `terraform_data.gateway_iam_wait` (agent) | Terraform | Waits for the IAM permissions of the gateway; creates nothing in AWS |

The NAT gateway and the private default route are in neither tool: the scheduler function creates and deletes them.

## Language constructs

| Terraform / Terragrunt | CloudFormation |
|---|---|
| `variable`, Terragrunt `inputs` and `env.hcl` | `Parameters` and `parameters/<env>-us-east-2.json` |
| `output` and `dependency` | `Outputs` and `!GetAtt <Stack>.Outputs.<name>` in `root.yaml` |
| `count` / `for_each` | `Conditions`, or one resource per item |
| Variable `validation` and preconditions | Allowed values, patterns and `Rules` |
| Remote state in S3, one file per unit | The stack itself |
| Plan guard (`aws/terraform/guard/`) | Change set guard, and the prod stack policies (`stack-policy-*-prod.json`) |

Names map by style: `kms_key_arn` in Terraform is `KmsKeyArn` in CloudFormation. The exceptions are `region_code`
(`StrippedRegion`) and `env_type` (`EnvironmentType`).

## Keeping both in step

- A new resource is added in both tools in the same change, and this page gets its row.
- A **Split** or **Property** row means the change goes to a different place in each tool.
- A change inside a block is made in the shared modules repository and arrives here with a new pin.
- Terraform does not see which harness version `live` serves; the deploy script compares it and repairs it.

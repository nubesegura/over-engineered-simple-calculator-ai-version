"""AWS components diagram of the AI calculator backend (one account and Region, names per <env>).

Usage: python scripts/diagrams/architect_components.py [<docs-dir> [<html-dir>]] [--png | --check]
Writes <docs-dir>/architect_components.drawio (default: docs/) and, with --png,
architect_components.png.
--check writes nothing and fails when the committed .drawio differs from what this builder produces.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drawio_lib import Diagram  # noqa: E402

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 3000
d = Diagram("ai calculator AWS components", W, 2400, cloud="aws")
d.title_bar(
    "AI calculator backend - AWS components (one account per environment, us-east-2, names per "
    "&lt;env&gt;)"
)

E = "&lt;env&gt;"
# ---- grid ----------------------------------------------------------------------------------------
R_TOP, R_PUB, R_PRIV, R_TOOL, R_BOT, R_BAND = 330, 625, 860, 1080, 1350, 1610
R_FLOW = 960
X_API, X_EIP, X_NAT, X_HAR, X_VPCE, X_IGW, X_FLOW = 740, 900, 1200, 1200, 1700, 1700, 1935
X_MODEL, X_GR, X_ECR, X_AGH, X_AGG = 2200, 2460, 2760, 2220, 2620

# ---- containers ----------------------------------------------------------------------------------
d.container(
    "acct",
    330,
    110,
    2640,
    1620,
    "AWS account of the environment (dev: destroyable; prod: long-lived)",
    "account",
)
d.container(
    "reg",
    360,
    160,
    2580,
    1550,
    "Region us-east-2 - CloudFormation root stack stk-useast2-oecalc-ai-"
    + E
    + " (dev alternative: Terraform, no stack)",
    "region",
)
d.container(
    "web", 2110, 200, 800, 270, "Webpage repository (same account)", "external", title="bottom"
)
d.container(
    "vpc",
    600,
    500,
    1420,
    720,
    "vpc-useast2-oecalc-ai-" + E + " (10.22.0.0/24 dev, 10.23.0.0/24 prod)",
    "vpc",
    title="bottom",
    align="right",
)
d.container(
    "pub",
    630,
    540,
    1220,
    215,
    "public subnets A, B (NAT in A)",
    "subnet",
    align="right",
)
d.container(
    "priv",
    630,
    780,
    1220,
    400,
    "private subnets A, B (two AZ): /26, or /27 in dev with Terraform",
    "subnet",
    align="right",
)
d.container(
    "pubep",
    2070,
    520,
    840,
    225,
    "AgentCore, managed by AWS outside the VPC",
    "stack",
    title="bottom",
)
d.container(
    "plink",
    2070,
    780,
    840,
    215,
    "Outside the VPC, reached through the interface endpoints",
    "stack",
    title="bottom",
)
d.container(
    "ext",
    2000,
    1250,
    910,
    250,
    "Other repositories: shared-resources and DNS",
    "external",
    title="bottom",
)
d.container(
    "band", 380, 1540, 2530, 150, "Cross-cutting (not wired)", "band", title="bottom", align="right"
)
d.container(
    "base",
    40,
    900,
    260,
    200,
    "Account baseline and add-ons<br>(other repositories)<br>deploy role, boundary,"
    "<br>artifacts bucket, state bucket,<br>web ACL",
    "external",
    title="middle",
    align="center",
)
d.box(
    "gh",
    40,
    1560,
    260,
    100,
    "GitHub Actions<br>environment " + E,
    fill="#f1f5f9",
    stroke="#334155",
    valign="middle",
    align="center",
    bold=False,
)
d.box(
    "mail",
    40,
    1300,
    260,
    100,
    "Support mailbox<br>(address from a secret)",
    fill="#f1f5f9",
    stroke="#334155",
    valign="middle",
    align="center",
    bold=False,
    fs=13,
)
d.box(
    "tfalt",
    40,
    500,
    260,
    290,
    "Dev alternative<br>(IAC_TOOL = terraform)<br><br>Terraform with Terragrunt,<br>six units:<br>"
    "platform: security,<br>network, data<br>services: scheduler,<br>agent<br>edge: api<br><br>"
    "State: account state bucket",
    fill="#fff7ed",
    stroke="#ea580c",
    dashed=True,
    valign="middle",
    align="center",
    bold=False,
    fs=13,
)
# Dashed frames of the resources that exist only in prod.
for cid, x, y, w, h in (("prodflow", 1868, 910, 134, 138), ("prodxray", 2510, 1558, 250, 104)):
    d.box(cid, x, y, w, h, dashed=True, sw=1)

# ---- icons ---------------------------------------------------------------------------------------
d.icon("users", 170, R_TOP, "users", "user", "Webpage users<br>signed in")
d.icon(
    "apigw",
    X_API,
    R_TOP,
    "api_gateway",
    "net",
    "ai.&lt;web domain&gt; TLS 1.2<br>apig-...-ai-" + E,
    lab="right",
)
d.icon(
    "sched",
    1150,
    R_TOP,
    "eventbridge_scheduler",
    "integ",
    "NAT schedules (off, on)<br>evs-...-ai-nat-*-" + E,
    lab="above",
)
d.icon("natfn", 1450, R_TOP, "lambda", "compute", "fnc-...-ai-<br>nat-scheduler-" + E, lab="above")
d.icon("dlq", 1750, R_TOP, "sqs", "integ", "sqs-...-ai-dlq-" + E, lab="above")
d.icon("pool", 2510, R_TOP, "cognito", "sec", "Cognito user pool<br>and app client")

d.icon("eip", X_EIP, R_PUB, "elastic_ip_address", "net", "eip-...-ai-nat-" + E + "<br>(kept)")
d.icon(
    "nat",
    X_NAT,
    R_PUB,
    "nat_gateway",
    "net",
    "NAT gateway (made by<br>the NAT function)",
    lab="above",
)
d.icon("igw", X_IGW, R_PUB, "internet_gateway", "net", "igw-...-ai-" + E)
d.icon(
    "harnessapi",
    X_AGH,
    R_PUB,
    "bedrock",
    "compute",
    "AgentCore harness<br>agch_..._ai_" + E,
    lab="right",
)
d.icon(
    "gateway",
    X_AGG,
    R_PUB,
    "bedrock",
    "integ",
    "AgentCore Gateway<br>agcg-...-ai-calc-" + E,
    lab="right",
)

d.icon("api", X_API, R_PRIV, "lambda", "compute", "fnc-...-ai-api-" + E + "<br>python3.14 arm64")
d.icon(
    "harness", X_HAR, R_PRIV, "bedrock", "compute", "harness session ENIs<br>egress: endpoints only"
)
d.icon(
    "vpce",
    X_VPCE,
    R_PRIV,
    "endpoints",
    "net",
    "4 interface endpoints<br>zone A only (dev, prod)",
)
d.icon("flow", X_FLOW, R_FLOW, "flow_logs", "net", "VPC flow log<br>(prod only)")
d.icon("model", X_MODEL, R_PRIV, "bedrock", "compute", "Nova 2 Lite<br>us. profile")
d.icon("guard", X_GR, R_PRIV, "bedrock", "sec", "bdrg-...-ai-" + E + "<br>guardrail version")
d.icon("ecr", X_ECR, R_PRIV, "ecr", "compute", "ECR harness-&lt;region&gt;<br>(AWS managed image)")

d.icon(
    "gwep",
    X_API,
    R_TOOL,
    "endpoints",
    "net",
    "vpce s3, dynamodb<br>(gateway endpoints)",
    lab="right",
)
d.icon(
    "tool",
    X_HAR,
    R_TOOL,
    "lambda",
    "compute",
    "fnc-...-ai-calc-tool<br>-" + E + " (no egress)",
)

d.icon("sns", 480, R_BOT, "sns", "integ", "sns-...-ai-alerts-" + E, lab="above")
d.icon("table", X_API, R_BOT, "dynamodb", "db", "tb-...-ai-quota-" + E + "<br>TTL, CMK")
d.icon(
    "ssm",
    1100,
    R_BOT,
    "systems_manager",
    "mgmt",
    "SSM /oecalc/" + E + "/<br>api-backends/ai/*",
    lab="above",
)
d.icon(
    "cert",
    2200,
    R_BOT,
    "certificate_manager_3",
    "sec",
    "ai certificate pointer<br>DNS contract alias-ai",
    lab="above",
)
d.icon(
    "dns",
    2650,
    R_BOT,
    "route_53",
    "net",
    "DNS repository<br>alias ai.&lt;web domain&gt;",
    lab="above",
)

d.icon(
    "cfn",
    480,
    R_BAND,
    "cloudformation",
    "mgmt",
    "CloudFormation, 5 nested<br>stacks (dev default)",
    lab="right",
)
d.icon(
    "cw",
    1000,
    R_BAND,
    "cloudwatch_2",
    "mgmt",
    "CloudWatch Logs 14/90 d<br>10 alarms, saved queries",
    lab="right",
)
d.icon(
    "kms",
    1550,
    R_BAND,
    "key_management_service",
    "sec",
    "alias/kms-...-ai-" + E + "<br>KeyDev / KeyProd",
    lab="right",
)
d.icon(
    "iam",
    2050,
    R_BAND,
    "identity_and_access_management",
    "sec",
    "one role per workload<br>with boundary",
    lab="right",
)
d.icon("xray", 2560, R_BAND, "xray", "mgmt", "X-Ray tracing<br>(prod only)", lab="right")

# ---- arrows (numbers in drawing order) -----------------------------------------------------------
d.edge("users", "apigw", (1, 0.5), (0, 0.5), num="auto", lp=-0.5)  # 1
d.edge(
    "apigw", "pool", (0.5, 0), (0.5, 0), [(X_API, 225), (2510, 225)], num="auto", kind="trust"
)  # 2
d.edge("apigw", "api", (0.5, 1), (0.5, 0), num="auto", lp=-0.6)  # 3
d.edge("api", "table", (0, 0.5), (0, 0.5), [(650, R_PRIV), (650, R_BOT)], num="auto", lp=0.3)  # 4
d.edge("api", "harness", (1, 0.5), (0, 0.5), num="auto")  # 5
d.edge("harness", "vpce", (1, 0.5), (0, 0.5), num="auto")  # 6
d.edge("vpce", "plink", (1, 0.5), (0, round((R_PRIV - 780) / 215, 4)), num="auto")  # 7
d.edge("model", "guard", (1, 0.5), (0, 0.5), num="auto", kind="trust")  # 8
d.edge("api", "nat", (0.75, 0), (0.5, 1), [(759.5, 720), (X_NAT, 720)], num="auto", lp=-0.2)  # 9
d.edge("nat", "igw", (1, 0.5), (0, 0.5), num="auto")  # 10
d.edge("igw", "pubep", (1, 0.5), (0, round((R_PUB - 520) / 225, 4)), num="auto")  # 11
d.edge("gateway", "tool", (0.5, 1), (1, 0.5), [(X_AGG, R_TOOL)], num="auto", lp=0.3)  # 12
d.edge("sched", "natfn", (1, 0.5), (0, 0.5), num="auto")  # 13
d.edge(
    "natfn",
    "nat",
    (0.5, 1),
    (0, 0.5),
    [(1450, 470), (1050, 470), (1050, R_PUB)],
    num="auto",
    kind="control",
    lp=-0.3,
)  # 14
d.edge("natfn", "dlq", (1, 0.5), (0, 0.5), num="auto", kind="event")  # 15
d.edge("cw", "sns", (0.5, 0), (0.5, 1), [(1000, 1510), (480, 1510)], num="auto", kind="alert")  # 16
d.edge("sns", "mail", (0, 0.5), (1, 0.5), num="auto", kind="alert")  # 17
d.edge(
    "ssm", "cert", (0.5, 1), (0.5, 1), [(1100, 1460), (2200, 1460)], num="auto", kind="external"
)  # 18
d.edge("cert", "dns", (1, 0.5), (0, 0.5), num="auto", kind="external")  # 19
d.edge("gh", "cfn", (1, 0.5), (0, 0.5), num="auto", kind="control", lp=-0.3)  # 20

# ---- trust-boundary labels (TB1-TB9 of the threat model) -----------------------------------------
TBS = [
    ("tb1", 330, 262, "TB1"),
    ("tb2", 690, 420, "TB2"),
    ("tb3", 900, 875, "TB3"),
    ("tb4", 1400, 875, "TB4"),
    ("tb5", 2530, 1035, "TB5"),
    ("tb6", 520, 875, "TB6"),
    ("tb7", 330, 1640, "TB7"),
    ("tb8", 1600, 1470, "TB8"),
    ("tb9", 1250, 262, "TB9"),
]
for cid, x, y, lab in TBS:
    d.box(
        cid,
        x,
        y,
        64,
        30,
        lab,
        fill="#fff1f2",
        stroke="#DD344C",
        sw=1,
        fs=13,
        valign="middle",
        align="center",
        fcolor="#DD344C",
        extra="spacingLeft=0;spacingRight=0;spacingTop=0;spacingBottom=0;",
    )

# ---- legend --------------------------------------------------------------------------------------
bottom = d.legend(
    40,
    1780,
    W - 80,
    [
        (None, "Request path"),
        (
            1,
            "Signed-in users call POST /calculate on ai.&lt;web domain&gt; with the Cognito ID "
            "token (the execute-api endpoint is disabled in both environments).",
        ),
        (
            2,
            "The REST API authorizer trusts the webpage user pool (dashed: trust, no call per "
            "request).",
        ),
        (
            3,
            "API Gateway validates the body and applies the stage throttle, then invokes the API "
            "function, which runs in the private subnets.",
        ),
        (4, "Per-user quota counters in DynamoDB through the gateway endpoint (no NAT)."),
        (
            5,
            "InvokeHarness on the live endpoint with a fresh session (logical call; network path "
            "9-11). The session uses network interfaces in our subnets; their security group "
            "allows egress only to the interface endpoints and the S3 prefix list.",
        ),
        (
            (6, 7),
            "The harness calls the model with the guardrail, pulls its managed image (image layers "
            "through the S3 gateway endpoint) and writes its logs through the interface endpoints "
            "ecr.api, ecr.dkr, bedrock-runtime and logs. The API function's ApplyGuardrail (input "
            "and answer) uses the same bedrock-runtime endpoint.",
        ),
        (8, "The guardrail version is bound to every model call (dashed: configuration)."),
        (
            (9, 10, 11),
            "Only the API function reaches the internet path: NAT gateway, internet gateway, then "
            "the AgentCore public endpoints (InvokeHarness; InvokeGateway in Flow A only).",
        ),
        (
            12,
            "Flow A only: the gateway invokes the calculation tool with its service role (the tool "
            "has no other trigger).",
        ),
        (None, "Operations and contracts"),
        (
            (13, 14),
            "The NAT function (outside the VPC) creates and deletes the NAT gateway and the "
            "private default route; the templates create neither. dev: schedules remove it at "
            "22:00 and create it at 08:00 (America/Panama). prod: both schedules are disabled; "
            "the deploy invokes the function to create it and it stays on.",
        ),
        (15, "Failed schedule deliveries and failed NAT function runs go to the DLQ."),
        (
            (16, 17),
            "Only CloudWatch publishes to the encrypted topic (ten alarms, alarm and OK), which "
            "e-mails the support mailbox.",
        ),
        (
            (18, 19),
            "The stack writes the api-backends/ai pointers; shared-resources reads them and "
            "publishes alias-ai, and the DNS repository writes the alias.",
        ),
        (
            20,
            "GitHub Actions assumes the deploy role through OIDC and deploys the root stack with "
            "guarded change sets. In dev with IAC_TOOL = terraform it applies the six units "
            "instead, each from a saved plan that a guard has checked.",
        ),
    ],
    notes=[
        "Drawn from the CloudFormation templates and the Terraform configuration; dev has been "
        "deployed with each tool. Names are patterns with &lt;env&gt;; '...' stands for "
        "useast2-oecalc.",
        "Dev with Terraform: the same application resources in six units (platform: security, "
        "network, data; services: scheduler, agent; edge: api), no nested stacks, state in the "
        "state bucket of the account; the network unit empties the default security group. "
        "prod uses CloudFormation only.",
        "Trust boundaries (threat model): TB1 internet to API, TB2 API to function, TB3 "
        "function to harness, TB4 harness to model, ECR and logs, TB5 function to gateway and "
        "tool, TB6 model output to the function, TB7 GitHub to AWS, TB8 SSM contract with other "
        "repositories, TB9 scheduler and deploy step to the NAT function and EC2.",
        "Nested stacks: security (CMK, alias, topic, DLQ); network (VPC, subnets, endpoints, NAT "
        "address, security groups, flow log); scheduler (NAT function, two schedules, two alarms); "
        "agent (guardrail, tool, gateway, harness, one alarm); api (REST API, custom domain, API "
        "function, quota table, SSM pointers, seven alarms).",
        "Prod only: VPC flow log and X-Ray (dashed frames); also point-in-time recovery, deletion "
        "protection and Contributor Insights on the table, retained key, optional web ACL "
        "association. No API key, usage plan or reserved concurrency.",
        "Not wired: the functions and the harness log to CloudWatch Logs; the table, topic, DLQ, "
        "log groups, guardrail and gateway use the one CMK of the environment (KeyDev or KeyProd); "
        "every role carries the baseline boundary.",
        "Solid arrow: synchronous call. Dashed arrow: trust, event or configuration. Red: alert "
        "path. Orange dashed arrow: control plane. Grey dashed box or arrow: other repository. "
        "Orange box: managed by AWS outside the VPC. Thin dashed frame: prod only.",
    ],
    semantics=False,
)
d.h = bottom + 40

NAME = "architect_components"
OUT = Path(args[0]) if args else Path(__file__).resolve().parents[2] / "docs"
if "--check" in sys.argv:
    # Compares the diagram built in memory with the committed file and writes nothing.
    errors = [f for f in d.validate() if f[0] == "ERROR"]
    target = OUT / f"{NAME}.drawio"
    if errors or not target.is_file() or target.read_bytes() != d.xml().encode("utf-8"):
        print(f"{NAME}.drawio is not up to date or has errors: run this builder again", errors)
        sys.exit(1)
    print(f"ok {NAME}.drawio is up to date")
    sys.exit(0)

d.write(OUT, NAME, png="--png" in sys.argv, html_dir=args[1] if len(args) > 1 else None)
print("ok", "arrows", sorted(set(d.numbers)))

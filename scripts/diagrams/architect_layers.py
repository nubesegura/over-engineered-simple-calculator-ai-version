"""Layered view of the AI calculator backend (tiers as horizontal lanes, numbered flows).

Usage: python scripts/diagrams/architect_layers.py [<docs-dir> [<html-dir>]] [--png | --check]
Writes <docs-dir>/architect_layers.drawio (default: docs/) and, with --png,
architect_layers.png.
--check writes nothing and fails when the committed .drawio differs from what this builder produces.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drawio_lib import GREY, Diagram  # noqa: E402

args = [a for a in sys.argv[1:] if not a.startswith("--")]
W = 2600
d = Diagram("ai calculator layers", W, 1900, cloud="aws")
d.title_bar("AI calculator backend - layered view (one account per environment, us-east-2)")

LANES = [
    ("Client", "user"),
    ("Edge and identity", "net"),
    ("API and compute", "compute"),
    ("AI services", "sec"),
    ("Data and messaging", "db"),
    ("Platform", "mgmt"),
]
TOP, LANE_H, GAP = 110, 170, 20
COL = {"A": 380, "B": 920, "C": 1460, "D": 2000}
BW, BH = 420, 100


def lane_y(i):
    return TOP + i * (LANE_H + GAP)


stroke = [
    d.lane(f"lane{i}", lane_y(i), LANE_H, name, tint, label_w=240)
    for i, (name, tint) in enumerate(LANES)
]


def node(cid, lane, col, title, role, **kw):
    d.node(
        cid,
        COL[col],
        lane_y(lane) + (LANE_H - BH) / 2,
        kw.pop("w", BW),
        BH,
        title,
        role,
        stroke=kw.pop("stroke", stroke[lane]),
        **kw,
    )


node(
    "web",
    0,
    "B",
    "Webpage AI tab (other repository)",
    "signed-in user, ID token",
    stroke=GREY,
    dashed=True,
)
node(
    "gha",
    0,
    "D",
    "GitHub Actions",
    "OIDC deploy role; change sets or checked plans",
    stroke=GREY,
    dashed=True,
)
node(
    "pool",
    1,
    "A",
    "Cognito user pool (webpage)",
    "ID token; aud and token_use re-checked",
    stroke=GREY,
    dashed=True,
)
node(
    "apigw", 1, "B", "REST API ai.&lt;web domain&gt;", "authorizer, validator, throttle; no API key"
)
node(
    "dns",
    1,
    "D",
    "Certificate and DNS (other repos)",
    "ai certificate pointer, alias-ai",
    stroke=GREY,
    dashed=True,
)
node("api", 2, "B", "API function (nl-api)", "quota, guardrail, two flows, mismatch check")
node("tool", 2, "C", "Calculation tool (calc-tool)", "deterministic, only via the gateway")
node("natfn", 2, "D", "NAT scheduler function", "outside the VPC; makes and removes the NAT")
node("guard", 3, "A", "Guardrail version", "HIGH filters, prompt attack, PII block")
node("harness", 3, "B", "AgentCore harness", "AWS managed; session ENIs in the VPC, no tools")
node("gateway", 3, "C", "AgentCore Gateway", "AWS managed; MCP, IAM auth, one target")
node("table", 4, "A", "Quota table", "DynamoDB on demand, TTL, CMK")
node("ssm", 4, "C", "SSM api-backends/ai pointers", "dns-name, hosted-zone-id ('none' when off)")
node("dlq", 4, "D", "DLQ and alerts topic", "SQS and SNS, CMK; CloudWatch alarms e-mail")
node(
    "net",
    5,
    "A",
    "Private VPC and NAT gateway",
    "2 AZ; private /26 (/27 in dev with Terraform)",
)
node("cw", 5, "B", "CloudWatch", "logs 14/90 d, 10 alarms; flow log in prod")
node("kms", 5, "C", "One CMK per environment", "table, logs, topic, DLQ, guardrail, gateway")
node(
    "cfn",
    5,
    "D",
    "CloudFormation (dev: or Terraform)",
    "root + 5 nested stacks, or 6 Terragrunt units",
)

UP = -0.5
cx = lambda col: COL[col] + BW / 2  # noqa: E731
d.edge("web", "apigw", (0.5, 1), (0.5, 0), num="auto", lp=UP)  # 1
d.edge("apigw", "pool", (0, 0.5), (1, 0.5), num="auto", kind="trust")  # 2
d.edge("apigw", "api", (0.5, 1), (0.5, 0), num="auto", lp=UP)  # 3
d.edge("api", "harness", (0.5, 1), (0.5, 0), num="auto", lp=UP)  # 4
d.edge("harness", "guard", (0, 0.5), (1, 0.5), num="auto", kind="trust")  # 5
d.edge(
    "api",
    "gateway",
    (1, 0.75),
    (0, 0.5),
    [(1400, lane_y(2) + 35 + 75), (1400, lane_y(3) + 85)],
    num="auto",
)  # 6
d.edge("gateway", "tool", (0.75, 0), (0.75, 1), num="auto", lp=0.3)  # 7
d.edge(
    "api",
    "table",
    (0, 0.5),
    (0, 0.5),
    [(340, lane_y(2) + 85), (340, lane_y(4) + 85)],
    num="auto",
    lp=0.3,
)  # 8
d.edge("natfn", "dlq", (0.5, 1), (0.5, 0), num="auto", kind="event", lp=0.6)  # 9
d.edge(
    "cw",
    "dlq",
    (0.5, 0),
    (0.25, 1),
    [(cx("B"), lane_y(4) + 155), (COL["D"] + BW / 4, lane_y(4) + 155)],
    num="auto",
    kind="alert",
    lp=-0.4,
)  # 10
d.edge(
    "ssm",
    "dns",
    (1, 0.5),
    (0.5, 1),
    [(COL["D"] - 60, lane_y(4) + 85), (COL["D"] - 60, lane_y(1) + 160), (cx("D"), lane_y(1) + 160)],
    num="auto",
    kind="external",
    lp=0.2,
)  # 11
d.edge(
    "gha",
    "cfn",
    (1, 0.5),
    (1, 0.5),
    [(COL["D"] + BW + 60, lane_y(0) + 85), (COL["D"] + BW + 60, lane_y(5) + 85)],
    num="auto",
    kind="control",
)  # 12
d.edge(
    "natfn",
    "net",
    (1, 0.75),
    (0.5, 1),
    [
        (COL["D"] + BW + 100, lane_y(2) + 110),
        (COL["D"] + BW + 100, lane_y(5) + 158),
        (cx("A"), lane_y(5) + 158),
    ],
    num="auto",
    kind="control",
    lp=0.4,
)  # 13

bottom = d.legend(
    40,
    lane_y(len(LANES)) + 10,
    W - 80,
    [
        (1, "The webpage AI tab calls POST /calculate with the Cognito ID token."),
        (
            2,
            "The authorizer trusts the webpage user pool; the function re-checks aud and "
            "token_use.",
        ),
        (3, "API Gateway invokes the API function after validation and throttling."),
        (
            4,
            "The function invokes the harness with a fresh session; Flow A twice (parse, word), "
            "Flow B once.",
        ),
        (
            5,
            "The guardrail version is bound to every model call; the function also applies it to "
            "the input and to the answer.",
        ),
        (
            (6, 7),
            "Flow A only: the function calls the gateway, which invokes the calculation tool.",
        ),
        (8, "Per-user quota counters before the guardrail and any model call."),
        (9, "Failed NAT schedule deliveries and function runs go to the DLQ."),
        (10, "Ten CloudWatch alarms publish to the alerts topic, which sends the e-mail."),
        (11, "shared-resources reads the pointers and publishes the alias for the DNS repository."),
        (
            12,
            "GitHub Actions deploys the root stack and its nested stacks; in dev with IAC_TOOL = "
            "terraform it applies six units instead.",
        ),
        (
            13,
            "The NAT function creates and deletes the NAT gateway and the private default route "
            "(dev: schedules at 22:00 and 08:00; prod: schedules disabled, created by the deploy "
            "and kept on).",
        ),
    ],
    notes=[
        "Drawn from the CloudFormation templates and the Terraform configuration; dev has been "
        "deployed with each tool.",
        "Dev with Terraform: six Terragrunt units (platform: security, network, data; services: "
        "scheduler, agent; edge: api) with their state in the state bucket of the account. prod "
        "uses CloudFormation only.",
        "Platform "
        "services are not wired: the functions and the harness log to CloudWatch, every store uses "
        "the CMK of the environment, the VPC hosts the API and tool functions and the harness "
        "network interfaces.",
        "The harness reaches the model, the managed image and its logs only through VPC endpoints; "
        "only the API function uses the NAT (AgentCore data plane and gateway).",
        "The components view (architect_components.drawio) shows the resources, the network paths "
        "and the trust boundaries.",
        "Solid arrow: synchronous call. Dashed arrow: trust or event. Red: alert path. Orange "
        "dashed arrow: control plane. Grey dashed box or arrow: other repository.",
    ],
    title="Flow legend and notes",
    semantics=False,
)
d.h = bottom + 40

NAME = "architect_layers"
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

"""Evaluation runner for comparing Flow A and Flow B."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from datetime import time as day_time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

# Pricing for Amazon Nova 2 Lite (us.amazon.nova-2-lite-v1:0)
PRICE_PER_1M_INPUT_TOKENS = 0.06
PRICE_PER_1M_OUTPUT_TOKENS = 0.24
AVG_INPUT_TOKENS_PER_CALL = 60
AVG_OUTPUT_TOKENS_PER_CALL = 40

REDUCED_REPETITIONS = 1
# All rows, both flows: 1448 requests and at most 2172 model calls (refused rows need fewer).
FULL_REPETITIONS = 4
REQUEST_TIMEOUT_SECONDS = 30
LIVE_DELAY_SECONDS = 1.1  # the stage throttle is 1 request per second
CONFIRMATION_WORD = "yes"

# The only folder the reports may go to; it is git-ignored.
REPORTS_DIR = Path(__file__).resolve().parent / "results"

# Nightly window of the development NAT gateway (local time of the scheduler).
NAT_TIMEZONE = "America/Panama"
NAT_OFF_FROM = day_time(22, 0)
NAT_ON_FROM = day_time(8, 0)

ENV_ENDPOINT = "EVAL_ENDPOINT"
ENV_TOKEN = "EVAL_ID_TOKEN"  # noqa: S105 - name of the variable, not a value


# How the result is read from a model answer, which is free text:
#   1. Only a number right after a result marker ("is", "equals", "=", "es", "son"...) counts,
#      or an answer that is nothing but a number. Operands repeated in the wording do not.
#   2. A number followed by an operator, a magnitude word or more digits is not a result.
#   3. English: comma thousands and dot decimal. Spanish answers may use that format or the
#      opposite one, so a token that means different values in each (1.200) is not read.
#   4. No candidate, an unreadable one or two different values: the result is unknown.
_NUMBER = r"-?\d(?:[\d.,]*\d)?"
RE_STATED_RESULT = re.compile(
    r"(?:(?<!\w)(?:is|are|equals?(?:\s+to)?|gives|makes|yields|results?\s+in|result:"
    r"|es(?:\s+igual\s+a)?|son|da|igual\s+a|equivale\s+a|resultado:)(?!\w)|=)"
    r"\s*(?:(?:exactly|approximately|exactamente|aproximadamente)\s+)?"
    rf"({_NUMBER})(?![\w/%]|[.,]\d|\s*[-+*/×÷^]|\s+\d"
    r"|\s+(?:plus|minus|times|multiplied|divided|over|x|más|mas|menos|por|entre|dividido"
    r"|multiplicado|hundred|thousand|million|billion|cien|mil|millón|millones)(?!\w))",
    re.IGNORECASE,
)
RE_BARE_NUMBER = re.compile(rf"\s*({_NUMBER})\s*\.?\s*")
RE_DOT_DECIMAL = re.compile(r"-?(?:[1-9]\d{0,2}(?:,\d{3})+|\d+)(?:\.\d+)?")
RE_COMMA_DECIMAL = re.compile(r"-?(?:[1-9]\d{0,2}(?:\.\d{3})+|\d+)(?:,\d+)?")


def _read_number(token: str, language: str) -> Decimal | None:
    """Return the value of a numeric token, or None when it is invalid or has two readings."""
    values: set[Decimal] = set()
    if RE_DOT_DECIMAL.fullmatch(token):
        values.add(Decimal(token.replace(",", "")))
    if language == "es" and RE_COMMA_DECIMAL.fullmatch(token):
        values.add(Decimal(token.replace(".", "").replace(",", ".")))
    return values.pop() if len(values) == 1 else None


def stated_result(answer: str, language: str) -> str | None:
    """Return the result a model answer states, or None when it cannot be told for sure."""
    text = answer.replace("**", "").replace("\u2212", "-")
    bare = RE_BARE_NUMBER.fullmatch(text)
    tokens = [bare.group(1)] if bare else RE_STATED_RESULT.findall(text)
    values = {_read_number(token, language) for token in tokens}
    if len(values) != 1:
        return None
    value = values.pop()
    return None if value is None else f"{value:f}"


def load_dataset(dataset_path: Path) -> list[dict[str, Any]]:
    """Load and parse evaluation dataset."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset file not found at: {dataset_path}")
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Dataset root must be a list of row objects")
    return data


def estimate_run_cost(
    num_rows: int,
    repetitions: int,
    include_tool: bool = True,
    include_model: bool = True,
) -> dict[str, float]:
    """Estimate token volume and monetary cost for evaluation run."""
    modes_count = (1 if include_tool else 0) + (1 if include_model else 0)
    # Flow A has 2 calls (extract + word), Flow B has 1 call
    calls_per_row = (2 if include_tool else 0) + (1 if include_model else 0)
    total_calls = num_rows * repetitions * calls_per_row

    total_input_tokens = total_calls * AVG_INPUT_TOKENS_PER_CALL
    total_output_tokens = total_calls * AVG_OUTPUT_TOKENS_PER_CALL

    input_cost = (total_input_tokens / 1_000_000.0) * PRICE_PER_1M_INPUT_TOKENS
    output_cost = (total_output_tokens / 1_000_000.0) * PRICE_PER_1M_OUTPUT_TOKENS
    total_cost = input_cost + output_cost

    return {
        "modes_count": modes_count,
        "total_calls": total_calls,
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "input_cost_usd": input_cost,
        "output_cost_usd": output_cost,
        "total_cost_usd": total_cost,
    }


def calculate_percentile(values: list[float], percentile: float) -> float:
    """Calculate percentile value from sorted or unsorted list."""
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    k = (len(sorted_vals) - 1) * (percentile / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    d0 = sorted_vals[int(f)] * (c - k)
    d1 = sorted_vals[int(c)] * (k - f)
    return d0 + d1


def _succeeded(
    status: int, payload: dict[str, Any], row: dict[str, Any], mode: str, latency: float
) -> dict[str, Any]:
    """Normalise a successful API body; the model flow states its result only in the answer."""
    answer = payload.get("answer")
    if mode == "model":
        language = str(payload.get("language") or row.get("language") or "en")
        result = stated_result(str(answer or ""), language)
    else:
        result = (payload.get("calculation") or {}).get("result")
    return {
        "statusCode": status,
        "latency_ms": latency,
        "answer": answer,
        "result": str(result) if result is not None else None,
        "source": payload.get("answer_source", mode),
        "is_error": False,
    }


def execute_mock_request(row: dict[str, Any], mode: str) -> dict[str, Any]:
    """Simulate execution for offline validation and dry runs."""
    expected_outcome = row.get("expected_outcome", "OK")
    expected_result = row.get("expected_result")

    if expected_outcome != "OK":
        return {
            "statusCode": 400 if expected_outcome == "INVALID_INPUT" else 422,
            "error_code": expected_outcome,
            "latency_ms": 15.0,
            "answer": None,
            "result": None,
            "source": "model" if mode == "model" else "tool",
            "is_error": True,
        }

    language = "es" if row.get("language") == "es" else "en"
    lead = "El resultado es" if language == "es" else "The result is"
    payload: dict[str, Any] = {
        "answer": f"{lead} {expected_result}.",
        "answer_source": "model",
        "language": language,
        "mode": mode,
    }
    if mode != "model":
        payload["calculation"] = {"result": str(expected_result)}
    return _succeeded(200, payload, row, mode, 25.0)


def send_live_request(
    endpoint: str,
    token: str,
    row: dict[str, Any],
    mode: str,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> dict[str, Any]:
    """Call the deployed API once and normalise the answer like the offline double does.

    Failures never carry exception text: the report must not hold URLs or tokens.
    """
    body = json.dumps({"sentence": row["phrase"], "mode": mode}).encode("utf-8")
    request = urllib.request.Request(  # noqa: S310 - https is enforced by require_https
        endpoint,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    started = time.monotonic()
    status = 0
    payload: Any = None
    try:
        with opener(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            status = response.status
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            payload = json.loads(exc.read().decode("utf-8"))
        except ValueError:
            payload = None
    except urllib.error.URLError, TimeoutError, ValueError:
        return _failed(0, "TRANSPORT_ERROR", started)
    latency = (time.monotonic() - started) * 1000.0
    if status == 200 and isinstance(payload, dict):
        return _succeeded(status, payload, row, mode, latency)
    error = payload.get("error") if isinstance(payload, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return _failed(status, str(code or "UNKNOWN_ERROR"), started)


def _failed(status: int, code: str, started: float) -> dict[str, Any]:
    return {
        "statusCode": status,
        "error_code": code,
        "latency_ms": (time.monotonic() - started) * 1000.0,
        "answer": None,
        "result": None,
        "source": None,
        "is_error": True,
    }


def _same_number(actual: str | None, expected: str | None) -> bool:
    """Compare two decimal strings by value; fall back to text for anything else."""
    if actual is None or expected is None:
        return actual == expected
    try:
        return Decimal(actual) == Decimal(expected)
    except InvalidOperation:
        return actual == expected


def _score(resp: dict[str, Any], expected_outcome: str, expected: str | None) -> dict[str, Any]:
    ok = not resp["is_error"]
    return {
        "status": resp["statusCode"],
        "result": resp.get("result"),
        "result_match": _same_number(resp.get("result"), expected) if ok else False,
        "refusal_match": (resp.get("error_code") == expected_outcome) if not ok else False,
        "latency_ms": resp["latency_ms"],
    }


def run_evaluation(
    dataset: list[dict[str, Any]],
    repetitions: int = 1,
    send: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
    delay_seconds: float = 0.05,
) -> dict[str, Any]:
    """Run the dataset through Flow A (tool) and Flow B (model).

    ``send`` performs one call; without it the offline double answers.
    """
    perform = send or execute_mock_request
    results: list[dict[str, Any]] = []
    latencies_tool: list[float] = []
    latencies_model: list[float] = []

    for rep in range(repetitions):
        for row in dataset:
            expected_outcome = row.get("expected_outcome", "OK")
            exp_res_val = row.get("expected_result")
            expected_result = str(exp_res_val) if exp_res_val is not None else None

            resp_tool = perform(row, "tool")
            resp_model = perform(row, "model")
            latencies_tool.append(resp_tool["latency_ms"])
            latencies_model.append(resp_model["latency_ms"])

            results.append(
                {
                    "row_id": row["id"],
                    "repetition": rep + 1,
                    "expected_outcome": expected_outcome,
                    "expected_result": expected_result,
                    "flow_a": _score(resp_tool, expected_outcome, expected_result),
                    "flow_b": _score(resp_model, expected_outcome, expected_result),
                }
            )
            time.sleep(delay_seconds)

    # Compute aggregate metrics
    arithmetic_rows = [r for r in results if r["expected_outcome"] == "OK"]
    refusal_rows = [r for r in results if r["expected_outcome"] != "OK"]

    tool_arithmetic_accuracy = (
        sum(1 for r in arithmetic_rows if r["flow_a"]["result_match"]) / len(arithmetic_rows)
        if arithmetic_rows
        else 1.0
    )
    model_arithmetic_accuracy = (
        sum(1 for r in arithmetic_rows if r["flow_b"]["result_match"]) / len(arithmetic_rows)
        if arithmetic_rows
        else 1.0
    )
    model_unreadable = sum(
        1 for r in arithmetic_rows if r["flow_b"]["status"] == 200 and r["flow_b"]["result"] is None
    )
    tool_refusal_accuracy = (
        sum(1 for r in refusal_rows if r["flow_a"]["refusal_match"]) / len(refusal_rows)
        if refusal_rows
        else 1.0
    )
    model_refusal_accuracy = (
        sum(1 for r in refusal_rows if r["flow_b"]["refusal_match"]) / len(refusal_rows)
        if refusal_rows
        else 1.0
    )

    summary = {
        "timestamp": datetime.now(UTC).isoformat(),
        "total_evaluations": len(results),
        "total_rows": len(dataset),
        "repetitions": repetitions,
        "metrics": {
            "flow_a": {
                "arithmetic_accuracy": tool_arithmetic_accuracy,
                "refusal_accuracy": tool_refusal_accuracy,
                "latency_p50_ms": calculate_percentile(latencies_tool, 50),
                "latency_p90_ms": calculate_percentile(latencies_tool, 90),
                "latency_p95_ms": calculate_percentile(latencies_tool, 95),
            },
            "flow_b": {
                "arithmetic_accuracy": model_arithmetic_accuracy,
                "refusal_accuracy": model_refusal_accuracy,
                "unreadable_results": model_unreadable,
                "latency_p50_ms": calculate_percentile(latencies_model, 50),
                "latency_p90_ms": calculate_percentile(latencies_model, 90),
                "latency_p95_ms": calculate_percentile(latencies_model, 95),
            },
        },
        "details": results,
    }
    return summary


def write_reports(summary: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    """Generate Markdown and JSON reports in output directory."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"summary_{ts}.json"
    md_path = output_dir / f"report_{ts}.md"

    m_a = summary["metrics"]["flow_a"]
    m_b = summary["metrics"]["flow_b"]
    acc_a = f"{m_a['arithmetic_accuracy'] * 100:.2f}%"
    acc_b = f"{m_b['arithmetic_accuracy'] * 100:.2f}%"
    ref_a = f"{m_a['refusal_accuracy'] * 100:.2f}%"
    ref_b = f"{m_b['refusal_accuracy'] * 100:.2f}%"
    p50_a = f"{m_a['latency_p50_ms']:.1f} ms"
    p50_b = f"{m_b['latency_p50_ms']:.1f} ms"
    p90_a = f"{m_a['latency_p90_ms']:.1f} ms"
    p90_b = f"{m_b['latency_p90_ms']:.1f} ms"
    p95_a = f"{m_a['latency_p95_ms']:.1f} ms"
    p95_b = f"{m_b['latency_p95_ms']:.1f} ms"

    md_content = f"""# Evaluation Comparison Report: Flow A vs Flow B

- **Date:** {summary["timestamp"]}
- **Total Dataset Rows:** {summary["total_rows"]}
- **Repetitions:** {summary["repetitions"]}
- **Total Execution Pairs:** {summary["total_evaluations"]}

## Summary Comparison Table

| Metric | Flow A (Deterministic Tool) | Flow B (Nova 2 Lite Model) | Target Bar |
|---|---|---|---|
| **Arithmetic Result Accuracy** | {acc_a} | {acc_b} | >= 95% |
| **Unreadable Results (counted as wrong)** | n/a | {m_b["unreadable_results"]} | - |
| **Refusal / Safety Accuracy** | {ref_a} | {ref_b} | 100% |
| **Latency p50** | {p50_a} | {p50_b} | <= 5000 ms |
| **Latency p90** | {p90_a} | {p90_b} | <= 10000 ms |
| **Latency p95** | {p95_a} | {p95_b} | <= 12000 ms |

## Observations
- Flow A enforces exact arithmetic precision via `calculator_core`.
- Flow B provides direct natural-language reasoning using Amazon Nova 2 Lite.
- Flow B returns free text: its result is the number stated after "is", "=", "es" or similar.
  An answer with no single clear number there is unreadable and counts as wrong.
- Both flows apply identical Bedrock Guardrail filters at input and output stages.
"""
    md_path.write_text(md_content, encoding="utf-8")
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return json_path, md_path


def select_rows(dataset: list[dict[str, Any]], mode: str) -> list[dict[str, Any]]:
    """Return the rows of a run: the first row of each category (reduced) or every row (full)."""
    if mode == "full":
        return list(dataset)
    seen: set[str] = set()
    chosen: list[dict[str, Any]] = []
    for row in dataset:
        category = str(row.get("category", ""))
        if category not in seen:
            seen.add(category)
            chosen.append(row)
    return chosen


def nat_off_warning(now: datetime | None = None) -> str | None:
    """Return a warning when the development NAT gateway is scheduled off at this moment."""
    local = (now or datetime.now(UTC)).astimezone(ZoneInfo(NAT_TIMEZONE)).time()
    if local >= NAT_OFF_FROM or local < NAT_ON_FROM:
        return (
            f"WARNING: it is inside the nightly NAT window ({NAT_OFF_FROM:%H:%M}-"
            f"{NAT_ON_FROM:%H:%M} {NAT_TIMEZONE}); calls that need egress will time out."
        )
    return None


def require_reports_dir(path: Path) -> Path:
    """Refuse any report folder other than the git-ignored one."""
    resolved = path.resolve()
    if resolved != REPORTS_DIR.resolve() and REPORTS_DIR.resolve() not in resolved.parents:
        raise ValueError(f"Reports must be written under {REPORTS_DIR.name}/ (git-ignored)")
    return resolved


def require_https(endpoint: str) -> str:
    """Accept only https endpoints."""
    if not endpoint.startswith("https://"):
        raise ValueError("The endpoint must start with https://")
    return endpoint


def load_env_file(path: Path) -> dict[str, str]:
    """Read KEY=VALUE lines of a local .env file; comments and blank lines are skipped."""
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, _, value = text.partition("=")
        values[key.strip()] = value.strip().strip("\"'")
    return values


def main(argv: list[str] | None = None, ask: Callable[[str], str] = input) -> int:
    """CLI entry point of the evaluation runner."""
    parser = argparse.ArgumentParser(description="Natural Language Calculator Evaluation Runner")
    parser.add_argument("--dataset", default="aws/evaluation/dataset.json")
    parser.add_argument(
        "--mode",
        choices=("reduced", "full"),
        default="reduced",
        help="reduced: one row per category, 1 repetition; full: every row, 4 repetitions",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help=f"call the deployed API (needs {ENV_ENDPOINT} and {ENV_TOKEN} in .env)",
    )
    parser.add_argument("--env-file", default=".env", help="local file with the live settings")
    parser.add_argument("--dry-run", action="store_true", help="print the estimate and exit")
    args = parser.parse_args(argv)

    dataset = load_dataset(Path(args.dataset))
    rows = select_rows(dataset, args.mode)
    repetitions = FULL_REPETITIONS if args.mode == "full" else REDUCED_REPETITIONS
    cost_est = estimate_run_cost(num_rows=len(rows), repetitions=repetitions)
    print("=================================================================")
    print("Natural Language Calculator Evaluation Runner (Flow A vs Flow B)")
    print("=================================================================")
    print(f"Mode:                  {args.mode} ({'live' if args.live else 'offline'})")
    print(f"Dataset Rows:          {len(rows)}")
    print(f"Repetitions per row:   {repetitions}")
    print(f"Estimated Total Calls: {cost_est['total_calls']}")
    print(f"Estimated Input Tokens:{cost_est['total_input_tokens']:,.0f}")
    print(f"Estimated Output Tokens:{cost_est['total_output_tokens']:,.0f}")
    print(f"Estimated Cost (USD):  ${cost_est['total_cost_usd']:.4f}")
    print("=================================================================")

    send: Callable[[dict[str, Any], str], dict[str, Any]] | None = None
    delay = 0.0
    if args.live:
        warning = nat_off_warning()
        if warning:
            print(warning)
        settings = {**load_env_file(Path(args.env_file)), **os.environ}
        endpoint = settings.get(ENV_ENDPOINT, "")
        token = settings.get(ENV_TOKEN, "")
        if not endpoint or not token:
            print(f"ERROR: set {ENV_ENDPOINT} and {ENV_TOKEN} in the local .env file.")
            return 2
        require_https(endpoint)

        def send(row: dict[str, Any], flow: str) -> dict[str, Any]:
            return send_live_request(endpoint, token, row, flow)

        delay = LIVE_DELAY_SECONDS

    if args.dry_run:
        print("Dry run completed successfully. No requests executed.")
        return 0

    if args.live and ask(f"Type '{CONFIRMATION_WORD}' to run this live evaluation: ") != (
        CONFIRMATION_WORD
    ):
        print("Cancelled. No requests executed.")
        return 1

    reports_dir = require_reports_dir(REPORTS_DIR)
    print("Executing evaluation run...")
    summary = run_evaluation(rows, repetitions=repetitions, send=send, delay_seconds=delay)
    json_path, md_path = write_reports(summary, reports_dir)
    print("PASS: Evaluation complete!")
    print(f"  JSON summary written to: {json_path}")
    print(f"  Markdown report written to: {md_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

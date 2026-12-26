"""CloudWatch Logs Insights transaction trace verification script."""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]


def parse_transaction_log_lines(log_lines: list[str], target_request_id: str) -> dict[str, Any]:
    """Parse JSON log entries and verify transaction trace structure for request_id.

    Args:
        log_lines: List of raw JSON log strings.
        target_request_id: Target correlation identifier.

    Returns:
        Dictionary with extracted trace stages: request_received, transaction, response_sent.

    Raises:
        ValueError: If transaction structure or required fields are missing/malformed.
    """
    trace: dict[str, Any] = {
        "request_received": None,
        "transaction": None,
        "response_sent": None,
    }

    for line in log_lines:
        line_str = line.strip()
        if not line_str:
            continue
        try:
            entry = json.loads(line_str)
        except json.JSONDecodeError:
            # Platform lines (START/END/REPORT) are not JSON; handler lines always are.
            continue

        if not isinstance(entry, dict):
            continue

        req_id = entry.get("request_id")
        if req_id != target_request_id:
            continue

        msg = entry.get("message")
        if msg == "Request received":
            trace["request_received"] = entry
        elif msg == "Transaction":
            trace["transaction"] = entry
        elif msg == "Response sent":
            trace["response_sent"] = entry

    txn = trace.get("transaction")
    if not txn:
        raise ValueError(f"No transaction log entry found for request_id '{target_request_id}'")

    status_code = txn.get("status_code")
    mode = txn.get("mode")
    source = txn.get("source")

    if status_code == 200:
        for field in ("a", "b", "operation", "result"):
            if txn.get(field) is None:
                raise ValueError(f"Transaction log for request_id '{target_request_id}' missing field '{field}'")

    if mode == "model" and source != "model":
        raise ValueError(f"Flow B transaction must declare source: 'model', got '{source}'")

    return trace


def query_cloudwatch_insights(
    request_id: str,
    log_group_name: str,
    region: str = "us-east-2",
    profile: str | None = None,
) -> list[str]:
    """Query CloudWatch Logs Insights for a given request_id."""
    import boto3  # type: ignore[import-untyped]

    session = boto3.Session(profile_name=profile, region_name=region)
    logs_client = session.client("logs")

    query = f"fields @timestamp, @message | filter request_id = '{request_id}' | sort @timestamp asc | limit 20"

    start_query_resp = logs_client.start_query(
        logGroupName=log_group_name,
        startTime=int(time.time() - 3600),
        endTime=int(time.time() + 60),
        queryString=query,
    )
    query_id = start_query_resp["queryId"]

    # Poll query completion up to 15 seconds
    for _ in range(15):
        time.sleep(1.0)
        res = logs_client.get_query_results(queryId=query_id)
        status = res.get("status")
        if status in ("Complete", "Failed", "Cancelled"):
            if status != "Complete":
                raise RuntimeError(f"CloudWatch Insights query ended with status: {status}")
            lines: list[str] = []
            for row in res.get("results", []):
                for cell in row:
                    if cell.get("field") == "@message":
                        lines.append(cell.get("value", ""))
            return lines

    raise TimeoutError("CloudWatch Insights query timed out")


def main() -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="Verify CloudWatch transaction trace")
    parser.add_argument("--request-id", required=True, help="Transaction request_id to verify")
    parser.add_argument("--log-file", help="Path to local log file for offline verification")
    parser.add_argument("--log-group", help="CloudWatch log group name")
    parser.add_argument("--region", default="us-east-2", help="AWS Region (default: us-east-2)")
    parser.add_argument("--profile", default=None, help="AWS profile (default: the standard credential chain)")

    args = parser.parse_args()

    try:
        if args.log_file:
            with open(args.log_file, encoding="utf-8") as f:
                lines = f.readlines()
        elif args.log_group:
            lines = query_cloudwatch_insights(
                request_id=args.request_id,
                log_group_name=args.log_group,
                region=args.region,
                profile=args.profile,
            )
        else:
            print("Error: Specify either --log-file or --log-group", file=sys.stderr)
            return 1

        trace = parse_transaction_log_lines(lines, args.request_id)
        txn = trace["transaction"]
        print(f"PASS: Transaction trace verified for request_id: {args.request_id}")
        print(f"  Mode:        {txn.get('mode')}")
        print(f"  Source:      {txn.get('source')}")
        print(f"  Status:      {txn.get('status_code')}")
        print(f"  Operation:   {txn.get('operation')}")
        print(f"  Operands:    a={txn.get('a')}, b={txn.get('b')}")
        print(f"  Result:      {txn.get('result')}")
        return 0

    except (OSError, ValueError, RuntimeError, TimeoutError, BotoCoreError, ClientError) as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

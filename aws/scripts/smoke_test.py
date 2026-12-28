#!/usr/bin/env python3
"""Smoke test of the API on its custom domain, without depending on public DNS.

    python aws/scripts/smoke_test.py --env dev|prod [--tries 10] [--interval 15]

The script reads the regional endpoint itself and masks it before use; nothing is handed over through
`GITHUB_OUTPUT`. It comes from the root stack output `ApiRegionalDomainName` or, with `IAC_TOOL=terraform`, from the
output `api_regional_domain_name` of the API unit, read from its state. The API host is `ai.` plus the host of the
first origin of `WEB_ORIGIN` (environment). curl connects to the regional endpoint (`--connect-to`) while SNI and Host
stay the API host, so the certificate is checked too:

1. A POST without a token must answer exactly 401 (the authorizer).
2. An OPTIONS preflight without a token must answer 200 or 204 with `access-control-allow-origin` equal to the
   first web origin.

Both checks repeat up to `--tries` times, so a TLS failure on the first use of a new name is retried. Only status
codes and harness version numbers are printed.

With `IAC_TOOL=terraform` (environment) the `live` endpoint of the harness must first be on the current harness
version: Terraform does not read it back, so a plan cannot see the difference.

Exit code 0 when all pass, 1 when one does not, 2 on bad input.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import (
    AWS_ROOT,
    ENVIRONMENTS,
    ClientFactory,
    ScriptError,
    aws_error,
    environment_entry,
    make_client_factory,
    print_line,
    read_registry,
    redact,
    require_environment,
)
from mask import Masker
from tf_harness import check_live_version
from tf_state_checks import STATE_REGION, STATE_SUFFIX, list_state_keys, read_state_bucket, state_prefix

POST_PATH = "/calculate"
OUTPUT_KEY = "ApiRegionalDomainName"
UNIT_OUTPUT = "api_regional_domain_name"
API_UNIT = "edge/api"
API_HOST_LABEL = "ai"
DEFAULT_TRIES = 10
DEFAULT_INTERVAL_SECONDS = 15
CURL_TIMEOUT_SECONDS = 10
CORS_HEADER = "access-control-allow-origin"
PREFLIGHT_STATUSES = (200, 204)

TLS_EXIT_CODES = {35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91}
CURL_MEANINGS = {6: "domain does not resolve", 7: "connection refused", 28: "request timed out"}


@dataclass(frozen=True)
class CurlResult:
    """Outcome of one curl run."""

    returncode: int
    stdout: str
    stderr: str


Curl = Callable[[Sequence[str]], CurlResult]
Sleeper = Callable[[float], None]


class SmokeTestError(Exception):
    """Raised when the smoke test cannot pass; the message states the meaning of the failure."""


def run_curl(args: Sequence[str]) -> CurlResult:
    """Run curl without a shell and capture its output."""
    try:
        completed = subprocess.run(  # noqa: S603
            list(args), capture_output=True, text=True, check=False, timeout=CURL_TIMEOUT_SECONDS + 5
        )
    except subprocess.TimeoutExpired as exc:
        raise SmokeTestError("curl did not finish in time") from exc
    except OSError as exc:
        raise SmokeTestError(f"curl could not be run ({type(exc).__name__})") from exc
    return CurlResult(completed.returncode, completed.stdout, completed.stderr)


def validate_name(label: str, value: str | None) -> str:
    """Return a usable host name or fail at once for an empty or ``None`` value."""
    cleaned = (value or "").strip()
    if not cleaned or cleaned.lower() == "none" or any(c in cleaned for c in "/: \t"):
        raise SmokeTestError(f"{label} is empty, 'None' or not a bare host name")
    return cleaned


def build_command(host: str, target: str, method: str, extra: Sequence[str] = ()) -> list[str]:
    """The curl command: connect to the regional endpoint, SNI and Host = the API host."""
    return [
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        str(CURL_TIMEOUT_SECONDS),
        "--connect-to",
        f"{host}:443:{target}:443",
        "--request",
        method,
        "--dump-header",
        "-",
        "--output",
        "/dev/null",
        *extra,
        f"https://{host}{POST_PATH}",
    ]


def parse_response(result: CurlResult) -> tuple[int, dict[str, str]]:
    """The status code and lower-cased headers, or an error with the meaning of a curl failure."""
    if result.returncode != 0:
        if result.returncode in TLS_EXIT_CODES:
            raise SmokeTestError(f"TLS error (curl exit {result.returncode}): wrong or untrusted certificate")
        meaning = CURL_MEANINGS.get(result.returncode, "curl failed")
        raise SmokeTestError(f"{meaning} (curl exit {result.returncode})")
    status = 0
    headers: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if line.startswith("HTTP/"):
            parts = line.split()
            status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            headers = {}
        elif ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    if status == 0:
        raise SmokeTestError("no HTTP status in the response")
    return status, headers


def check_unauthenticated_post(host: str, target: str, curl: Curl) -> None:
    """The POST without a token must answer exactly 401."""
    extra = ["--header", "Content-Type: application/json", "--data", '{"a":1,"b":2}']
    status, _ = parse_response(curl(build_command(host, target, "POST", extra)))
    if status != 401:
        raise SmokeTestError(f"POST answered {status}, expected exactly 401")


def check_cors_preflight(host: str, target: str, origin: str, curl: Curl) -> None:
    """The preflight without a token must answer 200 or 204 with the allowed origin."""
    extra = [
        "--header",
        f"Origin: {origin}",
        "--header",
        "Access-Control-Request-Method: POST",
        "--header",
        "Access-Control-Request-Headers: authorization,content-type",
    ]
    status, headers = parse_response(curl(build_command(host, target, "OPTIONS", extra)))
    if status not in PREFLIGHT_STATUSES:
        raise SmokeTestError(f"OPTIONS answered {status}, expected 200 or 204")
    if headers.get(CORS_HEADER) != origin:
        raise SmokeTestError("OPTIONS answered without the allowed origin in the CORS header")


def run_smoke_test(
    host: str,
    target: str,
    origin: str,
    *,
    curl: Curl = run_curl,
    sleep: Sleeper = time.sleep,
    tries: int = DEFAULT_TRIES,
    interval: float = DEFAULT_INTERVAL_SECONDS,
) -> None:
    """Run both checks up to `tries` times; raise with the last failure when none succeeds."""
    last_error = "no attempt made"
    for attempt in range(1, tries + 1):
        try:
            check_unauthenticated_post(host, target, curl)
            check_cors_preflight(host, target, origin, curl)
        except SmokeTestError as error:
            last_error = str(error)
            print(f"attempt {attempt}/{tries} failed: {last_error}")
            if attempt < tries:
                sleep(interval)
        else:
            print(f"attempt {attempt}/{tries} passed: POST without a token 401, preflight 2xx with the allowed origin")
            return
    raise SmokeTestError(f"smoke test failed after {tries} tries: {last_error}")


def api_host_and_origin(environ: Mapping[str, str], masker: Masker) -> tuple[str, str]:
    """The API host (`ai.` + host of the first origin) and that origin, from `WEB_ORIGIN`; both masked."""
    first = environ.get("WEB_ORIGIN", "").split(",")[0].strip()
    masker.mask(first, always=True)
    host = urlsplit(first).hostname
    if urlsplit(first).scheme != "https" or not host:
        raise ScriptError("WEB_ORIGIN is empty or its first origin is not an https origin")
    api_host = f"{API_HOST_LABEL}.{host}"
    masker.mask(api_host, always=True)
    return api_host, first


def unit_target(env: str, region: str, factory: ClientFactory, aws_root: Path) -> str:
    """The output of the API unit, read from its state: no Terragrunt run and none of its variables are needed."""
    bucket = read_state_bucket(factory)
    s3 = factory("s3", STATE_REGION)
    key = f"{state_prefix(env, aws_root)}{region}/{API_UNIT}{STATE_SUFFIX}"
    try:
        for found in list_state_keys(s3, bucket, key):
            return str(json.load(s3.get_object(Bucket=bucket, Key=found)["Body"])["outputs"][UNIT_OUTPUT]["value"])
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the state of {API_UNIT}: {aws_error(exc)}") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise ScriptError(f"the unit {API_UNIT} has no output {UNIT_OUTPUT}") from exc
    raise ScriptError(f"the unit {API_UNIT} has no output {UNIT_OUTPUT}: it has no state")


def stack_target(entry: Mapping[str, object], factory: ClientFactory) -> str:
    """The output of the root stack."""
    try:
        outputs = factory("cloudformation", str(entry["region"])).describe_stacks(StackName=str(entry["rootStack"]))[
            "Stacks"
        ][0]["Outputs"]
        return next(str(item["OutputValue"]) for item in outputs if item["OutputKey"] == OUTPUT_KEY)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the root stack outputs: {aws_error(exc)}") from exc
    except (KeyError, IndexError, StopIteration) as exc:
        raise ScriptError(f"the root stack has no output {OUTPUT_KEY}") from exc


def regional_target(env: str, factory: ClientFactory, masker: Masker, aws_root: Path, tool: str = "") -> str:
    """The regional endpoint name of the API custom domain, from the outputs of the tool, masked before use."""
    entry = environment_entry(read_registry(aws_root), env)
    if tool == "terraform":
        value = unit_target(env, str(entry["region"]), factory, aws_root)
    else:
        value = stack_target(entry, factory)
    value = validate_name("regional endpoint name", value)  # first: `none` must not become a mask
    masker.mask(value, always=True)
    return value


def main(
    argv: Sequence[str] | None = None,
    *,
    factory: ClientFactory | None = None,
    curl: Curl = run_curl,
    sleep: Sleeper = time.sleep,
    environ: Mapping[str, str] | None = None,
    aws_root: Path = AWS_ROOT,
) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    parser.add_argument("--tries", type=int, default=DEFAULT_TRIES)
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    if args.tries < 1:
        print("--tries must be at least 1", file=sys.stderr)
        return 2
    masker = Masker(print_line)
    variables = os.environ if environ is None else environ
    try:
        require_environment(args.env)
        host, origin = api_host_and_origin(variables, masker)
        clients = factory or make_client_factory()
        tool = variables.get("IAC_TOOL", "")
        if tool == "terraform":
            region = str(environment_entry(read_registry(aws_root), args.env)["region"])
            version = check_live_version(clients("bedrock-agentcore-control", region), args.env)
            print_line(f"the live endpoint is on harness version {version}")
        target = regional_target(args.env, clients, masker, aws_root, tool)
        run_smoke_test(
            host,
            target,
            origin,
            curl=curl,
            sleep=sleep,
            tries=args.tries,
            interval=args.interval,
        )
    except (ScriptError, SmokeTestError) as error:
        print(f"FAIL: {redact(masker.scrub(str(error)))}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: unexpected {type(exc).__name__} in the smoke test", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

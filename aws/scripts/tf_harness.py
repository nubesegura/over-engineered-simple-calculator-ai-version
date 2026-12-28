"""The harness of an environment and its `live` endpoint, read and corrected directly in AWS.

Terraform does not read the version of the endpoint back, so a plan cannot see an endpoint on an old version.
Only "resource not found" means that the endpoint is gone: any other error, "access denied" included, stops.
Every wait has a maximum number of polls. No message holds an id, an ARN or a message of AWS.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import Emit, ScriptError, Sleep, aws_error, error_code

ENDPOINT_NAME = "live"
ENDPOINT_TYPE = "awscc_bedrockagentcore_harness_endpoint"
BUSY_STATUSES = ("CREATING", "UPDATING", "DELETING")
ENDPOINT_POLL_SECONDS = 15
ENDPOINT_MAX_POLLS = 60  # 15 minutes; an update was measured at about 5
MAX_PAGES = 20

Endpoint = dict[str, Any]
Clock = Callable[[], float]


def harness_name(env: str) -> str:
    return f"agch_useast2_oecalc_ai_{env}"


@contextmanager
def _aws(action: str) -> Iterator[None]:
    try:
        yield
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot {action}: {aws_error(exc)}") from exc


def find_harness(control: Any, env: str) -> str | None:
    """The id of the harness of the environment, or None when the whole list does not hold it."""
    token: dict[str, str] = {}
    for _ in range(MAX_PAGES):
        with _aws("list the harnesses"):
            page = control.list_harnesses(**token)
        for item in page["harnesses"]:
            if item["harnessName"] == harness_name(env):
                return str(item["harnessId"])
        if not page.get("nextToken"):
            return None
        token = {"nextToken": page["nextToken"]}
    raise ScriptError(f"cannot list the harnesses: more than {MAX_PAGES} pages")


def read_endpoint(control: Any, harness_id: str) -> Endpoint | None:
    """The `live` endpoint as AWS reports it, or None when AWS says that it does not exist."""
    with _aws("read the harness endpoint"):
        try:
            found = control.get_harness_endpoint(harnessId=harness_id, endpointName=ENDPOINT_NAME)
        except ClientError as exc:
            if error_code(exc) == "ResourceNotFoundException":
                return None
            raise
    return dict(found["endpoint"])


def _version(control: Any, harness_id: str) -> str:
    with _aws("read the harness"):
        return str(control.get_harness(harnessId=harness_id)["harness"]["harnessVersion"])


def _wait(
    control: Any,
    harness_id: str,
    done: Callable[[Endpoint | None, int], bool],
    *,
    sleep: Sleep,
    clock: Clock,
    deadline: float,
) -> Endpoint | None:
    """Read the endpoint until `done`, the deadline or the last poll; the caller judges what it gets."""
    endpoint = read_endpoint(control, harness_id)
    for poll in range(ENDPOINT_MAX_POLLS):
        if done(endpoint, poll) or clock() >= deadline:
            break
        sleep(ENDPOINT_POLL_SECONDS)
        endpoint = read_endpoint(control, harness_id)
    return endpoint


def _settled(endpoint: Endpoint | None, _poll: int) -> bool:
    return endpoint is None or endpoint.get("status") not in BUSY_STATUSES


def _serves(endpoint: Endpoint, version: str) -> bool:
    return endpoint.get("status") == "READY" and endpoint.get("liveVersion") == version


def sync_endpoint(control: Any, emit: Emit, *, sleep: Sleep, clock: Clock, deadline: float, env: str = "dev") -> None:
    """Compare the harness version with `liveVersion`; when they differ, one update call and compare again."""
    harness_id = find_harness(control, env)
    if harness_id is None:
        raise ScriptError("the harness is not found in AWS after the apply")
    endpoint = _wait(control, harness_id, _settled, sleep=sleep, clock=clock, deadline=deadline)
    if endpoint is None:
        raise ScriptError("the harness endpoint `live` is not found in AWS after the apply")
    if endpoint.get("status") in BUSY_STATUSES:
        raise ScriptError("the harness endpoint is still changing: run again to continue")
    version = _version(control, harness_id)
    if _serves(endpoint, version):
        emit(f"live endpoint: on harness version {version}")
        return
    if clock() >= deadline:
        raise ScriptError("no time is left to move the live endpoint: run again to continue")
    old = endpoint.get("liveVersion", "none")
    with _aws("move the harness endpoint"):
        control.update_harness_endpoint(harnessId=harness_id, endpointName=ENDPOINT_NAME, targetVersion=version)

    def moved(found: Endpoint | None, poll: int) -> bool:
        # The first reads can still show the state before the update.
        return found is None or _serves(found, version) or (poll > 0 and found.get("status") == "UPDATE_FAILED")

    endpoint = _wait(control, harness_id, moved, sleep=sleep, clock=clock, deadline=deadline)
    if endpoint is None or not _serves(endpoint, version):
        raise ScriptError(f"the live endpoint is not on harness version {version} after one repair: run again")
    emit(f"repaired: live endpoint moved from version {old} to {version}")


def delete_endpoint(control: Any, harness_id: str, *, sleep: Sleep, clock: Clock, deadline: float) -> None:
    """Delete the `live` endpoint and wait until AWS says that it does not exist."""
    endpoint = _wait(control, harness_id, _settled, sleep=sleep, clock=clock, deadline=deadline)
    if endpoint is None:
        return
    if endpoint.get("status") in BUSY_STATUSES:
        raise ScriptError("the harness endpoint is still changing: run Destroy DEV again")
    with _aws("delete the harness endpoint"):
        control.delete_harness_endpoint(harnessId=harness_id, endpointName=ENDPOINT_NAME)

    def gone(found: Endpoint | None, _poll: int) -> bool:
        return found is None

    if _wait(control, harness_id, gone, sleep=sleep, clock=clock, deadline=deadline) is not None:
        raise ScriptError("the harness endpoint is still being deleted: run Destroy DEV again")


def check_live_version(control: Any, env: str) -> str:
    """The version both report; an error when the endpoint does not serve the current harness version."""
    harness_id = find_harness(control, env)
    endpoint = None if harness_id is None else read_endpoint(control, harness_id)
    if harness_id is None or endpoint is None:
        raise ScriptError("the harness is not found, or it has no `live` endpoint")
    version, live = _version(control, harness_id), str(endpoint.get("liveVersion", "none"))
    if live != version:
        raise ScriptError(f"the live endpoint is on version {live}, the harness on version {version}")
    return version

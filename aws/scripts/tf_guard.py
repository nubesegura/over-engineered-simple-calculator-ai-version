"""Plan guard of the Terraform path: nothing is deleted, replaced or forgotten beyond the listed exceptions.

It reads `terraform show -json <plan file>` from stdin and prints only the action, the address and the
type of each change; no value of the plan reaches the output. Anything it cannot read stops the run.

Deploy plans: a delete, a replacement or a forget is refused, with two exceptions.

* An address that `aws/terraform/guard/allowlist.json` lists for the unit may be replaced, and its
  deposed copy may be deleted, unless its type is in `denylist.json`.
* The gateway, its target, the harness or its endpoint may be replaced when the plan says
  `replace_because_tainted` and the same address is tainted in `prior_state`. Any other refused change
  of the plan still stops the whole run.

Destroy plans (`--destroy`): only deletes of objects that the state of the plan (`prior_state`) holds.

Usage, one unit per call:

    terraform show -json unit.tfplan | python aws/scripts/tf_guard.py --unit services/agent [--destroy]

Exit codes: 0 allowed, 1 refused, 2 unusable input (plan, policy or arguments).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from iac_common import AWS_ROOT, print_line, redact

GUARD_DIR = AWS_ROOT / "terraform" / "guard"
MAX_PLAN_BYTES = 64 * 1024 * 1024
MAX_ADDRESS_LENGTH = 512

# Types that may be replaced after a failed creation: they hold no data and what depends on them is created later.
TAINTED_REPLACEABLE = frozenset(
    {
        "aws_bedrockagentcore_gateway",
        "aws_bedrockagentcore_gateway_target",
        "aws_bedrockagentcore_harness",
        "awscc_bedrockagentcore_harness_endpoint",
    }
)
HARMLESS = frozenset({("no-op",), ("read",), ("create",), ("update",)})
REPLACE = frozenset({("delete", "create"), ("create", "delete")})
_TYPE = re.compile(r"[a-z][a-z0-9_]*")


class GuardInputError(Exception):
    """The plan or a policy file cannot be used. The message never holds content of the input."""


@dataclass(frozen=True)
class Change:
    type: str
    address: str
    actions: tuple[str, ...]
    deposed: str | None
    reason: str | None


@dataclass(frozen=True)
class Plan:
    changes: tuple[Change, ...]
    held: Mapping[tuple[str, str | None], str]  # (address, deposed key) -> type, from prior_state
    tainted: frozenset[tuple[str, str]]  # (address, type) of the tainted current objects


@dataclass(frozen=True)
class Policy:
    allowed: Mapping[str, frozenset[tuple[str, str]]]  # unit -> (type, address)
    never: tuple[str, ...]  # type patterns


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise GuardInputError(message)


def _object(value: Any, what: str) -> dict[str, Any]:
    _expect(isinstance(value, dict), f"{what} is not an object")
    return dict(value)


def _list(value: Any, what: str) -> list[Any]:
    _expect(isinstance(value, list), f"{what} is not a list")
    return list(value)


def _text(value: Any, what: str) -> str:
    _expect(isinstance(value, str) and value != "", f"{what} is missing or is not text")
    return str(value)


def _optional_text(value: Any, what: str) -> str | None:
    return None if value is None else _text(value, what)


def _identity(item: Mapping[str, Any]) -> tuple[str, str]:
    """The type and address of a resource, safe to print on one line."""
    kind, address = _text(item.get("type"), "a type"), _text(item.get("address"), "an address")
    _expect(_TYPE.fullmatch(kind) is not None, "a type has an unexpected format")
    _expect(address.isprintable() and len(address) <= MAX_ADDRESS_LENGTH, "an address has an unexpected format")
    return kind, address


def _change(raw: Any) -> Change:
    item = _object(raw, "a resource change")
    kind, address = _identity(item)
    body = _object(item.get("change"), "the change of a resource")
    actions = tuple(_text(action, "an action") for action in _list(body.get("actions"), "the actions"))
    _expect(bool(actions), "a resource change has no action")
    deposed = _optional_text(item.get("deposed"), "a deposed key")
    return Change(kind, address, actions, deposed, _optional_text(item.get("action_reason"), "an action reason"))


def _state_resources(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every resource of `prior_state`, child modules included; an empty state has none."""
    state = _object(document.get("prior_state", {}), "prior_state")
    values = _object(state.get("values", {}), "the values of prior_state")
    modules = [_object(values.get("root_module", {}), "the root module")]
    resources: list[dict[str, Any]] = []
    while modules:
        module = modules.pop()
        resources += [_object(r, "a state resource") for r in _list(module.get("resources", []), "the resources")]
        children = _list(module.get("child_modules", []), "the child modules")
        modules += [_object(child, "a child module") for child in children]
    return resources


def parse_plan(document: Any) -> Plan:
    plan = _object(document, "the plan")
    _expect(_text(plan.get("format_version"), "format_version").startswith("1."), "unknown plan format")
    _expect(plan.get("errored", False) is False, "the plan is errored")
    _expect(not plan.get("deferred_changes"), "the plan defers changes")
    changes = tuple(_change(raw) for raw in _list(plan.get("resource_changes", []), "resource_changes"))
    _expect(len({(c.address, c.deposed) for c in changes}) == len(changes), "an object appears twice")
    held: dict[tuple[str, str | None], str] = {}
    tainted: set[tuple[str, str]] = set()
    for resource in _state_resources(plan):
        kind, address = _identity(resource)
        deposed = _optional_text(resource.get("deposed_key"), "a deposed key")
        held[address, deposed] = kind
        if deposed is None and resource.get("tainted") is True:
            tainted.add((address, kind))
    return Plan(changes, held, frozenset(tainted))


def read_plan(stream: BinaryIO) -> Plan:
    try:
        data = stream.read(MAX_PLAN_BYTES + 1)
        _expect(len(data) <= MAX_PLAN_BYTES, "the plan is larger than the limit of the guard")
        document = json.loads(data)
    except (OSError, ValueError, RecursionError) as exc:
        raise GuardInputError(f"the plan cannot be read ({type(exc).__name__})") from exc
    return parse_plan(document)


def _policy_file(path: Path) -> dict[str, Any]:
    try:
        return _object(json.loads(path.read_text(encoding="utf-8")), path.name)
    except (OSError, ValueError) as exc:
        raise GuardInputError(f"the guard policy file {path.name} cannot be read ({type(exc).__name__})") from exc


def load_policy(guard_dir: Path = GUARD_DIR) -> Policy:
    units = _object(_policy_file(guard_dir / "allowlist.json").get("units"), "the units of the allow-list")
    allowed: dict[str, frozenset[tuple[str, str]]] = {}
    for unit, entries in units.items():
        items = [_object(e, "an allow-list entry") for e in _list(entries, "the entries of a unit")]
        allowed[unit] = frozenset(_identity(item) for item in items)
    never = _list(_policy_file(guard_dir / "denylist.json").get("types"), "the types of the deny list")
    _expect(bool(never), "the deny list is empty")
    return Policy(allowed, tuple(_text(pattern, "a denied type") for pattern in never))


def _deploy_refusal(change: Change, plan: Plan, policy: Policy, unit: str) -> str | None:
    """Why a deploy plan may not hold this change, or None."""
    actions = change.actions
    if actions in HARMLESS:
        return None
    if "forget" in actions:
        return "forget is not allowed"
    if actions != ("delete",) and actions not in REPLACE:
        return "unknown action"
    protected = any(fnmatch.fnmatchcase(change.type, pattern) for pattern in policy.never)
    listed = not protected and (change.type, change.address) in policy.allowed[unit]
    if actions == ("delete",):
        return None if listed and change.deposed else "delete is not allowed"
    failed_creation = (
        change.type in TAINTED_REPLACEABLE
        and change.reason == "replace_because_tainted"
        and (change.address, change.type) in plan.tainted
    )
    if change.deposed is None and (listed or failed_creation):
        return None
    return "replacement of a protected type" if protected else "replacement is not allowed"


def _destroy_refusal(change: Change, plan: Plan) -> str | None:
    """Why a destroy plan may not hold this change, or None."""
    if change.actions in {("no-op",), ("read",)}:
        return None
    if change.actions != ("delete",):
        return "a destroy plan may only delete"
    if plan.held.get((change.address, change.deposed)) != change.type:
        return "delete of an object that the state does not hold"
    return None


def _label(change: Change) -> str:
    if change.actions in REPLACE:
        action = "replace"
    elif change.actions in HARMLESS | {("delete",), ("forget",), ("create", "forget")}:
        action = "+".join(change.actions)
    else:
        action = "unknown"
    if change.deposed:
        action += "-deposed"
    return redact(f"{action} {change.address} ({change.type})")


def refusals(plan: Plan, policy: Policy, unit: str, destroy: bool = False) -> list[str]:
    """One line per refused change; an empty list means that the saved plan may be applied."""
    _expect(unit in policy.allowed, "unknown unit")
    result: list[str] = []
    for change in plan.changes:
        reason = _destroy_refusal(change, plan) if destroy else _deploy_refusal(change, plan, policy, unit)
        if reason:
            result.append(f"{reason}: {_label(change)}")
    return result


def summary(plan: Plan) -> list[str]:
    lines = [_label(c) for c in sorted(plan.changes, key=lambda c: c.address) if c.actions != ("no-op",)]
    return lines or ["no change"]


def main(
    argv: Sequence[str] | None = None,
    stdin: BinaryIO | None = None,
    write: Callable[[str], None] = print_line,
    guard_dir: Path = GUARD_DIR,
) -> int:
    parser = argparse.ArgumentParser(description="Plan guard of the Terraform path (plan JSON on stdin).")
    parser.add_argument("--unit", required=True, help="unit of the plan, for example services/agent")
    parser.add_argument("--destroy", action="store_true", help="the plan is a destroy plan")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(guard_dir)
        plan = read_plan(stdin or sys.stdin.buffer)
        refused = refusals(plan, policy, args.unit, args.destroy)
    except GuardInputError as exc:
        write(f"error: {exc}")
        return 2
    for line in summary(plan):
        write(line)
    for line in refused:
        write(f"REFUSED: {line}")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())

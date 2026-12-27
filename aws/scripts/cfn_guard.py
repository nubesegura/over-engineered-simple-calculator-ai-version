"""Change set guard of the root stack and its nested stacks.

The root change set and every nested change set it points to follow one rule, all read-only until a
change set is refused (then it is deleted): `Add` is allowed; `Modify` only with `Replacement`
False; `Remove`, `Import`, `Dynamic`, `Conditional` or `True` replacement, a missing `Replacement`,
an unknown action, a nested stack change without `ChangeSetId`, a describe error and a nested change
set below a nested one refuse the whole root change set. Every refusal names the logical id, the type
and, for a replacement, the properties that force it.

The only exceptions are the closed allow-list in `guard_allowlist.json`; each entry names its nested stack:
a `Remove` paired with an `Add` of the same entry (a new generation of the API deployment or of the
guardrail version), the replacement of the web ACL association, the replacement of the AgentCore
resources, which only the dev root accepts, and a `Conditional` replacement of a dependent of the
harness, in every environment, when the only property that could force it is the listed one and the
same nested change set modifies the parent with `Replacement` False. Everything else is refused and left
to the owner.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from iac_common import error_code

STACK_TYPE = "AWS::CloudFormation::Stack"
POLL_SECONDS = 5
TIMEOUT_SECONDS = 10 * 60
SETTLED = "CREATE_COMPLETE"
PENDING = ("CREATE_PENDING", "CREATE_IN_PROGRESS")
MAX_PAGES = 200
ALLOWLIST_FILE = Path(__file__).resolve().parent / "guard_allowlist.json"
STRICT_ENV = "prod"  # an unknown environment is guarded like prod


class GuardRefusedError(Exception):
    """The change set was refused; `violations` lists what is wrong, one entry per change."""

    def __init__(self, violations: list[str]) -> None:
        super().__init__("; ".join(violations))
        self.violations = violations


@dataclass(frozen=True)
class _Rule:
    scope: str
    type: str
    pattern: re.Pattern[str]

    def matches(self, scope: str, detail: dict[str, Any]) -> bool:
        return (
            scope == self.scope
            and detail.get("ResourceType") == self.type
            and bool(self.pattern.match(str(detail.get("LogicalResourceId"))))
        )


@dataclass(frozen=True)
class _Dependent(_Rule):
    """A dependent of a parent whose `Conditional` replacement is accepted by the name of its cause."""

    cause: str
    parent_id: str
    parent_type: str

    def accepts(self, scope: str, detail: dict[str, Any], siblings: list[dict[str, Any]]) -> bool:
        """True when the listed property is the only forcing one and the parent stays in place."""
        return (
            self.matches(scope, detail)
            and _forcing_properties(detail) == {self.cause}
            and any(
                s.get("LogicalResourceId") == self.parent_id
                and s.get("ResourceType") == self.parent_type
                and s.get("Action") == "Modify"
                and s.get("Replacement") == "False"
                for s in siblings
            )
        )


@dataclass(frozen=True)
class AllowList:
    """The closed allow-list: paired removals, replacements, dev-only replacements and dependents."""

    paired_removals: tuple[_Rule, ...]
    replacements: tuple[_Rule, ...]
    dev_only: tuple[_Rule, ...]
    conditional_dependents: tuple[_Dependent, ...]


EMPTY_ALLOWLIST = AllowList((), (), (), ())


def _rules(entries: list[dict[str, str]]) -> tuple[_Rule, ...]:
    return tuple(_Rule(e["scope"], e["type"], re.compile(e["idPattern"])) for e in entries)


def _dependents(entries: list[dict[str, str]]) -> tuple[_Dependent, ...]:
    keys = ("scope", "type", "idPattern", "cause", "parentId", "parentType")
    if not isinstance(entries, list) or not all(isinstance(e[key], str) for e in entries for key in keys):
        raise TypeError("conditionalDependents must be a list of entries with text values")
    return tuple(
        _Dependent(e["scope"], e["type"], re.compile(e["idPattern"]), e["cause"], e["parentId"], e["parentType"])
        for e in entries
    )


def load_allowlist(path: Path = ALLOWLIST_FILE) -> AllowList:
    """Read the allow-list data file; a malformed file raises GuardRefusedError (nothing is allowed)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return AllowList(
            _rules(data["pairedRemovals"]),
            _rules(data["replacements"]),
            _rules(data["devOnlyReplacements"]),
            _dependents(data["conditionalDependents"]),
        )
    except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
        raise GuardRefusedError([f"the guard allow-list cannot be read ({type(exc).__name__})"]) from exc


def _label(change: dict[str, Any], scope: str) -> str:
    detail = change["ResourceChange"]
    prefix = f"{scope}/" if scope else ""
    return f"{prefix}{detail.get('LogicalResourceId')} ({detail.get('ResourceType')})"


def _entry(change: dict[str, Any]) -> dict[str, Any] | None:
    detail = change.get("ResourceChange")
    return detail if change.get("Type") == "Resource" and isinstance(detail, dict) else None


def _forcing_properties(detail: dict[str, Any]) -> set[str]:
    """The properties that force a replacement, from the change details (names only, never values)."""
    return {
        str(item["Target"].get("Name"))
        for item in detail.get("Details", [])
        if isinstance(item.get("Target"), dict)
        and item["Target"].get("Attribute") == "Properties"
        and item["Target"].get("RequiresRecreation") in ("Always", "Conditionally")
    }


def _causes(detail: dict[str, Any]) -> str:
    names = sorted(_forcing_properties(detail))
    return f"; cause: {', '.join(names)}" if names else ""


def _index(rules: tuple[_Rule, ...], scope: str, detail: dict[str, Any]) -> int | None:
    """The position of the first rule that matches, or None."""
    return next((i for i, rule in enumerate(rules) if rule.matches(scope, detail)), None)


def resource_violations(
    changes: list[dict[str, Any]],
    scope: str = "",
    allowlist: AllowList = EMPTY_ALLOWLIST,
    env: str = STRICT_ENV,
) -> list[str]:
    """The rule on one list of changes (no nested stack handling), with the allow-list when in scope."""
    details = [detail for detail in map(_entry, changes) if detail is not None]
    added = Counter(
        index
        for d in details
        if d.get("Action") == "Add" and (index := _index(allowlist.paired_removals, scope, d)) is not None
    )
    violations: list[str] = []
    for change in changes:
        detail = _entry(change)
        if detail is None:
            violations.append(f"unexpected change entry in {scope or 'the change set'}")
            continue
        action, label = detail.get("Action"), _label(change, scope)
        if action == "Add":
            continue
        if action == "Modify":
            if detail.get("Replacement") == "False":
                continue
            if detail.get("Replacement") == "True" and _index(allowlist.replacements, scope, detail) is not None:
                continue
            if detail.get("Replacement") == "True" and _index(allowlist.dev_only, scope, detail) is not None:
                if env == "dev":
                    continue
                violations.append(f"replacement is refused outside dev: {label}{_causes(detail)}")
                continue
            if detail.get("Replacement") == "Conditional" and any(
                rule.accepts(scope, detail, details) for rule in allowlist.conditional_dependents
            ):
                continue
            violations.append(f"Modify with Replacement={detail.get('Replacement')}: {label}{_causes(detail)}")
            continue
        if action == "Remove" and (index := _index(allowlist.paired_removals, scope, detail)) is not None:
            if added[index] > 0:
                added[index] -= 1
            else:
                violations.append(f"Remove without a paired Add of the same kind: {label}")
            continue
        violations.append(f"{action} is not allowed: {label}")
    return violations


def describe_all(
    cfn: Any,
    change_set: str,
    stack: str | None = None,
    sleep: Callable[[float], None] | None = None,
) -> list[dict[str, Any]]:
    """Every change of a change set (all pages), once its status is CREATE_COMPLETE."""
    pause = sleep or time.sleep
    waited = 0
    while True:
        first = _describe(cfn, change_set, stack, None)
        status = first.get("Status")
        if status == SETTLED:
            break
        if status not in PENDING or waited >= TIMEOUT_SECONDS:
            raise GuardRefusedError([f"change set status is {status}, expected {SETTLED}"])
        pause(POLL_SECONDS)
        waited += POLL_SECONDS
    changes = list(first.get("Changes", []))
    token = first.get("NextToken")
    pages = 1
    while token:
        pages += 1
        if pages > MAX_PAGES:
            raise GuardRefusedError(["change set has too many pages"])
        page = _describe(cfn, change_set, stack, token)
        changes.extend(page.get("Changes", []))
        token = page.get("NextToken")
    return changes


def _describe(cfn: Any, change_set: str, stack: str | None, token: str | None) -> dict[str, Any]:
    arguments: dict[str, Any] = {"ChangeSetName": change_set}
    if stack:
        arguments["StackName"] = stack
    if token:
        arguments["NextToken"] = token
    try:
        return dict(cfn.describe_change_set(**arguments))
    except (ClientError, BotoCoreError) as exc:
        label = error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
        raise GuardRefusedError([f"cannot describe the change set ({label})"]) from exc


def nested_violations(
    cfn: Any,
    root_changes: list[dict[str, Any]],
    sleep: Callable[[float], None] | None = None,
    allowlist: AllowList = EMPTY_ALLOWLIST,
    env: str = STRICT_ENV,
) -> list[str]:
    """The rule on the root changes and on every nested change set they point to."""
    violations = resource_violations(root_changes, allowlist=allowlist, env=env)
    for change in root_changes:
        if not _is_followed(change):
            continue
        detail = change["ResourceChange"]
        logical = str(detail.get("LogicalResourceId"))
        child_id = detail.get("ChangeSetId")
        if not child_id:
            violations.append(f"nested stack change without ChangeSetId: {logical}")
            continue
        try:
            child = describe_all(cfn, str(child_id), None, sleep)
        except GuardRefusedError as exc:
            violations += [f"{logical}: {v}" for v in exc.violations]
            continue
        violations += resource_violations(child, scope=logical, allowlist=allowlist, env=env)
        violations += [
            f"a nested stack inside a nested stack is not supported: {_label(c, logical)}"
            for c in child
            if _is_followed(c)
        ]
    return violations


def _is_stack(change: dict[str, Any]) -> bool:
    detail = _entry(change)
    return detail is not None and detail.get("ResourceType") == STACK_TYPE


def _is_followed(change: dict[str, Any]) -> bool:
    """A nested stack change whose own change set must be read (Add or Modify)."""
    return _is_stack(change) and change["ResourceChange"].get("Action") in ("Add", "Modify")


def delete_change_set(cfn: Any, stack: str, change_set: str) -> str | None:
    """Delete a refused change set; returns a note when the deletion itself failed."""
    try:
        cfn.delete_change_set(ChangeSetName=change_set, StackName=stack)
    except (ClientError, BotoCoreError) as exc:
        label = error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
        return f"the change set could not be deleted ({label}); delete it by hand"
    return None


def _refuse(cfn: Any, stack: str, change_set: str, violations: list[str]) -> GuardRefusedError:
    note = delete_change_set(cfn, stack, change_set)
    return GuardRefusedError([*violations, note] if note else violations)


def check_root_change_set(
    cfn: Any,
    stack: str,
    change_set: str,
    sleep: Callable[[float], None] | None = None,
    allowlist: AllowList | None = None,
    env: str = STRICT_ENV,
) -> list[dict[str, Any]]:
    """Returns the root changes, or deletes the root change set and raises GuardRefusedError."""
    try:
        rules = load_allowlist() if allowlist is None else allowlist
        changes = describe_all(cfn, change_set, stack, sleep)
        violations = nested_violations(cfn, changes, sleep, rules, env)
    except GuardRefusedError as exc:
        raise _refuse(cfn, stack, change_set, exc.violations) from exc
    if violations:
        raise _refuse(cfn, stack, change_set, violations)
    return changes

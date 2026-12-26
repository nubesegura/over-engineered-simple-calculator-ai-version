"""Shared helpers of the CloudFormation template tests (offline, no AWS).

The loader turns the CloudFormation short-form tags into the long-form dictionaries, so a test can walk a
template as plain data. The small accessors below are used by every ``tests/templates/test_*.py`` file.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

Template = dict[str, Any]

# Tags whose long form has no "Fn::" prefix.
_PLAIN_TAGS = frozenset({"Ref", "Condition"})


class _CfnLoader(yaml.SafeLoader):
    """Safe YAML loader that understands the CloudFormation short tags."""


def _construct(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    raise yaml.constructor.ConstructorError(None, None, "unsupported node", node.start_mark)


def _tag_constructor(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    value = _construct(loader, node)
    if tag_suffix == "GetAtt" and isinstance(value, str):
        # The dotted form "Resource.Attribute" splits at the first dot only, because attribute names such as
        # "Outputs.Key" contain dots.
        value = value.split(".", 1)
    key = tag_suffix if tag_suffix in _PLAIN_TAGS else f"Fn::{tag_suffix}"
    return {key: value}


_CfnLoader.add_multi_constructor("!", _tag_constructor)


def load_cfn(path: str | Path) -> Template:
    """Load a CloudFormation template (YAML or JSON) into long-form dictionaries."""
    with open(path, encoding="utf-8") as handle:
        data = yaml.load(handle, Loader=_CfnLoader)  # noqa: S506  (subclass of SafeLoader)
    if not isinstance(data, dict):
        raise TypeError(f"{path} is not a mapping")
    return data


def load_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def repository_name(root: Path) -> str:
    """Repository name pinned in scripts/ci/versions.env (no remote exists before the public commit)."""
    for line in (root / "scripts" / "ci" / "versions.env").read_text(encoding="utf-8").splitlines():
        if line.startswith("REPOSITORY_NAME="):
            return line.split("=", 1)[1].strip()
    raise AssertionError("REPOSITORY_NAME is missing in scripts/ci/versions.env")


# --------------------------------------------------------------------------------------------------------------
# Accessors
# --------------------------------------------------------------------------------------------------------------


def walk(node: Any) -> Iterator[Any]:
    """Yield every node (dicts, lists and scalars) of a loaded template."""
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def resources(template: Template, resource_type: str | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    for logical_id, body in (template.get("Resources") or {}).items():
        if resource_type is None or body.get("Type") == resource_type:
            yield logical_id, body


def props(body: dict[str, Any]) -> dict[str, Any]:
    return body.get("Properties") or {}


def statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in as_list(policy.get("Statement")) if isinstance(s, dict)]


def getatt(node: Any) -> list[str] | None:
    """Long form of a GetAtt as [resource, attribute]; the loader already splits the short tag."""
    if not (isinstance(node, dict) and "Fn::GetAtt" in node):
        return None
    value = node["Fn::GetAtt"]
    if isinstance(value, str):
        return value.split(".", 1)
    return [str(part) for part in value]


SUB_VARIABLE = re.compile(r"\$\{([^}!]+)\}")


def references(node: Any) -> set[str]:
    """Names used by Ref, Fn::Sub variables and Fn::GetAtt (first segment) under ``node``."""
    names: set[str] = set()
    for item in walk(node):
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("Ref"), str):
            names.add(item["Ref"])
        sub = item.get("Fn::Sub")
        text = sub[0] if isinstance(sub, list) and sub else sub
        if isinstance(text, str):
            names.update(m.split(".")[0] for m in SUB_VARIABLE.findall(text))
        att = getatt(item)
        if att:
            names.add(att[0])
    return names


def sub_text(value: Any) -> str | None:
    """The text of an ``Fn::Sub`` (string or [string, map] form), None when the value is not a Sub."""
    if not (isinstance(value, dict) and "Fn::Sub" in value):
        return None
    sub = value["Fn::Sub"]
    text = sub[0] if isinstance(sub, list) and sub else sub
    return text if isinstance(text, str) else None


def policy_documents(template: Template) -> Iterator[tuple[str, dict[str, Any]]]:
    """(label, policy document) of every inline or resource policy of a template."""
    for logical_id, body in resources(template):
        properties = props(body)
        if body.get("Type") == "AWS::IAM::Role":
            yield f"{logical_id}.AssumeRolePolicyDocument", properties.get("AssumeRolePolicyDocument") or {}
            for policy in as_list(properties.get("Policies")):
                yield f"{logical_id}.{(policy or {}).get('PolicyName')}", (policy or {}).get("PolicyDocument") or {}
        for key in ("PolicyDocument", "KeyPolicy"):
            if isinstance(properties.get(key), dict):
                yield f"{logical_id}.{key}", properties[key]

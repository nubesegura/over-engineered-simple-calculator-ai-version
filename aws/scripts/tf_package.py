#!/usr/bin/env python3
"""Deterministic Lambda packages for the Terraform path, and their upload.

`build` (offline) zips each `aws/.build/lambdas/<service>` folder (made by `cfn_build.py`, as for CloudFormation)
with a writer whose output depends only on the file contents, paths and executable bits, and computes a content
digest per package. `upload` (after credentials) stores each zip once, under a key named by that digest, and records
in `aws/.build/terraform/artifacts-<env>.json` the bucket, key and the SHA-256 that S3 holds for the stored object:
that value, not a local hash, is what Terraform uses as `source_code_hash`. The manifest is never printed.

Usage:

    python aws/scripts/tf_package.py build
    python aws/scripts/tf_package.py upload --env dev [--profile P]

Exit codes: 0 done; 1 refused or failed (the message names the cause, never a value); 2 wrong arguments.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import stat
import sys
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from cfn_package import OWNER_ACTION, read_bucket
from iac_common import (
    AWS_ROOT,
    ClientFactory,
    Emit,
    ScriptError,
    aws_error,
    environment_entry,
    error_code,
    make_client_factory,
    print_line,
    read_json_object,
    read_registry,
    redact,
)
from mask import Masker

SERVICES = ("calc-tool", "nat-scheduler", "nl-api")
OUTPUT_DIR = Path(".build") / "terraform"
INDEX_NAME = "packages.json"
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
DIGEST_HEX_LENGTH = 16
ABSENT_CODES = frozenset({"404", "NoSuchKey", "NotFound"})


@dataclass(frozen=True)
class Entry:
    """One file of a package: POSIX path relative to the package root, normalized mode, source file."""

    path: str
    mode: int
    source: Path


@dataclass(frozen=True)
class Package:
    """A built zip and the content digest that names its object."""

    name: str
    zip_path: Path
    digest: str


def collect_entries(source: Path) -> list[Entry]:
    """The files a package holds, sorted by path, without caches and hidden files; links and empty trees refused."""
    entries: list[Entry] = []
    for directory, directories, files in os.walk(source):
        base = Path(directory)
        for name in [*directories, *files]:
            if (base / name).is_symlink():
                raise ScriptError(f"{name} is a symbolic link; a package holds regular files only")
        for name in files:
            path = base / name
            relative = path.relative_to(source)
            hidden = any(part.startswith(".") or part == "__pycache__" for part in relative.parts)
            if hidden or name.endswith((".pyc", ".pyo")):
                continue
            mode = 0o755 if path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) else 0o644
            entries.append(Entry(relative.as_posix(), mode, path))
    if not entries:
        raise ScriptError(f"no files to package in {source.name}: run cfn_build.py first")
    return sorted(entries, key=lambda entry: entry.path)


def content_digest(entries: Sequence[Entry]) -> str:
    """SHA-256 over the lines `<path>\\0<mode>\\0<file sha256>`: independent of zlib and of the zip bytes."""
    lines = [
        f"{entry.path}\0{entry.mode:o}\0{hashlib.sha256(entry.source.read_bytes()).hexdigest()}" for entry in entries
    ]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def write_zip(entries: Sequence[Entry], target: Path) -> None:
    """A zip whose bytes depend only on the entries: fixed dates, modes and order."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w") as archive:
        for entry in entries:
            info = zipfile.ZipInfo(entry.path, FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | entry.mode) << 16
            archive.writestr(info, entry.source.read_bytes())


def build(*, aws_root: Path = AWS_ROOT, emit: Emit = print_line) -> list[Package]:
    """Zip every function folder under `.build/terraform` and write the index of digests."""
    packages: list[Package] = []
    for name in SERVICES:
        entries = collect_entries(aws_root / ".build" / "lambdas" / name)
        target = aws_root / OUTPUT_DIR / f"{name}.zip"
        write_zip(entries, target)
        packages.append(Package(name, target, content_digest(entries)))
        emit(f"package {name}: built")
    index = {package.name: package.digest for package in packages}
    (aws_root / OUTPUT_DIR / INDEX_NAME).write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return packages


def _read_index(aws_root: Path) -> list[Package]:
    index_path = aws_root / OUTPUT_DIR / INDEX_NAME
    if not index_path.is_file():
        raise ScriptError("the packages are not built: run build first")
    index = read_json_object(index_path, "package index")
    packages = [Package(name, aws_root / OUTPUT_DIR / f"{name}.zip", str(index.get(name, ""))) for name in SERVICES]
    for package in packages:
        if not package.zip_path.is_file() or len(package.digest) < DIGEST_HEX_LENGTH:
            raise ScriptError(f"the package {package.name} is incomplete: run build first")
    return packages


def _exists(s3: Any, bucket: str, key: str, name: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if error_code(exc) in ABSENT_CODES:
            return False
        if error_code(exc) == "NoSuchBucket":
            raise ScriptError(OWNER_ACTION) from exc
        raise ScriptError(f"cannot check the object of {name}: {aws_error(exc)}") from exc
    except BotoCoreError as exc:
        raise ScriptError(f"cannot check the object of {name}: {aws_error(exc)}") from exc
    return True


def _put(s3: Any, bucket: str, key: str, package: Package) -> bool:
    """One conditional PutObject. True when stored, False when another writer was first."""
    try:
        s3.put_object(
            Bucket=bucket, Key=key, Body=package.zip_path.read_bytes(), ChecksumAlgorithm="SHA256", IfNoneMatch="*"
        )
    except ClientError as exc:
        if error_code(exc) == "PreconditionFailed":
            return False
        raise ScriptError(f"cannot store the object of {package.name}: {aws_error(exc)}") from exc
    except BotoCoreError as exc:
        raise ScriptError(f"cannot store the object of {package.name}: {aws_error(exc)}") from exc
    return True


def _object_sha256(s3: Any, bucket: str, key: str, name: str) -> str:
    """The base64 SHA-256 S3 holds for the stored object; only a full-object checksum is accepted."""
    try:
        head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the checksum of {name}: {aws_error(exc)}") from exc
    checksum = str(head.get("ChecksumSHA256") or "")
    try:
        valid = len(base64.b64decode(checksum, validate=True)) == hashlib.sha256().digest_size
    except binascii.Error:
        valid = False
    if not valid or head.get("ChecksumType") != "FULL_OBJECT":
        raise ScriptError(
            f"the object of {name} has no full-object SHA-256, so another writer stored it; "
            "owner action: delete the key and run again"
        )
    return checksum


def upload(env: str, *, factory: ClientFactory, emit: Emit, aws_root: Path = AWS_ROOT) -> dict[str, Any]:
    """Store each built zip once and write the manifest of the stored objects."""
    registry = read_registry(aws_root)
    region = str(environment_entry(registry, env)["region"])
    prefix = str(registry["artifactsPrefixPattern"]).format(repository=registry["repository"], env=env)
    packages = _read_index(aws_root)
    bucket = read_bucket(factory, Masker(emit), str(registry["artifactsBucketParameter"]), region)
    s3 = factory("s3", region)
    artifacts: dict[str, dict[str, str]] = {}
    for package in packages:
        key = f"{prefix}/terraform/{package.name}-{package.digest[:DIGEST_HEX_LENGTH]}.zip"
        stored = not _exists(s3, bucket, key, package.name) and _put(s3, bucket, key, package)
        artifacts[package.name] = {
            "bucket": bucket,
            "key": key,
            "digest": package.digest,
            "object_sha256": _object_sha256(s3, bucket, key, package.name),
            "result": "uploaded" if stored else "reused",
        }
        emit(f"package {package.name}: {artifacts[package.name]['result']}")
    manifest = {"env": env, "artifacts": artifacts}
    path = aws_root / OUTPUT_DIR / f"artifacts-{env}.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main(argv: Sequence[str] | None = None, factory: ClientFactory | None = None, aws_root: Path = AWS_ROOT) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build", help="zip the built Lambda folders (offline)")
    upload_parser = commands.add_parser("upload", help="store the zips in the artifacts bucket")
    upload_parser.add_argument("--env", required=True, choices=("dev",))
    upload_parser.add_argument("--profile")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        if args.command == "build":
            build(aws_root=aws_root)
        else:
            upload(args.env, factory=factory or make_client_factory(args.profile), emit=print_line, aws_root=aws_root)
    except (ScriptError, OSError) as exc:
        message = str(exc) if isinstance(exc, ScriptError) else type(exc).__name__
        print(f"::error::{redact(message)}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        # Safety net: no traceback, which can show the bucket name.
        print(f"::error::packaging failed: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

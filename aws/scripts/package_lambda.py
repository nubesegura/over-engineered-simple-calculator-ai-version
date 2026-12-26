"""Prepare the deployment folder of one Lambda: its package, `calculator_core` and its locked dependencies.

The folder goes to `aws/.build/lambdas/<service>`, outside `src/`, which the templates reference
(`CodeUri: ../../../.build/lambdas/<service>`). `calculator_core` is copied from its own package, so each
deployment folder holds exactly one copy and the source tree holds none.

A service with a lock file `aws/scripts/locks/requirements-<service>.txt` also gets those packages, installed from
their hash-checked wheels (this step needs the package index). `nl-api` has one: it calls SDK operations that the
boto3 of the Lambda runtime may not know yet. The other services use the SDK of the runtime. Usage:

    python aws/scripts/package_lambda.py nl-api
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

from iac_common import AWS_ROOT, ScriptError

CORE_PACKAGE = "calculator_core"
_CORE_IMPORT = re.compile(rf"^\s*(?:from|import)\s+{CORE_PACKAGE}\b", re.MULTILINE)
# A `calculator_core` folder inside a service is never copied: the core comes from its own package.
IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", CORE_PACKAGE)
# Wheels for the Lambda runtime of the templates (arm64, Python 3.14), whatever machine builds.
_PIP_TARGET = ("--platform", "manylinux2014_aarch64", "--implementation", "cp", "--python-version", "3.14")
_PIP_TIMEOUT_SECONDS = 600


def uses_core(service_src: Path) -> bool:
    """True when a Python file of the service imports the shared core."""
    return any(_CORE_IMPORT.search(path.read_text(encoding="utf-8")) for path in service_src.rglob("*.py"))


def install_locked(lock: Path, target: Path) -> None:
    """Install the hash-locked wheels of `lock` into `target`, leaving out what differs between build machines."""
    command = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--quiet"]
    command += ["--require-hashes", "--no-deps", "--only-binary=:all:", "--no-compile", *_PIP_TARGET]
    command += ["--target", str(target), "--requirement", str(lock)]
    try:
        subprocess.run(command, check=True, timeout=_PIP_TIMEOUT_SECONDS)  # noqa: S603
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScriptError(f"cannot install {lock.name}: {type(exc).__name__}") from exc
    # Console scripts name the interpreter of the build machine, and RECORD holds their hashes.
    shutil.rmtree(target / "bin", ignore_errors=True)
    for record in target.glob("*.dist-info/RECORD"):
        record.unlink()


def package(service: str, aws_root: Path = AWS_ROOT) -> Path:
    """Build the folder of a service: its packages, the core when imported, its lock; returns that folder."""
    source = aws_root / "src" / "services" / service / "src"
    if not source.is_dir():
        raise ScriptError(f"service '{service}' has no source folder")
    target = aws_root / ".build" / "lambdas" / service
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(source, target, ignore=IGNORE)
    if uses_core(source):
        core = aws_root / "src" / CORE_PACKAGE / "src" / CORE_PACKAGE
        if not core.is_dir():
            raise ScriptError("the calculator_core package is missing")
        shutil.copytree(core, target / CORE_PACKAGE, ignore=IGNORE)
    lock = aws_root / "scripts" / "locks" / f"requirements-{service}.txt"
    if lock.is_file():
        install_locked(lock, target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("service", help="Name of the folder in aws/src/services")
    try:
        target = package(parser.parse_args(argv).service)
    except ScriptError as exc:
        print(f"package refused: {exc}", file=sys.stderr)
        return 1
    print(f"Lambda package ready: {target.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

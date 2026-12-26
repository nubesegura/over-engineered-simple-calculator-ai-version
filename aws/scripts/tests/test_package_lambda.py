"""Lambda packaging: service code, one copy of calculator_core where it is imported, no noise."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import package_lambda
from iac_common import ScriptError
from support import REAL_AWS

# Runs with the packaged folder first on the path: what the function would import.
PROBE = """
import sys
sys.path.insert(0, sys.argv[1])
import botocore.session
assert botocore.__file__.startswith(sys.argv[1]), botocore.__file__
model = botocore.session.get_session().get_service_model("bedrock-agentcore")
assert "InvokeHarness" in model.operation_names, botocore.__version__
assert "qualifier" in model.operation_model("InvokeHarness").input_shape.members, botocore.__version__
"""


@pytest.fixture
def aws_root(tmp_path: Path) -> Path:
    root = tmp_path / "aws"
    service = root / "src" / "services" / "svc" / "src"
    (service / "svc" / "__pycache__").mkdir(parents=True)
    (service / "svc" / "handler.py").write_text("from calculator_core import api\n", encoding="utf-8")
    (service / "svc" / "__pycache__" / "handler.pyc").write_text("c", encoding="utf-8")
    (service / "svc" / "calculator_core").mkdir()
    (service / "svc" / "calculator_core" / "stale.py").write_text("s", encoding="utf-8")
    (root / "src" / "calculator_core" / "src" / "calculator_core").mkdir(parents=True)
    (root / "src" / "calculator_core" / "src" / "calculator_core" / "__init__.py").write_text("core", encoding="utf-8")
    return root


def test_the_core_is_copied_once_and_noise_is_left_out(aws_root: Path) -> None:
    target = package_lambda.package("svc", aws_root)
    assert target == aws_root / ".build" / "lambdas" / "svc"
    assert (target / "svc" / "handler.py").is_file()
    assert [path.name for path in target.rglob("calculator_core")] == ["calculator_core"]
    assert (target / "calculator_core" / "__init__.py").read_text(encoding="utf-8") == "core"
    assert not list(target.rglob("__pycache__")) and not list(target.rglob("stale.py"))


def test_a_service_that_does_not_import_the_core_gets_none(aws_root: Path) -> None:
    handler = aws_root / "src" / "services" / "svc" / "src" / "svc" / "handler.py"
    handler.write_text("import json\n", encoding="utf-8")
    assert not (package_lambda.package("svc", aws_root) / "calculator_core").exists()


def test_a_rebuild_replaces_the_previous_output(aws_root: Path) -> None:
    leftover = package_lambda.package("svc", aws_root) / "leftover.txt"
    leftover.write_text("x", encoding="utf-8")
    package_lambda.package("svc", aws_root)
    assert not leftover.exists()


def test_unknown_service_and_missing_core_are_refused(aws_root: Path) -> None:
    with pytest.raises(ScriptError, match="nope"):
        package_lambda.package("nope", aws_root)
    (aws_root / "src" / "calculator_core" / "src" / "calculator_core" / "__init__.py").unlink()
    (aws_root / "src" / "calculator_core" / "src" / "calculator_core").rmdir()
    with pytest.raises(ScriptError, match="calculator_core"):
        package_lambda.package("svc", aws_root)


def test_real_services_each_hold_one_core_only_where_imported(aws_tree: Path) -> None:
    registry = json.loads((aws_tree / "cloudformation" / "templates" / "stacks.json").read_text(encoding="utf-8"))
    assert registry["nestedStacks"]
    cores = {
        service: len(list(package_lambda.package(service, aws_tree).rglob("calculator_core")))
        for service in ("nl-api", "calc-tool", "nat-scheduler")
    }
    assert cores == {"nl-api": 1, "calc-tool": 1, "nat-scheduler": 0}


def test_the_packaged_nl_api_has_an_sdk_that_knows_invoke_harness_with_a_qualifier(aws_tree: Path) -> None:
    lock = aws_tree / "scripts" / "locks" / "requirements-nl-api.txt"
    lock.parent.mkdir(parents=True)
    shutil.copy(REAL_AWS / "scripts" / "locks" / lock.name, lock)
    pins = {line.split()[0] for line in lock.read_text(encoding="utf-8").splitlines() if re.match(r"\w", line)}
    tested = (aws_tree / "src" / "requirements.txt").read_text(encoding="utf-8")
    assert pins == set(re.findall(r"^[\w.-]+==\S+$", tested, re.MULTILINE)), "packaged and tested versions differ"
    target = package_lambda.package("nl-api", aws_tree)
    subprocess.run([sys.executable, "-I", "-c", PROBE, str(target)], check=True, timeout=60)  # noqa: S603
    assert not (target / "bin").exists() and not list(target.rglob("RECORD"))


def test_a_lock_that_cannot_be_installed_is_refused(aws_root: Path) -> None:
    lock = aws_root / "scripts" / "locks" / "requirements-svc.txt"
    lock.parent.mkdir(parents=True)
    lock.write_text("six==1.17.0 --hash=sha256:" + "0" * 64 + "\n", encoding="utf-8")
    with pytest.raises(ScriptError, match=lock.name):
        package_lambda.package("svc", aws_root)


def test_main_reports_a_refusal_without_a_traceback(capsys: pytest.CaptureFixture[str]) -> None:
    assert package_lambda.main(["no-such-service"]) == 1
    assert "package refused" in capsys.readouterr().err

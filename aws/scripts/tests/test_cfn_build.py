"""Offline build: sources checked against the registry, one package per referenced service."""

from __future__ import annotations

from pathlib import Path

import pytest

import cfn_build
from fakes import Output
from iac_common import ScriptError


def test_every_referenced_service_is_built(aws_tree: Path) -> None:
    out = Output()
    folders = cfn_build.build("prod", emit=out, aws_root=aws_tree)
    assert sorted(folder.name for folder in folders) == ["calc-tool", "nat-scheduler", "nl-api"]
    assert all(folder.is_dir() for folder in folders)
    assert out.lines == ["Build ready for prod: 3 Lambda packages"]


def test_a_missing_nested_template_is_found_before_anything_is_built(aws_tree: Path) -> None:
    (aws_tree / "cloudformation" / "templates" / "nested" / "network.yaml").unlink()
    with pytest.raises(ScriptError, match="NetworkStack"):
        cfn_build.build("dev", emit=Output(), aws_root=aws_tree)
    assert not (aws_tree / ".build").exists()


def test_a_missing_root_a_missing_service_and_an_unknown_environment_are_refused(aws_tree: Path) -> None:
    with pytest.raises(ScriptError, match="staging"):
        cfn_build.build("staging", emit=Output(), aws_root=aws_tree)
    (aws_tree / "src" / "services" / "calc-tool" / "src").rename(aws_tree / "src" / "services" / "calc-tool" / "moved")
    with pytest.raises(ScriptError, match="calc-tool"):
        cfn_build.build("dev", emit=Output(), aws_root=aws_tree)
    (aws_tree / "cloudformation" / "templates" / "root.yaml").unlink()
    with pytest.raises(ScriptError, match="root template"):
        cfn_build.build("dev", emit=Output(), aws_root=aws_tree)


def test_no_referenced_package_is_refused(aws_tree: Path) -> None:
    registry = aws_tree / "cloudformation" / "templates" / "stacks.json"
    text = registry.read_text(encoding="utf-8")
    start = text.index('"nestedStacks"')
    registry.write_text(text[:start] + '"nestedStacks": [],' + text[text.index('"environments"') :], encoding="utf-8")
    with pytest.raises(ScriptError, match="no Lambda package"):
        cfn_build.build("dev", emit=Output(), aws_root=aws_tree)


def test_main_returns_one_on_a_refusal_and_hides_an_unexpected_error(
    aws_tree: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cfn_build.main(["--env", "staging"], aws_root=aws_tree) == 1
    assert "build refused" in capsys.readouterr().err

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("secret detail 123456789012")

    monkeypatch.setattr(cfn_build, "build", broken)
    assert cfn_build.main(["--env", "dev"], aws_root=aws_tree) == 1
    err = capsys.readouterr().err
    assert "RuntimeError" in err
    assert "123456789012" not in err


def test_main_builds(aws_tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cfn_build.main(["--env", "dev"], aws_root=aws_tree) == 0
    assert "Build ready for dev" in capsys.readouterr().out

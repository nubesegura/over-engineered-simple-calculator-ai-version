"""Block pins: only shared blocks at a recorded commit, or local components (no network)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import block_pins

COMMIT = "6fc6f15a176081403b0210b0c84cfc56a0f6e00f"
BLOCK = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/vpc?ref=v0.11.0"


def tree(root: Path, source: str, pins: str = f"# comment\nv0.11.0 {COMMIT}\n") -> Path:
    folder = root / "aws" / "terraform" / "components" / "network"
    folder.mkdir(parents=True)
    (folder / "main.tf").write_text(
        f'terraform {{\n  source = "hashicorp/aws"\n}}\nmodule "a" {{\n  source = "{BLOCK}"\n}}\n'
        f'module "b" {{\n  source = "{source}"\n}}\n',
        encoding="utf-8",
    )
    (root / "aws" / "terraform" / "block-pins.txt").write_text(pins, encoding="utf-8")
    return root


def remote_at(monkeypatch: pytest.MonkeyPatch, commit: str) -> None:
    listing = f"{'a' * 40}\trefs/tags/v0.11.0\n{commit}\trefs/tags/v0.11.0^{{}}\n"
    monkeypatch.setattr("block_pins.subprocess.run", lambda *_, **__: subprocess.CompletedProcess([], 0, listing))


def run(root: Path, source: str = BLOCK, **kwargs: str) -> int:
    return block_pins.main(tree(root, source, **kwargs), "remote")


def test_the_recorded_commit_of_the_tag_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote_at(monkeypatch, COMMIT)
    assert run(tmp_path) == 0


def test_a_local_component_source_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote_at(monkeypatch, COMMIT)
    root = tree(tmp_path, BLOCK)
    unit = root / "aws" / "terraform" / "environments" / "terragrunt.hcl"
    unit.parent.mkdir()
    unit.write_text('source = "${get_repo_root()}/aws/terraform//components/network"\n', encoding="utf-8")
    assert block_pins.main(root, "remote") == 0


def test_a_tag_that_points_to_another_commit_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    remote_at(monkeypatch, "b" * 40)
    assert run(tmp_path) == 1
    assert "does not point to the recorded commit" in capsys.readouterr().out


@pytest.mark.parametrize("source", [BLOCK.split("?")[0], "../elsewhere", BLOCK.replace("v0.11.0", "v0.10.0")])
def test_an_unpinned_foreign_or_unrecorded_source_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    remote_at(monkeypatch, COMMIT)
    assert run(tmp_path, source) == 1


def test_a_quoted_source_key_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote_at(monkeypatch, COMMIT)
    root = tree(tmp_path, BLOCK)
    quoted = 'required_providers {\n  x = {\n    "source" = "other/provider"\n  }\n}\n'
    (root / "aws" / "terraform" / "versions.tf").write_text(quoted, encoding="utf-8")
    assert block_pins.main(root, "remote") == 1


def test_a_remote_that_cannot_be_read_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise subprocess.CalledProcessError(128, "git")

    monkeypatch.setattr("block_pins.subprocess.run", broken)
    assert run(tmp_path) == 1


def test_the_versioned_pin_file_records_the_release() -> None:
    pins = Path(__file__).resolve().parents[2] / "terraform" / "block-pins.txt"
    assert f"v0.11.0 {COMMIT}" in pins.read_text(encoding="utf-8").splitlines()

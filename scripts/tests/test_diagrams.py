"""Every draw.io builder must reproduce its committed file byte for byte (``--check``)."""

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
BUILDERS = sorted((REPO / "scripts" / "diagrams").glob("architect_*.py"))


def test_both_builders_are_found() -> None:
    assert [b.stem for b in BUILDERS] == ["architect_components", "architect_layers"]


@pytest.mark.parametrize("builder", BUILDERS, ids=lambda b: b.stem)
def test_committed_diagram_is_up_to_date(builder: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(builder), "--check"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

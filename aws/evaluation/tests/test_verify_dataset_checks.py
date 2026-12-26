"""Failure-path tests for the evaluation dataset verifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import verify_dataset
from verify_dataset import main, verify_evaluation_dataset


def _row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "r1",
        "phrase": "12 + 5",
        "category": "operations_digits",
        "language": "en",
        "expected_parse": {"a": "12", "b": "5", "operation": "add"},
        "expected_result": "17",
        "expected_outcome": "OK",
    }
    row.update(overrides)
    return row


def _write(tmp_path: Path, data: Any) -> Path:
    path = tmp_path / "dataset.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_missing_file_is_reported(tmp_path: Path) -> None:
    ok, rows, errors = verify_evaluation_dataset(tmp_path / "absent.json")
    assert (ok, rows) == (False, 0)
    assert "Dataset file not found" in errors[0]


def test_invalid_json_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    ok, rows, errors = verify_evaluation_dataset(path)
    assert (ok, rows) == (False, 0)
    assert errors[0].startswith("Invalid JSON in dataset")


def test_non_list_root_is_rejected(tmp_path: Path) -> None:
    ok, _, errors = verify_evaluation_dataset(_write(tmp_path, {"a": 1}))
    assert not ok
    assert errors == ["Dataset must be a list of row objects"]


def test_small_dataset_reports_row_minimum_and_missing_categories(tmp_path: Path) -> None:
    ok, rows, errors = verify_evaluation_dataset(_write(tmp_path, [_row()]))
    assert not ok
    assert rows == 1
    assert any("at least 120 are required" in e for e in errors)
    assert any("missing required categories" in e and "spanish_words" in e for e in errors)


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"phrase": ""}, "Row r1: Missing or invalid 'phrase'"),
        ({"category": None}, "Row r1: Missing or invalid 'category'"),
        ({"language": "fr"}, "Language must be 'en', 'es', or 'other', got 'fr'"),
        ({"expected_outcome": None}, "Row r1: Missing 'expected_outcome'"),
        ({"expected_parse": None}, "'expected_parse' is missing or not a dict"),
        ({"expected_result": "18"}, "result mismatch: expected '18'"),
        (
            {"expected_parse": {"a": "1", "b": "0", "operation": "divide"}},
            "calculator_core evaluation failed",
        ),
        (
            {"expected_parse": {"a": "1", "b": "2", "operation": "power"}},
            "calculator_core evaluation failed",
        ),
    ],
)
def test_row_level_errors(tmp_path: Path, override: dict[str, Any], expected: str) -> None:
    _, _, errors = verify_evaluation_dataset(_write(tmp_path, [_row(**override)]))
    assert any(expected in e for e in errors), errors


def test_valid_row_produces_no_row_level_error(tmp_path: Path) -> None:
    _, _, errors = verify_evaluation_dataset(_write(tmp_path, [_row()]))
    assert not any(e.startswith("Row ") for e in errors)


def test_main_success(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(verify_dataset, "verify_evaluation_dataset", lambda: (True, 130, []))
    assert main() == 0
    assert "SUCCESS: All 130 evaluation dataset rows verified" in capsys.readouterr().out


def test_main_failure_truncates_long_error_list(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    errors = [f"e{i}" for i in range(25)]
    monkeypatch.setattr(verify_dataset, "verify_evaluation_dataset", lambda: (False, 25, errors))
    assert main() == 1
    out = capsys.readouterr().out
    assert "FAILED: Found 25 issues" in out
    assert "  - e19" in out
    assert "  - e20" not in out
    assert "... and 5 more errors." in out

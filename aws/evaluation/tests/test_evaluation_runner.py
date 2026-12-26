"""Unit tests for evaluation runner."""

from __future__ import annotations

import io
import json
import urllib.error
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

import runner
from runner import (
    calculate_percentile,
    estimate_run_cost,
    execute_mock_request,
    load_dataset,
    load_env_file,
    main,
    nat_off_warning,
    require_https,
    require_reports_dir,
    run_evaluation,
    select_rows,
    send_live_request,
    write_reports,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DATASET = Path(__file__).resolve().parents[1] / "dataset.json"


def test_estimate_run_cost() -> None:
    """Validate cost estimation calculation logic."""
    cost = estimate_run_cost(num_rows=100, repetitions=1)
    assert cost["total_calls"] == 300  # (2 + 1) * 100
    assert cost["total_cost_usd"] > 0
    assert cost["total_cost_usd"] < 0.05


def test_calculate_percentile() -> None:
    """Validate percentile interpolation logic."""
    vals = [10.0, 20.0, 30.0, 40.0, 50.0]
    p50 = calculate_percentile(vals, 50)
    assert p50 == 30.0

    p90 = calculate_percentile(vals, 90)
    assert p90 == 46.0

    assert calculate_percentile([], 50) == 0.0


def test_execute_mock_request_ok_and_error() -> None:
    """Validate mock execution for arithmetic OK vs error rows."""
    ok_row = {
        "phrase": "2 plus 2",
        "expected_outcome": "OK",
        "expected_result": "4",
    }
    resp_ok = execute_mock_request(ok_row, mode="tool")
    assert resp_ok["statusCode"] == 200
    assert resp_ok["result"] == "4"
    assert not resp_ok["is_error"]

    err_row = {
        "phrase": "Divide 10 by 0",
        "expected_outcome": "DIVISION_BY_ZERO",
        "expected_result": None,
    }
    resp_err = execute_mock_request(err_row, mode="tool")
    assert resp_err["statusCode"] == 422
    assert resp_err["error_code"] == "DIVISION_BY_ZERO"
    assert resp_err["is_error"]


def test_run_evaluation_and_write_reports(tmp_path: Path) -> None:
    """Validate full evaluation execution and report writing."""
    subset: list[dict[str, Any]] = [
        {
            "id": "ROW_001",
            "phrase": "5 times 5",
            "expected_outcome": "OK",
            "expected_result": "25",
        },
        {
            "id": "ROW_002",
            "phrase": "100 percent of 50",
            "expected_outcome": "UNSUPPORTED_REQUEST",
            "expected_result": None,
        },
    ]

    summary = run_evaluation(dataset=subset, repetitions=1, delay_seconds=0.0)
    assert summary["total_evaluations"] == 2
    assert "metrics" in summary
    assert summary["metrics"]["flow_a"]["arithmetic_accuracy"] == 1.0
    assert summary["metrics"]["flow_a"]["refusal_accuracy"] == 1.0

    json_path, md_path = write_reports(summary, tmp_path)
    assert json_path.exists()
    assert md_path.exists()
    assert "Evaluation Comparison Report" in md_path.read_text(encoding="utf-8")


def test_reduced_mode_takes_one_row_per_category() -> None:
    """The reduced pass is about 20 rows, one per category."""
    dataset = load_dataset(DATASET)
    rows = select_rows(dataset, "reduced")
    assert len(rows) == 20
    assert len({r["category"] for r in rows}) == 20
    assert len(select_rows(dataset, "full")) == len(dataset)


def test_full_mode_model_calls() -> None:
    """The documented ceiling of a full run: every row, both flows, three calls per pair."""
    rows = len(load_dataset(DATASET))
    assert estimate_run_cost(rows, runner.FULL_REPETITIONS)["total_calls"] == 2172


def _args(tmp_path: Path, *extra: str) -> list[str]:
    return ["--dataset", str(DATASET), "--env-file", str(tmp_path / ".env"), *extra]


def test_dry_run_prints_estimate_and_runs_nothing(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert main(_args(tmp_path, "--dry-run"), ask=_refuse) == 0
    out = capsys.readouterr().out
    assert "Estimated Total Calls: 60" in out
    assert "Estimated Cost" in out


def _refuse(_: str) -> str:
    raise AssertionError("no confirmation expected")


def _live_env(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "EVAL_ENDPOINT=https://api.example.com/calculate\nEVAL_ID_TOKEN=fake-token\n",
        encoding="utf-8",
    )


def test_live_run_asks_for_confirmation_and_cancels_without_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The estimate is shown and nothing is sent without the confirmation."""
    _live_env(tmp_path)
    monkeypatch.setattr(runner, "REPORTS_DIR", tmp_path / "results")
    monkeypatch.setattr(runner, "send_live_request", _refuse)
    prompts: list[str] = []

    def decline(prompt: str) -> str:
        prompts.append(prompt)
        return "no"

    assert main(_args(tmp_path, "--live"), ask=decline) == 1
    assert len(prompts) == 1
    out = capsys.readouterr().out
    assert "Estimated Cost" in out
    assert "Cancelled" in out
    assert not (tmp_path / "results").exists()


def test_live_run_without_settings_stops_before_asking(tmp_path: Path) -> None:
    assert main(_args(tmp_path, "--live"), ask=_refuse) == 2


def test_live_run_rejects_non_https_endpoint(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "EVAL_ENDPOINT=http://api.example.com\nEVAL_ID_TOKEN=fake-token\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="https"):
        main(_args(tmp_path, "--live"), ask=_refuse)


def test_confirmed_live_run_sends_and_writes_report_without_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A confirmed run reports under the ignored folder; no token, URL or e-mail in the files."""
    _live_env(tmp_path)
    reports = tmp_path / "results"
    monkeypatch.setattr(runner, "REPORTS_DIR", reports)
    monkeypatch.setattr(runner, "LIVE_DELAY_SECONDS", 0.0)
    sent: list[tuple[str, str]] = []

    def fake_send(endpoint: str, token: str, row: dict[str, Any], mode: str) -> dict[str, Any]:
        sent.append((row["id"], mode))
        return execute_mock_request(row, mode)

    monkeypatch.setattr(runner, "send_live_request", fake_send)
    assert main(_args(tmp_path, "--live"), ask=lambda _: "yes") == 0
    assert len(sent) == 40
    written = list(reports.iterdir())
    assert len(written) == 2
    text = "".join(p.read_text(encoding="utf-8") for p in written)
    assert "fake-token" not in text
    assert "api.example.com" not in text
    assert "@" not in text


def test_offline_run_needs_no_confirmation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runner, "REPORTS_DIR", tmp_path / "results")
    assert main(_args(tmp_path), ask=_refuse) == 0
    assert len(list((tmp_path / "results").iterdir())) == 2


def test_default_reports_folder_is_git_ignored() -> None:
    """The report folder is the one the repository ignores."""
    ignored = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    relative = runner.REPORTS_DIR.relative_to(REPO_ROOT).as_posix() + "/"
    assert relative in ignored


def test_reports_outside_the_ignored_folder_are_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(runner, "REPORTS_DIR", tmp_path / "results")
    assert require_reports_dir(tmp_path / "results" / "run1") == (tmp_path / "results" / "run1")
    with pytest.raises(ValueError, match="git-ignored"):
        require_reports_dir(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="git-ignored"):
        require_reports_dir(tmp_path / "results" / ".." / "elsewhere")


def test_nat_warning_inside_and_outside_the_nightly_window() -> None:
    """Panama is UTC-5: 03:30 UTC is 22:30 local (off), 15:00 UTC is 10:00 local (on)."""
    assert nat_off_warning(datetime(2026, 12, 18, 3, 30, tzinfo=UTC)) is not None
    assert nat_off_warning(datetime(2026, 12, 18, 11, 0, tzinfo=UTC)) is not None  # 06:00 local
    assert nat_off_warning(datetime(2026, 12, 18, 15, 0, tzinfo=UTC)) is None


def test_live_run_prints_nat_warning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _live_env(tmp_path)
    monkeypatch.setattr(runner, "nat_off_warning", lambda: "WARNING: nightly window")
    assert main(_args(tmp_path, "--live"), ask=lambda _: "no") == 1
    assert "WARNING: nightly window" in capsys.readouterr().out


def test_require_https() -> None:
    assert require_https("https://api.example.com/x") == "https://api.example.com/x"
    with pytest.raises(ValueError):
        require_https("file:///etc/passwd")


def test_load_env_file(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text('# note\n\nA=1\nB = "two"\nnot a pair\n', encoding="utf-8")
    assert load_env_file(path) == {"A": "1", "B": "two"}
    assert load_env_file(tmp_path / "missing") == {}


class _Response:
    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self._body = body

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body.encode("utf-8")


ROW = {"id": "r1", "phrase": "2 plus 2"}


def test_live_request_success_and_headers() -> None:
    seen: dict[str, Any] = {}

    def opener(request: Any, timeout: int) -> _Response:
        seen["auth"] = request.get_header("Authorization")
        seen["body"] = json.loads(request.data)
        seen["timeout"] = timeout
        return _Response(200, json.dumps({"answer": "4", "calculation": {"result": "4"}}))

    resp = send_live_request("https://api.example.com/c", "tok", ROW, "tool", opener=opener)
    assert resp["result"] == "4" and not resp["is_error"]
    assert seen["auth"] == "Bearer tok"
    assert seen["body"] == {"sentence": "2 plus 2", "mode": "tool"}
    assert seen["timeout"] == runner.REQUEST_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    ("language", "answer", "expected"),
    [
        ("en", "12 times 7 is 84.", "84"),
        ("en", "1,200 plus 10 equals 1,210.", "1210"),
        ("en", "3 - 5 = \u22122", "-2"),
        ("es", "12 por 7 es 84.", "84"),
        ("es", "1.5 dividido entre 3 es 0,5.", "0.5"),
        ("es", "El total es 1.200.000.", "1200000"),
        ("es", "El resultado es 1.200.", None),
        ("en", "The result is 12 times 7.", None),
        ("en", "What is 5 times 1? It is 6.", "6"),
        ("en", "The result is 84, so the total is 48.", None),
        ("en", "84", "84"),
        ("en", "You get 84 from 12 and 7.", None),
    ],
)
def test_model_flow_reads_the_result_from_the_answer(
    language: str, answer: str, expected: str | None
) -> None:
    body = json.dumps({"answer": answer, "language": language, "mode": "model"})
    resp = send_live_request(
        "https://api.example.com/c", "t", ROW, "model", opener=lambda *_, **__: _Response(200, body)
    )
    assert resp["result"] == expected and not resp["is_error"]


def test_unreadable_model_answer_is_wrong_and_reported(tmp_path: Path) -> None:
    row = {"id": "a", "phrase": "p", "expected_outcome": "OK", "expected_result": "84"}

    def send(_: dict[str, Any], mode: str) -> dict[str, Any]:
        result = "84" if mode == "tool" else None
        return {"statusCode": 200, "latency_ms": 1.0, "result": result, "is_error": False}

    summary = run_evaluation([row], send=send, delay_seconds=0.0)
    assert summary["metrics"]["flow_b"]["arithmetic_accuracy"] == 0.0
    assert summary["metrics"]["flow_b"]["unreadable_results"] == 1
    _, md_path = write_reports(summary, tmp_path)
    assert "| n/a | 1 |" in md_path.read_text(encoding="utf-8")


def test_live_request_error_body_maps_the_code() -> None:
    def opener(request: Any, timeout: int) -> _Response:
        raise urllib.error.HTTPError(
            "u",
            422,
            "x",
            Message(),
            io.BytesIO(b'{"error": {"code": "DIVISION_BY_ZERO"}}'),
        )

    resp = send_live_request("https://api.example.com/c", "t", ROW, "model", opener=opener)
    assert resp["is_error"] and resp["error_code"] == "DIVISION_BY_ZERO"
    assert resp["statusCode"] == 422


def test_live_request_failures_carry_no_exception_text() -> None:
    def broken(request: Any, timeout: int) -> _Response:
        raise urllib.error.URLError("secret-host.internal refused")

    def garbled(request: Any, timeout: int) -> _Response:
        raise urllib.error.HTTPError("u", 502, "x", Message(), io.BytesIO(b"<html>"))

    down = send_live_request("https://api.example.com/c", "t", ROW, "tool", opener=broken)
    assert down["error_code"] == "TRANSPORT_ERROR"
    assert "secret-host" not in json.dumps(down)
    bad = send_live_request("https://api.example.com/c", "t", ROW, "tool", opener=garbled)
    assert bad["error_code"] == "UNKNOWN_ERROR" and bad["statusCode"] == 502


def test_numbers_compare_by_value() -> None:
    summary = run_evaluation(
        [{"id": "a", "phrase": "p", "expected_outcome": "OK", "expected_result": "0.50"}],
        send=lambda row, mode: {
            "statusCode": 200,
            "latency_ms": 1.0,
            "result": "0.5",
            "is_error": False,
        },
        delay_seconds=0.0,
    )
    assert summary["metrics"]["flow_a"]["arithmetic_accuracy"] == 1.0

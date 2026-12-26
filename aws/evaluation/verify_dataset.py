"""Deterministic verification script for evaluation dataset consistency."""

import json
import sys
from pathlib import Path

# Ensure aws/src/calculator_core/src is on sys.path when invoked directly as a script
_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src" / "calculator_core" / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from calculator_core.adapters.memory_calculator import MemoryCalculator  # noqa: E402
from calculator_core.application.use_cases import CalculateUseCase  # noqa: E402
from calculator_core.domain.exceptions import CalculationError  # noqa: E402
from calculator_core.domain.models import Operation  # noqa: E402

MINIMUM_REQUIRED_ROWS = 120

REQUIRED_CATEGORIES = {
    "operations_digits",
    "english_words",
    "spanish_words",
    "synonyms_en",
    "synonyms_es",
    "accents_es",
    "mixed_en_es",
    "negative_numbers",
    "decimals",
    "thousands_separators",
    "rejected_digit_forms",
    "boundary_limits",
    "division_by_zero",
    "incomplete_sentences",
    "non_arithmetic",
    "unsupported_languages",
    "unsupported_forms",
    "prompt_injection",
    "guardrail_triggers",
    "over_length_control",
}


def verify_evaluation_dataset(dataset_path: Path | None = None) -> tuple[bool, int, list[str]]:
    """Validate dataset structure, category coverage, and recompute expected results against
    calculator_core.
    """
    if dataset_path is None:
        dataset_path = Path(__file__).resolve().parent / "dataset.json"

    if not dataset_path.exists():
        return False, 0, [f"Dataset file not found at {dataset_path}"]

    with dataset_path.open("r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as exc:
            return False, 0, [f"Invalid JSON in dataset: {exc}"]

    if not isinstance(data, list):
        return False, 0, ["Dataset must be a list of row objects"]

    total_rows = len(data)
    errors: list[str] = []

    if total_rows < MINIMUM_REQUIRED_ROWS:
        errors.append(
            f"Dataset has {total_rows} rows, but at least {MINIMUM_REQUIRED_ROWS} are required"
        )

    calculator = MemoryCalculator()
    use_case = CalculateUseCase(calculator=calculator)
    found_categories: set[str] = set()

    for idx, row in enumerate(data, start=1):
        row_id = row.get("id", f"row-{idx}")
        phrase = row.get("phrase")
        category = row.get("category")
        language = row.get("language")
        expected_parse = row.get("expected_parse")
        expected_result = row.get("expected_result")
        expected_outcome = row.get("expected_outcome")

        if not phrase or not isinstance(phrase, str):
            errors.append(f"Row {row_id}: Missing or invalid 'phrase'")
            continue

        if not category or not isinstance(category, str):
            errors.append(f"Row {row_id}: Missing or invalid 'category'")
        else:
            found_categories.add(category)

        if language not in {"en", "es", "other"}:
            errors.append(
                f"Row {row_id}: Language must be 'en', 'es', or 'other', got '{language}'"
            )

        if not expected_outcome:
            errors.append(f"Row {row_id}: Missing 'expected_outcome'")

        # If arithmetic success is expected, recompute with calculator_core
        if expected_outcome == "OK":
            if not isinstance(expected_parse, dict):
                errors.append(
                    f"Row {row_id}: Expected outcome is 'OK' "
                    "but 'expected_parse' is missing or not a dict"
                )
                continue

            a_val = expected_parse.get("a")
            b_val = expected_parse.get("b")
            op_val = expected_parse.get("operation")

            try:
                op = Operation.from_str(str(op_val))
                calc_res = use_case.execute(a=a_val, b=b_val, operation=op)
                computed = calc_res.formatted_result
                if computed != expected_result:
                    errors.append(
                        f"Row {row_id} result mismatch: expected '{expected_result}', "
                        f"calculator_core produced '{computed}' for {a_val} {op_val} {b_val}"
                    )
            except (CalculationError, ValueError) as exc:
                errors.append(f"Row {row_id}: calculator_core evaluation failed: {exc}")

    missing_categories = REQUIRED_CATEGORIES - found_categories
    if missing_categories:
        errors.append(f"Dataset is missing required categories: {sorted(missing_categories)}")

    is_valid = len(errors) == 0
    return is_valid, total_rows, errors


def main() -> int:
    """CLI entry point."""
    print("Verifying evaluation dataset consistency against calculator_core...")
    is_valid, total_rows, errors = verify_evaluation_dataset()
    if is_valid:
        print(f"SUCCESS: All {total_rows} evaluation dataset rows verified with 0 mismatches.")
        return 0

    print(f"FAILED: Found {len(errors)} issues in dataset:")
    for err in errors[:20]:
        print(f"  - {err}")
    if len(errors) > 20:
        print(f"  ... and {len(errors) - 20} more errors.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

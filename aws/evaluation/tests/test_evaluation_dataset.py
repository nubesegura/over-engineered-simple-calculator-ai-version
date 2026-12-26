"""Unit test for evaluation dataset verification in CI."""

from verify_dataset import (
    MINIMUM_REQUIRED_ROWS,
    REQUIRED_CATEGORIES,
    verify_evaluation_dataset,
)


def test_evaluation_dataset_verification() -> None:
    """Verify that dataset schema, size, category coverage, and calculator_core outputs
    are 100% consistent.
    """
    is_valid, total_rows, errors = verify_evaluation_dataset()
    assert is_valid, f"Dataset verification failed with errors: {errors}"
    assert total_rows >= MINIMUM_REQUIRED_ROWS
    assert len(errors) == 0


def test_evaluation_required_categories_declared() -> None:
    """Verify all 20 required categories are declared in the test suite."""
    assert len(REQUIRED_CATEGORIES) == 20

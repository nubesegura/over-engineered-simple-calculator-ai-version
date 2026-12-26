"""Unit tests for Flow A model wording check and mismatch detector."""

from decimal import Decimal

import pytest

from calculator_core.domain.models import Operation
from nl_api.domain.mismatch_detector import (
    build_template_answer,
    check_flow_a_mismatch,
    extract_numbers_from_text,
)


def test_equal_number_accepted_english() -> None:
    res = check_flow_a_mismatch(
        model_answer="12 times 7 is 84.",
        tool_result=Decimal("84"),
        a=Decimal("12"),
        b=Decimal("7"),
        operation=Operation.MUL,
        language="en",
    )
    assert not res.is_mismatch
    assert res.answer_source == "model"
    assert res.answer == "12 times 7 is 84."


def test_equal_number_accepted_spanish() -> None:
    res = check_flow_a_mismatch(
        model_answer="12 por 7 es 84.",
        tool_result=Decimal("84"),
        a=Decimal("12"),
        b=Decimal("7"),
        operation=Operation.MUL,
        language="es",
    )
    assert not res.is_mismatch
    assert res.answer_source == "model"
    assert res.answer == "12 por 7 es 84."


def test_formatted_thousands_separator_accepted() -> None:
    res = check_flow_a_mismatch(
        model_answer="The result of adding them is 1,200.",
        tool_result=Decimal("1200"),
        a=Decimal("700"),
        b=Decimal("500"),
        operation=Operation.ADD,
        language="en",
    )
    assert not res.is_mismatch
    assert res.answer_source == "model"
    assert res.answer == "The result of adding them is 1,200."


def test_division_rounded_to_six_decimals_accepted() -> None:
    # 10 / 3 = 3.333333333333333...
    exact_res = Decimal("10") / Decimal("3")
    res = check_flow_a_mismatch(
        model_answer="10 divided by 3 is approximately 3.333333.",
        tool_result=exact_res,
        a=Decimal("10"),
        b=Decimal("3"),
        operation=Operation.DIV,
        language="en",
    )
    assert not res.is_mismatch
    assert res.answer_source == "model"


def test_different_number_triggers_template_english() -> None:
    # Model hallucinated 85 instead of 84
    res = check_flow_a_mismatch(
        model_answer="12 times 7 is 85.",
        tool_result=Decimal("84"),
        a=Decimal("12"),
        b=Decimal("7"),
        operation=Operation.MUL,
        language="en",
    )
    assert res.is_mismatch
    assert res.answer_source == "template"
    assert res.answer == "12 times 7 is 84."


def test_different_number_triggers_template_spanish() -> None:
    # Model hallucinated 85 instead of 84
    res = check_flow_a_mismatch(
        model_answer="12 por 7 es 85.",
        tool_result=Decimal("84"),
        a=Decimal("12"),
        b=Decimal("7"),
        operation=Operation.MUL,
        language="es",
    )
    assert res.is_mismatch
    assert res.answer_source == "template"
    assert res.answer == "12 por 7 es 84."


def test_missing_number_triggers_template() -> None:
    res = check_flow_a_mismatch(
        model_answer="Here is your requested answer.",
        tool_result=Decimal("50"),
        a=Decimal("10"),
        b=Decimal("5"),
        operation=Operation.MUL,
        language="en",
    )
    assert res.is_mismatch
    assert res.answer_source == "template"
    assert res.answer == "10 times 5 is 50."


def test_build_template_answer_all_operations() -> None:
    # Addition
    assert (
        build_template_answer(Decimal("5"), Decimal("3"), Operation.ADD, Decimal("8"), "en")
        == "5 plus 3 is 8."
    )
    assert (
        build_template_answer(Decimal("5"), Decimal("3"), Operation.ADD, Decimal("8"), "es")
        == "5 más 3 es 8."
    )

    # Subtraction
    assert (
        build_template_answer(Decimal("10"), Decimal("4"), Operation.SUB, Decimal("6"), "en")
        == "10 minus 4 is 6."
    )
    assert (
        build_template_answer(Decimal("10"), Decimal("4"), Operation.SUB, Decimal("6"), "es")
        == "10 menos 4 es 6."
    )

    # Multiplication
    assert (
        build_template_answer(Decimal("6"), Decimal("7"), Operation.MUL, Decimal("42"), "en")
        == "6 times 7 is 42."
    )
    assert (
        build_template_answer(Decimal("6"), Decimal("7"), Operation.MUL, Decimal("42"), "es")
        == "6 por 7 es 42."
    )

    # Division
    assert (
        build_template_answer(Decimal("100"), Decimal("4"), Operation.DIV, Decimal("25"), "en")
        == "100 divided by 4 is 25."
    )
    assert (
        build_template_answer(Decimal("100"), Decimal("4"), Operation.DIV, Decimal("25"), "es")
        == "100 dividido entre 4 es 25."
    )


def test_extract_numbers_from_text() -> None:
    text = "Numbers: 10, -5, 1,200.5, and 0.125 with words."
    nums = extract_numbers_from_text(text)
    assert Decimal("10") in nums
    assert Decimal("-5") in nums
    assert Decimal("1200.5") in nums
    assert Decimal("0.125") in nums


def _check(answer: str, result: str, language: str) -> bool:
    return check_flow_a_mismatch(
        model_answer=answer,
        tool_result=Decimal(result),
        a=Decimal("1"),
        b=Decimal("1"),
        operation=Operation.ADD,
        language=language,
    ).is_mismatch


def test_spanish_number_format_is_understood() -> None:
    assert not _check("700 más 500 es 1.200.", "1200", "es")
    assert not _check("El resultado es 3,5.", "3.5", "es")
    assert not _check("El resultado es 1.200,5.", "1200.5", "es")
    assert _check("El resultado es 3,5.", "35", "es")
    assert _check("El resultado es 1.200.", "1.2", "es")


def test_english_number_format_is_not_read_with_spanish_separators() -> None:
    assert _check("The result is 3,5.", "3.5", "en")
    assert _check("The result is 1,20.", "120", "en")
    assert not _check("The result is 1,200.5.", "1200.5", "en")


@pytest.mark.parametrize("operation", list(Operation))
def test_six_decimal_rounding_is_accepted_for_every_operation(operation: Operation) -> None:
    res = check_flow_a_mismatch(
        model_answer="It is 0.333333.",
        tool_result=Decimal(1) / Decimal(3),
        a=Decimal("1"),
        b=Decimal("3"),
        operation=operation,
        language="en",
    )
    assert not res.is_mismatch


def test_extra_numbers_are_tolerated_when_the_result_is_among_them() -> None:
    assert not _check("12 plus 7 equals 19 today", "19", "en")
    assert _check("12 plus 7 equals 20", "19", "en")


def test_negative_numbers_are_compared_with_their_sign() -> None:
    assert not _check("5 minus 8 is -3.", "-3", "en")
    assert _check("5 minus 8 is 3.", "-3", "en")


def test_tokens_that_are_not_numbers_in_the_language_are_ignored() -> None:
    assert extract_numbers_from_text("Los valores 1,2,3 y 7", "es") == [Decimal("7")]
    assert extract_numbers_from_text("Values 1.2.3 and 7", "en") == [Decimal("7")]

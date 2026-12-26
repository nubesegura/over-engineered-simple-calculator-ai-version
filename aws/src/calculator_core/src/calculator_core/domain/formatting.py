"""Decimal formatting helpers shared by the domain and its consumers."""

from decimal import Decimal


def format_decimal(value: Decimal) -> str:
    """Format decimal without scientific notation and trim redundant fractional zeros."""
    if value == value.to_integral():
        return str(int(value))
    return f"{value:f}".rstrip("0").rstrip(".")

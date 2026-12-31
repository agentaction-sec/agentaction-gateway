"""Strict, deterministic monetary arithmetic and validation using Python's Decimal.

Rules:
1. Binary float is strictly prohibited anywhere in the monetary path.
2. Amounts must be represented as strings, ints, or Decimal objects.
3. Values must be non-negative, finite, and within allowed precision (up to 4 decimal places).
4. Currency codes must adhere to 3-letter ISO-4217 standard (e.g., USD, EUR).
"""

from decimal import Decimal, InvalidOperation
import re
from typing import Any, Union

# Strict non-negative decimal string: digits, optional decimal point with 1 to 4 digits
_MONEY_PATTERN = re.compile(r"^\d+(\.\d+)?$")
_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")


class MoneyValidationError(ValueError):
    """Raised when a monetary value or currency code fails strict validation."""
    pass


def parse_money(
    value: Union[str, int, Decimal, None],
    *,
    allow_zero: bool = True,
    max_decimal_places: int = 4,
    field_name: str = "amount",
) -> Decimal:
    """
    Parse and validate a monetary amount into a Decimal.
    
    Strictly forbids float input to avoid binary floating-point rounding errors.
    Rejects negative numbers, scientific notation (e.g., 1e4), NaN, and infinity.
    """
    if isinstance(value, bool):
        raise MoneyValidationError(
            f"Boolean values are strictly prohibited for {field_name}. Use a string, int, or Decimal."
        )

    if isinstance(value, float):
        raise MoneyValidationError(
            f"Binary float values are strictly prohibited for {field_name}. Use a string or Decimal."
        )

    if value is None:
        if allow_zero:
            return Decimal("0.00")
        raise MoneyValidationError(f"{field_name} is required and cannot be null.")

    if isinstance(value, int):
        if value < 0:
            raise MoneyValidationError(f"{field_name} cannot be negative: received {value}.")
        if value == 0 and not allow_zero:
            raise MoneyValidationError(f"{field_name} must be greater than zero.")
        return Decimal(str(value))

    if isinstance(value, Decimal):
        if not value.is_finite():
            raise MoneyValidationError(f"{field_name} must be a finite number.")
        if value < Decimal("0"):
            raise MoneyValidationError(f"{field_name} cannot be negative: received {value}.")
        if value == Decimal("0") and not allow_zero:
            raise MoneyValidationError(f"{field_name} must be greater than zero.")
        # Check decimal places
        exponent = value.as_tuple().exponent
        if isinstance(exponent, int) and exponent < -max_decimal_places:
            raise MoneyValidationError(
                f"{field_name} precision exceeds maximum of {max_decimal_places} decimal places: {value}"
            )
        return value

    if isinstance(value, str):
        trimmed = value.strip()
        if not trimmed:
            raise MoneyValidationError(f"{field_name} cannot be empty.")

        if not _MONEY_PATTERN.match(trimmed):
            raise MoneyValidationError(
                f"Invalid {field_name} format '{value}'. Must be a non-negative decimal string (e.g. '150.00')."
            )

        if "." in trimmed:
            decimals = len(trimmed.split(".")[1])
            if decimals > max_decimal_places:
                raise MoneyValidationError(
                    f"{field_name} precision exceeds maximum of {max_decimal_places} decimal places: '{value}'"
                )

        try:
            parsed = Decimal(trimmed)
        except InvalidOperation as exc:
            raise MoneyValidationError(f"Invalid monetary string '{value}': {exc}") from exc

        if not parsed.is_finite():
            raise MoneyValidationError(f"{field_name} must be a finite number.")
        if parsed == Decimal("0") and not allow_zero:
            raise MoneyValidationError(f"{field_name} must be greater than zero.")

        return parsed

    raise MoneyValidationError(
        f"Unsupported type {type(value).__name__} for {field_name}. Expected str, int, or Decimal."
    )


def format_canonical_money(value: Decimal, decimals: int = 2) -> str:
    """
    Format a Decimal amount as a canonical decimal string with fixed decimal places.
    Never uses scientific notation.
    """
    if not isinstance(value, Decimal):
        raise TypeError(f"format_canonical_money expects Decimal, got {type(value).__name__}")
    if not value.is_finite():
        raise ValueError("Cannot format non-finite Decimal")
    return f"{value:.{decimals}f}"


def validate_currency(currency: str) -> str:
    """Validate currency is an uppercase 3-character ISO 4217 code."""
    if not isinstance(currency, str):
        raise MoneyValidationError(f"Currency must be a string, got {type(currency).__name__}")
    trimmed = currency.strip()
    if not _CURRENCY_PATTERN.match(trimmed):
        raise MoneyValidationError(
            f"Invalid currency code '{currency}'. Must be a 3-letter uppercase ISO 4217 code (e.g., 'USD')."
        )
    return trimmed

"""Unit tests for strict Decimal monetary validation, parsing, and formatting."""

from decimal import Decimal
import pytest

from agentaction_gateway.money import (
    MoneyValidationError,
    format_canonical_money,
    parse_money,
    validate_currency,
)


def test_float_is_strictly_prohibited():
    """Binary floats must raise MoneyValidationError."""
    with pytest.raises(MoneyValidationError, match="Binary float values are strictly prohibited"):
        parse_money(12.34)

    with pytest.raises(MoneyValidationError, match="Binary float values are strictly prohibited"):
        parse_money(0.0)


def test_valid_string_amounts():
    assert parse_money("100") == Decimal("100")
    assert parse_money("100.50") == Decimal("100.50")
    assert parse_money("0.00") == Decimal("0.00")
    assert parse_money("0") == Decimal("0")
    assert parse_money("999999.9999") == Decimal("999999.9999")


def test_int_amounts():
    assert parse_money(50) == Decimal("50")
    assert parse_money(0) == Decimal("0")


def test_decimal_amounts():
    d = Decimal("250.75")
    assert parse_money(d) == d


def test_none_handling():
    assert parse_money(None, allow_zero=True) == Decimal("0.00")
    with pytest.raises(MoneyValidationError, match="is required and cannot be null"):
        parse_money(None, allow_zero=False)


def test_zero_prohibited_when_configured():
    with pytest.raises(MoneyValidationError, match="must be greater than zero"):
        parse_money("0.00", allow_zero=False)
    with pytest.raises(MoneyValidationError, match="must be greater than zero"):
        parse_money(0, allow_zero=False)


def test_negative_amounts_rejected():
    with pytest.raises(MoneyValidationError, match="Invalid amount format"):
        parse_money("-50.00")
    with pytest.raises(MoneyValidationError, match="cannot be negative"):
        parse_money(-10)
    with pytest.raises(MoneyValidationError, match="cannot be negative"):
        parse_money(Decimal("-5.00"))


def test_scientific_notation_and_malformed_rejected():
    with pytest.raises(MoneyValidationError, match="Invalid amount format"):
        parse_money("1e4")
    with pytest.raises(MoneyValidationError, match="Invalid amount format"):
        parse_money("$100.00")
    with pytest.raises(MoneyValidationError, match="Invalid amount format"):
        parse_money("1,000.00")
    with pytest.raises(MoneyValidationError, match="Invalid amount format"):
        parse_money("abc")
    with pytest.raises(MoneyValidationError, match="cannot be empty"):
        parse_money("   ")


def test_precision_scale_limits():
    # Max decimal places default is 4
    assert parse_money("10.1234") == Decimal("10.1234")
    with pytest.raises(MoneyValidationError, match="precision exceeds maximum"):
        parse_money("10.12345")


def test_canonical_formatting():
    assert format_canonical_money(Decimal("100")) == "100.00"
    assert format_canonical_money(Decimal("100.5")) == "100.50"
    assert format_canonical_money(Decimal("0.00")) == "0.00"
    assert format_canonical_money(Decimal("99.999"), decimals=3) == "99.999"


def test_currency_validation():
    assert validate_currency("USD") == "USD"
    assert validate_currency("EUR") == "EUR"
    assert validate_currency("GBP ") == "GBP"

    with pytest.raises(MoneyValidationError, match="Must be a 3-letter uppercase ISO 4217 code"):
        validate_currency("usd")
    with pytest.raises(MoneyValidationError, match="Must be a 3-letter uppercase ISO 4217 code"):
        validate_currency("US")
    with pytest.raises(MoneyValidationError, match="Must be a 3-letter uppercase ISO 4217 code"):
        validate_currency("USDT")
    with pytest.raises(MoneyValidationError, match="Must be a 3-letter uppercase ISO 4217 code"):
        validate_currency("123")

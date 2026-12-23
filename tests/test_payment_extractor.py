"""Tests for payment extraction, Indian currency formats, IFSC validation, and edge cases."""

from core.payment_extractor import extract_payment_details
from utils.validators import format_minor_units, is_valid_ifsc


def test_indian_amount_formats():
    for sample in ["₹2,00,000", "INR 200000", "Rs. 2,00,000", "200,000 INR"]:
        ext = extract_payment_details(f"Please process {sample} for invoice INV-2026-01.")
        assert ext.payment_amount_minor_units == 20000000
        assert ext.currency == "INR"
    assert format_minor_units(20000000, "INR") == "₹2,00,000"


def test_preserves_leading_zeros_and_strips_spaces_hyphens():
    ext = extract_payment_details("Account Number: 0000 0000-1234\nIFSC: TEST0001234")
    assert ext.bank_account_number == "000000001234"
    assert ext.account_last_four == "1234"
    assert ext.masked_account == "XXXXXXXX1234"
    assert ext.ifsc_code == "TEST0001234"


def test_masked_account_flagged_as_uncertain():
    ext = extract_payment_details("Account Number: XXXXXXXX1234\nIFSC: TEST0001234")
    assert ext.is_account_masked is True
    assert ext.extraction_status == "uncertain"


def test_invalid_ifsc_rejected():
    assert is_valid_ifsc("TEST0001234") is True
    assert is_valid_ifsc("TEST1001234") is False  # 5th char must be '0'
    ext = extract_payment_details("Account Number: 000000001234\nIFSC: BAD12345678")
    assert ext.ifsc_code is None
    assert ext.invalid_ifsc_candidate == "BAD12345678"
    assert ext.extraction_status == "uncertain"


def test_multiple_accounts_detected():
    ext = extract_payment_details(
        "Old Account Number: 000000001234. Please pay to New Account Number: 000000009876."
    )
    assert ext.multiple_accounts_detected is True
    assert len(ext.all_accounts_found) == 2
    assert ext.bank_account_number == "000000009876"


def test_phone_number_not_confused_with_account():
    ext = extract_payment_details("Call me at +91-9876543210 regarding INV-2026-099.")
    assert ext.bank_account_number is None
    assert ext.extraction_status in ("partial", "missing")

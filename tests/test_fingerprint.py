"""Tests for Payment Fingerprint creation, HMAC comparison, and masked equality rules."""

from core.fingerprint import compare_against_fingerprint, prepare_fingerprint_record


def _sample_fp():
    data = prepare_fingerprint_record(
        vendor_name="ABC Suppliers",
        verified_domain="abc.example",
        beneficiary_name="ABC Suppliers",
        raw_account_number="000000001234",
        ifsc_code="TEST0001234",
    )
    return {
        "vendor_id": 1,
        "vendor_name": "ABC Suppliers",
        "verified_domain": "abc.example",
        "beneficiary_name": "ABC Suppliers",
        "verification_status": "Verified",
        **data,
    }


def test_matching_fingerprint_with_leading_zero():
    fp = _sample_fp()
    res = compare_against_fingerprint(
        verified_fp=fp,
        sender_domain="abc.example",
        domain_mismatch=False,
        previous_details=None,
        latest_details={
            "bank_account_number": "000000001234",
            "is_account_masked": False,
            "masked_account": "XXXXXXXX1234",
            "ifsc_code": "TEST0001234",
            "beneficiary_name": "ABC Suppliers",
        },
    )
    assert res.has_verified_vendor is True
    assert not res.account_mismatch
    assert not res.ifsc_mismatch
    assert not res.beneficiary_mismatch


def test_different_account_with_same_last_four_is_mismatch():
    fp = _sample_fp()
    res = compare_against_fingerprint(
        verified_fp=fp,
        sender_domain="abc.example",
        domain_mismatch=False,
        previous_details=None,
        latest_details={
            "bank_account_number": "999988881234",  # Same last 4 digits!
            "is_account_masked": False,
            "masked_account": "XXXXXXXX1234",
            "ifsc_code": "TEST0001234",
            "beneficiary_name": "ABC Suppliers",
        },
    )
    assert res.account_mismatch is True


def test_masked_account_never_assumed_equal():
    fp = _sample_fp()
    res = compare_against_fingerprint(
        verified_fp=fp,
        sender_domain="abc.example",
        domain_mismatch=False,
        previous_details=None,
        latest_details={
            "bank_account_number": "XXXXXXXX1234",
            "is_account_masked": True,
            "masked_account": "XXXXXXXX1234",
            "ifsc_code": "TEST0001234",
            "beneficiary_name": "ABC Suppliers",
        },
    )
    assert res.account_uncertain is True
    assert not res.account_mismatch

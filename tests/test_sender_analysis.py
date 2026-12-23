"""Tests for sender identity, look-alike domains, Reply-To mismatch, and auth headers."""

from core.sender_analysis import analyze_sender


def test_exact_domain_match():
    res = analyze_sender("accounts@abc.example", "abc.example")
    assert res.domain_status == "match"
    assert res.domain_mismatch is False
    assert "unknown" in res.auth_status.lower()


def test_lookalike_typosquat_domain():
    res = analyze_sender("billing@bharatprecisi0n.example", "bharatprecision.example")
    assert res.domain_mismatch is True
    assert res.is_lookalike is True
    assert res.domain_status == "lookalike"


def test_reply_to_mismatch_detected():
    res = analyze_sender(
        sender_email="billing@abc.example",
        verified_domain="abc.example",
        reply_to="divert@attacker.example",
    )
    assert res.domain_mismatch is False
    assert res.reply_to_mismatch is True


def test_display_name_inconsistency():
    res = analyze_sender(
        sender_email="finance@fake.example",
        verified_domain="abc.example",
        display_name="ABC Suppliers Billing",
        vendor_name="ABC Suppliers",
    )
    assert res.domain_mismatch is True
    assert res.display_name_inconsistency is True

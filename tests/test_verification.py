"""Tests for RBAC authorization, vendor change separation of duties, and verification workflow."""

import pytest

from core.analysis_service import persist_analysis, run_thread_analysis
from core.authentication import admin_create_user
from core.authorization import PermissionDeniedError
from core.verification_service import (
    approve_payment_change_request,
    create_vendor,
    record_verification_decision,
    submit_payment_change_request,
)
from database import repositories as repo
from database.migrations import init_db
from utils.security import hash_password


def _setup_test_env(tmp_path):
    db = tmp_path / "verify_test.db"
    init_db(db_path=db)
    admin_id = repo.create_user("Admin", "adm@t.example", hash_password("Pass1234"), "Administrator", True, db_path=db)
    analyst_id = repo.create_user("Analyst", "ana@t.example", hash_password("Pass1234"), "Finance Analyst", True, db_path=db)
    approver_id = repo.create_user("Approver", "app@t.example", hash_password("Pass1234"), "Payment Approver", True, db_path=db)
    admin = {"user_id": admin_id, "full_name": "Admin", "role": "Administrator", "is_active": True}
    analyst = {"user_id": analyst_id, "full_name": "Analyst", "role": "Finance Analyst", "is_active": True}
    approver = {"user_id": approver_id, "full_name": "Approver", "role": "Payment Approver", "is_active": True}
    vid = create_vendor(
        admin, "ABC Suppliers", "accounts@abc.example", "abc.example", "+91-90000-00101",
        "ABC Suppliers", "000000001234", "TEST0001234", "Demo Bank", db_path=db,
    )
    return db, admin, analyst, approver, vid


def test_analyst_cannot_create_vendor_or_approve_change(tmp_path):
    db, admin, analyst, approver, vid = _setup_test_env(tmp_path)
    with pytest.raises(PermissionDeniedError):
        create_vendor(
            analyst, "Unauthorized Co", "a@u.example", "u.example", "123",
            "Unauthorized", "1122334455", "TEST0001234", "Bank", db_path=db,
        )
    req_id = submit_payment_change_request(
        analyst, vid, "ABC Suppliers", "000000009999", "TEST0009999", "Demo Bank", "Bank move", db_path=db
    )
    with pytest.raises(PermissionDeniedError):
        approve_payment_change_request(analyst, req_id, "Phone callback", "Verified", db_path=db)


def test_separation_of_duties_and_versioned_fingerprint(tmp_path):
    db, admin, analyst, approver, vid = _setup_test_env(tmp_path)
    req_id = submit_payment_change_request(
        analyst, vid, "ABC Suppliers", "000000009999", "TEST0009999", "New Bank", "Treasury migration", db_path=db
    )
    # Approver (different user) approves
    new_fp_id = approve_payment_change_request(
        approver, req_id, "Phone callback via previously trusted contact", "Confirmed with CFO.", db_path=db
    )
    hist = repo.list_fingerprint_history(vid, db_path=db)
    assert len(hist) == 2
    assert hist[0]["fingerprint_id"] == new_fp_id
    assert hist[0]["version"] == 2
    assert hist[0]["is_active"] == 1
    assert hist[1]["version"] == 1
    assert hist[1]["is_active"] == 0

    # Same user (Administrator with both submit and approve perms) cannot self-approve a change request
    req2 = submit_payment_change_request(
        admin, vid, "ABC Suppliers", "000000008888", "TEST0008888", "Bank", "Test", db_path=db
    )
    with pytest.raises(ValueError, match="Separation of duties"):
        approve_payment_change_request(admin, req2, "Phone callback", "Self", db_path=db)


def test_verification_decision_requires_independent_confirmation(tmp_path):
    db, admin, analyst, approver, vid = _setup_test_env(tmp_path)
    raw = (
        "From: accounts@abc.example\nTo: f@b.example\nDate: Mon, 16 Feb 2026 09:00:00 +0530\n"
        "Subject: INV-10\n\nPayment instructions changed. Transfer immediately.\n"
        "Account Number: 000000009876\nIFSC: TEST0005678"
    )
    pkg = run_thread_analysis(raw_text=raw, vendor_id=vid, db_path=db)
    aid = persist_analysis(pkg, user=analyst, db_path=db)
    detail = repo.get_analysis_detail(aid, db_path=db)
    vr_id = detail["verification_id"]
    with pytest.raises(ValueError):
        record_verification_decision(
            approver, vr_id, "Approved for Normal Processing", "Phone callback", "Looks fine",
            independently_verified=False, checklist={}, db_path=db,
        )
    record_verification_decision(
        approver, vr_id, "Confirmed Fraud", "Phone callback via previously trusted contact",
        "Vendor denied bank change.", independently_verified=True, checklist={}, fraud_prevented_evidence=True, db_path=db,
    )
    updated = repo.get_analysis_detail(aid, db_path=db)
    assert updated["verification_status"] == "Confirmed Fraud"
    assert updated["fraud_prevented_evidence"] == 1

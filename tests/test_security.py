"""Tests for password hashing, login lockout, file validation, SQLi/XSS, masking, CSV & PDF safety."""

from core.analysis_service import run_thread_analysis
from core.authentication import authenticate_user
from database import repositories as repo
from database.migrations import init_db
from utils.masking import mask_account_numbers_in_text, sanitize_csv_cell
from utils.pdf_generator import generate_analyses_csv, generate_analysis_pdf
from utils.security import hash_password, verify_password
from utils.validators import validate_uploaded_file


def test_password_hashing_and_login_throttling(tmp_path):
    db = tmp_path / "sec.db"
    init_db(db_path=db)
    pw_hash = hash_password("StrongPass9!")
    assert pw_hash != "StrongPass9!"
    assert verify_password("StrongPass9!", pw_hash) is True
    assert verify_password("WrongPass", pw_hash) is False

    repo.create_user("User", "u@s.example", pw_hash, "Finance Analyst", True, db_path=db)
    for _ in range(5):
        u, _ = authenticate_user("u@s.example", "WrongPass", db_path=db)
        assert u is None
    # 6th attempt even with right password should be locked out
    u_locked, msg = authenticate_user("u@s.example", "StrongPass9!", db_path=db)
    assert u_locked is None
    assert "locked" in msg.lower()


def test_file_upload_validation():
    ok, _ = validate_uploaded_file("thread.eml", 1024, max_mb=5)
    assert ok is True
    ok_exe, msg_exe = validate_uploaded_file("malware.exe", 500, max_mb=5)
    assert ok_exe is False and "Unsupported" in msg_exe
    ok_big, msg_big = validate_uploaded_file("huge.txt", 6 * 1024 * 1024, max_mb=5)
    assert ok_big is False and "exceeds" in msg_big


def test_sqli_and_xss_treated_as_data(tmp_path):
    db = tmp_path / "sqli.db"
    init_db(db_path=db)
    payload = "<script>alert(1)</script> ' OR 1=1; DROP TABLE users; --"
    pkg = run_thread_analysis(raw_text=f"From: a@b.example\nSubject: {payload}\n\n{payload}", db_path=db)
    assert pkg.risk_result.verification_required is True
    # DB search parameterized safely
    assert repo.list_vendors(search="' OR '1'='1", db_path=db) == []


def test_masking_and_csv_formula_injection_and_pdf_masking():
    assert sanitize_csv_cell("=CMD|'/C calc'!A0").startswith("'")
    csv_bytes = generate_analyses_csv(
        [
            {
                "analysis_id": 1,
                "created_at": "2026-02-16T09:00:00",
                "vendor_name": "=HYPERLINK('http://evil')",
                "thread_subject": "Test",
                "invoice_number": "INV-1",
                "payment_amount_minor_units": 1000000,
                "currency": "INR",
                "risk_score": 80,
                "risk_category": "High Risk",
                "verification_required": 1,
                "verification_status": "Verification Required",
                "analyzed_by_name": "Analyst",
            }
        ]
    )
    assert b"'=HYPERLINK" in csv_bytes

    masked = mask_account_numbers_in_text("Account Number: 000000009876")
    assert "000000009876" not in masked
    assert "9876" in masked

    pdf_bytes = generate_analysis_pdf(
        {
            "analysis_id": 42,
            "vendor_name": "ABC Suppliers",
            "thread_subject": "Invoice INV-42",
            "invoice_number": "INV-42",
            "payment_amount_minor_units": 20000000,
            "currency": "INR",
            "risk_score": 80,
            "risk_category": "High Risk",
            "verification_required": True,
            "verification_status": "Verification Required",
            "processing_time_ms": 12.3,
            "algorithm_version": "1.0.0",
            "recommendation": "Hold payment and verify via trusted channel.",
            "indicators": [
                {
                    "indicator_type": "Bank account mismatch",
                    "explanation": "Account changed.",
                    "masked_evidence": "Verified: XXXXXXXX1234. Requested: XXXXXXXX9876.",
                    "score_contribution": 40,
                    "is_supplementary": False,
                }
            ],
            "comparison_snapshot": [
                {"field": "Bank Account", "verified": "XXXXXXXX1234", "previous": "XXXXXXXX1234", "latest": "XXXXXXXX9876", "status": "Mismatch"}
            ],
        }
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert b"000000009876" not in pdf_bytes

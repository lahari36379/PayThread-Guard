"""Tests for SQLite persistence, foreign keys, deduplication, and audit logs."""

from core.analysis_service import persist_analysis, run_thread_analysis
from core.verification_service import create_vendor
from database import repositories as repo
from database.connection import get_db
from database.migrations import init_db
from utils.security import hash_password


def test_database_persistence_and_foreign_keys(tmp_path):
    db = tmp_path / "persist.db"
    ver = init_db(db_path=db)
    assert ver >= 1
    with get_db(db_path=db) as conn:
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert fk == 1

    uid = repo.create_user("Admin", "a@p.example", hash_password("Pass1234"), "Administrator", True, db_path=db)
    actor = {"user_id": uid, "full_name": "Admin", "role": "Administrator", "is_active": True}
    vid = create_vendor(
        actor, "TestVendor", "t@tv.example", "tv.example", "123",
        "TestVendor", "001122334455", "TEST0001234", "Bank", db_path=db,
    )
    raw = (
        "From: t@tv.example\nTo: f@b.example\nDate: Mon, 16 Feb 2026 09:00:00 +0530\n"
        "Subject: INV-50\n\nPay INR 50,000.\nAccount Number: 001122334455\nIFSC: TEST0001234"
    )
    pkg = run_thread_analysis(raw_text=raw, vendor_id=vid, db_path=db)
    aid1 = persist_analysis(pkg, user=actor, deduplicate=True, db_path=db)
    # Re-saving identical input deduplicates instead of creating duplicate row
    aid2 = persist_analysis(pkg, user=actor, deduplicate=True, db_path=db)
    assert aid1 == aid2

    # Persists across fresh lookup
    rows = repo.list_analyses(workspace_id="main", db_path=db)
    assert len(rows) == 1
    logs = repo.list_audit_logs(db_path=db)
    assert len(logs) >= 2

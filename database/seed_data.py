"""Idempotent database seed script for PayThread Guard (synthetic demo data only).

Run via: python -m database.seed_data
Do NOT hardcode production passwords. Development accounts are created only
for local hackathon demonstration using PTG_DEMO_SEED_PASSWORD (or a clear
documented local default printed to stdout on first creation).
"""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from core.analysis_service import persist_analysis, run_thread_analysis
from core.fingerprint import prepare_fingerprint_record
from database import repositories as repo
from database.migrations import init_db
from utils.audit import log_event
from utils.security import hash_password

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENDORS_FILE = PROJECT_ROOT / "data" / "sample_vendors.json"
THREADS_FILE = PROJECT_ROOT / "data" / "sample_threads.json"


def _ensure_demo_users(db_path: Optional[str | Path] = None) -> Dict[str, int]:
    """Create development-only demo accounts if they do not exist yet."""
    env_pw = os.getenv("PTG_DEMO_SEED_PASSWORD", "").strip()
    generated_pw = env_pw or "Guard2026!"

    specs = [
        ("Arjun Mehta (Admin)", "admin@paythread.example", "Administrator"),
        ("Priya Nair (Analyst)", "analyst@paythread.example", "Finance Analyst"),
        ("Vikram Rao (Approver)", "approver@paythread.example", "Payment Approver"),
    ]
    user_ids: Dict[str, int] = {}
    created_any = False
    for full_name, email, role in specs:
        existing = repo.get_user_by_email(email, db_path=db_path)
        if existing:
            user_ids[role] = int(existing["user_id"])
            continue
        uid = repo.create_user(full_name, email, hash_password(generated_pw), role, True, db_path=db_path)
        user_ids[role] = uid
        created_any = True

    if created_any:
        label = "environment variable PTG_DEMO_SEED_PASSWORD" if env_pw else "default local seed"
        print(f"[PayThread Guard Seed] Created demo accounts ({label}):")
        print("  - admin@paythread.example    (Administrator)")
        print("  - analyst@paythread.example  (Finance Analyst)")
        print("  - approver@paythread.example (Payment Approver)")
        if not env_pw:
            print(f"  - Initial dev password: {generated_pw}")
            print("    (Set PTG_DEMO_SEED_PASSWORD in .env to use a custom password.)")
    return user_ids


def _ensure_synthetic_vendors(admin_id: int, db_path: Optional[str | Path] = None) -> Dict[str, int]:
    """Seed fictional verified vendors with .example domains (idempotent)."""
    vendors_data: List[Dict[str, str]] = json.loads(VENDORS_FILE.read_text(encoding="utf-8"))
    name_to_id: Dict[str, int] = {}

    for v in vendors_data:
        existing = repo.get_vendor_by_name(v["vendor_name"], db_path=db_path)
        if existing:
            name_to_id[v["vendor_name"]] = int(existing["vendor_id"])
            continue

        fp_data = prepare_fingerprint_record(
            vendor_name=v["vendor_name"],
            verified_domain=v["verified_domain"],
            beneficiary_name=v["beneficiary_name"],
            raw_account_number=v["bank_account_number"],
            ifsc_code=v["ifsc_code"],
        )
        vid, _ = repo.create_vendor_with_fingerprint(
            vendor_name=v["vendor_name"],
            official_email=v["official_email"],
            verified_domain=v["verified_domain"],
            trusted_contact=v["trusted_contact"],
            verification_status=v.get("verification_status", "Verified"),
            beneficiary_name=v["beneficiary_name"],
            encrypted_account_number=fp_data["encrypted_account_number"],
            account_hmac=fp_data["account_hmac"],
            account_last_four=fp_data["account_last_four"],
            ifsc_code=fp_data["ifsc_code"],
            bank_name=v.get("bank_name", "Demo Bank"),
            fingerprint_hash=fp_data["fingerprint_hash"],
            verified_by=admin_id,
            is_demo=True,
            db_path=db_path,
        )
        name_to_id[v["vendor_name"]] = vid

    return name_to_id


def _seed_initial_analyses(
    user_ids: Dict[str, int],
    vendor_ids: Dict[str, int],
    db_path: Optional[str | Path] = None,
) -> int:
    """Run the REAL detection engine on synthetic sample threads to populate the dashboard."""
    existing_analyses = repo.list_analyses(workspace_id="main", include_demo=True, db_path=db_path)
    if existing_analyses:
        return 0

    threads_data = json.loads(THREADS_FILE.read_text(encoding="utf-8"))
    analyst = repo.get_user_by_id(user_ids["Finance Analyst"], db_path=db_path)
    approver_id = user_ids["Payment Approver"]
    base_time = datetime.now(timezone.utc) - timedelta(days=14)
    created = 0

    # Pick 12 representative synthetic threads across risk categories & dates
    seed_ids = [
        "scenario_genuine_abc",
        "scenario_diversion_abc",
        "scenario_impersonation_bharat",
        "scenario_compromised_kaveri",
        "scenario_legit_change_sahyadri",
        "scenario_urgent_genuine_godavari",
        "scenario_multi_indicator_narmada",
        "scenario_genuine_kaveri",
        "scenario_ifsc_only_change",
        "scenario_confidential_diversion",
        "scenario_genuine_vindhya",
        "scenario_typosquat_diversion",
    ]
    by_id = {t["id"]: t for t in threads_data}

    for idx, sid in enumerate(seed_ids):
        sc = by_id.get(sid)
        if not sc:
            continue
        vid = vendor_ids.get(sc["vendor_name"]) if sc.get("vendor_name") else None
        pkg = run_thread_analysis(raw_text=sc["raw_thread"], vendor_id=vid, db_path=db_path)
        ts = (base_time + timedelta(days=idx, hours=idx % 8)).isoformat(timespec="seconds")

        aid = persist_analysis(
            pkg=pkg,
            user=analyst,
            source_type="seed",
            privacy_mode=False,
            is_demo=True,
            workspace_id="main",
            deduplicate=True,
            created_at_override=ts,
            db_path=db_path,
        )
        created += 1

        # Record realistic investigation statuses for a few seeded records
        detail = repo.get_analysis_detail(aid, db_path=db_path)
        vr_id = detail.get("verification_id") if detail else None
        if sid == "scenario_multi_indicator_narmada" and vr_id:
            repo.update_verification_request(
                vr_id,
                status="Confirmed Fraud",
                verification_method="Phone callback via previously trusted contact",
                verification_notes="Synthetic demo case: Vendor confirmed no bank account change was issued.",
                independently_verified=True,
                fraud_prevented_evidence=True,
                checklist={
                    "review_original_invoice": True,
                    "compare_verified_vendor": True,
                    "contact_trusted_channel": True,
                    "record_evidence": True,
                    "obtain_approval": True,
                },
                reviewed_by=approver_id,
                db_path=db_path,
            )
        elif sid == "scenario_confidential_diversion" and vr_id:
            repo.update_verification_request(
                vr_id,
                status="Under Investigation",
                verification_method="Escalated to cybersecurity team",
                verification_notes="Awaiting vendor treasury callback via registered phone line.",
                independently_verified=False,
                fraud_prevented_evidence=False,
                checklist={
                    "review_original_invoice": True,
                    "compare_verified_vendor": True,
                    "contact_trusted_channel": False,
                    "record_evidence": False,
                    "obtain_approval": False,
                },
                reviewed_by=approver_id,
                db_path=db_path,
            )
        elif sid == "scenario_legit_change_sahyadri" and vr_id:
            repo.update_verification_request(
                vr_id,
                status="Verified Legitimate",
                verification_method="Signed bank verification letter / cancelled cheque",
                verification_notes="Synthetic demo case: Planned bank migration confirmed with vendor CFO office.",
                independently_verified=True,
                fraud_prevented_evidence=False,
                checklist={
                    "review_original_invoice": True,
                    "compare_verified_vendor": True,
                    "contact_trusted_channel": True,
                    "record_evidence": True,
                    "obtain_approval": True,
                },
                reviewed_by=approver_id,
                db_path=db_path,
            )

    if created:
        log_event(
            "SEED_INITIALIZED",
            "system",
            f"Initialized synthetic seed data: {len(vendor_ids)} vendors, {created} analyzed email threads.",
            user_id=user_ids["Administrator"],
            db_path=db_path,
        )
    return created


def seed_all(db_path: Optional[str | Path] = None) -> None:
    """Initialize DB schema, migrations, dev accounts, synthetic vendors, and seeded analyses."""
    init_db(db_path=db_path)
    user_ids = _ensure_demo_users(db_path=db_path)
    vendor_ids = _ensure_synthetic_vendors(user_ids["Administrator"], db_path=db_path)
    _seed_initial_analyses(user_ids, vendor_ids, db_path=db_path)


if __name__ == "__main__":
    seed_all()
    print("[PayThread Guard Seed] Database initialization complete.")

"""End-to-end integration tests: seeding, full pipeline, demo isolation, and evaluation dataset."""

import json
from pathlib import Path

from core.analysis_service import persist_analysis, run_thread_analysis
from core.fingerprint import prepare_fingerprint_record
from database import repositories as repo
from database.seed_data import seed_all

ROOT = Path(__file__).resolve().parent.parent


def test_seed_idempotent_and_demo_isolation(tmp_path):
    db = tmp_path / "integ.db"
    seed_all(db_path=db)
    count1 = len(repo.list_analyses(workspace_id="main", db_path=db))
    vcount1 = len(repo.list_vendors(db_path=db))
    assert vcount1 >= 10
    assert count1 >= 10

    # Running seed a second time must not duplicate records
    seed_all(db_path=db)
    assert len(repo.list_analyses(workspace_id="main", db_path=db)) == count1
    assert len(repo.list_vendors(db_path=db)) == vcount1

    # Demo workspace isolation
    pkg = run_thread_analysis(raw_text="From: x@y.example\nSubject: Demo\n\nPay INR 5,000.", db_path=db)
    persist_analysis(pkg, user=None, source_type="demo", is_demo=True, workspace_id="demo_abc123", db_path=db)
    assert len(repo.list_analyses(workspace_id="demo_abc123", db_path=db)) == 1
    assert len(repo.list_analyses(workspace_id="main", db_path=db)) == count1

    deleted = repo.reset_demo_workspace("demo_abc123", db_path=db)
    assert deleted == 1
    assert len(repo.list_analyses(workspace_id="main", db_path=db)) == count1


def test_evaluation_dataset_pipeline():
    eval_data = json.loads((ROOT / "data" / "evaluation_dataset.json").read_text(encoding="utf-8"))
    fps = {}
    for idx, v in enumerate(eval_data["vendors"], start=1):
        d = prepare_fingerprint_record(
            v["vendor_name"], v["verified_domain"], v["beneficiary_name"], v["bank_account_number"], v["ifsc_code"]
        )
        fps[v["vendor_name"]] = {"vendor_id": -idx, "verification_status": "Verified", **v, **d}

    passed = 0
    for case in eval_data["cases"]:
        fp = fps.get(case["vendor_name"]) if case.get("vendor_name") else None
        pkg = run_thread_analysis(raw_text=case["raw_thread"], verified_fp_override=fp)
        if bool(pkg.risk_result.verification_required) == bool(case["requires_review"]):
            passed += 1
    assert passed == len(eval_data["cases"])

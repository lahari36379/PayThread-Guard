"""Tests covering mandatory scoring test cases 1–11 and exact boundary thresholds."""

import json
from pathlib import Path

import pytest

from core.analysis_service import run_thread_analysis
from core.fingerprint import prepare_fingerprint_record
from core.nlp_engine import analyze_message_language
from core.risk_engine import classify_risk

ROOT = Path(__file__).resolve().parent.parent
VENDORS = json.loads((ROOT / "data" / "sample_vendors.json").read_text(encoding="utf-8"))
THREADS = {t["id"]: t for t in json.loads((ROOT / "data" / "sample_threads.json").read_text(encoding="utf-8"))}


def _fp_for(vendor_name: str):
    if not vendor_name:
        return None
    v = next(x for x in VENDORS if x["vendor_name"] == vendor_name)
    data = prepare_fingerprint_record(
        v["vendor_name"], v["verified_domain"], v["beneficiary_name"], v["bank_account_number"], v["ifsc_code"]
    )
    return {
        "vendor_id": 1,
        "vendor_name": v["vendor_name"],
        "verified_domain": v["verified_domain"],
        "official_email": v["official_email"],
        "beneficiary_name": v["beneficiary_name"],
        "verification_status": "Verified",
        **data,
    }


@pytest.mark.parametrize(
    "scenario_id,expected_score,expected_cat,expected_verif",
    [
        ("scenario_genuine_abc", 0, "Low Risk", False),
        ("scenario_diversion_abc", 80, "High Risk", True),
        ("scenario_impersonation_bharat", 20, "Low Risk", True),
        ("scenario_compromised_kaveri", 55, "Medium Risk", True),
        ("scenario_legit_change_sahyadri", 70, "High Risk", True),
        ("scenario_urgent_genuine_godavari", 10, "Low Risk", False),
        ("scenario_multi_indicator_narmada", 100, "High Risk", True),
        ("scenario_unknown_vendor", 0, "Low Risk", True),
        ("scenario_missing_details", 0, "Low Risk", True),
        ("scenario_quoted_old_account", 0, "Low Risk", False),
        ("scenario_duplicate_urgency", 10, "Low Risk", False),
        ("scenario_negated_urgency", 0, "Low Risk", False),
    ],
)
def test_mandatory_scenarios(scenario_id, expected_score, expected_cat, expected_verif):
    sc = THREADS[scenario_id]
    fp = _fp_for(sc["vendor_name"])
    pkg = run_thread_analysis(raw_text=sc["raw_thread"], verified_fp_override=fp)
    assert pkg.risk_result.risk_score == expected_score
    assert pkg.risk_result.risk_category == expected_cat
    assert pkg.risk_result.verification_required is expected_verif
    assert sum(pkg.risk_result.score_breakdown.values()) == pkg.risk_result.risk_score


def test_risk_score_boundaries():
    assert classify_risk(0) == "Low Risk"
    assert classify_risk(29) == "Low Risk"
    assert classify_risk(30) == "Medium Risk"
    assert classify_risk(59) == "Medium Risk"
    assert classify_risk(60) == "High Risk"
    assert classify_risk(100) == "High Risk"


def test_negated_urgency_not_flagged():
    res = analyze_message_language("Do not make an urgent payment. Follow standard cycle.")
    assert res.has_urgency is False
    assert len(res.negated_urgency_notes) >= 1

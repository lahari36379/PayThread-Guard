"""Page 27 — System Evaluation Page using a separate labeled synthetic dataset."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="System Evaluation — PayThread Guard", page_icon="📈", layout="wide")

from components.alerts import kpi_card
from components.charts import confusion_matrix_heatmap
from components.sidebar import get_current_theme, render_sidebar
from core.analysis_service import run_thread_analysis
from core.fingerprint import prepare_fingerprint_record

render_sidebar()
theme = get_current_theme()

EVAL_FILE = Path(__file__).resolve().parent.parent / "data" / "evaluation_dataset.json"

st.markdown("## 📈 System Evaluation (Synthetic Benchmark)")
st.warning(
    "**Evaluation performed using synthetic business email data. "
    "Results do not establish real-world fraud detection accuracy.**"
)

if not EVAL_FILE.exists():
    st.error("Evaluation dataset file not found at `data/evaluation_dataset.json`.")
    st.stop()

eval_data = json.loads(EVAL_FILE.read_text(encoding="utf-8"))
st.markdown(f"**Dataset:** {eval_data['dataset_name']}  \n**Positive Class Definition:** {eval_data['positive_class_definition']}")
st.caption(
    "Notice: Legitimate bank account changes are intentionally labeled as `requires_review = True` "
    "because the desired security outcome is mandatory independent verification — NOT automatic labeling as confirmed fraud."
)

if st.button("▶️ Run Evaluation Pipeline", type="primary"):
    vendor_fps = {}
    for idx, v in enumerate(eval_data["vendors"], start=1):
        fp = prepare_fingerprint_record(
            vendor_name=v["vendor_name"],
            verified_domain=v["verified_domain"],
            beneficiary_name=v["beneficiary_name"],
            raw_account_number=v["bank_account_number"],
            ifsc_code=v["ifsc_code"],
        )
        vendor_fps[v["vendor_name"]] = {
            "vendor_id": -idx,
            "vendor_name": v["vendor_name"],
            "verified_domain": v["verified_domain"],
            "official_email": v["official_email"],
            "beneficiary_name": v["beneficiary_name"],
            "verification_status": "Verified",
            **fp,
        }

    results = []
    tp = fp_cnt = fn = tn = 0
    total_ms = 0.0

    for case in eval_data["cases"]:
        v_override = vendor_fps.get(case["vendor_name"]) if case.get("vendor_name") else None
        pkg = run_thread_analysis(raw_text=case["raw_thread"], verified_fp_override=v_override)
        total_ms += pkg.processing_time_ms

        actual = bool(case["requires_review"])
        predicted = bool(pkg.risk_result.verification_required)
        passed = actual == predicted

        if actual and predicted:
            tp += 1
        elif not actual and predicted:
            fp_cnt += 1
        elif actual and not predicted:
            fn += 1
        else:
            tn += 1

        results.append(
            {
                "Case ID": case["case_id"],
                "Label Type": case["label_type"],
                "Expected Review": "Yes" if actual else "No",
                "Predicted Review": "Yes" if predicted else "No",
                "Risk Score": pkg.risk_result.risk_score,
                "Category": pkg.risk_result.risk_category,
                "Time (ms)": round(pkg.processing_time_ms, 2),
                "Outcome": "PASS" if passed else "FAIL",
            }
        )

    total = len(results)
    passed_cnt = sum(1 for r in results if r["Outcome"] == "PASS")
    failed_cnt = total - passed_cnt
    precision = tp / (tp + fp_cnt) if (tp + fp_cnt) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp_cnt / (fp_cnt + tn) if (fp_cnt + tn) else 0.0
    avg_ms = total_ms / total if total else 0.0

    st.session_state["ptg_eval_summary"] = {
        "total": total,
        "passed": passed_cnt,
        "failed": failed_cnt,
        "tp": tp,
        "fp": fp_cnt,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "avg_ms": avg_ms,
        "rows": results,
    }

summary = st.session_state.get("ptg_eval_summary")
if summary:
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        kpi_card("Total Cases Executed", str(summary["total"]), "Separate synthetic set", "#3B82F6")
    with k2:
        kpi_card("Passed / Failed", f"{summary['passed']} / {summary['failed']}", "Review-trigger alignment", "#22C55E" if summary["failed"] == 0 else "#F59E0B")
    with k3:
        kpi_card("Precision / Recall", f"{summary['precision']:.2%} / {summary['recall']:.2%}", f"F1: {summary['f1']:.2%}", "#14B8A6")
    with k4:
        kpi_card("False-Positive Rate", f"{summary['fpr']:.2%}", f"Avg Time: {summary['avg_ms']:.2f} ms", "#F59E0B")

    st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
    cl, cr = st.columns([1.15, 1.35])
    with cl:
        st.plotly_chart(
            confusion_matrix_heatmap(summary["tp"], summary["fp"], summary["fn"], summary["tn"], theme=theme),
            width="stretch",
            key="eval_confusion_matrix",
        )
    with cr:
        st.markdown("#### Per-Case Evaluation Results")
        st.dataframe(pd.DataFrame(summary["rows"]), width="stretch", hide_index=True)
else:
    st.info("Click **Run Evaluation Pipeline** to execute the actual PayThread Guard engine across all 16 held-out synthetic cases.")

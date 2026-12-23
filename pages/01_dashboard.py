"""Page 3 — Security Operations Dashboard (dynamic database analytics)."""

from __future__ import annotations

from datetime import date, timedelta

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Security Dashboard — PayThread Guard", page_icon="📊", layout="wide")

from components.alerts import kpi_card
from components.charts import (
    activity_over_time_chart,
    indicator_frequency_chart,
    risk_distribution_donut,
    vendor_suspicious_chart,
    verification_status_chart,
)
from components.sidebar import get_active_workspace, get_current_theme, require_login
from core.verification_service import VERIFICATION_STATUSES
from database import repositories as repo
from utils.validators import format_minor_units

user = require_login("Security Dashboard")
theme = get_current_theme()
workspace_id = get_active_workspace()

st.markdown("## 📊 Security Operations Dashboard")
st.caption("All metrics and charts are dynamically calculated from actual SQLite database records.")

# Filters bar
vendors = repo.list_vendors(active_only=False)
vendor_options = {"All Vendors": None}
for v in vendors:
    vendor_options[v["vendor_name"]] = v["vendor_id"]

with st.expander("🔎 Dashboard Filters", expanded=False):
    fc1, fc2, fc3, fc4 = st.columns(4)
    with fc1:
        date_from = st.date_input("From Date", value=date.today() - timedelta(days=90))
    with fc2:
        date_to = st.date_input("To Date", value=date.today() + timedelta(days=1))
    with fc3:
        risk_filter = st.selectbox("Risk Category", ["All", "Low Risk", "Medium Risk", "High Risk"])
    with fc4:
        vendor_label = st.selectbox("Vendor", list(vendor_options.keys()))
    status_filter = st.selectbox(
        "Verification Status", ["All", "Not Requested"] + list(VERIFICATION_STATUSES)
    )

records = repo.list_analyses(
    workspace_id=workspace_id,
    include_demo=True,
    date_from=date_from.isoformat(),
    date_to=date_to.isoformat(),
    risk_category=risk_filter,
    vendor_id=vendor_options[vendor_label],
    verification_status=status_filter,
)

verified_vendor_count = sum(1 for v in vendors if v["verification_status"] == "Verified" and v["is_active"])
total_threads = len(records)
low_count = sum(1 for r in records if r["risk_category"] == "Low Risk")
med_count = sum(1 for r in records if r["risk_category"] == "Medium Risk")
high_count = sum(1 for r in records if r["risk_category"] == "High Risk")
pending_verif = sum(
    1
    for r in records
    if r["verification_status"] in ("Pending Review", "Verification Required", "Under Investigation")
)
confirmed_fraud = sum(1 for r in records if r["verification_status"] == "Confirmed Fraud")

# Distinct flagged financial exposure (avoid duplicate counting by vendor + invoice or analysis_id)
seen_exposure_keys = set()
exposure_minor_units = 0
prevented_minor_units = 0
for r in records:
    is_flagged = r["risk_category"] in ("Medium Risk", "High Risk") or r["verification_required"]
    amt = r.get("payment_amount_minor_units")
    if is_flagged and amt:
        key = (
            (r.get("vendor_id") or r.get("vendor_name")),
            (r.get("invoice_number") or f"analysis_{r['analysis_id']}").strip().lower(),
        )
        if key not in seen_exposure_keys:
            seen_exposure_keys.add(key)
            exposure_minor_units += int(amt)
            if r.get("verification_status") == "Confirmed Fraud" and r.get("fraud_prevented_evidence"):
                prevented_minor_units += int(amt)

avg_ms = (sum(float(r["processing_time_ms"]) for r in records) / total_threads) if total_threads else 0.0

# KPI Rows
k1, k2, k3, k4, k5 = st.columns(5)
with k1:
    kpi_card("Threads Analyzed", str(total_threads), "Matching current filters", "#14B8A6")
with k2:
    kpi_card("Low Risk", str(low_count), "Score 0–29", "#22C55E")
with k3:
    kpi_card("Medium Risk", str(med_count), "Score 30–59", "#F59E0B")
with k4:
    kpi_card("High Risk", str(high_count), "Score 60–100", "#EF4444")
with k5:
    kpi_card("Verified Vendors", str(verified_vendor_count), "Active Payment Fingerprints", "#3B82F6")

st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
m1, m2, m3, m4 = st.columns(4)
with m1:
    kpi_card("Pending Verification", str(pending_verif), "Open review items", "#F59E0B")
with m2:
    kpi_card("Confirmed Fraud Cases", str(confirmed_fraud), "Independently confirmed", "#EF4444")
with m3:
    kpi_card(
        "Flagged Financial Exposure",
        format_minor_units(exposure_minor_units, "INR"),
        "Distinct flagged invoices (not 'saved')",
        "#3B82F6",
    )
with m4:
    kpi_card(
        "Avg Processing Time",
        f"{avg_ms:.1f} ms",
        f"Recorded prevented fraud: {format_minor_units(prevented_minor_units, 'INR')}" if prevented_minor_units else "Measured live runtime",
        "#14B8A6",
    )

if not records:
    st.info(
        "No analysis records match the selected filters in this workspace. "
        "Head to the **Email Thread Analyzer** or **Hackathon Demo Lab** to analyze a conversation."
    )
    st.stop()

df = pd.DataFrame(records)
df["date"] = df["created_at"].astype(str).str.slice(0, 10)
df["amount_display"] = [
    format_minor_units(a, c or "INR") for a, c in zip(df["payment_amount_minor_units"], df["currency"])
]

st.markdown("---")
c_left, c_right = st.columns([1, 1.4])
with c_left:
    counts = {"Low Risk": low_count, "Medium Risk": med_count, "High Risk": high_count}
    st.plotly_chart(risk_distribution_donut(counts, theme=theme), width="stretch", key="dash_donut")
with c_right:
    st.plotly_chart(activity_over_time_chart(df, theme=theme), width="stretch", key="dash_activity")

c2_left, c2_right = st.columns(2)
with c2_left:
    freq_rows = repo.list_indicator_frequencies(workspace_id=workspace_id)
    if freq_rows:
        st.plotly_chart(indicator_frequency_chart(freq_rows, theme=theme), width="stretch", key="dash_ind_freq")
    else:
        st.info("No weighted fraud indicators triggered yet.")
with c2_right:
    fig_vs = vendor_suspicious_chart(df, theme=theme)
    if fig_vs.data:
        st.plotly_chart(fig_vs, width="stretch", key="dash_vendor_susp")
    else:
        st.info("No Medium or High risk vendor activity in current filter.")

st.plotly_chart(verification_status_chart(df, theme=theme), width="stretch", key="dash_verif_status")

st.markdown("### 🚨 Recent Security Alerts")
display_cols = pd.DataFrame(
    {
        "ID": df["analysis_id"],
        "Date": df["created_at"].astype(str).str.slice(0, 16).str.replace("T", " "),
        "Vendor": df["vendor_name"],
        "Subject": df["thread_subject"],
        "Invoice": df["invoice_number"].fillna("—"),
        "Amount": df["amount_display"],
        "Score": df["risk_score"].astype(str) + "/100",
        "Category": df["risk_category"],
        "Verification": df["verification_status"],
    }
)
st.dataframe(display_cols, width="stretch", hide_index=True)

st.caption(
    "Note: Financial exposure sums distinct flagged payment requests requiring review (deduplicated by vendor + invoice). "
    "Amounts are only counted as prevented fraud when recorded with independent confirmation evidence."
)

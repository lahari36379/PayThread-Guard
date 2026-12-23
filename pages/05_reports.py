"""Page 18 — Reports & Analysis History with Search, Filters, Pagination, CSV & PDF Exports."""

from __future__ import annotations

import math

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Reports & History — PayThread Guard", page_icon="📄", layout="wide")

from components.alerts import render_recommendation_box, risk_badge_html
from components.comparison_table import render_comparison_table
from components.sidebar import get_active_workspace, require_login
from components.timeline import render_email_timeline
from core.authorization import has_permission
from core.verification_service import VERIFICATION_STATUSES
from database import repositories as repo
from utils.audit import log_event
from utils.pdf_generator import generate_analyses_csv, generate_analysis_pdf
from utils.validators import format_minor_units

user = require_login("Reports & History")
workspace_id = get_active_workspace()

if not has_permission(user, "view_reports"):
    st.error("You do not have permission to view analysis reports.")
    st.stop()

st.markdown("## 📄 Reports & Analysis History")
st.caption("Full masked reports exported as PDF or formula-injection-protected CSV. Complete bank account numbers are never included.")

vendors = repo.list_vendors(active_only=False)
v_map = {"All": None}
for v in vendors:
    v_map[v["vendor_name"]] = v["vendor_id"]

c1, c2, c3, c4 = st.columns([2, 1, 1, 1.2])
with c1:
    search = st.text_input("Search (ID, Vendor, Subject, Invoice):", placeholder="e.g. INV-2026-001 or ABC")
with c2:
    risk_cat = st.selectbox("Risk Category", ["All", "Low Risk", "Medium Risk", "High Risk"])
with c3:
    vendor_sel = st.selectbox("Vendor", list(v_map.keys()))
with c4:
    verif_sel = st.selectbox("Status", ["All", "Not Requested"] + list(VERIFICATION_STATUSES))

s1, s2 = st.columns([1.2, 2.8])
with s1:
    sort_by = st.selectbox("Sort By", ["Newest First", "Oldest First", "Highest Risk Score", "Lowest Risk Score"])

rows = repo.list_analyses(
    workspace_id=workspace_id,
    include_demo=True,
    risk_category=risk_cat,
    vendor_id=v_map[vendor_sel],
    verification_status=verif_sel,
    search=search,
)

if sort_by == "Oldest First":
    rows.sort(key=lambda r: (r["created_at"], r["analysis_id"]))
elif sort_by == "Highest Risk Score":
    rows.sort(key=lambda r: (-r["risk_score"], r["analysis_id"]))
elif sort_by == "Lowest Risk Score":
    rows.sort(key=lambda r: (r["risk_score"], r["analysis_id"]))

if not rows:
    st.info("No analysis reports found matching your filters.")
    st.stop()

# CSV Export (formula-safe)
csv_bytes = generate_analyses_csv(rows)
exp_col1, exp_col2 = st.columns([1.2, 3.8])
with exp_col1:
    if st.download_button(
        "⬇️ Export Filtered CSV",
        data=csv_bytes,
        file_name="paythread_guard_reports.csv",
        mime="text/csv",
        width="stretch",
    ):
        if not user.get("is_demo_session"):
            log_event(
                "REPORT_EXPORT_CSV",
                "report",
                f"Exported {len(rows)} analysis report row(s) to CSV.",
                user_id=user.get("user_id"),
            )

# Pagination
page_size = 10
total_pages = max(1, math.ceil(len(rows) / page_size))
with exp_col2:
    page_num = st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1) if total_pages > 1 else 1
start = (int(page_num) - 1) * page_size
page_rows = rows[start : start + page_size]

df = pd.DataFrame(
    [
        {
            "Analysis ID": r["analysis_id"],
            "Date": str(r["created_at"])[:16].replace("T", " "),
            "Vendor": r["vendor_name"],
            "Subject": r["thread_subject"],
            "Invoice": r.get("invoice_number") or "—",
            "Amount": format_minor_units(r.get("payment_amount_minor_units"), r.get("currency") or "INR"),
            "Score": r["risk_score"],
            "Category": r["risk_category"],
            "Status": r["verification_status"],
            "Analyzed By": r["analyzed_by_name"],
        }
        for r in page_rows
    ]
)
st.dataframe(df, width="stretch", hide_index=True)
st.caption(f"Showing {len(page_rows)} of {len(rows)} record(s) (Page {page_num}/{total_pages}).")

st.markdown("### 🔎 Inspect Detailed Report & Download PDF")
id_choices = {
    f"#{r['analysis_id']} — {r['vendor_name']} | {r['thread_subject'][:45]} ({r['risk_score']}/100)": r["analysis_id"]
    for r in rows
}
chosen_label = st.selectbox("Select an analysis to view full details:", list(id_choices.keys()))
chosen_id = id_choices[chosen_label]
detail = repo.get_analysis_detail(chosen_id)

if detail:
    top_l, top_r = st.columns([3, 1.2])
    with top_l:
        st.markdown(
            f"#### Analysis #{detail['analysis_id']} — {detail['thread_subject']} &nbsp; {risk_badge_html(detail['risk_category'])}",
            unsafe_allow_html=True,
        )
        st.write(
            f"**Vendor:** {detail.get('vendor_name') or 'Unknown'} | "
            f"**Invoice:** `{detail.get('invoice_number') or '—'}` | "
            f"**Amount:** {format_minor_units(detail.get('payment_amount_minor_units'), detail.get('currency') or 'INR')} | "
            f"**Score:** `{detail['risk_score']}/100` | "
            f"**Verification:** `{detail.get('verification_status') or 'Not Requested'}`"
        )
    with top_r:
        pdf_bytes = generate_analysis_pdf(detail)
        if st.download_button(
            "📄 Download PDF Report",
            data=pdf_bytes,
            file_name=f"paythread_report_{detail['analysis_id']}.pdf",
            mime="application/pdf",
            type="primary",
            width="stretch",
        ):
            if not user.get("is_demo_session"):
                log_event(
                    "REPORT_EXPORT_PDF",
                    "report",
                    f"Downloaded PDF report for analysis #{detail['analysis_id']}.",
                    user_id=user.get("user_id"),
                    resource_id=detail["analysis_id"],
                )

    render_recommendation_box(detail["risk_category"], detail["recommendation"], bool(detail["verification_required"]))

    if detail.get("comparison_snapshot"):
        st.markdown("**Payment Fingerprint Comparison (Masked)**")
        render_comparison_table(detail["comparison_snapshot"])

    if detail.get("indicators"):
        st.markdown("**Detected Risk Indicators**")
        for ind in detail["indicators"]:
            pts = f"+{ind['score_contribution']}" if not ind["is_supplementary"] else "Info"
            st.markdown(f"- **{ind['indicator_type']}** (`{pts}`): {ind['explanation']} — _{ind['masked_evidence']}_")

    with st.expander("View Thread Timeline (Masked Evidence)"):
        render_email_timeline(detail.get("messages") or [])

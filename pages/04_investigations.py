"""Page 17 — Verification & Investigation Centre (Human-in-the-Loop Workflow)."""

from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="Investigation Centre — PayThread Guard", page_icon="🛡️", layout="wide")

from components.alerts import risk_badge_html
from components.comparison_table import render_comparison_table
from components.sidebar import get_active_workspace, require_login
from core.authorization import has_permission
from core.verification_service import (
    VERIFICATION_METHODS,
    VERIFICATION_STATUSES,
    record_verification_decision,
)
from database import repositories as repo
from utils.validators import format_minor_units

user = require_login("Investigation Centre")
workspace_id = get_active_workspace()
can_decide = has_permission(user, "approve_or_reject_payment") and not user.get("is_demo_session")

st.markdown("## 🛡️ Verification & Investigation Centre")
st.caption(
    "Human-in-the-loop review for flagged payment requests. "
    "Internal approval NEVER initiates a real bank transfer. Always verify through a previously trusted contact channel."
)

status_filter = st.selectbox("Filter by Status:", ["All"] + list(VERIFICATION_STATUSES))
items = repo.list_verification_requests(status=status_filter, workspace_id=workspace_id)

if not items:
    st.info("No verification requests match this filter.")
    st.stop()

for item in items:
    vid = item["verification_id"]
    aid = item["analysis_id"]
    amt = format_minor_units(item.get("payment_amount_minor_units"), item.get("currency") or "INR")
    header = (
        f"VR #{vid} | Analysis #{aid} — {item['vendor_name']} | "
        f"{amt} | Score {item['risk_score']}/100 ({item['risk_category']}) — [{item['status']}]"
    )
    with st.expander(header, expanded=(item["status"] in ("Verification Required", "Under Investigation"))):
        detail = repo.get_analysis_detail(aid)
        st.markdown(
            f"**Subject:** {item['thread_subject']} &nbsp;|&nbsp; **Invoice:** `{item.get('invoice_number') or '—'}` &nbsp;|&nbsp; "
            f"{risk_badge_html(item['risk_category'])}",
            unsafe_allow_html=True,
        )
        trusted = item.get("vendor_trusted_contact") or "Verify via official company master record"
        st.info(
            f"**Previously Trusted Contact Channel:** `{trusted}`  \n"
            "Do **not** contact a phone number or email address supplied solely inside the suspicious message."
        )

        if detail:
            if detail.get("comparison_snapshot"):
                render_comparison_table(detail["comparison_snapshot"])
            st.markdown("**Detected Evidence:**")
            for ind in detail.get("indicators", []):
                pts = f"+{ind['score_contribution']}" if not ind["is_supplementary"] else "Info"
                st.markdown(f"- **{ind['indicator_type']}** (`{pts}`): {ind['masked_evidence']}")

        st.markdown("#### Verification Checklist")
        cl = item.get("checklist") or {}
        c1, c2 = st.columns(2)
        with c1:
            chk_inv = st.checkbox("Review original invoice", value=bool(cl.get("review_original_invoice")), key=f"c1_{vid}", disabled=not can_decide)
            chk_ven = st.checkbox("Compare verified vendor records", value=bool(cl.get("compare_verified_vendor")), key=f"c2_{vid}", disabled=not can_decide)
            chk_con = st.checkbox("Contact vendor through previously trusted channel", value=bool(cl.get("contact_trusted_channel")), key=f"c3_{vid}", disabled=not can_decide)
        with c2:
            chk_ev = st.checkbox("Record verification evidence", value=bool(cl.get("record_evidence")), key=f"c4_{vid}", disabled=not can_decide)
            chk_app = st.checkbox("Obtain authorized approval", value=bool(cl.get("obtain_approval")), key=f"c5_{vid}", disabled=not can_decide)

        if can_decide:
            st.markdown("#### Record Independent Verification Decision")
            d1, d2 = st.columns(2)
            with d1:
                new_status = st.selectbox(
                    "Decision Status",
                    list(VERIFICATION_STATUSES),
                    index=VERIFICATION_STATUSES.index(item["status"]) if item["status"] in VERIFICATION_STATUSES else 0,
                    key=f"st_{vid}",
                )
                method = st.selectbox(
                    "Verification Method",
                    list(VERIFICATION_METHODS),
                    index=VERIFICATION_METHODS.index(item["verification_method"]) if item.get("verification_method") in VERIFICATION_METHODS else 0,
                    key=f"m_{vid}",
                )
            with d2:
                ind_ver = st.checkbox(
                    "Payment details were independently verified via trusted channel",
                    value=bool(item.get("independently_verified")),
                    key=f"iv_{vid}",
                )
                prevented = st.checkbox(
                    "Confirmed fraudulent request stopped before transfer (evidence recorded)",
                    value=bool(item.get("fraud_prevented_evidence")),
                    key=f"fp_{vid}",
                )
            notes = st.text_area(
                "Verification Notes & Evidence Summary",
                value=item.get("verification_notes") or "",
                key=f"n_{vid}",
                placeholder="Document who you spoke with, timestamp, reference number, and outcome…",
            )
            if st.button("💾 Save Verification Decision", type="primary", key=f"btn_{vid}"):
                try:
                    record_verification_decision(
                        actor=user,
                        verification_id=vid,
                        status=new_status,
                        verification_method=method,
                        verification_notes=notes,
                        independently_verified=ind_ver,
                        fraud_prevented_evidence=prevented,
                        checklist={
                            "review_original_invoice": chk_inv,
                            "compare_verified_vendor": chk_ven,
                            "contact_trusted_channel": chk_con,
                            "record_evidence": chk_ev,
                            "obtain_approval": chk_app,
                        },
                    )
                    st.success(f"Verification request #{vid} updated to **{new_status}**.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.caption(
                f"Current Decision: **{item['status']}** | Reviewed by: {item.get('reviewed_by_name') or 'Pending'}  \n"
                f"Notes: {item.get('verification_notes') or '—'}  \n"
                "*(Only Payment Approvers or Administrators in the main workspace can record final decisions.)*"
            )

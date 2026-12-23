"""Verified Vendor Database & Versioned Payment Fingerprint Management."""

from __future__ import annotations

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Verified Vendors — PayThread Guard", page_icon="🏢", layout="wide")

from components.sidebar import require_login
from core.authorization import has_permission
from core.verification_service import (
    VERIFICATION_METHODS,
    approve_payment_change_request,
    create_vendor,
    reject_payment_change_request,
    submit_payment_change_request,
    update_vendor_metadata,
)
from database import repositories as repo
from utils.masking import mask_account_from_last_four

user = require_login("Verified Vendors")
can_manage = has_permission(user, "manage_vendors") and not user.get("is_demo_session")
can_submit_change = has_permission(user, "submit_vendor_change") and not user.get("is_demo_session")
can_approve_change = has_permission(user, "approve_vendor_change") and not user.get("is_demo_session")

st.markdown("## 🏢 Verified Vendor Database & Payment Fingerprints")
st.caption(
    "Bank account numbers are encrypted at rest and always masked (`XXXXXXXX1234`) in views. "
    "Incoming emails never automatically modify verified vendor Payment Fingerprints."
)

tab_list, tab_add, tab_changes, tab_history = st.tabs(
    ["📋 Vendor Directory", "➕ Add Vendor (Admin)", "🔁 Pending Payment Changes", "📜 Fingerprint History"]
)

with tab_list:
    search = st.text_input("Search vendors by name, email, or domain:", placeholder="e.g. abc.example")
    vendors = repo.list_vendors(active_only=False, search=search)
    if not vendors:
        st.info("No matching vendors found.")
    else:
        rows = [
            {
                "ID": v["vendor_id"],
                "Vendor Name": v["vendor_name"],
                "Official Email": v["official_email"],
                "Verified Domain": v["verified_domain"],
                "Beneficiary": v.get("beneficiary_name") or "—",
                "Masked Account": mask_account_from_last_four(v.get("account_last_four")),
                "IFSC": v.get("ifsc_code") or "—",
                "Bank": v.get("bank_name") or "—",
                "FP Ver": f"v{v.get('fingerprint_version') or 1}",
                "Status": v["verification_status"],
                "Active": "Yes" if v["is_active"] else "No",
            }
            for v in vendors
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

        if can_manage:
            st.markdown("#### Edit Non-Sensitive Vendor Details")
            v_map = {v["vendor_name"]: v for v in vendors}
            sel_name = st.selectbox("Select vendor to edit:", list(v_map.keys()), key="edit_vendor_sel")
            sel_v = v_map[sel_name]
            with st.form("edit_vendor_meta_form"):
                c1, c2 = st.columns(2)
                with c1:
                    new_email = st.text_input("Official Email", value=sel_v["official_email"])
                    new_domain = st.text_input("Verified Domain", value=sel_v["verified_domain"])
                with c2:
                    new_contact = st.text_input("Trusted Contact Channel", value=sel_v["trusted_contact"])
                    new_active = st.checkbox("Active Vendor", value=bool(sel_v["is_active"]))
                if st.form_submit_button("Save Metadata Changes"):
                    try:
                        update_vendor_metadata(
                            user, sel_v["vendor_id"], new_email, new_domain, new_contact, new_active
                        )
                        st.success(f"Updated non-sensitive metadata for '{sel_name}'.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

with tab_add:
    if not can_manage:
        st.info("Only Administrators in the main workspace can add new verified vendor baselines.")
    else:
        with st.form("add_vendor_form"):
            c1, c2 = st.columns(2)
            with c1:
                v_name = st.text_input("Vendor Name *")
                v_email = st.text_input("Official Email *", placeholder="accounts@vendor.example")
                v_domain = st.text_input("Verified Email Domain *", placeholder="vendor.example")
                v_contact = st.text_input("Previously Trusted Contact *", placeholder="+91-90000-00000")
            with c2:
                b_name = st.text_input("Verified Beneficiary Name *")
                b_acct = st.text_input("Bank Account Number *", type="password", help="Encrypted at rest using Fernet.")
                b_ifsc = st.text_input("IFSC Code *", placeholder="TEST0001234")
                b_bank = st.text_input("Bank Name", value="Demo Bank")
            if st.form_submit_button("Create Verified Vendor & Fingerprint v1", type="primary"):
                try:
                    vid = create_vendor(
                        user, v_name, v_email, v_domain, v_contact, b_name, b_acct, b_ifsc, b_bank
                    )
                    st.success(f"Vendor '{v_name}' created (#{vid}) with active Payment Fingerprint v1.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

with tab_changes:
    st.markdown("#### Submit Bank Detail Change for Independent Verification")
    if can_submit_change:
        all_vendors = repo.list_vendors(active_only=True)
        if all_vendors:
            v_lookup = {v["vendor_name"]: v["vendor_id"] for v in all_vendors}
            with st.form("submit_fp_change_form"):
                c1, c2 = st.columns(2)
                with c1:
                    chg_vendor = st.selectbox("Vendor", list(v_lookup.keys()))
                    chg_bene = st.text_input("New Beneficiary Name *")
                    chg_acct = st.text_input("New Bank Account Number *", type="password")
                with c2:
                    chg_ifsc = st.text_input("New IFSC Code *")
                    chg_bank = st.text_input("New Bank Name")
                    chg_reason = st.text_input("Reason for Change *", placeholder="e.g. Annual treasury migration")
                if st.form_submit_button("Submit Change Request (Pending Verification)", type="primary"):
                    try:
                        rid = submit_payment_change_request(
                            user, v_lookup[chg_vendor], chg_bene, chg_acct, chg_ifsc, chg_bank, chg_reason
                        )
                        st.success(
                            f"Change request **#{rid}** submitted. A different authorized approver must verify "
                            "via trusted channel before it becomes the active Payment Fingerprint."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
    else:
        st.caption("Sign in as Finance Analyst or Administrator in the main workspace to submit vendor payment change requests.")

    st.markdown("#### Pending & Recent Change Requests")
    reqs = repo.list_vendor_change_requests()
    if not reqs:
        st.info("No vendor payment change requests submitted yet.")
    else:
        for r in reqs:
            with st.expander(
                f"#{r['change_request_id']} — {r['vendor_name']} ({mask_account_from_last_four(r['account_last_four'])}) [{r['status']}]"
            ):
                st.write(
                    f"**Beneficiary:** {r['beneficiary_name']} | **IFSC:** `{r['ifsc_code']}` | **Bank:** {r['bank_name']}  \n"
                    f"**Reason:** {r['reason']} | **Requested by:** {r['requested_by_name'] or '—'} on {str(r['created_at'])[:19].replace('T', ' ')}"
                )
                if r["status"] == "Pending Verification" and can_approve_change:
                    method = st.selectbox("Independent Verification Method", VERIFICATION_METHODS, key=f"vm_{r['change_request_id']}")
                    notes = st.text_area("Verification Evidence Notes", key=f"vn_{r['change_request_id']}")
                    b1, b2 = st.columns(2)
                    with b1:
                        if st.button("✅ Approve & Create New Fingerprint Version", type="primary", key=f"app_{r['change_request_id']}"):
                            try:
                                new_fp = approve_payment_change_request(
                                    user, r["change_request_id"], method, notes
                                )
                                st.success(f"Approved! Created new active Payment Fingerprint #{new_fp}.")
                                st.rerun()
                            except Exception as exc:
                                st.error(str(exc))
                    with b2:
                        if st.button("❌ Reject Change Request", key=f"rej_{r['change_request_id']}"):
                            try:
                                reject_payment_change_request(user, r["change_request_id"], notes)
                                st.warning("Change request rejected.")
                                st.rerun()
                            except Exception as exc:
                                st.error(str(exc))
                elif r["status"] != "Pending Verification":
                    st.caption(
                        f"Reviewed by {r['reviewed_by_name'] or '—'} on {str(r['reviewed_at'] or '')[:19].replace('T', ' ')} — {r['verification_notes']}"
                    )

with tab_history:
    all_v = repo.list_vendors(active_only=False)
    if all_v:
        v_map2 = {v["vendor_name"]: v["vendor_id"] for v in all_v}
        chosen = st.selectbox("Select vendor to inspect versioned Payment Fingerprint history:", list(v_map2.keys()))
        hist = repo.list_fingerprint_history(v_map2[chosen])
        if hist:
            hist_rows = [
                {
                    "Version": f"v{h['version']}",
                    "Active": "✓ Active" if h["is_active"] else "Archived",
                    "Beneficiary": h["beneficiary_name"],
                    "Masked Account": mask_account_from_last_four(h["account_last_four"]),
                    "IFSC": h["ifsc_code"],
                    "Bank": h["bank_name"],
                    "HMAC Hash (short)": str(h["fingerprint_hash"])[:16] + "…",
                    "Verified By": h["verified_by_name"] or "System",
                    "Verified At": str(h["verified_at"])[:19].replace("T", " "),
                    "Reason": h["change_reason"],
                }
                for h in hist
            ]
            st.dataframe(pd.DataFrame(hist_rows), width="stretch", hide_index=True)
        else:
            st.info("No fingerprint versions recorded.")

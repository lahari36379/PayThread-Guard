"""Administration: User Account Management & Application Settings."""

from __future__ import annotations

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Settings & Users — PayThread Guard", page_icon="⚙️", layout="wide")

from components.sidebar import require_login
from core.authentication import admin_create_user, admin_list_users, admin_update_user
from core.authorization import ALL_ROLES, has_permission
from database import repositories as repo
from utils.audit import log_event

user = require_login("Settings & Users")
if not has_permission(user, "manage_settings") or user.get("is_demo_session"):
    st.error("Access denied: Administrator privileges in the main workspace are required.")
    st.stop()

st.markdown("## ⚙️ Administration — Settings & Users")

tab_users, tab_cfg, tab_retention = st.tabs(
    ["👥 User Management", "🛠️ Application Settings", "🧹 Data Retention"]
)

with tab_users:
    st.markdown("#### Create New User Account")
    with st.form("admin_create_user_form"):
        c1, c2 = st.columns(2)
        with c1:
            new_name = st.text_input("Full Name *")
            new_email = st.text_input("Email Address *", placeholder="user@paythread.example")
        with c2:
            new_role = st.selectbox("Role *", list(ALL_ROLES))
            new_pw = st.text_input("Initial Password *", type="password", help="Min 8 chars, include letters & digits.")
        if st.form_submit_button("Create User", type="primary"):
            try:
                uid = admin_create_user(user, new_name, new_email, new_pw, new_role)
                st.success(f"Created user '{new_name}' (#{uid}) with role '{new_role}'.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

    st.markdown("#### Existing Accounts")
    users_list = admin_list_users(user)
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "ID": u["user_id"],
                    "Full Name": u["full_name"],
                    "Email": u["email"],
                    "Role": u["role"],
                    "Active": "Yes" if u["is_active"] else "No",
                    "Failed Attempts": u["failed_attempts"],
                    "Last Login": str(u.get("last_login") or "Never")[:19].replace("T", " "),
                }
                for u in users_list
            ]
        ),
        width="stretch",
        hide_index=True,
    )

    u_map = {f"{u['full_name']} ({u['email']})": u for u in users_list}
    sel_u = u_map[st.selectbox("Modify user role / active status:", list(u_map.keys()))]
    m1, m2, m3 = st.columns([1.4, 1, 1])
    with m1:
        upd_role = st.selectbox("New Role", list(ALL_ROLES), index=list(ALL_ROLES).index(sel_u["role"]), key="upd_role_sel")
    with m2:
        upd_active = st.checkbox("Active", value=bool(sel_u["is_active"]), key="upd_active_chk")
    with m3:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        if st.button("Apply Update", width="stretch"):
            try:
                admin_update_user(user, sel_u["user_id"], role=upd_role, is_active=upd_active)
                st.success("User account updated.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

with tab_cfg:
    cfg = repo.get_all_settings()
    with st.form("ptg_settings_form"):
        max_mb = st.number_input("Max Email Upload Size (MB)", min_value=1, max_value=25, value=int(cfg.get("max_upload_mb", "5")))
        retention = st.number_input("Default Data Retention Period (Days)", min_value=7, max_value=3650, value=int(cfg.get("data_retention_days", "180")))
        priv_def = st.checkbox("Enable Privacy Mode by Default in Email Analyzer", value=cfg.get("privacy_mode_default", "false") == "true")
        st.markdown("**Active Risk Scoring Weights (Documented Reference)**")
        st.caption(
            "Bank account mismatch: 40 | Sender domain mismatch: 20 | IFSC mismatch: 15 | "
            "Unexpected instruction change: 15 | Urgent payment language: 10 (Total max: 100)."
        )
        if st.form_submit_button("Save Settings", type="primary"):
            repo.update_setting("max_upload_mb", str(int(max_mb)))
            repo.update_setting("data_retention_days", str(int(retention)))
            repo.update_setting("privacy_mode_default", "true" if priv_def else "false")
            log_event("SETTINGS_UPDATED", "settings", f"Updated max_upload_mb={max_mb}, retention_days={retention}, privacy_default={priv_def}.", user_id=user["user_id"])
            st.success("Settings saved.")

with tab_retention:
    st.markdown("#### Authorized Data Retention Purge")
    st.warning("This permanently deletes email threads and analyses older than the specified number of days.")
    purge_days = st.number_input("Delete records older than (days):", min_value=1, max_value=3650, value=180)
    confirm = st.checkbox("I confirm I am authorized to purge historical records older than this threshold.")
    if st.button("Purge Expired Records", disabled=not confirm):
        deleted = repo.purge_old_analyses(int(purge_days))
        log_event("DATA_RETENTION_PURGE", "system", f"Purged {deleted} email thread(s) older than {int(purge_days)} days.", user_id=user["user_id"])
        st.success(f"Purged {deleted} expired thread(s).")

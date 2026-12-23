"""Page 19 — Append-Oriented Audit Log Viewer (Administrator Only)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Audit Logs — PayThread Guard", page_icon="📋", layout="wide")

from components.sidebar import require_login
from core.authorization import has_permission
from database import repositories as repo

user = require_login("Audit Logs")
if not has_permission(user, "view_audit_logs") or user.get("is_demo_session"):
    st.error("Access denied: Only authenticated Administrators can view system audit logs.")
    st.stop()

st.markdown("## 📋 Security Audit Logs")
st.caption(
    "Append-oriented audit history recording logins, analyses, vendor/fingerprint changes, verification decisions, "
    "and exports. Sensitive account numbers and raw email bodies are sanitized before logging. "
    "Note: A local SQLite audit table is append-oriented via application controls, not cryptographically tamper-proof."
)

all_logs = repo.list_audit_logs(limit=500)
actions = ["All"] + sorted({row["action"] for row in all_logs})
resources = ["All"] + sorted({row["resource_type"] for row in all_logs})

c1, c2, c3 = st.columns([2, 1, 1])
with c1:
    search = st.text_input("Search descriptions, actions, or users:", placeholder="e.g. LOGIN_FAILED or FINGERPRINT")
with c2:
    act_filter = st.selectbox("Action", actions)
with c3:
    res_filter = st.selectbox("Resource Type", resources)

filtered = repo.list_audit_logs(action=act_filter, resource_type=res_filter, search=search, limit=500)
if not filtered:
    st.info("No audit log entries match your filter.")
else:
    df = pd.DataFrame(
        [
            {
                "Audit ID": r["audit_id"],
                "Timestamp (UTC)": str(r["timestamp"])[:19].replace("T", " "),
                "User": r["user_name"],
                "Role": r.get("user_role") or "—",
                "Action": r["action"],
                "Resource": r["resource_type"],
                "Resource ID": r.get("resource_id") or "—",
                "Sanitized Description": r["sanitized_description"],
            }
            for r in filtered
        ]
    )
    st.dataframe(df, width="stretch", hide_index=True)
    st.caption(f"Displaying {len(filtered)} event(s). Normal users cannot edit or delete audit entries.")

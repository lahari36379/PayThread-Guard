"""Side-by-side Payment Fingerprint comparison table renderer."""

from __future__ import annotations

from typing import Dict, List

import streamlit as st

from utils.validators import escape_html


def _status_badge(status: str) -> str:
    st_low = (status or "").lower()
    if st_low == "match":
        return '<span class="ptg-badge-low">✓ Match</span>'
    if st_low == "mismatch":
        return '<span class="ptg-badge-high">✕ Mismatch</span>'
    if st_low == "missing":
        return '<span class="ptg-badge-med">! Missing</span>'
    return '<span class="ptg-badge-med">? Uncertain</span>'


def render_comparison_table(rows: List[Dict[str, str]]) -> None:
    """Render an accessible HTML comparison table with XSS-escaped values."""
    if not rows:
        st.info("No Payment Fingerprint comparison rows available.")
        return

    body_html = []
    for r in rows:
        field_name = escape_html(r.get("field", ""))
        verified = escape_html(r.get("verified", ""))
        previous = escape_html(r.get("previous", "—"))
        latest = escape_html(r.get("latest", ""))
        status = r.get("status", "Uncertain")
        row_bg = ""
        if status == "Mismatch":
            row_bg = " style='background: rgba(239, 68, 68, 0.08);'"
        elif status == "Match":
            row_bg = " style='background: rgba(34, 197, 94, 0.05);'"
        body_html.append(
            f"<tr{row_bg}>"
            f"<td><strong>{field_name}</strong></td>"
            f"<td>{verified}</td>"
            f"<td>{previous}</td>"
            f"<td>{latest}</td>"
            f"<td>{_status_badge(status)}</td>"
            f"</tr>"
        )

    table_html = (
        "<div style='overflow-x:auto;'>"
        "<table class='ptg-comp-table'>"
        "<thead><tr>"
        "<th>Field</th>"
        "<th>Verified Vendor Record</th>"
        "<th>Previous Email</th>"
        "<th>Latest Email</th>"
        "<th>Status</th>"
        "</tr></thead>"
        f"<tbody>{''.join(body_html)}</tbody>"
        "</table></div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)

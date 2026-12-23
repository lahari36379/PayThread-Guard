"""Chronological email conversation timeline component."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import streamlit as st

from components.sidebar import render_html
from utils.masking import mask_account_from_last_four, mask_account_numbers_in_text
from utils.validators import escape_html, format_minor_units


def render_email_timeline(
    messages: List[Dict[str, Any]],
    first_change_seq: Optional[int] = None,
    indicators_by_seq: Optional[Dict[int, List[Dict[str, Any]]]] = None,
) -> None:
    """Display parsed email messages chronologically with visual threat highlighting."""
    if not messages:
        st.info("No messages available in this email thread.")
        return

    ind_map = indicators_by_seq or {}

    for idx, msg in enumerate(messages):
        seq = int(msg.get("sequence_number", idx + 1))
        sender = escape_html(msg.get("sender_email") or "Unknown Sender")
        recip = escape_html(msg.get("recipient_email") or "—")
        subj = escape_html(msg.get("subject") or "(No Subject)")
        sent_at = escape_html(str(msg.get("sent_at") or "Timestamp unavailable")[:19].replace("T", " "))
        masked_body = mask_account_numbers_in_text(str(msg.get("masked_body") or msg.get("active_body") or ""))
        msg_inds = ind_map.get(seq, [])
        has_risk = any(int(i.get("score_contribution", 0)) > 0 for i in msg_inds)

        if seq == first_change_seq or (has_risk and first_change_seq is None):
            cls = "ptg-timeline-danger"
            tag = '<span class="ptg-badge-high">⚠ First Suspicious Change</span>' if seq == first_change_seq else '<span class="ptg-badge-med">Flagged Message</span>'
        elif idx == 0:
            cls = "ptg-timeline-safe"
            tag = '<span class="ptg-badge-low">Original Instruction</span>'
        elif msg.get("is_redirection_intent"):
            cls = "ptg-timeline-warn"
            tag = '<span class="ptg-badge-med">Payment Update</span>'
        else:
            cls = "ptg-timeline-info"
            tag = '<span class="ptg-badge-info">Conversation Reply</span>'

        # Extracted payment chips
        chips: List[str] = []
        acct_disp = msg.get("masked_account")
        if not acct_disp and msg.get("account_last_four"):
            acct_disp = mask_account_from_last_four(msg["account_last_four"])
        if acct_disp and acct_disp != "Not Provided":
            chips.append(f"A/C: <code>{escape_html(acct_disp)}</code>")
        if msg.get("ifsc_code"):
            chips.append(f"IFSC: <code>{escape_html(msg['ifsc_code'])}</code>")
        if msg.get("payment_amount_minor_units"):
            chips.append(f"Amount: <strong>{escape_html(format_minor_units(msg['payment_amount_minor_units'], msg.get('currency') or 'INR'))}</strong>")
        if msg.get("invoice_number"):
            chips.append(f"Invoice: <code>{escape_html(msg['invoice_number'])}</code>")

        chips_html = " &nbsp;•&nbsp; ".join(chips) if chips else "<span class='ptg-muted'>No structured payment details extracted</span>"

        render_html(
            f"""
<div class="ptg-timeline-card {cls}">
<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
<div><strong>Message #{seq}</strong> &nbsp; {tag}</div>
<div class="ptg-muted" style="font-size:0.8rem;">{sent_at}</div>
</div>
<div style="font-size:0.84rem; margin-top:6px;"><strong>From:</strong> {sender} &nbsp;|&nbsp; <strong>To:</strong> {recip}</div>
<div style="font-size:0.84rem;"><strong>Subject:</strong> {subj}</div>
<div style="font-size:0.82rem; margin:8px 0; padding:6px 10px; border-radius:8px; background:rgba(148,163,184,0.10);">{chips_html}</div>
<div style="font-size:0.86rem; white-space:pre-wrap; line-height:1.45;">{escape_html(masked_body)}</div>
</div>
"""
        )
        if msg_inds:
            with st.expander(f"View {len(msg_inds)} indicator(s) linked to Message #{seq}"):
                for ind in msg_inds:
                    pts = f"+{ind.get('score_contribution', 0)}" if not ind.get("is_supplementary") else "Info"
                    st.markdown(
                        f"- **{ind.get('indicator_type')}** (`{pts}`): {ind.get('explanation')}  \n"
                        f"  _Evidence:_ {ind.get('masked_evidence', '')}"
                    )

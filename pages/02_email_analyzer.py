"""Page 4 & 15 — Email Thread Analyzer & Comprehensive Analysis Result View."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Tuple

import streamlit as st

st.set_page_config(page_title="Email Thread Analyzer — PayThread Guard", page_icon="🔍", layout="wide")

from components.alerts import render_recommendation_box, risk_badge_html
from components.charts import risk_breakdown_bar
from components.comparison_table import render_comparison_table
from components.risk_gauge import render_risk_gauge
from components.sidebar import get_active_workspace, get_current_theme, render_html, require_login
from components.timeline import render_email_timeline
from core.analysis_service import AnalysisPackage, persist_analysis, run_thread_analysis
from core.authorization import has_permission
from core.email_parser import apply_custom_order, parse_raw_thread, parse_uploaded_files
from core.risk_engine import PROTOTYPE_DISCLAIMER
from core.verification_service import request_investigation
from database import repositories as repo
from utils.masking import mask_account_numbers_in_text
from utils.pdf_generator import generate_analysis_pdf
from utils.security import get_env_int
from utils.validators import format_minor_units, validate_uploaded_file

user = require_login("Email Thread Analyzer")
theme = get_current_theme()
workspace_id = get_active_workspace()

if not has_permission(user, "analyze_email"):
    st.error(
        f"Your role (`{user.get('role')}`) has read-only access to completed analyses. "
        "Please open the **Investigation Centre** or **Reports & History**."
    )
    st.stop()

st.markdown("## 🔍 Email Thread Analyzer")
st.caption("Trust the conversation. Verify the transaction. Analyze email threads offline using PayThread Guard's detection engine.")

THREADS_FILE = Path(__file__).resolve().parent.parent / "data" / "sample_threads.json"
sample_threads = json.loads(THREADS_FILE.read_text(encoding="utf-8")) if THREADS_FILE.exists() else []
settings = repo.get_all_settings()
max_upload_mb = int(settings.get("max_upload_mb") or get_env_int("PTG_MAX_UPLOAD_MB", 5))

# Load active vendors
vendors = repo.list_vendors(active_only=True)
vendor_label_map = {"— Unknown / Unverified Vendor —": None}
vendor_name_to_label = {}
for v in vendors:
    lbl = f"{v['vendor_name']} ({v['verified_domain']})"
    vendor_label_map[lbl] = v["vendor_id"]
    vendor_name_to_label[v["vendor_name"]] = lbl

# Session state defaults
st.session_state.setdefault("ptg_analyzer_text", "")
st.session_state.setdefault("ptg_vendor_select_box", "— Unknown / Unverified Vendor —")
st.session_state.setdefault("ptg_analyzer_result", None)
st.session_state.setdefault("ptg_analyzer_source", "paste")
st.session_state.setdefault("ptg_custom_order_list", None)
# Ensure stored vendor label still exists in current vendor list
if st.session_state["ptg_vendor_select_box"] not in vendor_label_map:
    st.session_state["ptg_vendor_select_box"] = "— Unknown / Unverified Vendor —"

# ---------------------------------------------------------------------------
# Input Method Tabs
# ---------------------------------------------------------------------------
tab_paste, tab_upload, tab_demo = st.tabs(
    ["📋 Paste Email Thread", "📁 Upload Email Files (.txt / .eml)", "🧪 Load Demo Scenario"]
)

uploaded_payload: List[Tuple[str, bytes]] = []
active_source = st.session_state.get("ptg_analyzer_source", "paste")

with tab_demo:
    scenario_labels = {f"{s['title']}  [{s['category']}]": s for s in sample_threads}
    sel_sc_label = st.selectbox(
        "Select a synthetic scenario (populates the actual analyzer input — no hardcoded outputs):",
        list(scenario_labels.keys()),
        key="ptg_demo_sc_select",
    )
    sc = scenario_labels[sel_sc_label]
    st.caption(sc["description"])
    if st.button("Populate Analyzer Input", key="ptg_load_sc_btn"):
        st.session_state["ptg_analyzer_text"] = sc["raw_thread"]
        st.session_state["ptg_vendor_select_box"] = vendor_name_to_label.get(
            sc.get("vendor_name", ""), "— Unknown / Unverified Vendor —"
        )
        st.session_state["ptg_analyzer_source"] = "demo"
        st.session_state["ptg_analyzer_result"] = None
        st.session_state["ptg_custom_order_list"] = None
        st.success(f"Loaded '{sc['title']}' and set vendor baseline to '{st.session_state['ptg_vendor_select_box']}'. Click Analyze Thread below!")
        st.rerun()

with tab_paste:
    st.text_area(
        "Paste complete email conversation (supports From / To / Subject / Date / Reply / Forwarded / HTML):",
        height=240,
        key="ptg_analyzer_text",
        placeholder=(
            "From: accounts@abc.example\n"
            "To: finance@buyer.example\n"
            "Date: Mon, 16 Feb 2026 09:30:00 +0530\n"
            "Subject: Invoice INV-2026-001\n\n"
            "Please process payment of INR 2,00,000..."
        ),
    )

with tab_upload:
    files = st.file_uploader(
        f"Upload one or more `.txt` or `.eml` email files (max {max_upload_mb} MB per file). Attachments & scripts are never executed.",
        type=None,  # Perform strict server-side validation so clear errors are shown for unsupported extensions
        accept_multiple_files=True,
        key="ptg_file_uploader",
    )
    if files:
        all_ok = True
        for f in files:
            data = f.read()
            ok, msg = validate_uploaded_file(f.name, len(data), max_mb=max_upload_mb)
            if not ok:
                st.error(msg)
                all_ok = False
            else:
                uploaded_payload.append((f.name, data))
        if all_ok and uploaded_payload:
            active_source = "upload_eml" if any(n.lower().endswith(".eml") for n, _ in uploaded_payload) else "upload_txt"
            st.success(f"Validated {len(uploaded_payload)} file(s): {', '.join(n for n, _ in uploaded_payload)}")

# ---------------------------------------------------------------------------
# Controls Row
# ---------------------------------------------------------------------------
ctrl1, ctrl2, ctrl3 = st.columns([2.2, 1.1, 1.3])
with ctrl1:
    chosen_vendor_label = st.selectbox(
        "Select Verified Vendor Record (Payment Fingerprint Baseline):",
        list(vendor_label_map.keys()),
        key="ptg_vendor_select_box",
    )
    selected_vendor_id = vendor_label_map[chosen_vendor_label]
with ctrl2:
    st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
    privacy_mode = st.checkbox(
        "Privacy Mode",
        value=settings.get("privacy_mode_default", "false") == "true",
        help="When enabled, raw message bodies are NOT retained if saved — only masked analysis summaries are stored.",
    )
with ctrl3:
    st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
    preview_clicked = st.button("👁 Preview Parsed", width="stretch")

btn1, btn2, btn3 = st.columns([1.6, 1.3, 2.1])
with btn1:
    analyze_clicked = st.button("⚡ Analyze Thread", type="primary", width="stretch")
with btn2:
    if st.button("🧹 Clear Input", width="stretch"):
        st.session_state["ptg_analyzer_text"] = ""
        st.session_state["ptg_analyzer_result"] = None
        st.session_state["ptg_custom_order_list"] = None
        st.session_state["ptg_analyzer_source"] = "paste"
        st.rerun()

# Preview parsed messages
if preview_clicked:
    try:
        preview_thread = (
            parse_uploaded_files(uploaded_payload)
            if uploaded_payload
            else parse_raw_thread(st.session_state["ptg_analyzer_text"])
        )
        if not preview_thread.messages:
            st.warning("No email messages found to preview. Paste a conversation or upload a valid file.")
        else:
            st.info(f"Parsed **{len(preview_thread.messages)}** message(s). Thread subject: **{preview_thread.subject}**")
            if preview_thread.order_uncertain:
                st.warning(f"Chronology Warning: {preview_thread.order_warning}")
            for m in preview_thread.messages:
                with st.expander(f"Message #{m.sequence_number}: {m.sender_email or 'Unknown'} — {m.subject or '(No Subject)'}"):
                    st.write(f"**From:** {m.sender_email or '—'} | **To:** {m.recipient_email or '—'} | **Date:** {m.sent_at or 'Missing'}")
                    if m.had_html:
                        st.caption("HTML content detected and safely converted to plain text (no scripts executed).")
                    st.text(mask_account_numbers_in_text(m.active_body))
                    if m.quoted_body:
                        st.caption(f"Isolated quoted history ({len(m.quoted_body)} chars) — excluded from active instruction checks.")
    except Exception as exc:
        st.error(f"Could not parse input: {exc}")

# Execute REAL detection algorithm
if analyze_clicked:
    raw_txt = st.session_state["ptg_analyzer_text"].strip()
    if not uploaded_payload and not raw_txt:
        st.warning("Please paste an email thread, upload a valid `.txt`/`.eml` file, or load a demo scenario first.")
    else:
        try:
            with st.status("Running PayThread Guard detection pipeline…", expanded=True) as status:
                if uploaded_payload:
                    st.write("• Parsing uploaded email files safely…")
                    pkg = run_thread_analysis(
                        uploaded_files=uploaded_payload,
                        vendor_id=selected_vendor_id,
                    )
                    st.session_state["ptg_analyzer_source"] = active_source
                else:
                    st.write("• Parsing email messages and isolating quoted replies…")
                    pkg = run_thread_analysis(
                        raw_text=raw_txt,
                        vendor_id=selected_vendor_id,
                    )
                    st.session_state["ptg_analyzer_source"] = (
                        "demo" if st.session_state.get("ptg_analyzer_source") == "demo" else "paste"
                    )
                for stage in pkg.stage_log:
                    st.write(f"✓ {stage}")
                status.update(
                    label=f"Analysis complete in {pkg.processing_time_ms:.1f} ms — Score: {pkg.risk_result.risk_score}/100 ({pkg.risk_result.risk_category})",
                    state="complete",
                    expanded=False,
                )
            st.session_state["ptg_analyzer_result"] = pkg
        except Exception as exc:
            st.error(f"Analysis failed: {exc}")

# ---------------------------------------------------------------------------
# Display Analysis Results (Page 15)
# ---------------------------------------------------------------------------
pkg: AnalysisPackage | None = st.session_state.get("ptg_analyzer_result")
if pkg:
    st.markdown("---")
    r = pkg.risk_result
    st.markdown(
        f"### 🛡️ Investigation Report &nbsp; {risk_badge_html(r.risk_category)}",
        unsafe_allow_html=True,
    )

    if pkg.parsed_thread.order_uncertain:
        st.warning(f"⚠ **Ambiguous Message Order:** {pkg.parsed_thread.order_warning}")
        with st.expander("Manually Adjust Message Ordering & Re-Analyze"):
            options = [
                f"#{m.sequence_number}: {m.sender_email or 'Unknown'} — {(m.active_body[:45] + '…') if len(m.active_body) > 45 else m.active_body}"
                for m in pkg.parsed_thread.messages
            ]
            reordered_labels = st.multiselect(
                "Select all messages in the correct chronological order (oldest first):",
                options=options,
                default=options,
            )
            if st.button("Apply Order & Re-Run Analysis"):
                if len(reordered_labels) == len(options):
                    idx_order = [options.index(lbl) for lbl in reordered_labels]
                    reordered_thread = apply_custom_order(pkg.parsed_thread, idx_order)
                    new_pkg = run_thread_analysis(
                        preparsed_thread=reordered_thread,
                        vendor_id=selected_vendor_id,
                    )
                    st.session_state["ptg_analyzer_result"] = new_pkg
                    st.rerun()
                else:
                    st.error("Please include every message exactly once.")

    # Action bar: Save / Request Investigation / Download PDF
    act1, act2, act3 = st.columns([1.3, 1.6, 1.5])
    with act1:
        if has_permission(user, "save_analysis"):
            if st.button("💾 Save Analysis", type="primary", width="stretch", key="ptg_save_analysis_btn"):
                aid = persist_analysis(
                    pkg=pkg,
                    user=user,
                    source_type=st.session_state.get("ptg_analyzer_source", "paste"),
                    privacy_mode=privacy_mode,
                    is_demo=bool(user.get("is_demo_session")),
                    workspace_id=workspace_id,
                    deduplicate=True,
                )
                st.success(f"Saved as Analysis **#{aid}**" + (" (Privacy Mode — raw body omitted)." if privacy_mode else "."))
    with act2:
        if st.button("🚨 Send to Investigation", width="stretch", key="ptg_send_inv_btn"):
            if not pkg.saved_analysis_id:
                persist_analysis(
                    pkg=pkg,
                    user=user,
                    source_type=st.session_state.get("ptg_analyzer_source", "paste"),
                    privacy_mode=privacy_mode,
                    is_demo=bool(user.get("is_demo_session")),
                    workspace_id=workspace_id,
                    deduplicate=True,
                )
            if not user.get("is_demo_session"):
                vid = request_investigation(user, int(pkg.saved_analysis_id), notes="Flagged from Email Thread Analyzer.")
                st.success(f"Verification Request **#{vid}** ready in the Investigation Centre.")
            else:
                st.info("Saved in your isolated demo workspace Investigation Centre.")

    # Build dict for PDF generation (masked identifiers only!)
    pdf_detail = {
        "analysis_id": pkg.saved_analysis_id or "PREVIEW",
        "vendor_name": pkg.vendor_record["vendor_name"] if pkg.vendor_record else "Unknown / Unverified Vendor",
        "thread_subject": pkg.parsed_thread.subject,
        "invoice_number": pkg.primary_invoice_number,
        "payment_amount_minor_units": pkg.primary_amount_minor_units,
        "currency": pkg.primary_currency,
        "risk_score": r.risk_score,
        "risk_category": r.risk_category,
        "verification_required": r.verification_required,
        "verification_status": "Saved" if pkg.saved_analysis_id else "Unsaved Preview",
        "processing_time_ms": pkg.processing_time_ms,
        "algorithm_version": r.algorithm_version,
        "recommendation": r.recommendation,
        "indicators": [
            {
                "indicator_type": i.indicator_type,
                "explanation": i.explanation,
                "masked_evidence": i.masked_evidence,
                "score_contribution": i.score_contribution,
                "is_supplementary": i.is_supplementary,
            }
            for i in r.indicators
        ],
        "comparison_snapshot": [
            {
                "field": row.field_name,
                "verified": row.verified_value,
                "previous": row.previous_email_value,
                "latest": row.latest_email_value,
                "status": row.status,
            }
            for row in pkg.fp_comparison.rows
        ],
    }
    with act3:
        st.download_button(
            "📄 Download PDF Report",
            data=generate_analysis_pdf(pdf_detail),
            file_name=f"paythread_report_{pdf_detail['analysis_id']}.pdf",
            mime="application/pdf",
            width="stretch",
        )

    # Gauge + Summary Metrics
    g_col, s_col = st.columns([1.05, 1.45], gap="large")
    with g_col:
        st.plotly_chart(render_risk_gauge(r.risk_score, r.risk_category, theme=theme), width="stretch", key="analyzer_gauge")
    with s_col:
        v_name = pkg.vendor_record["vendor_name"] if pkg.vendor_record else "Unverified / Unknown Vendor"
        l_msg = pkg.latest_payment_message
        l_sender = pkg.sender_by_seq[l_msg.sequence_number] if l_msg else None
        render_html(
            f"""
<div class="ptg-card">
<div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:0.89rem;">
<div><strong>Vendor:</strong> {v_name}</div>
<div><strong>Invoice #:</strong> {pkg.primary_invoice_number or 'Not Provided'}</div>
<div><strong>Subject:</strong> {pkg.parsed_thread.subject}</div>
<div><strong>Amount:</strong> {format_minor_units(pkg.primary_amount_minor_units, pkg.primary_currency)}</div>
<div><strong>Sender:</strong> {l_sender.sender_email if l_sender else '—'}</div>
<div><strong>Processing Time:</strong> {pkg.processing_time_ms:.2f} ms</div>
<div><strong>Auth Status:</strong> {l_sender.auth_status if l_sender else 'Unknown'}</div>
<div><strong>Verification Required:</strong> {'<span class="ptg-badge-high">YES — Mandatory</span>' if r.verification_required else '<span class="ptg-badge-low">Routine Review</span>'}</div>
</div>
</div>
"""
        )
        if r.verification_reasons:
            st.markdown("**Mandatory Verification Triggers:**")
            for reason in r.verification_reasons:
                st.markdown(f"- {reason}")

    render_recommendation_box(r.risk_category, r.recommendation, r.verification_required)

    # Explainable Risk Breakdown Chart + Indicator Cards
    st.markdown("### 📊 Explainable Risk Score Breakdown")
    ch_col, ind_col = st.columns([1.1, 1.3], gap="large")
    with ch_col:
        st.plotly_chart(risk_breakdown_bar(r.score_breakdown, theme=theme), width="stretch", key="analyzer_breakdown")
        st.caption(f"Sum of indicator contributions = **{sum(r.score_breakdown.values())}/100**. {PROTOTYPE_DISCLAIMER}")
    with ind_col:
        st.markdown("**Detected Threats & Evidence**")
        weighted_inds = [i for i in r.indicators if not i.is_supplementary]
        supp_inds = [i for i in r.indicators if i.is_supplementary]
        if not weighted_inds and not supp_inds:
            st.success("No suspicious risk indicators detected in this conversation.")
        for ind in weighted_inds:
            render_html(
                f"""
<div class="ptg-card" style="padding:12px 14px; border-left:4px solid #EF4444;">
<div style="display:flex; justify-content:space-between; align-items:center;">
<strong>{ind.indicator_type}</strong>
<span class="ptg-badge-high">+{ind.score_contribution}</span>
</div>
<div style="font-size:0.84rem; margin-top:4px;">{ind.explanation}</div>
<div style="font-size:0.80rem; opacity:0.85; margin-top:4px;"><em>Evidence (Msg #{ind.message_sequence or '?'}):</em> {ind.masked_evidence}</div>
</div>
"""
            )
        for ind in supp_inds:
            st.warning(f"**{ind.indicator_type}** (0 pts — supplementary warning): {ind.masked_evidence}")

    # Optional Supplementary ML Signal
    if pkg.ml_signal:
        with st.expander("🤖 Supplementary NLP Machine Learning Signal (Informational Only)"):
            st.write(f"**Signal:** {pkg.ml_signal['label']} &nbsp;|&nbsp; **Synthetic Model Probability:** `{pkg.ml_signal['probability']}`")
            st.caption(str(pkg.ml_signal["note"]))

    # Side-by-Side Payment Fingerprint Comparison
    st.markdown("### 🔐 Payment Fingerprint Comparison (Masked)")
    comp_rows = [
        {
            "field": row.field_name,
            "verified": row.verified_value,
            "previous": row.previous_email_value,
            "latest": row.latest_email_value,
            "status": row.status,
        }
        for row in pkg.fp_comparison.rows
    ]
    render_comparison_table(comp_rows)

    if pkg.vendor_record and pkg.vendor_record.get("trusted_contact"):
        st.info(
            f"**Previously Trusted Contact Method:** `{pkg.vendor_record['trusted_contact']}`  \n"
            "Always verify changes using this registered contact method — never use a phone number or email supplied only in the suspicious message."
        )

    # Interactive Chronological Timeline
    st.markdown("### 🕒 Chronological Email Conversation Timeline")
    tl_messages = []
    for m in pkg.parsed_thread.messages:
        ext = pkg.extracted_by_seq[m.sequence_number]
        nlp = pkg.nlp_by_seq[m.sequence_number]
        tl_messages.append(
            {
                "sequence_number": m.sequence_number,
                "sender_email": m.sender_email,
                "recipient_email": m.recipient_email,
                "subject": m.subject,
                "sent_at": m.sent_at,
                "masked_body": mask_account_numbers_in_text(m.active_body),
                "masked_account": ext.masked_account,
                "ifsc_code": ext.ifsc_code,
                "payment_amount_minor_units": ext.payment_amount_minor_units,
                "currency": ext.currency,
                "invoice_number": ext.invoice_number,
                "is_redirection_intent": nlp.has_redirection_intent,
            }
        )
    inds_by_seq = {}
    for ind in r.indicators:
        if ind.message_sequence is not None:
            inds_by_seq.setdefault(ind.message_sequence, []).append(
                {
                    "indicator_type": ind.indicator_type,
                    "explanation": ind.explanation,
                    "masked_evidence": ind.masked_evidence,
                    "score_contribution": ind.score_contribution,
                    "is_supplementary": ind.is_supplementary,
                }
            )
    render_email_timeline(
        tl_messages,
        first_change_seq=pkg.thread_comparison.first_change_message_seq,
        indicators_by_seq=inds_by_seq,
    )

    if r.supplementary_warnings:
        with st.expander(f"ℹ️ Additional Warnings & Parsing Notes ({len(r.supplementary_warnings)})"):
            for w in r.supplementary_warnings:
                st.write(f"- {w}")

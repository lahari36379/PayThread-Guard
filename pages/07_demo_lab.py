"""Page 26 — Hackathon Demo Lab & Guided Presentation Mode."""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

st.set_page_config(page_title="Hackathon Demo Lab — PayThread Guard", page_icon="🧪", layout="wide")

from components.alerts import render_recommendation_box, risk_badge_html
from components.charts import risk_breakdown_bar
from components.comparison_table import render_comparison_table
from components.risk_gauge import render_risk_gauge
from components.sidebar import get_active_workspace, get_current_theme, render_html, render_sidebar
from components.timeline import render_email_timeline
from core.analysis_service import persist_analysis, run_thread_analysis
from database import repositories as repo
from utils.masking import mask_account_numbers_in_text

user = render_sidebar()
theme = get_current_theme()
workspace_id = get_active_workspace()

st.markdown("## 🧪 Hackathon Demo Lab")
st.caption(
    "Interactive live demonstration lab for JNTUK ZEITGEIST’26. Every scenario runs the **actual detection engine** "
    "— edit any email text below and watch the Payment Fingerprint comparison and risk score recompute dynamically!"
)

THREADS_FILE = Path(__file__).resolve().parent.parent / "data" / "sample_threads.json"
all_scenarios = json.loads(THREADS_FILE.read_text(encoding="utf-8")) if THREADS_FILE.exists() else []
featured = [s for s in all_scenarios if s.get("featured")]
vendors = repo.list_vendors(active_only=True)
v_name_to_id = {v["vendor_name"]: v["vendor_id"] for v in vendors}

# Reset Demo Data button (ONLY affects isolated demo workspace, never main!)
if user and user.get("is_demo_session"):
    with st.expander("🔄 Reset Isolated Demo Workspace"):
        st.warning("This removes saved analyses ONLY inside your current isolated demo workspace.")
        confirm_reset = st.checkbox("Confirm reset of demo workspace records", key="ptg_confirm_demo_reset")
        if st.button("Reset Demo Data", disabled=not confirm_reset):
            removed = repo.reset_demo_workspace(workspace_id)
            st.session_state.pop("ptg_demo_result", None)
            st.success(f"Cleared {removed} demo workspace record(s).")

tab_lab, tab_guided, tab_compare = st.tabs(
    ["🎯 Scenario Cards & Live Editor", "🎤 Guided 3–5 Min Presentation", "⚖️ Genuine vs. Suspicious Comparison"]
)

with tab_lab:
    st.markdown("#### Select a Scenario Card")
    cols = st.columns(3)
    st.session_state.setdefault("ptg_demo_selected_id", featured[0]["id"] if featured else "")
    st.session_state.setdefault("ptg_demo_editor_text", featured[0]["raw_thread"] if featured else "")
    st.session_state.setdefault("ptg_demo_vendor_name", featured[0]["vendor_name"] if featured else "")

    for idx, sc in enumerate(featured):
        with cols[idx % 3]:
            badge = risk_badge_html(sc["expected_risk"])
            render_html(
                f"""
<div class="ptg-card" style="min-height:142px;">
<div style="font-size:0.75rem; opacity:0.75;">{sc['category']}</div>
<div style="font-weight:700; font-size:0.95rem; margin:4px 0 6px 0;">{sc['title']}</div>
<div style="font-size:0.80rem; opacity:0.85; margin-bottom:8px;">{sc['description'][:105]}…</div>
{badge}
</div>
"""
            )
            if st.button("Load Scenario", key=f"load_card_{sc['id']}", width="stretch"):
                st.session_state["ptg_demo_selected_id"] = sc["id"]
                st.session_state["ptg_demo_editor_text"] = sc["raw_thread"]
                st.session_state["ptg_demo_vendor_name"] = sc["vendor_name"]
                st.session_state.pop("ptg_demo_result", None)
                st.rerun()

    st.markdown("---")
    active_sc = next((s for s in featured if s["id"] == st.session_state["ptg_demo_selected_id"]), featured[0] if featured else None)
    if active_sc:
        st.markdown(f"#### Editable Email Thread — {active_sc['title']}")
        st.caption(active_sc["description"])
        v_choices = ["— Unknown / Unverified Vendor —"] + list(v_name_to_id.keys())
        cur_v = st.session_state.get("ptg_demo_vendor_name") or "— Unknown / Unverified Vendor —"
        sel_v = st.selectbox(
            "Verified Vendor Baseline:",
            v_choices,
            index=v_choices.index(cur_v) if cur_v in v_choices else 0,
            key="ptg_demo_v_sel",
        )
        edited_text = st.text_area(
            "Edit email text freely before analyzing to verify live scoring:",
            value=st.session_state["ptg_demo_editor_text"],
            height=220,
            key="ptg_demo_ta",
        )
        st.session_state["ptg_demo_editor_text"] = edited_text

        b1, b2 = st.columns([1.4, 3.6])
        with b1:
            if st.button("⚡ Analyze Scenario", type="primary", width="stretch"):
                vid = v_name_to_id.get(sel_v)
                try:
                    pkg = run_thread_analysis(raw_text=edited_text, vendor_id=vid)
                    st.session_state["ptg_demo_result"] = pkg
                    if user and user.get("is_demo_session"):
                        persist_analysis(
                            pkg=pkg,
                            user=user,
                            source_type="demo",
                            is_demo=True,
                            workspace_id=workspace_id,
                            deduplicate=True,
                        )
                except Exception as exc:
                    st.error(f"Could not analyze scenario: {exc}")

        pkg = st.session_state.get("ptg_demo_result")
        if pkg:
            r = pkg.risk_result
            st.markdown("---")
            gc, bc = st.columns([1, 1.35])
            with gc:
                st.plotly_chart(render_risk_gauge(r.risk_score, r.risk_category, theme=theme), width="stretch", key="demo_tab1_gauge")
            with bc:
                st.plotly_chart(risk_breakdown_bar(r.score_breakdown, theme=theme), width="stretch", key="demo_tab1_breakdown")
            render_recommendation_box(r.risk_category, r.recommendation, r.verification_required)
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
            if r.indicators:
                st.markdown("**Explainable Indicator Evidence:**")
                for ind in r.indicators:
                    pts = f"+{ind.score_contribution}" if not ind.is_supplementary else "Info"
                    st.markdown(f"- **{ind.indicator_type}** (`{pts}`): {ind.explanation} — _{ind.masked_evidence}_")

with tab_guided:
    st.markdown("#### 🎤 Guided Presentation Walkthrough — ABC Suppliers Payment Diversion")
    st.caption("Step through the attack story from legitimate invoice to independent verification.")
    abc = next((s for s in all_scenarios if s["id"] == "scenario_diversion_abc"), None)
    if abc:
        step = st.radio(
            "Select Presentation Step:",
            [
                "1. Original Email Conversation",
                "2. Suspicious Payment Change",
                "3. Live Detection Process",
                "4. Risk Score & Breakdown",
                "5. Payment Fingerprint Evidence",
                "6. Independent Verification & Final Action",
            ],
            horizontal=True,
        )
        pkg_abc = run_thread_analysis(raw_text=abc["raw_thread"], vendor_id=v_name_to_id.get("ABC Suppliers"))
        if step.startswith("1."):
            m0 = pkg_abc.parsed_thread.messages[0]
            st.success(f"**Message #1 — Legitimate Invoice from `{m0.sender_email}`**")
            st.text(mask_account_numbers_in_text(m0.active_body))
            st.info("Registered Payment Fingerprint for ABC Suppliers: Account `XXXXXXXX1234`, IFSC `TEST0001234`, Domain `abc.example`.")
        elif step.startswith("2."):
            m_last = pkg_abc.parsed_thread.messages[-1]
            st.error(f"**Message #{m_last.sequence_number} — Hijacked Reply in the SAME Trusted Thread!**")
            st.text(mask_account_numbers_in_text(m_last.active_body))
            st.warning("Notice the sender is STILL `accounts@abc.example`! Traditional sender checks alone can miss this attack.")
        elif step.startswith("3."):
            st.markdown("**Actual Pipeline Execution Stages:**")
            for s_line in pkg_abc.stage_log:
                st.write(f"✓ {s_line}")
            st.caption(f"Completed in **{pkg_abc.processing_time_ms:.2f} ms** with zero external AI API calls.")
        elif step.startswith("4."):
            gc, bc = st.columns([1, 1.3])
            with gc:
                st.plotly_chart(render_risk_gauge(pkg_abc.risk_result.risk_score, pkg_abc.risk_result.risk_category, theme=theme), width="stretch", key="demo_guided_gauge")
            with bc:
                st.plotly_chart(risk_breakdown_bar(pkg_abc.risk_result.score_breakdown, theme=theme), width="stretch", key="demo_guided_breakdown")
        elif step.startswith("5."):
            render_comparison_table(
                [
                    {
                        "field": row.field_name,
                        "verified": row.verified_value,
                        "previous": row.previous_email_value,
                        "latest": row.latest_email_value,
                        "status": row.status,
                    }
                    for row in pkg_abc.fp_comparison.rows
                ]
            )
            tl_msgs = [
                {
                    "sequence_number": m.sequence_number,
                    "sender_email": m.sender_email,
                    "recipient_email": m.recipient_email,
                    "subject": m.subject,
                    "sent_at": m.sent_at,
                    "masked_body": mask_account_numbers_in_text(m.active_body),
                    "masked_account": pkg_abc.extracted_by_seq[m.sequence_number].masked_account,
                    "ifsc_code": pkg_abc.extracted_by_seq[m.sequence_number].ifsc_code,
                    "payment_amount_minor_units": pkg_abc.extracted_by_seq[m.sequence_number].payment_amount_minor_units,
                    "currency": pkg_abc.extracted_by_seq[m.sequence_number].currency,
                    "invoice_number": pkg_abc.extracted_by_seq[m.sequence_number].invoice_number,
                    "is_redirection_intent": pkg_abc.nlp_by_seq[m.sequence_number].has_redirection_intent,
                }
                for m in pkg_abc.parsed_thread.messages
            ]
            render_email_timeline(tl_msgs, first_change_seq=pkg_abc.thread_comparison.first_change_message_seq)
        else:
            render_recommendation_box(
                pkg_abc.risk_result.risk_category,
                pkg_abc.risk_result.recommendation,
                pkg_abc.risk_result.verification_required,
            )
            st.markdown(
                "**Mandatory Analyst Action:** Hold the ₹2,00,000 payment, call ABC Suppliers using the "
                "previously trusted contact number stored in the Vendor Database (`+91-90000-00101`), "
                "record evidence in the Investigation Centre, and export a masked PDF report."
            )

with tab_compare:
    st.markdown("#### Side-by-Side Analysis Comparison: Genuine vs. Payment Diversion")
    sc_gen = next((s for s in all_scenarios if s["id"] == "scenario_genuine_abc"), None)
    sc_div = next((s for s in all_scenarios if s["id"] == "scenario_diversion_abc"), None)
    if sc_gen and sc_div:
        vid_abc = v_name_to_id.get("ABC Suppliers")
        p_gen = run_thread_analysis(raw_text=sc_gen["raw_thread"], vendor_id=vid_abc)
        p_div = run_thread_analysis(raw_text=sc_div["raw_thread"], vendor_id=vid_abc)
        cl, cr = st.columns(2, gap="large")
        with cl:
            st.markdown(f"##### ✓ {sc_gen['title']}")
            st.plotly_chart(render_risk_gauge(p_gen.risk_result.risk_score, p_gen.risk_result.risk_category, theme=theme), width="stretch", key="demo_cmp_gen_gauge")
            render_comparison_table(
                [
                    {"field": r.field_name, "verified": r.verified_value, "previous": r.previous_email_value, "latest": r.latest_email_value, "status": r.status}
                    for r in p_gen.fp_comparison.rows
                ]
            )
        with cr:
            st.markdown(f"##### ⚠ {sc_div['title']}")
            st.plotly_chart(render_risk_gauge(p_div.risk_result.risk_score, p_div.risk_result.risk_category, theme=theme), width="stretch", key="demo_cmp_div_gauge")
            render_comparison_table(
                [
                    {"field": r.field_name, "verified": r.verified_value, "previous": r.previous_email_value, "latest": r.latest_email_value, "status": r.status}
                    for r in p_div.fp_comparison.rows
                ]
            )

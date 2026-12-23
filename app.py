"""PayThread Guard — Entry Point: Landing Page & Authentication.

Problem Statement CS17: Detection of Payment Diversion in Business Email Threads
Tagline: Trust the conversation. Verify the transaction.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import streamlit as st

st.set_page_config(
    page_title="PayThread Guard — Detect Payment Fraud Before Money Moves",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

from components.sidebar import get_logo_svg, render_html, render_sidebar
from core.authentication import authenticate_user
from utils.validators import escape_html

user = render_sidebar()


def _launch_isolated_demo() -> None:
    """Create an isolated demonstration workspace session with synthetic records only."""
    demo_ws = f"demo_{uuid.uuid4().hex[:10]}"
    st.session_state["ptg_user"] = {
        "user_id": None,
        "full_name": "Demo Guest Analyst",
        "email": "demo@paythread.example",
        "role": "Finance Analyst",
        "is_active": True,
        "authenticated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "is_demo_session": True,
        "demo_workspace_id": demo_ws,
    }
    st.switch_page("pages/07_demo_lab.py")


# ---------------------------------------------------------------------------
# Hero Banner (Page 1 — Landing Page)
# ---------------------------------------------------------------------------
logo_big = get_logo_svg(72)
render_html(
    f"""
<div class="ptg-hero">
<div style="display:flex; align-items:center; gap:18px; flex-wrap:wrap;">
{logo_big}
<div>
<span class="ptg-badge-teal">JNTUK ZEITGEIST’26 &nbsp;•&nbsp; CS17</span>
<div style="font-size:0.9rem; color:#14B8A6; font-weight:700; margin-top:6px;">PAYTHREAD GUARD &nbsp;|&nbsp; TRUST THE CONVERSATION. VERIFY THE TRANSACTION.</div>
</div>
</div>
<h1 style="font-size:2.3rem; font-weight:800; margin:18px 0 10px 0; line-height:1.15;">Detect Payment Fraud Before Money Moves.</h1>
<p class="ptg-hero-sub" style="max-width:860px; margin-bottom:6px;">PayThread Guard analyzes complete business email conversations, detects unauthorized bank account and IFSC changes, verifies every instruction against independently verified vendor <strong>Payment Fingerprints</strong>, and generates explainable risk alerts before payment approval.</p>
<p style="font-size:0.92rem; color:#38BDF8; font-weight:600; margin-top:10px;">Core Concept: Do not just verify who sent the email. Verify what has changed in the conversation.</p>
</div>
"""
)

cta1, cta2, cta3 = st.columns([1.2, 1.2, 2.6])
with cta1:
    if user:
        if st.button("Open Security Dashboard", type="primary", width="stretch"):
            st.switch_page("pages/01_dashboard.py")
    else:
        if st.button("🚀 Launch Demo Workspace", type="primary", width="stretch"):
            _launch_isolated_demo()
with cta2:
    if user:
        if st.button("Analyze Email Thread", width="stretch"):
            st.switch_page("pages/02_email_analyzer.py")
    else:
        if st.button("🧪 Open Hackathon Demo Lab", width="stretch"):
            _launch_isolated_demo()

# ---------------------------------------------------------------------------
# Login Section (Page 2 — Authentication)
# ---------------------------------------------------------------------------
if not user:
    st.markdown("### 🔐 Sign In to PayThread Guard")
    login_col, info_col = st.columns([1.15, 1.35], gap="large")
    with login_col:
        with st.container(border=True):
            show_pw = st.checkbox("Show password", value=False, key="ptg_show_pw")
            with st.form("ptg_login_form", clear_on_submit=False):
                email_input = st.text_input("Email Address", placeholder="name@paythread.example")
                password_input = st.text_input(
                    "Password",
                    type="default" if show_pw else "password",
                    placeholder="Enter your password",
                )
                submitted = st.form_submit_button("Sign In", type="primary", width="stretch")
                if submitted:
                    auth_user, message = authenticate_user(email_input, password_input)
                    if auth_user:
                        st.session_state["ptg_user"] = auth_user
                        st.success("Authentication successful. Redirecting to Security Dashboard…")
                        st.switch_page("pages/01_dashboard.py")
                    else:
                        st.error(message)
            st.caption(
                "Security: Passwords are stored exclusively as salted bcrypt hashes. "
                "Repeated failed attempts trigger temporary account lockout. "
                "Initialize local development accounts via `python -m database.seed_data`."
            )
    with info_col:
        render_html(
            """
<div class="ptg-card">
<h4 style="margin-top:0;">Role-Based Access Control (Enforced in Backend)</h4>
<ul style="font-size:0.9rem; line-height:1.65; margin-bottom:8px;">
<li><strong>Administrator:</strong> Manage users, verified vendors, Payment Fingerprints, audit logs, and system settings.</li>
<li><strong>Finance Analyst:</strong> Upload/paste email threads, run risk analysis, compare Payment Fingerprints, raise verification requests, and download reports.</li>
<li><strong>Payment Approver:</strong> Review flagged requests, record independent verification via trusted channels, and approve or reject internally.</li>
</ul>
<div style="font-size:0.82rem; opacity:0.8;"><strong>Safety Notice:</strong> PayThread Guard never executes real financial transfers or connects to live bank accounts. Core detection runs 100% offline without external AI APIs.</div>
</div>
"""
        )
else:
    st.success(
        f"Signed in as **{user.get('full_name')}** (`{user.get('role')}`). "
        "Use the sidebar to navigate across the Security Dashboard, Email Analyzer, Vendors, Investigations, and Reports."
    )

st.markdown("---")

# ---------------------------------------------------------------------------
# Problem & Solution Overview
# ---------------------------------------------------------------------------
st.markdown("### Why Payment Diversion Defeats Traditional Email Filters")
p_col, s_col = st.columns(2, gap="large")
with p_col:
    render_html(
        """
<div class="ptg-card">
<h4 style="margin-top:0; color:#EF4444;">⚠ The Payment Diversion Threat (BEC)</h4>
<p style="font-size:0.92rem; line-height:1.6;">A genuine supplier sends an invoice for <strong>₹2,00,000</strong> to registered bank account ending in <code>1234</code>. Later in the <em>same trusted email thread</em>, a compromised account or spoofed look-alike requests urgent transfer to account ending in <code>9876</code>.</p>
<p style="font-size:0.9rem; line-height:1.6;">Because the email looks familiar and may even come from a legitimate compromised mailbox, spam filters and sender checks alone often fail to stop the fraud.</p>
</div>
"""
    )
with s_col:
    render_html(
        """
<div class="ptg-card">
<h4 style="margin-top:0; color:#14B8A6;">🛡️ The PayThread Guard Solution</h4>
<p style="font-size:0.92rem; line-height:1.6;">PayThread Guard tracks the entire email conversation, isolates quoted history, extracts normalized payment identifiers, and compares every request against a versioned, HMAC-SHA256 protected <strong>Payment Fingerprint</strong>.</p>
<p style="font-size:0.9rem; line-height:1.6;">Any unauthorized bank account, IFSC, beneficiary, or sender domain change generates an explainable <strong>0–100 risk score</strong> and triggers mandatory independent verification before money moves.</p>
</div>
"""
    )

st.markdown("### How It Works")
steps = st.columns(4)
step_items = [
    ("1. Parse Thread", "Reads pasted conversations or uploaded .txt/.eml files, safely strips HTML, and isolates quoted replies."),
    ("2. Extract Payment Data", "Regex & NLP extract normalized accounts (preserving leading zeros), IFSC, amounts, invoices, and urgency."),
    ("3. Verify Fingerprint", "Compares latest instructions against thread history and the vendor's active HMAC-SHA256 Payment Fingerprint."),
    ("4. Explain & Hold", "Computes weighted risk (0–100), enforces safety overrides, routes to investigation, and generates PDF/CSV reports."),
]
for col, (title, desc) in zip(steps, step_items):
    with col:
        render_html(
            f"""
<div class="ptg-kpi-card">
<div style="font-weight:700; font-size:0.96rem; margin-bottom:6px;">{escape_html(title)}</div>
<div style="font-size:0.84rem; opacity:0.85; line-height:1.45;">{escape_html(desc)}</div>
</div>
"""
        )

st.markdown("### Key Features & Business Benefits")
f1, f2, f3 = st.columns(3)
with f1:
    render_html(
        """
<div class="ptg-card">
<strong>🔐 Payment Fingerprint Innovation</strong><br/>
<span style="font-size:0.86rem; opacity:0.85;">Versioned HMAC-SHA256 representation of verified vendor payment identity. Incoming emails never overwrite baselines automatically.</span>
</div>
"""
    )
with f2:
    render_html(
        """
<div class="ptg-card">
<strong>📊 Explainable 0–100 Scoring</strong><br/>
<span style="font-size:0.86rem; opacity:0.85;">Clear indicator weights with quoted-history isolation, negation handling, and mandatory verification overrides independent of score.</span>
</div>
"""
    )
with f3:
    render_html(
        """
<div class="ptg-card">
<strong>🛡️ Human-in-the-Loop Workflow</strong><br/>
<span style="font-size:0.86rem; opacity:0.85;">Role-protected verification queue, trusted-channel checklists, separation of duties, masked PDF reports, and sanitized audit logs.</span>
</div>
"""
    )

st.caption(
    "Prototype Disclaimer: PayThread Guard is a JNTUK ZEITGEIST’26 hackathon cybersecurity prototype. "
    "Demo data uses reserved `.example` domains and fictional accounts. It does not guarantee fraud prevention "
    "or replace independent treasury controls."
)

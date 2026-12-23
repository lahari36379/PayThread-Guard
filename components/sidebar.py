"""Theme tokens, CSS injector, logo helper, and shared sidebar navigation."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import streamlit as st

from core.authentication import is_session_expired, logout_user
from core.authorization import has_permission
from database.seed_data import seed_all
from utils.validators import escape_html

LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "logo.svg"


def get_theme_tokens(theme: str = "dark") -> Dict[str, str]:
    """Return consistent high-contrast color tokens for dark or light mode."""
    if theme == "light":
        return {
            "mode": "light",
            "bg": "#F1F5F9",
            "bg_secondary": "#FFFFFF",
            "card": "#FFFFFF",
            "card_elevated": "#F8FAFC",
            "accent": "#0D9488",
            "accent_2": "#2563EB",
            "text": "#0F172A",
            "text_muted": "#475569",
            "border": "rgba(15, 23, 42, 0.14)",
            "success": "#16A34A",
            "warning": "#D97706",
            "danger": "#DC2626",
            "input_bg": "#FFFFFF",
            "sidebar_bg": "#0F172A",
            "sidebar_text": "#F8FAFC",
            "sidebar_muted": "#94A3B8",
            "plotly_template": "plotly_white",
            "hero_grad": "linear-gradient(135deg, #0B1220 0%, #172235 60%, #0D3B46 100%)",
            "hero_text": "#F8FAFC",
            "hero_muted": "#CBD5E1",
        }
    return {
        "mode": "dark",
        "bg": "#0B1220",
        "bg_secondary": "#111827",
        "card": "#172235",
        "card_elevated": "#1E2D45",
        "accent": "#14B8A6",
        "accent_2": "#3B82F6",
        "text": "#F8FAFC",
        "text_muted": "#94A3B8",
        "border": "rgba(148, 163, 184, 0.20)",
        "success": "#22C55E",
        "warning": "#F59E0B",
        "danger": "#EF4444",
        "input_bg": "#0F172A",
        "sidebar_bg": "#0F172A",
        "sidebar_text": "#F8FAFC",
        "sidebar_muted": "#94A3B8",
        "plotly_template": "plotly_dark",
        "hero_grad": "linear-gradient(135deg, #0B1220 0%, #132238 55%, #0F3B42 100%)",
        "hero_text": "#F8FAFC",
        "hero_muted": "#94A3B8",
    }


def render_html(html_content: str) -> None:
    """Render HTML cleanly without Markdown treating 4-space indented lines as code blocks."""
    cleaned = "\n".join(line.lstrip() for line in html_content.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


def get_logo_svg(size: int = 44) -> str:
    if LOGO_PATH.exists():
        svg = LOGO_PATH.read_text(encoding="utf-8")
        svg = svg.replace('width="120" height="120"', f'width="{size}" height="{size}"')
        # Collapse whitespace/newlines so embedded SVG never triggers Markdown code blocks
        return " ".join(svg.split())
    return ""


def get_current_theme() -> str:
    if "ptg_theme" not in st.session_state:
        st.session_state["ptg_theme"] = "dark"
    return st.session_state["ptg_theme"]


def inject_theme_css(theme: Optional[str] = None) -> Dict[str, str]:
    """Inject responsive dark/light enterprise SOC styling with strong contrast."""
    mode = theme or get_current_theme()
    t = get_theme_tokens(mode)

    css = f"""
    <style>
      /* Base app surface */
      .stApp {{
        background-color: {t['bg']} !important;
        color: {t['text']} !important;
        font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
      }}
      [data-testid="stHeader"] {{
        background: transparent !important;
      }}
      .main .block-container {{
        padding-top: 1.5rem;
        padding-bottom: 3rem;
        padding-left: 1.6rem;
        padding-right: 1.6rem;
        max-width: 1400px;
      }}
      /* Typography contrast */
      h1, h2, h3, h4, h5, h6, p, label, li, span, div {{
        color: {t['text']};
      }}
      .ptg-muted, [data-testid="stCaptionContainer"], .stCaption {{
        color: {t['text_muted']} !important;
      }}
      /* Sidebar always sleek dark SOC slate */
      section[data-testid="stSidebar"] {{
        background-color: {t['sidebar_bg']} !important;
        border-right: 1px solid rgba(148, 163, 184, 0.16);
      }}
      section[data-testid="stSidebar"] * {{
        color: {t['sidebar_text']} !important;
      }}
      section[data-testid="stSidebar"] [data-testid="stSidebarNav"] {{
        display: none !important;
      }}
      /* Inputs, textareas, selects readable in BOTH themes */
      .stTextInput input, .stTextArea textarea, .stNumberInput input,
      [data-baseweb="select"] > div, [data-baseweb="input"] input {{
        background-color: {t['input_bg']} !important;
        color: {t['text']} !important;
        border: 1px solid {t['border']} !important;
        border-radius: 10px !important;
      }}
      [data-baseweb="popover"] li, [data-baseweb="menu"] div {{
        background-color: {t['card']} !important;
        color: {t['text']} !important;
      }}
      /* Buttons */
      .stButton > button, .stDownloadButton > button {{
        border-radius: 10px !important;
        font-weight: 600 !important;
        border: 1px solid {t['border']} !important;
        transition: transform 0.12s ease, border-color 0.15s ease;
      }}
      .stButton > button[kind="primary"] {{
        background: linear-gradient(135deg, {t['accent']} 0%, {t['accent_2']} 100%) !important;
        color: #FFFFFF !important;
        border: none !important;
      }}
      .stButton > button:hover {{
        border-color: {t['accent']} !important;
      }}
      /* Metric cards */
      [data-testid="stMetric"] {{
        background: {t['card']} !important;
        border: 1px solid {t['border']} !important;
        border-radius: 14px !important;
        padding: 14px 18px !important;
      }}
      [data-testid="stMetricLabel"] * {{
        color: {t['text_muted']} !important;
        font-size: 0.82rem !important;
      }}
      [data-testid="stMetricValue"] * {{
        color: {t['text']} !important;
        font-weight: 700 !important;
      }}
      /* Tabs & Expanders */
      [data-testid="stExpander"] {{
        background: {t['card']} !important;
        border: 1px solid {t['border']} !important;
        border-radius: 12px !important;
      }}
      button[data-baseweb="tab"] {{
        color: {t['text_muted']} !important;
        font-weight: 600 !important;
      }}
      button[data-baseweb="tab"][aria-selected="true"] {{
        color: {t['accent']} !important;
      }}
      /* Dataframes & tables */
      [data-testid="stDataFrame"], .stTable {{
        border: 1px solid {t['border']} !important;
        border-radius: 12px !important;
        overflow: hidden;
      }}
      /* Custom PayThread cards & badges */
      .ptg-card {{
        background: {t['card']};
        border: 1px solid {t['border']};
        border-radius: 14px;
        padding: 18px 20px;
        margin-bottom: 12px;
      }}
      .ptg-kpi-card {{
        background: {t['card']};
        border: 1px solid {t['border']};
        border-top: 3px solid {t['accent']};
        border-radius: 14px;
        padding: 16px 18px;
        height: 100%;
      }}
      .ptg-kpi-label {{
        color: {t['text_muted']} !important;
        font-size: 0.72rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.03em;
        margin-bottom: 6px;
        word-break: normal;
        overflow-wrap: break-word;
        line-height: 1.25;
      }}
      .ptg-kpi-value {{
        color: {t['text']} !important;
        font-size: 1.65rem;
        font-weight: 700;
        line-height: 1.2;
      }}
      .ptg-kpi-sub {{
        color: {t['text_muted']} !important;
        font-size: 0.76rem;
        margin-top: 4px;
      }}
      .ptg-hero {{
        background: {t['hero_grad']};
        border: 1px solid rgba(20, 184, 166, 0.35);
        border-radius: 18px;
        padding: 36px 34px;
        margin-bottom: 24px;
      }}
      .ptg-hero h1, .ptg-hero h2, .ptg-hero p, .ptg-hero span {{
        color: {t['hero_text']} !important;
      }}
      .ptg-hero-sub {{
        color: {t['hero_muted']} !important;
        font-size: 1.05rem;
        line-height: 1.55;
      }}
      .ptg-badge-low {{
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700;
        background: rgba(34, 197, 94, 0.16); color: {t['success']} !important;
        border: 1px solid rgba(34, 197, 94, 0.45);
      }}
      .ptg-badge-med {{
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700;
        background: rgba(245, 158, 11, 0.16); color: {t['warning']} !important;
        border: 1px solid rgba(245, 158, 11, 0.45);
      }}
      .ptg-badge-high {{
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700;
        background: rgba(239, 68, 68, 0.16); color: {t['danger']} !important;
        border: 1px solid rgba(239, 68, 68, 0.45);
      }}
      .ptg-badge-info {{
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700;
        background: rgba(59, 130, 246, 0.16); color: {t['accent_2']} !important;
        border: 1px solid rgba(59, 130, 246, 0.45);
      }}
      .ptg-badge-teal {{
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.76rem; font-weight: 700;
        background: rgba(20, 184, 166, 0.16); color: {t['accent']} !important;
        border: 1px solid rgba(20, 184, 166, 0.45);
      }}
      .ptg-timeline-card {{
        background: {t['card']};
        border: 1px solid {t['border']};
        border-radius: 12px;
        padding: 14px 16px;
        margin-bottom: 12px;
      }}
      .ptg-timeline-danger {{
        border-left: 5px solid {t['danger']} !important;
      }}
      .ptg-timeline-safe {{
        border-left: 5px solid {t['success']} !important;
      }}
      .ptg-timeline-info {{
        border-left: 5px solid {t['accent_2']} !important;
      }}
      .ptg-timeline-warn {{
        border-left: 5px solid {t['warning']} !important;
      }}
      .ptg-comp-table {{
        width: 100%; border-collapse: collapse; font-size: 0.88rem;
        background: {t['card']}; border-radius: 12px; overflow: hidden;
        border: 1px solid {t['border']};
      }}
      .ptg-comp-table th {{
        background: {t['bg_secondary']}; color: {t['text_muted']} !important;
        text-align: left; padding: 10px 12px; font-weight: 700;
        border-bottom: 1px solid {t['border']};
      }}
      .ptg-comp-table td {{
        padding: 10px 12px; color: {t['text']} !important;
        border-bottom: 1px solid {t['border']};
      }}
      .ptg-demo-banner {{
        background: rgba(59, 130, 246, 0.14);
        border: 1px solid rgba(59, 130, 246, 0.45);
        border-radius: 10px;
        padding: 10px 14px;
        margin-bottom: 14px;
        font-size: 0.88rem;
      }}
      @media (max-width: 768px) {{
        .ptg-hero {{ padding: 22px 18px; }}
        .ptg-kpi-value {{ font-size: 1.35rem; }}
      }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)
    return t


def ensure_db_ready() -> None:
    """Initialize SQLite schema and synthetic seed data once per server process."""
    if not st.session_state.get("_ptg_db_bootstrapped"):
        seed_all()
        st.session_state["_ptg_db_bootstrapped"] = True


def get_current_user() -> Optional[Dict[str, Any]]:
    user = st.session_state.get("ptg_user")
    if user and not user.get("is_demo_session") and is_session_expired(user):
        st.session_state.pop("ptg_user", None)
        st.warning("Your session expired due to inactivity. Please log in again.")
        return None
    return user


def get_active_workspace() -> str:
    user = st.session_state.get("ptg_user")
    if user and user.get("is_demo_session"):
        return str(user.get("demo_workspace_id") or "demo_session")
    return "main"


def render_sidebar() -> Optional[Dict[str, Any]]:
    """Render the custom PayThread Guard SOC sidebar navigation."""
    ensure_db_ready()
    tokens = inject_theme_css()
    user = get_current_user()

    with st.sidebar:
        logo_html = get_logo_svg(40)
        render_html(
            f"""
<div style="display:flex; align-items:center; gap:10px; padding:4px 0 12px 0;">
{logo_html}
<div>
<div style="font-size:1.08rem; font-weight:800; color:#F8FAFC; line-height:1.15;">PayThread Guard</div>
<div style="font-size:0.70rem; color:#14B8A6; font-weight:600; letter-spacing:0.03em;">CS17 • PAYMENT SECURITY</div>
</div>
</div>
"""
        )
        st.markdown("<hr style='margin:0 0 12px 0; border-color:rgba(148,163,184,0.2);'/>", unsafe_allow_html=True)

        # Navigation links
        st.page_link("app.py", label="🏠 Home / Login")
        if user:
            st.page_link("pages/01_dashboard.py", label="📊 Security Dashboard")
            st.page_link("pages/02_email_analyzer.py", label="🔍 Email Thread Analyzer")
            st.page_link("pages/03_vendors.py", label="🏢 Verified Vendors")
            st.page_link("pages/04_investigations.py", label="🛡️ Investigation Centre")
            st.page_link("pages/05_reports.py", label="📄 Reports & History")
            if has_permission(user, "view_audit_logs"):
                st.page_link("pages/06_audit_logs.py", label="📋 Audit Logs")
            st.page_link("pages/07_demo_lab.py", label="🧪 Hackathon Demo Lab")
            st.page_link("pages/08_system_evaluation.py", label="📈 System Evaluation")
            if has_permission(user, "manage_settings") or has_permission(user, "manage_users"):
                st.page_link("pages/09_settings.py", label="⚙️ Settings & Users")
        else:
            st.page_link("pages/07_demo_lab.py", label="🧪 Hackathon Demo Lab")
            st.page_link("pages/08_system_evaluation.py", label="📈 System Evaluation")

        st.markdown("<hr style='margin:14px 0 12px 0; border-color:rgba(148,163,184,0.2);'/>", unsafe_allow_html=True)

        # Theme switcher
        cur_theme = get_current_theme()
        toggle_label = "☀️ Switch to Light Mode" if cur_theme == "dark" else "🌙 Switch to Dark Mode"
        if st.button(toggle_label, width="stretch", key="ptg_theme_toggle"):
            st.session_state["ptg_theme"] = "light" if cur_theme == "dark" else "dark"
            st.rerun()

        if user:
            mode_tag = "DEMO WORKSPACE" if user.get("is_demo_session") else user.get("role", "User")
            render_html(
                f"""
<div style="margin-top:12px; padding:10px 12px; border-radius:10px; background:rgba(255,255,255,0.06); border:1px solid rgba(148,163,184,0.2);">
<div style="font-size:0.86rem; font-weight:700; color:#F8FAFC;">{escape_html(user.get('full_name', ''))}</div>
<div style="font-size:0.74rem; color:#14B8A6; font-weight:600; margin-top:2px;">{escape_html(mode_tag)}</div>
</div>
"""
            )
            if st.button("🚪 Logout", width="stretch", key="ptg_logout_btn"):
                logout_user(user)
                st.session_state.pop("ptg_user", None)
                st.switch_page("app.py")
        else:
            st.caption("Prototype • Synthetic Data Ready")

    if user and user.get("is_demo_session"):
        render_html(
            """
<div class="ptg-demo-banner">
<strong>🧪 Isolated Demo Workspace Active:</strong> You are exploring synthetic data (<code>.example</code> domains). Changes here are isolated from main records.
</div>
"""
        )

    return user


def require_login(page_title: str = "PayThread Guard") -> Dict[str, Any]:
    """Ensure a user or isolated demo session is active before showing protected pages."""
    user = render_sidebar()
    if not user:
        st.warning(f"Please sign in or launch the isolated Demo Workspace from the Home page to access {page_title}.")
        col1, col2 = st.columns([1, 3])
        with col1:
            if st.button("Go to Login / Home", type="primary", width="stretch"):
                st.switch_page("app.py")
        st.stop()
    return user

"""Reusable alert badges, KPI cards, and recommendation callouts."""

from __future__ import annotations

import streamlit as st

from components.sidebar import render_html
from utils.validators import escape_html


def risk_badge_html(category: str) -> str:
    if category == "High Risk":
        return '<span class="ptg-badge-high">High Risk</span>'
    if category == "Medium Risk":
        return '<span class="ptg-badge-med">Medium Risk</span>'
    return '<span class="ptg-badge-low">Low Risk</span>'


def kpi_card(label: str, value: str, subtitle: str = "", accent_color: str = "#14B8A6") -> None:
    render_html(
        f"""
<div class="ptg-kpi-card" style="border-top-color:{accent_color};">
<div class="ptg-kpi-label">{escape_html(label)}</div>
<div class="ptg-kpi-value">{escape_html(value)}</div>
<div class="ptg-kpi-sub">{escape_html(subtitle)}</div>
</div>
"""
    )


def render_recommendation_box(category: str, recommendation: str, verification_required: bool) -> None:
    if category == "High Risk":
        st.error(f"**Recommended Action (Hold Payment):** {recommendation}")
    elif category == "Medium Risk" or verification_required:
        st.warning(f"**Recommended Action (Verify Before Approval):** {recommendation}")
    else:
        st.success(f"**Recommended Action (Routine Review):** {recommendation}")

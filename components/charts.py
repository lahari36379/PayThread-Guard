"""Interactive Plotly charts for PayThread Guard dashboard, results, and evaluation."""

from __future__ import annotations

from typing import Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from components.sidebar import get_theme_tokens


def _apply_theme(fig: go.Figure, t: Dict[str, str], height: int = 300) -> go.Figure:
    fig.update_layout(
        template=t["plotly_template"],
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=t["text"]),
        legend=dict(font=dict(color=t["text"])),
        margin=dict(l=20, r=28, t=44, b=24),
        height=height,
    )
    fig.update_xaxes(color=t["text_muted"], gridcolor=t["border"], automargin=True)
    fig.update_yaxes(color=t["text_muted"], gridcolor=t["border"], automargin=True)
    return fig


def risk_breakdown_bar(score_breakdown: Dict[str, int], theme: str = "dark") -> go.Figure:
    """Horizontal bar chart explaining each weighted indicator's contribution."""
    t = get_theme_tokens(theme)
    short_map = {
        "Bank account mismatch": "Account Mismatch",
        "IFSC mismatch": "IFSC Mismatch",
        "Sender domain mismatch": "Domain Mismatch",
        "Urgent payment language": "Urgent Language",
        "Unexpected payment instruction change": "Instruction Change",
    }
    items = list(score_breakdown.items())
    labels = [short_map.get(k, k) for k, _ in items]
    vals = [v for _, v in items]
    colors_list = [t["danger"] if v >= 30 else t["warning"] if v >= 15 else t["accent"] if v > 0 else t["border"] for v in vals]

    fig = go.Figure(
        go.Bar(
            x=vals,
            y=labels,
            orientation="h",
            marker=dict(color=colors_list),
            text=[f"+{v}" if v > 0 else "0" for v in vals],
            textposition="outside",
            textfont=dict(color=t["text"]),
        )
    )
    fig.update_layout(title="Risk Score Contribution", xaxis_range=[0, 50])
    return _apply_theme(fig, t, height=260)


def risk_distribution_donut(counts: Dict[str, int], theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    labels = ["Low Risk", "Medium Risk", "High Risk"]
    values = [counts.get(k, 0) for k in labels]
    fig = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.58,
            marker=dict(colors=[t["success"], t["warning"], t["danger"]]),
            textinfo="label+value",
            textfont=dict(color=t["text"]),
        )
    )
    fig.update_layout(title="Risk Distribution")
    return _apply_theme(fig, t, height=290)


def activity_over_time_chart(df: pd.DataFrame, theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    if df.empty:
        return go.Figure()
    grouped = df.groupby(["date", "risk_category"]).size().reset_index(name="count")
    fig = px.bar(
        grouped,
        x="date",
        y="count",
        color="risk_category",
        title="Email Analysis Activity Over Time",
        color_discrete_map={
            "Low Risk": t["success"],
            "Medium Risk": t["warning"],
            "High Risk": t["danger"],
        },
        barmode="stack",
    )
    return _apply_theme(fig, t, height=290)


def indicator_frequency_chart(freq_rows: List[Dict[str, object]], theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    if not freq_rows:
        return go.Figure()
    df = pd.DataFrame(freq_rows)
    fig = px.bar(
        df,
        x="count",
        y="indicator_type",
        orientation="h",
        title="Fraud Indicator Frequency",
        color_discrete_sequence=[t["accent"]],
        text="count",
    )
    fig.update_traces(textposition="outside", textfont=dict(color=t["text"]))
    return _apply_theme(fig, t, height=280)


def vendor_suspicious_chart(df: pd.DataFrame, theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    flagged = df[df["risk_category"].isin(["Medium Risk", "High Risk"])]
    if flagged.empty:
        return go.Figure()
    grouped = flagged.groupby("vendor_name").size().reset_index(name="flagged_count")
    grouped = grouped.sort_values("flagged_count", ascending=True).tail(10)
    fig = px.bar(
        grouped,
        x="flagged_count",
        y="vendor_name",
        orientation="h",
        title="Vendor-Wise Flagged Activity (Med / High)",
        color_discrete_sequence=[t["accent_2"]],
        text="flagged_count",
    )
    fig.update_traces(textposition="outside", textfont=dict(color=t["text"]))
    return _apply_theme(fig, t, height=280)


def verification_status_chart(df: pd.DataFrame, theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    if df.empty:
        return go.Figure()
    grouped = df.groupby("verification_status").size().reset_index(name="count")
    fig = px.bar(
        grouped,
        x="verification_status",
        y="count",
        title="Verification Workflow Status",
        color_discrete_sequence=[t["accent"]],
        text="count",
    )
    fig.update_traces(textposition="outside", textfont=dict(color=t["text"]))
    return _apply_theme(fig, t, height=280)


def confusion_matrix_heatmap(tp: int, fp: int, fn: int, tn: int, theme: str = "dark") -> go.Figure:
    t = get_theme_tokens(theme)
    z = [[tn, fp], [fn, tp]]
    text = [[f"TN: {tn}", f"FP: {fp}"], [f"FN: {fn}", f"TP: {tp}"]]
    fig = go.Figure(
        data=go.Heatmap(
            z=z,
            x=["Pred: Routine", "Pred: Review"],
            y=["Actual: Routine", "Actual: Review"],
            text=text,
            texttemplate="%{text}",
            textfont=dict(size=15, color="#FFFFFF"),
            colorscale=[[0, "#172235"], [0.5, "#0D9488"], [1, "#14B8A6"]],
            showscale=False,
        )
    )
    fig.update_layout(title="Confusion Matrix (Synthetic)")
    return _apply_theme(fig, t, height=300)

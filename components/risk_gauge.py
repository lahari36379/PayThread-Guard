"""Plotly risk score gauge component."""

from __future__ import annotations

import plotly.graph_objects as go

from components.sidebar import get_theme_tokens


def render_risk_gauge(score: int, category: str, theme: str = "dark") -> go.Figure:
    """Create a dynamic 0–100 risk score gauge chart matching theme contrast."""
    t = get_theme_tokens(theme)
    s = max(0, min(100, int(score)))
    bar_color = t["success"] if s <= 29 else t["warning"] if s <= 59 else t["danger"]

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=s,
            number={"suffix": "/100", "font": {"size": 34, "color": t["text"]}},
            title={"text": f"<b>{category}</b>", "font": {"size": 16, "color": bar_color}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": t["text_muted"], "tickfont": {"color": t["text_muted"]}},
                "bar": {"color": bar_color, "thickness": 0.28},
                "bgcolor": t["card"],
                "borderwidth": 1,
                "bordercolor": t["border"],
                "steps": [
                    {"range": [0, 29], "color": "rgba(34, 197, 94, 0.18)"},
                    {"range": [29, 59], "color": "rgba(245, 158, 11, 0.18)"},
                    {"range": [59, 100], "color": "rgba(239, 68, 68, 0.18)"},
                ],
                "threshold": {
                    "line": {"color": t["text"], "width": 3},
                    "thickness": 0.78,
                    "value": s,
                },
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": t["text"]},
        margin=dict(l=18, r=18, t=42, b=10),
        height=245,
    )
    return fig

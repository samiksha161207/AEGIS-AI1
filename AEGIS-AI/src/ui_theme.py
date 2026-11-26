"""Shared cybersecurity dark-navy UI theme, CSS styling, metric cards, and Plotly layout."""

from __future__ import annotations

from typing import Optional

import plotly.graph_objects as go
import streamlit as st

from config import APP_FULL_NAME, APP_NAME, THEME_COLORS


def apply_aegis_theme(page_title: str = APP_NAME, page_icon: str = "🛡️") -> None:
    """Configure page metadata and inject custom deep-navy cybersecurity CSS."""
    st.set_page_config(
        page_title=f"{page_title} | {APP_NAME}",
        page_icon=page_icon,
        layout="wide",
        initial_sidebar_state="expanded",
    )

    css = f"""
    <style>
        /* Main application canvas */
        .stApp {{
            background: radial-gradient(circle at 15% 10%, #0D1B3E 0%, {THEME_COLORS['bg_primary']} 55%, #030611 100%);
            color: {THEME_COLORS['text_primary']};
        }}

        /* Sidebar */
        section[data-testid="stSidebar"] {{
            background: linear-gradient(180deg, #070E22 0%, #0B132B 100%);
            border-right: 1px solid {THEME_COLORS['border']};
        }}
        section[data-testid="stSidebar"] * {{
            color: {THEME_COLORS['text_primary']};
        }}

        /* Headers */
        h1, h2, h3, h4 {{
            color: {THEME_COLORS['text_primary']} !important;
            letter-spacing: 0.02em;
        }}

        /* Subtle glowing divider */
        .aegis-banner {{
            background: linear-gradient(135deg, rgba(11, 19, 43, 0.96) 0%, rgba(17, 29, 60, 0.92) 100%);
            border: 1px solid rgba(0, 168, 255, 0.35);
            border-left: 4px solid {THEME_COLORS['accent_cyan']};
            border-radius: 12px;
            padding: 1.15rem 1.4rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 8px 28px rgba(0, 10, 30, 0.55);
        }}
        .aegis-banner-title {{
            font-size: 1.55rem;
            font-weight: 700;
            color: {THEME_COLORS['text_primary']};
            margin: 0;
        }}
        .aegis-banner-sub {{
            font-size: 0.92rem;
            color: {THEME_COLORS['accent_cyan']};
            margin-top: 0.25rem;
        }}

        /* Metric KPI cards */
        .aegis-kpi-card {{
            background: linear-gradient(160deg, {THEME_COLORS['bg_card']} 0%, {THEME_COLORS['bg_panel']} 100%);
            border: 1px solid {THEME_COLORS['border']};
            border-top: 3px solid {THEME_COLORS['accent_electric']};
            border-radius: 10px;
            padding: 0.95rem 1.1rem;
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.35);
            margin-bottom: 0.6rem;
        }}
        .aegis-kpi-label {{
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: {THEME_COLORS['text_muted']};
        }}
        .aegis-kpi-value {{
            font-size: 1.65rem;
            font-weight: 700;
            color: {THEME_COLORS['text_primary']};
            margin-top: 0.2rem;
        }}
        .aegis-kpi-delta {{
            font-size: 0.8rem;
            color: {THEME_COLORS['accent_cyan']};
            margin-top: 0.15rem;
        }}

        /* Advisory / Status badge */
        .aegis-badge {{
            display: inline-block;
            padding: 0.28rem 0.72rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            border: 1px solid rgba(0, 245, 212, 0.45);
            background: rgba(0, 245, 212, 0.10);
            color: {THEME_COLORS['accent_cyan']};
        }}

        /* Dataframes & inputs */
        div[data-testid="stMetric"] {{
            background: {THEME_COLORS['bg_card']};
            border: 1px solid {THEME_COLORS['border']};
            border-radius: 10px;
            padding: 0.75rem 1rem;
        }}
        div.stButton > button {{
            background: linear-gradient(90deg, #0077B6 0%, #00A8FF 100%);
            color: #FFFFFF;
            border: 1px solid rgba(0, 245, 212, 0.4);
            border-radius: 8px;
            font-weight: 600;
        }}
        div.stButton > button:hover {{
            border-color: {THEME_COLORS['accent_cyan']};
            box-shadow: 0 0 14px rgba(0, 168, 255, 0.45);
        }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)

    with st.sidebar:
        st.markdown(
            f"""
            <div style="padding: 0.4rem 0 0.9rem 0; border-bottom: 1px solid {THEME_COLORS['border']}; margin-bottom: 0.8rem;">
                <div style="font-size:1.35rem; font-weight:800; color:{THEME_COLORS['accent_cyan']}; letter-spacing:0.06em;">
                    AEGIS AI
                </div>
                <div style="font-size:0.76rem; color:{THEME_COLORS['text_muted']}; line-height:1.35;">
                    {APP_FULL_NAME}
                </div>
                <div style="margin-top:0.55rem;">
                    <span class="aegis-badge">ISOLATED ADVISORY MODE</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_page_header(title: str, subtitle: str) -> None:
    """Render a consistent cybersecurity header banner."""
    st.markdown(
        f"""
        <div class="aegis-banner">
            <div class="aegis-banner-title">{title}</div>
            <div class="aegis-banner-sub">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str, delta: Optional[str] = None, accent_color: Optional[str] = None) -> None:
    """Render a styled cybersecurity metric card."""
    border_top = accent_color or THEME_COLORS["accent_electric"]
    delta_html = f'<div class="aegis-kpi-delta">{delta}</div>' if delta else ""
    st.markdown(
        f"""
        <div class="aegis-kpi-card" style="border-top-color: {border_top};">
            <div class="aegis-kpi-label">{label}</div>
            <div class="aegis-kpi-value">{value}</div>
            {delta_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_plotly_figure(fig: go.Figure, title: str = "", height: int = 360) -> go.Figure:
    """Apply consistent dark-navy transparent styling to Plotly charts."""
    fig.update_layout(
        title=dict(text=title, font=dict(color=THEME_COLORS["text_primary"], size=15)),
        height=height,
        paper_bgcolor="rgba(11, 19, 43, 0.65)",
        plot_bgcolor="rgba(5, 10, 24, 0.55)",
        font=dict(color=THEME_COLORS["text_primary"]),
        margin=dict(l=40, r=25, t=48, b=40),
        xaxis=dict(gridcolor="rgba(30, 58, 95, 0.45)", zerolinecolor="rgba(30, 58, 95, 0.6)"),
        yaxis=dict(gridcolor="rgba(30, 58, 95, 0.45)", zerolinecolor="rgba(30, 58, 95, 0.6)"),
        legend=dict(bgcolor="rgba(11, 19, 43, 0.7)", bordercolor=THEME_COLORS["border"], borderwidth=1),
    )
    return fig

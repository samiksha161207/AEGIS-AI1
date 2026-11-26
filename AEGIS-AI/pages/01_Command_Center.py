"""Command Center - Live Security Dashboard for AEGIS AI."""

from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config import EVALUATION_REPORT_FILENAME, MODEL_BUNDLE_FILENAME, MODELS_DIR
from src.evaluation import load_evaluation_report
from src.history import fetch_detection_history, get_dashboard_summary
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header, style_plotly_figure

apply_aegis_theme(page_title="Command Center", page_icon="📡")

render_page_header(
    title="📡 Security Command Center",
    subtitle="Live Cybersecurity Posture, Telemetry Metrics, and Active Event Stream",
)

summary = get_dashboard_summary()
model_exists = (MODELS_DIR / MODEL_BUNDLE_FILENAME).exists()
eval_report = load_evaluation_report()

# Top KPI row
c1, c2, c3, c4, c5 = st.columns(5)
with c1:
    render_kpi_card("Total Analyzed", f"{summary['total_records_analyzed']:,}", "Logged network flows", "#00A8FF")
with c2:
    render_kpi_card("Benign Traffic", f"{summary['benign_records']:,}", "Verified legitimate", "#10B981")
with c3:
    render_kpi_card("Suspicious Traffic", f"{summary['suspicious_records']:,}", "Flagged / triaged", "#EF4444")
with c4:
    render_kpi_card("Anomaly Rate", f"{summary['mean_anomaly_percentage']:.1f}%", "Isolation Forest score", "#F59E0B")
with c5:
    status_text = "READY" if model_exists else "NO MODEL"
    status_color = "#00F5D4" if model_exists else "#94A3B8"
    acc_sub = f"Acc: {eval_report.get('accuracy', 0.0) * 100:.1f}%" if model_exists and eval_report else "Needs Training"
    render_kpi_card("Model Status", status_text, acc_sub, status_color)

history_df = summary["history_df"]

if history_df.empty:
    st.info("ℹ️ **Honest Empty State**: No detection events recorded yet. Run a detection session in **05 Live Detection** to populate live telemetry charts.")
else:
    col_left, col_right = st.columns(2)

    with col_left:
        # Attack class distribution
        class_counts = history_df["predicted_class"].value_counts().reset_index()
        class_counts.columns = ["Class", "Count"]
        fig_pie = px.pie(
            class_counts,
            names="Class",
            values="Count",
            title="Classification Distribution (Events)",
            hole=0.45,
            color_discrete_sequence=["#10B981", "#EF4444", "#F59E0B", "#00A8FF", "#8B5CF6"],
        )
        st.plotly_chart(style_plotly_figure(fig_pie, height=340), use_container_width=True)

    with col_right:
        # Risk level distribution
        risk_counts = history_df["risk_level"].value_counts().reset_index()
        risk_counts.columns = ["Risk Level", "Count"]
        fig_bar = px.bar(
            risk_counts,
            x="Risk Level",
            y="Count",
            title="Triage Risk-Level Breakdown",
            color="Risk Level",
            color_discrete_map={"LOW": "#10B981", "MODERATE": "#F59E0B", "ELEVATED": "#F97316", "HIGH": "#EF4444"},
        )
        st.plotly_chart(style_plotly_figure(fig_bar, height=340), use_container_width=True)

    st.subheader("📋 Recent Detection & Mitigation Stream")
    st.dataframe(
        history_df[["timestamp_utc", "source", "record_count", "predicted_class", "confidence", "anomaly_result", "flashcrowd_assessment", "risk_level", "recommendation"]].head(15),
        use_container_width=True,
    )

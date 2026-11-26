"""AEGIS AI - Adaptive Explainable Guardian for Intelligent Security.

Main Entrypoint and Application Router.
"""

from pathlib import Path
import streamlit as st

from config import APP_FULL_NAME, APP_NAME, APP_VERSION
from src.history import get_dashboard_summary, init_db
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header

# Initialize database
init_db()

# Page configuration and theme
apply_aegis_theme(page_title="Overview", page_icon="🛡️")

render_page_header(
    title=f"🛡️ {APP_NAME} — Enterprise Security Portal",
    subtitle=f"{APP_FULL_NAME} (v{APP_VERSION}) | Real-Time DDoS Detection, Flash-Crowd Triage & Mitigation Advisor",
)

st.markdown(
    """
    <div style="background: rgba(11, 19, 43, 0.7); border: 1px solid #1E3A5F; border-radius: 12px; padding: 1.5rem; margin-bottom: 1.8rem;">
        <h3 style="color: #00F5D4; margin-top: 0;">System Status: Active & Operational</h3>
        <p style="color: #F8FAFC; font-size: 1.05rem; line-height: 1.6;">
            Welcome to <strong>AEGIS AI</strong>. Designed specifically for online banking, payment infrastructure,
            and critical fintech services. AEGIS AI leverages dual-engine intelligence: an <strong>XGBoost Multiclass Classifier</strong>
            for known attack vectors (SYN, UDP, DNS) and an <strong>Isolation Forest Anomaly Detector</strong> trained strictly on baseline benign traffic.
        </p>
        <div style="display: flex; gap: 1rem; flex-wrap: wrap; margin-top: 1rem;">
            <span style="background: rgba(0, 168, 255, 0.15); border: 1px solid #00A8FF; padding: 0.35rem 0.8rem; border-radius: 6px; font-size: 0.85rem; color: #38BDF8;">
                ✓ Safe Isolated Testing Mode
            </span>
            <span style="background: rgba(0, 245, 212, 0.15); border: 1px solid #00F5D4; padding: 0.35rem 0.8rem; border-radius: 6px; font-size: 0.85rem; color: #00F5D4;">
                ✓ FlashCrowd vs DDoS Discriminator
            </span>
            <span style="background: rgba(245, 158, 11, 0.15); border: 1px solid #F59E0B; padding: 0.35rem 0.8rem; border-radius: 6px; font-size: 0.85rem; color: #FBBF24;">
                ✓ Non-Destructive Advisory Only
            </span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Top metrics
summary = get_dashboard_summary()

col1, col2, col3, col4 = st.columns(4)
with col1:
    render_kpi_card("Total Flows Analyzed", f"{summary['total_records_analyzed']:,}", "From detection logs", "#00A8FF")
with col2:
    render_kpi_card("Benign Traffic Flows", f"{summary['benign_records']:,}", "Preserved access", "#10B981")
with col3:
    render_kpi_card("Suspicious Traffic Flows", f"{summary['suspicious_records']:,}", "Triaged & flagged", "#EF4444")
with col4:
    render_kpi_card("Mean Anomaly Rate", f"{summary['mean_anomaly_percentage']:.1f}%", "Isolation Forest score", "#F59E0B")

st.markdown("---")

st.subheader("🧭 Guided Workflow Navigation")
nav_col1, nav_col2, nav_col3 = st.columns(3)

with nav_col1:
    st.markdown(
        """
        #### 1. Ingestion & Analysis
        * [**01 Command Center**](pages/01_Command_Center.py): Real-time live posture, telemetry charts, and triage events.
        * [**02 Dataset Manager**](pages/02_Dataset_Manager.py): Upload, decompress ZIP archives, inspect schemas, and map labels.
        * [**03 Data Analysis**](pages/03_Data_Analysis.py): Deep statistical distributions, class balances, and feature correlations.
        """
    )

with nav_col2:
    st.markdown(
        """
        #### 2. AI & Detection Engine
        * [**04 Model Training**](pages/04_Model_Training.py): Train XGBoost/Random Forest and Isolation Forest without leakage.
        * [**05 Live Detection**](pages/05_Live_Detection.py): Replay traffic scenarios or upload CSVs for real-time inference.
        * [**06 FlashCrowd Intelligence**](pages/06_FlashCrowd_Intelligence.py): Distinguish legitimate traffic surges from attacks.
        """
    )

with nav_col3:
    st.markdown(
        """
        #### 3. Explainability & Mitigation
        * [**07 Explainable AI**](pages/07_Explainable_AI.py): Global feature importance and local SHAP prediction drivers.
        * [**08 Mitigation Advisor**](pages/08_Mitigation_Advisor.py): Actionable, non-disruptive defensive playbook recommendations.
        * [**09 Reports & Audit**](pages/09_Reports.py): SQLite audit history, CSV export, and PDF incident reports.
        """
    )

st.info(
    "💡 **Quick Start for Judges:** Navigate to **04 Model Training** to train the baseline classifier on sample data, "
    "or head to **05 Live Detection** to run immediate synthetic detection scenarios!"
)

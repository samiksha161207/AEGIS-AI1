"""FlashCrowd Intelligence Module - Behavioral Discrimination between Flash Crowds and DDoS."""

import pandas as pd
import plotly.express as px
import streamlit as st

from config import MODEL_BUNDLE_FILENAME, MODELS_DIR, PREPROCESSOR_FILENAME
from src.anomaly_detection import load_anomaly_model, score_anomalies
from src.classifier import load_model_bundle, predict_traffic
from src.feature_engineering import SYNTHETIC_SCENARIOS, generate_synthetic_scenario
from src.flashcrowd import FLASHCROWD_STATES, assess_flash_crowd
from src.preprocessing import load_preprocessor
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header, style_plotly_figure

apply_aegis_theme(page_title="FlashCrowd Intelligence", page_icon="👥")

render_page_header(
    title="👥 FlashCrowd Intelligence Engine",
    subtitle="Behavioral Telemetry Triage: Distinguishing Customer Spikes from Coordinated DDoS Floods",
)

st.markdown(
    """
    <div style="background: rgba(11, 19, 43, 0.7); border: 1px solid #1E3A5F; border-radius: 10px; padding: 1.2rem; margin-bottom: 1.5rem;">
        <h4 style="color: #00F5D4; margin-top: 0;">The Fintech Core Dilemma</h4>
        <p style="color: #F8FAFC; font-size: 0.95rem; line-height: 1.5;">
            During high-traffic events (e.g., salary days, retail flash sales, or breaking market rallies),
            online banking traffic surges drastically. Naive rate-limiting or volumetric DDoS defenses
            frequently block legitimate customers. AEGIS AI analyzes session entropy, bidirectional handshake
            balance, and rate variance to isolate attacks without collateral damage.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

model_file = MODELS_DIR / MODEL_BUNDLE_FILENAME
prep_file = MODELS_DIR / PREPROCESSOR_FILENAME

if not model_file.exists() or not prep_file.exists():
    st.warning("⚠️ Trained model not detected. Please train a model in **04 Model Training** for full intelligence features.")
    st.stop()

bundle = load_model_bundle(model_file)
preprocessor = load_preprocessor(prep_file)
iso_model = load_anomaly_model()

st.subheader("Simulate Demonstration Scenario")
chosen_scenario = st.selectbox(
    "Choose Traffic Scenario to Triage",
    SYNTHETIC_SCENARIOS,
    index=1,  # Defaults to Legitimate Flash Crowd
)

n_samples = st.slider("Simulated Flow Count", 20, 200, 60, 10)

if st.button("Evaluate FlashCrowd Indicators", type="primary"):
    df_sim = generate_synthetic_scenario(chosen_scenario, n_rows=n_samples)

    pred_res = predict_traffic(df_sim, bundle, preprocessor)
    anom_res = score_anomalies(iso_model, pred_res["X_transformed"])

    fc_assessment = assess_flash_crowd(
        df_raw=df_sim,
        predicted_labels=pred_res["predicted_labels"],
        confidence_scores=pred_res["confidence_scores"],
        is_anomaly_flags=anom_res["is_anomaly"],
        anomaly_scores=anom_res["anomaly_scores"],
    )

    state = fc_assessment["state"]
    state_color = {
        "NORMAL_TRAFFIC": "#10B981",
        "FLASH_CROWD_LIKELY": "#00F5D4",
        "SUSPICIOUS_SURGE": "#EF4444",
        "UNKNOWN_PATTERN": "#F59E0B",
    }.get(state, "#38BDF8")

    st.markdown("---")
    c1, c2, c3 = st.columns(3)
    with c1:
        render_kpi_card("Assessment State", state, "FlashCrowd Triage", state_color)
    with c2:
        render_kpi_card("Benign Ratio", f"{fc_assessment['metrics']['benign_ratio'] * 100:.1f}%", "Classifier votes", "#10B981")
    with c3:
        render_kpi_card("Session Diversity", f"{fc_assessment['metrics']['session_diversity_proxy']:.2f}", "1.0 = High entropy", "#00A8FF")

    st.info(f"**Diagnostic Summary:** {fc_assessment['summary']}")

    st.subheader("🔍 Evaluated Telemetry Indicators")
    ind_df = pd.DataFrame(fc_assessment["indicators"])
    st.dataframe(ind_df, use_container_width=True)

    st.caption(f"🛡️ {fc_assessment['caveat']}")

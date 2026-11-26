"""Live Detection & Scenario Replay Page."""

from pathlib import Path
import numpy as np
import pandas as pd
import streamlit as st

from config import MODEL_BUNDLE_FILENAME, MODELS_DIR, PREPROCESSOR_FILENAME
from src.anomaly_detection import load_anomaly_model, score_anomalies
from src.classifier import load_model_bundle, predict_traffic
from src.feature_engineering import SYNTHETIC_SCENARIOS, generate_synthetic_scenario
from src.flashcrowd import assess_flash_crowd
from src.history import log_detection_event
from src.mitigation import recommend_mitigation
from src.preprocessing import load_preprocessor
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header

apply_aegis_theme(page_title="Live Detection", page_icon="⚡")

render_page_header(
    title="⚡ Live Detection & Demonstration Engine",
    subtitle="Replay Synthetic Traffic Scenarios or Upload Test Batches for Real-Time Triage",
)

# Verify model readiness
model_file = MODELS_DIR / MODEL_BUNDLE_FILENAME
prep_file = MODELS_DIR / PREPROCESSOR_FILENAME

if not model_file.exists() or not prep_file.exists():
    st.error("⚠️ **No Trained Model Available**: Please train a classifier on **04 Model Training** before running detection.")
    st.stop()

bundle = load_model_bundle(model_file)
preprocessor = load_preprocessor(prep_file)
iso_model = load_anomaly_model()

st.subheader("Select Detection Mode")
mode = st.radio("Choose Input Source", ["Synthetic Demonstration Scenario", "Upload CSV Batch"], horizontal=True)

test_df = pd.DataFrame()
source_name = ""

if mode == "Synthetic Demonstration Scenario":
    st.caption("Safely run isolated, feature-level synthetic scenarios designed for hackathon judges.")
    scenario = st.selectbox("Select Scenario", SYNTHETIC_SCENARIOS)
    n_flows = st.slider("Number of simulated flows", min_value=10, max_value=200, value=50, step=10)
    test_df = generate_synthetic_scenario(scenario, n_rows=n_flows)
    source_name = f"[Synthetic] {scenario}"

else:
    up_csv = st.file_uploader("Upload flow records CSV", type=["csv"])
    if up_csv:
        test_df = pd.read_csv(up_csv)
        source_name = f"[File] {up_csv.name}"

if not test_df.empty and st.button("🚀 Run Live Detection & Triage", type="primary"):
    with st.spinner("Analyzing traffic flows through dual ML & anomaly pipeline..."):
        # 1. Classification
        pred_res = predict_traffic(test_df, bundle, preprocessor)
        preds = pred_res["predicted_labels"]
        confs = pred_res["confidence_scores"]

        # 2. Anomaly detection
        anom_res = score_anomalies(iso_model, pred_res["X_transformed"])
        anom_flags = anom_res["is_anomaly"]
        anom_scores = anom_res["anomaly_scores"]

        # 3. FlashCrowd assessment
        fc_res = assess_flash_crowd(
            df_raw=test_df,
            predicted_labels=preds,
            confidence_scores=confs,
            is_anomaly_flags=anom_flags,
            anomaly_scores=anom_scores,
        )

        # 4. Mitigation advisor
        # Determine aggregate/dominant class for summary advisory
        top_class = str(pd.Series(preds).mode()[0]) if len(preds) > 0 else "BENIGN"
        top_conf = float(np.mean(confs))
        top_anom_score = float(np.mean(anom_scores))

        mit_res = recommend_mitigation(
            predicted_class=top_class,
            confidence=top_conf,
            anomaly_score=top_anom_score,
            is_anomaly=bool(anom_res["anomaly_count"] > 0),
            flashcrowd_state=fc_res["state"],
            traffic_stats=fc_res["metrics"],
        )

        # Log event to database
        log_detection_event(
            source=source_name,
            record_count=len(test_df),
            predicted_class=top_class,
            confidence=top_conf,
            anomaly_result="ANOMALOUS" if anom_res["anomaly_count"] > 0 else "NORMAL",
            anomaly_score=top_anom_score,
            anomaly_percentage=anom_res["anomaly_percentage"],
            flashcrowd_assessment=fc_res["state"],
            risk_level=mit_res["risk_level"],
            recommendation=mit_res["recommended_action"],
            details={"dominant_class": top_class, "breakdown": pd.Series(preds).value_counts().to_dict()},
        )

    st.success("✓ Detection and Triage Assessment Completed!")

    # Top KPI summary
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Dominant Class", top_class, f"{top_conf * 100:.1f}% confidence", "#00A8FF")
    with k2:
        render_kpi_card("FlashCrowd State", fc_res["state"], "Behavioral triage", "#00F5D4")
    with k3:
        render_kpi_card("Anomaly Rate", f"{anom_res['anomaly_percentage']:.1f}%", f"{anom_res['anomaly_count']} flagged flows", "#F59E0B")
    with k4:
        risk_color = "#10B981" if mit_res["risk_level"] == "LOW" else ("#EF4444" if mit_res["risk_level"] == "HIGH" else "#F97316")
        render_kpi_card("Triage Risk Level", mit_res["risk_level"], "Advisory posture", risk_color)

    st.markdown("### 🛡️ Recommended Mitigation Strategy")
    st.warning(f"**Action:** {mit_res['recommended_action']}")
    st.info(f"**Reasoning:** {mit_res['reason']}")

    # Flow results table
    st.markdown("### Detailed Flow Inferences")
    out_table = test_df.copy()
    out_table["Predicted_Class"] = preds
    out_table["Confidence"] = np.round(confs, 3)
    out_table["Anomaly_Flag"] = anom_flags
    out_table["Anomaly_Score"] = anom_scores

    display_cols = ["Predicted_Class", "Confidence", "Anomaly_Flag", "Anomaly_Score"] + [
        c for c in ["flow_duration", "flow_packets_s", "flow_bytes_s", "syn_flag_count"] if c in out_table.columns
    ]
    st.dataframe(out_table[display_cols].head(50), use_container_width=True)

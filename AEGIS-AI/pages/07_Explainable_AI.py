"""Explainable AI (XAI) Page - SHAP Feature Importance and Prediction Attribution."""

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

from config import MODEL_BUNDLE_FILENAME, MODELS_DIR, PREPROCESSOR_FILENAME
from src.classifier import load_model_bundle
from src.explainability import compute_global_feature_importance, explain_single_prediction
from src.feature_engineering import SYNTHETIC_SCENARIOS, generate_synthetic_scenario
from src.preprocessing import load_preprocessor
from src.ui_theme import apply_aegis_theme, render_page_header, style_plotly_figure

apply_aegis_theme(page_title="Explainable AI", page_icon="🧠")

render_page_header(
    title="🧠 Explainable AI (XAI) Engine",
    subtitle="Transparent Model Interpretability via SHAP TreeExplainer and Attribution Attestation",
)

model_file = MODELS_DIR / MODEL_BUNDLE_FILENAME
prep_file = MODELS_DIR / PREPROCESSOR_FILENAME

if not model_file.exists() or not prep_file.exists():
    st.error("⚠️ Model not trained yet. Train a model in **04 Model Training** to inspect XAI attributions.")
    st.stop()

bundle = load_model_bundle(model_file)
preprocessor = load_preprocessor(prep_file)
model = bundle["model"]
label_encoder = bundle["label_encoder"]

tab_global, tab_local = st.tabs(["🌐 Global Feature Importance", "🔬 Local Flow Explanation"])

with tab_global:
    st.subheader("Global Feature Attribution")
    st.caption("Quantifies which network flow features most strongly govern classification decisions across all attack types.")

    sample_pool = bundle.get("X_train_sample", pd.DataFrame())
    if sample_pool.empty:
        # Fallback to generating reference flows
        ref_df = generate_synthetic_scenario("SYN-Labelled Demonstration Pattern", n_rows=50)
        sample_pool = preprocessor.transform(ref_df)

    with st.spinner("Computing global attribution metrics..."):
        df_imp, method_name, _ = compute_global_feature_importance(model, sample_pool, top_k=15)

    st.write(f"**Attribution Method:** `{method_name}`")
    fig_imp = px.bar(
        df_imp,
        x="importance",
        y="feature",
        orientation="h",
        title="Top 15 Most Influential Flow Features",
        color="importance",
        color_continuous_scale="Teal",
    )
    fig_imp.update_layout(yaxis=dict(autorange="reversed"))
    st.plotly_chart(style_plotly_figure(fig_imp, height=450), use_container_width=True)

with tab_local:
    st.subheader("Explain Individual Traffic Prediction")
    st.caption("Inspect exactly why a specific network flow was flagged as benign or an attack vector.")

    scenario_choice = st.selectbox("Select Scenario for Flow Sample", SYNTHETIC_SCENARIOS, key="local_scen")
    flow_df = generate_synthetic_scenario(scenario_choice, n_rows=5)
    X_trans = preprocessor.transform(flow_df)

    flow_idx = st.slider("Select Flow Record Index", 0, len(flow_df) - 1, 0)

    if st.button("Generate Local Explanation", type="primary"):
        with st.spinner("Calculating SHAP local values..."):
            exp_res = explain_single_prediction(model, label_encoder, X_trans, row_index=flow_idx, top_k=10)

        c1, c2 = st.columns(2)
        with c1:
            st.metric("Predicted Class", exp_res["predicted_class"])
        with c2:
            st.metric("Prediction Confidence", f"{exp_res['confidence'] * 100:.1f}%")

        st.info(f"**Analyst Narrative:** {exp_res['narrative']}")

        # Waterfall / Contribution bar chart
        top_feat_df = exp_res["top_features_df"]
        fig_local = px.bar(
            top_feat_df,
            x="contribution",
            y="feature",
            orientation="h",
            color="direction",
            title=f"Feature Contributions for Flow #{flow_idx} ({exp_res['method']})",
            color_discrete_map={"Supports Class": "#00F5D4", "Pushes Away": "#EF4444"},
        )
        fig_local.update_layout(yaxis=dict(autorange="reversed"))
        st.plotly_chart(style_plotly_figure(fig_local, height=380), use_container_width=True)

        st.write("**Top Feature Attribution Values:**")
        st.dataframe(top_feat_df, use_container_width=True)

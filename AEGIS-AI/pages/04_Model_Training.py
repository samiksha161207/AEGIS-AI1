"""Model Training & Evaluation Page - XGBoost Multiclass + Isolation Forest."""

from pathlib import Path
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config import DEFAULT_ISOLATION_CONTAMINATION, DEFAULT_TEST_SIZE, PROCESSED_DATA_DIR, SAMPLES_DATA_DIR
from src.classifier import train_classifier_pipeline
from src.evaluation import load_evaluation_report
from src.history import log_training_run
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header, style_plotly_figure

apply_aegis_theme(page_title="Model Training", page_icon="⚙️")

render_page_header(
    title="⚙️ Machine Learning Pipeline & Training",
    subtitle="Train Multiclass XGBoost and Isolation Forest with Zero Target or Train/Test Leakage",
)

candidate_files = list(PROCESSED_DATA_DIR.glob("*.csv")) + list(SAMPLES_DATA_DIR.glob("*.csv"))

if not candidate_files:
    st.warning("No datasets found in `data/processed/` or `data/samples/`. Use Dataset Manager or run sample generator.")
else:
    chosen_file = st.selectbox("Select Training Dataset", candidate_files, format_func=lambda p: f"{p.name} ({p.parent.name})")

    st.markdown("#### Hyperparameters & Isolation Configuration")
    col1, col2, col3 = st.columns(3)
    with col1:
        test_size = st.slider("Test Size Split Ratio", min_value=0.10, max_value=0.40, value=DEFAULT_TEST_SIZE, step=0.05)
        split_mode = st.selectbox("Split Mode", ["stratified", "capture_aware"], help="Capture-aware splits by source_file to reduce session correlation.")
    with col2:
        prefer_xgb = st.checkbox("Prefer XGBoost (Fallback: Random Forest)", value=True)
        n_estimators = st.slider("Estimators", min_value=20, max_value=300, value=120, step=20)
    with col3:
        iso_contam = st.slider("Isolation Forest Contamination", min_value=0.01, max_value=0.20, value=DEFAULT_ISOLATION_CONTAMINATION, step=0.01)
        max_depth = st.slider("Tree Max Depth", min_value=3, max_value=12, value=6)

    st.info("🛡️ **Anti-Leakage Safeguard:** Transformations, medians, and scalers are fitted strictly on training data. Isolation Forest is fitted exclusively on training BENIGN traffic.")

    if st.button("🚀 Start Training Pipeline", type="primary"):
        prog_bar = st.progress(0.0)
        status_txt = st.empty()

        def _update_progress(pct: float, msg: str):
            prog_bar.progress(pct)
            status_txt.text(f"[{int(pct * 100)}%] {msg}")

        try:
            df_train_in = pd.read_csv(chosen_file)
            target_col = "label" if "label" in df_train_in.columns else ("Label" if "Label" in df_train_in.columns else None)
            if not target_col:
                st.error("No 'label' or 'Label' column found in selected dataset.")
            else:
                classes_to_train = ["BENIGN", "SYN", "UDP", "DNS"]
                res = train_classifier_pipeline(
                    df=df_train_in,
                    label_col=target_col,
                    selected_classes=classes_to_train,
                    test_size=test_size,
                    split_mode=split_mode,
                    prefer_xgboost=prefer_xgb,
                    n_estimators=n_estimators,
                    max_depth=max_depth,
                    isolation_contamination=iso_contam,
                    progress_callback=_update_progress,
                )

                eval_rep = res["evaluation_report"]
                log_training_run(eval_rep)
                st.success(f"✓ Model successfully trained! Model Type: **{eval_rep['model_type']}** | Accuracy: **{eval_rep['accuracy'] * 100:.2f}%**")

        except Exception as exc:
            st.error(f"Training failed: {exc}")

# Display current evaluation metrics if available
eval_rep = load_evaluation_report()
if eval_rep:
    st.markdown("---")
    st.subheader("📊 Model Evaluation & Metrics (Held-Out Test Set)")

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_kpi_card("Accuracy", f"{eval_rep['accuracy'] * 100:.2f}%", f"Test: {eval_rep['test_record_count']:,} rows", "#10B981")
    with m2:
        render_kpi_card("Macro F1", f"{eval_rep['macro_f1']:.4f}", "Unweighted mean", "#00A8FF")
    with m3:
        render_kpi_card("Weighted F1", f"{eval_rep['weighted_f1']:.4f}", "Support weighted", "#00F5D4")
    with m4:
        render_kpi_card("Model Engine", eval_rep.get("model_type", "Trained"), eval_rep.get("trained_at_utc", "")[:10], "#F59E0B")

    # Confusion matrix chart
    if "confusion_matrix" in eval_rep and "class_names" in eval_rep:
        cm = eval_rep["confusion_matrix"]
        classes = eval_rep["class_names"]
        fig_cm = px.imshow(
            cm,
            x=classes,
            y=classes,
            labels=dict(x="Predicted Class", y="Actual Class", color="Count"),
            text_auto=True,
            title="Confusion Matrix (Held-out Test Records)",
            color_continuous_scale="Blues",
        )
        st.plotly_chart(style_plotly_figure(fig_cm, height=380), use_container_width=True)

    st.write("**Per-Class Classification Report:**")
    if "per_class_report" in eval_rep:
        cls_df = pd.DataFrame(eval_rep["per_class_report"]).transpose()
        st.dataframe(cls_df.round(4), use_container_width=True)

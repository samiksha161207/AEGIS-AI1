"""Data Analysis & Exploratory Visualization Page."""

from pathlib import Path
import pandas as pd
import plotly.express as px
import streamlit as st

from config import PROCESSED_DATA_DIR, SAMPLES_DATA_DIR
from src.preprocessing import identify_column_types, normalize_dataframe_columns
from src.ui_theme import apply_aegis_theme, render_page_header, style_plotly_figure

apply_aegis_theme(page_title="Data Analysis", page_icon="📊")

render_page_header(
    title="📊 Network Flow Data Analysis",
    subtitle="Statistical Distributions, Attack Feature Profiles, and Multi-Class Correlates",
)

candidate_files = list(PROCESSED_DATA_DIR.glob("*.csv")) + list(SAMPLES_DATA_DIR.glob("*.csv"))

if not candidate_files:
    st.warning("No prepared or sample datasets available. Please generate samples or use Dataset Manager first.")
else:
    chosen_file = st.selectbox("Select Dataset for Analysis", candidate_files, format_func=lambda p: f"{p.name} ({p.parent.name})")

    df = pd.read_csv(chosen_file, nrows=10000)
    df_norm = normalize_dataframe_columns(df)
    col_types = identify_column_types(df_norm)

    c1, c2, c3 = st.columns(3)
    c1.metric("Rows Loaded", f"{len(df):,}")
    c2.metric("Numeric Features", len(col_types["numeric"]))
    c3.metric("Excluded Identifiers", len(col_types["identifiers"]))

    st.markdown("---")

    # Class balance chart
    label_col = "label" if "label" in df_norm.columns else None
    if label_col:
        st.subheader("🎯 Class Distribution")
        vc = df_norm[label_col].value_counts().reset_index()
        vc.columns = ["Class", "Count"]
        fig_cls = px.bar(
            vc,
            x="Class",
            y="Count",
            color="Class",
            title=f"Record Count per Class ({chosen_file.name})",
            color_discrete_sequence=["#10B981", "#EF4444", "#00A8FF", "#F59E0B"],
        )
        st.plotly_chart(style_plotly_figure(fig_cls, height=320), use_container_width=True)

    # Feature distribution explorer
    st.subheader("📈 Feature Distribution by Attack Class")
    numeric_candidates = [c for c in col_types["numeric"] if c in df_norm.columns]

    if numeric_candidates and label_col:
        selected_feat = st.selectbox("Select numeric feature to examine", numeric_candidates, index=0)
        fig_box = px.box(
            df_norm,
            x=label_col,
            y=selected_feat,
            color=label_col,
            title=f"Distribution of '{selected_feat}' Across Classes",
            points="outliers",
            color_discrete_sequence=["#10B981", "#EF4444", "#00A8FF", "#F59E0B"],
        )
        st.plotly_chart(style_plotly_figure(fig_box, height=360), use_container_width=True)

    st.subheader("📋 Dataset Schema & Sample Rows")
    st.dataframe(df.head(10), use_container_width=True)

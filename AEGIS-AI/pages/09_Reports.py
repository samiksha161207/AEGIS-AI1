"""Reports & Historical Audit Logs Page."""

from pathlib import Path
import pandas as pd
import streamlit as st

from config import REPORTS_DIR
from src.history import clear_detection_history, export_history_csv, fetch_detection_history, generate_pdf_incident_report
from src.ui_theme import apply_aegis_theme, render_page_header

apply_aegis_theme(page_title="Audit Reports", page_icon="📑")

render_page_header(
    title="📑 Incident Reports & Audit Logs",
    subtitle="Review Historical Triage Logs, Filter Security Events, and Export CSV or PDF Incident Briefs",
)

st.subheader("Filter Security Audit Trail")
f_col1, f_col2, f_col3 = st.columns(3)
with f_col1:
    cls_filter = st.selectbox("Filter by Class", ["ALL", "BENIGN", "SYN", "UDP", "DNS"])
with f_col2:
    risk_filter = st.selectbox("Filter by Risk Level", ["ALL", "LOW", "MODERATE", "ELEVATED", "HIGH"])
with f_col3:
    limit = st.number_input("Max Records to Retrieve", min_value=10, max_value=2000, value=100, step=50)

df_history = fetch_detection_history(
    predicted_class=cls_filter,
    risk_level=risk_filter,
    limit=limit,
)

if df_history.empty:
    st.info("ℹ️ No detection events found matching your filter selection.")
else:
    st.write(f"Displaying **{len(df_history)}** security event records:")
    st.dataframe(df_history, use_container_width=True)

    st.markdown("### 💾 Export Reports")
    e_col1, e_col2, e_col3 = st.columns([1, 1, 2])

    with e_col1:
        csv_path = export_history_csv(df_history)
        with open(csv_path, "rb") as fh:
            st.download_button(
                "📥 Download CSV Export",
                data=fh.read(),
                file_name="aegis_detection_audit.csv",
                mime="text/csv",
            )

    with e_col2:
        pdf_path = generate_pdf_incident_report(df_history)
        if pdf_path and pdf_path.exists():
            with open(pdf_path, "rb") as pf:
                st.download_button(
                    "📄 Download PDF Incident Report",
                    data=pf.read(),
                    file_name="aegis_incident_report.pdf",
                    mime="application/pdf",
                )
        else:
            st.caption("PDF generation requires fpdf2.")

    with e_col3:
        if st.button("🗑️ Clear Audit History (Demo Reset)", help="Resets stored SQLite detection logs for demonstration purposes"):
            clear_detection_history()
            st.success("Audit history cleared!")
            st.rerun()

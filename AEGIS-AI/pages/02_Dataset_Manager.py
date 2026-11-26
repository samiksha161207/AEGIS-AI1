"""Dataset Manager - Upload, Safe Unzip, Inspection, Label Mapping & Combination."""

from pathlib import Path
import pandas as pd
import streamlit as st

from config import DEFAULT_LABEL_MAPPING, PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.data_loader import (
    detect_label_column,
    inspect_csv_file,
    list_available_data_files,
    load_and_combine_csvs,
    safe_extract_zip,
    save_uploaded_raw_file,
    validate_upload,
)
from src.label_mapping import apply_label_mapping, suggest_label_mapping, validate_label_mapping
from src.preprocessing import clean_dataset_records, sample_by_class
from src.ui_theme import apply_aegis_theme, render_page_header

apply_aegis_theme(page_title="Dataset Manager", page_icon="📁")

render_page_header(
    title="📁 Dataset Manager & Ingestion Engine",
    subtitle="Upload CIC-DDoS2019 CSVs or ZIP Archives, Inspect Schemas, and Configure Label Mappings",
)

tab_upload, tab_inspect, tab_combine = st.tabs(["📤 Upload & Extract", "🔍 Inspect CSV File", "⚙️ Map & Prepare Dataset"])

with tab_upload:
    st.subheader("Upload Network Traffic Data (CSV or ZIP)")
    st.caption("Supports official CIC-DDoS2019 ZIP archives (e.g. CSV-01-12.zip) or individual traffic CSV files.")

    uploaded_files = st.file_uploader(
        "Choose CSV or ZIP files",
        type=["csv", "zip"],
        accept_multiple_files=True,
        help="Protected against path traversal, zip bombs, and overwriting original raw files.",
    )

    if uploaded_files:
        for uf in uploaded_files:
            file_bytes = uf.read()
            valid, msg = validate_upload(uf.name, len(file_bytes))
            if not valid:
                st.error(f"❌ {uf.name}: {msg}")
                continue

            saved_path = save_uploaded_raw_file(file_bytes, uf.name, dest_dir=RAW_DATA_DIR)
            st.success(f"✓ Saved raw upload: `{saved_path.name}` ({len(file_bytes) / (1024*1024):.2f} MB)")

            if saved_path.suffix.lower() == ".zip":
                with st.spinner(f"Safely extracting '{saved_path.name}'..."):
                    unzip_res = safe_extract_zip(saved_path)
                    if unzip_res["errors"]:
                        for err in unzip_res["errors"]:
                            st.warning(f"⚠️ {err}")
                    st.info(f"Extracted {len(unzip_res['extracted_files'])} CSV file(s) into: `{unzip_res['extract_dir']}`")

with tab_inspect:
    st.subheader("Inspect CSV Schema & Class Balance")
    available_csvs = list_available_data_files()

    if not available_csvs:
        st.warning("No CSV files found in `data/raw/` or `data/samples/`. Upload files or generate sample datasets first.")
    else:
        selected_csv = st.selectbox(
            "Select CSV to inspect",
            available_csvs,
            format_func=lambda p: f"{p.name} ({p.parent.name})",
        )

        if st.button("Run Chunked Inspection", key="btn_inspect"):
            with st.spinner("Inspecting CSV chunks safely..."):
                rep = inspect_csv_file(selected_csv)

            if rep.get("error"):
                st.error(rep["error"])
            else:
                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Total Rows", f"{rep['row_count']:,}")
                c2.metric("Total Columns", rep["column_count"])
                c3.metric("Detected Label Col", str(rep["label_column"]))
                c4.metric("Duplicates", f"{rep['duplicate_count']:,}")

                col_a, col_b = st.columns(2)
                with col_a:
                    st.write("**Class Distribution:**")
                    if rep["label_counts"]:
                        st.dataframe(pd.DataFrame(list(rep["label_counts"].items()), columns=["Raw Label", "Count"]))
                    else:
                        st.write("No class label column detected.")

                with col_b:
                    st.write("**Missing Values per Column (Top):**")
                    if rep["missing_by_column"]:
                        st.dataframe(pd.DataFrame(list(rep["missing_by_column"].items()), columns=["Column", "Missing Count"]).head(10))
                    else:
                        st.success("No missing values found!")

                st.write("**Data Preview (First 5 Rows):**")
                st.dataframe(rep["preview_df"], use_container_width=True)

with tab_combine:
    st.subheader("Configure Label Mapping & Combine Datasets")
    available_csvs = list_available_data_files()

    if not available_csvs:
        st.warning("Please upload or inspect CSV files first.")
    else:
        chosen_files = st.multiselect(
            "Select CSV file(s) to combine and prepare",
            available_csvs,
            default=available_csvs[:2] if len(available_csvs) >= 2 else available_csvs,
            format_func=lambda p: p.name,
        )

        st.markdown("#### Initial 4-Class Mapping Configuration")
        st.caption("Maps variants like DrDoS_DNS -> DNS and DrDoS_UDP -> UDP. Never silently maps unknowns to BENIGN.")

        target_classes = ["BENIGN", "SYN", "UDP", "DNS"]
        st.write(f"**Target Classes:** {', '.join(target_classes)}")

        col_s1, col_s2 = st.columns(2)
        with col_s1:
            target_per_class = st.number_input("Target sample records per class", min_value=100, max_value=50000, value=2000, step=500)
        with col_s2:
            out_filename = st.text_input("Processed output filename", "cic_ddos2019_prepared.csv")

        if st.button("Combine, Clean & Sample Dataset", type="primary"):
            if not chosen_files:
                st.error("Please select at least one CSV file.")
            else:
                with st.spinner("Combining datasets and applying label mapping..."):
                    combined_df, comb_meta = load_and_combine_csvs(chosen_files)
                    st.info(f"Combined {comb_meta['rows_read_total']:,} total rows from {comb_meta['files_loaded']} file(s).")

                    label_col = detect_label_column(combined_df.columns)
                    if not label_col:
                        st.error("Could not detect a label column in the combined data.")
                    else:
                        raw_labels = combined_df[label_col].dropna().unique().tolist()
                        suggestions = suggest_label_mapping(raw_labels, custom_mapping=DEFAULT_LABEL_MAPPING)

                        is_valid, warnings = validate_label_mapping(suggestions)
                        for w in warnings:
                            st.warning(w)

                        mapped_df, map_rep = apply_label_mapping(
                            combined_df,
                            label_col=label_col,
                            mapping=suggestions,
                            target_classes=target_classes,
                            drop_unmapped=True,
                        )

                        cleaned_df, clean_rep = clean_dataset_records(mapped_df, label_col="label")

                        targets = {cls: int(target_per_class) for cls in target_classes}
                        sampled_df, sample_rep = sample_by_class(cleaned_df, label_col="label", target_counts=targets)

                        out_path = PROCESSED_DATA_DIR / out_filename
                        sampled_df.to_csv(out_path, index=False)

                        st.success(f"✓ Processed dataset successfully created: `{out_path.name}` ({len(sampled_df):,} rows)")
                        st.write("**Final Class Sample Breakdown:**")
                        st.json(sample_rep["sampled"])
                        if any(sample_rep["shortfalls"].values()):
                            st.warning(f"Shortfalls noted (never fabricated): {sample_rep['shortfalls']}")

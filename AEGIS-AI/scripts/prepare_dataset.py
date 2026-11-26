"""Dataset preparation script: safely cleans, maps labels, samples classes, and persists processed CSV."""

import argparse
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import DEFAULT_LABEL_MAPPING, DEFAULT_SAMPLE_TARGETS, PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.data_loader import detect_label_column, load_and_combine_csvs
from src.label_mapping import apply_label_mapping, suggest_label_mapping
from src.preprocessing import clean_dataset_records, sample_by_class


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS AI - Dataset Preparation Pipeline")
    parser.add_argument(
        "--input",
        type=str,
        default=str(RAW_DATA_DIR),
        help="Input CSV file or directory containing CSVs",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=str(PROCESSED_DATA_DIR / "cic_ddos2019_prepared.csv"),
        help="Output path for the processed dataset CSV",
    )
    parser.add_argument(
        "--samples-per-class",
        type=int,
        default=5000,
        help="Target sample count per target class (default: 5000, never fabricated)",
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    if input_path.is_file():
        csv_files = [input_path]
    elif input_path.is_dir():
        csv_files = sorted(list(input_path.glob("*.csv")))
    else:
        print(f"[!] Input path not found: {input_path}")
        sys.exit(1)

    if not csv_files:
        print(f"[!] No CSV files found in {input_path}.")
        sys.exit(1)

    print(f"[*] Loading and combining {len(csv_files)} CSV file(s)...")
    combined_df, combine_summary = load_and_combine_csvs(csv_files)
    print(f"[+] Loaded {combine_summary['rows_read_total']:,} rows across {combine_summary['files_loaded']} file(s).")

    label_col = detect_label_column(combined_df.columns)
    if not label_col:
        print("[!] No label column detected in dataset.")
        sys.exit(1)

    raw_labels = combined_df[label_col].dropna().unique().tolist()
    suggestions = suggest_label_mapping(raw_labels, custom_mapping=DEFAULT_LABEL_MAPPING)

    print("[*] Applying label mapping (BENIGN, SYN, UDP, DNS)...")
    target_classes = ["BENIGN", "SYN", "UDP", "DNS"]
    mapped_df, map_report = apply_label_mapping(
        combined_df,
        label_col=label_col,
        mapping=suggestions,
        target_classes=target_classes,
        drop_unmapped=True,
    )
    print(f"[+] Rows retained after label mapping: {len(mapped_df):,}")

    print("[*] Cleaning records, handling inf/nulls, deduplicating...")
    cleaned_df, clean_report = clean_dataset_records(mapped_df, label_col="label")
    print(f"[+] Rows retained after cleaning: {clean_report['processed_record_count']:,}")

    targets = {cls: args.samples_per_class for cls in target_classes}
    print(f"[*] Sampling records (target {args.samples_per_class} per class)...")
    sampled_df, sample_report = sample_by_class(cleaned_df, label_col="label", target_counts=targets)

    print("\n[+] Final Class Breakdown:")
    for cls, cnt in sample_report["sampled"].items():
        print(f"  - {cls:<10}: {cnt:>6,} records")

    out_file = Path(args.output)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    sampled_df.to_csv(out_file, index=False)
    print(f"\n[✓] Prepared dataset successfully saved to: {out_file} ({len(sampled_df):,} rows)")


if __name__ == "__main__":
    main()

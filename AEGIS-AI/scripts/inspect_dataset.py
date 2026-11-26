"""CLI Dataset Inspection script for CIC-DDoS2019 and network traffic CSVs."""

import argparse
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.data_loader import inspect_csv_file


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS AI - CSV Dataset Inspector")
    parser.add_argument("csv_path", type=str, help="Path to the CSV file to inspect")
    parser.add_argument("--chunk-size", type=int, default=50000, help="Chunk size for reading")
    parser.add_argument("--preview-rows", type=int, default=5, help="Number of preview rows to display")
    args = parser.parse_args()

    csv_file = Path(args.csv_path)
    if not csv_file.exists():
        print(f"[!] Error: File '{csv_file}' does not exist.")
        sys.exit(1)

    print(f"[*] Inspecting: {csv_file.name} ({round(csv_file.stat().st_size / (1024 * 1024), 2)} MB)...")
    report = inspect_csv_file(csv_file, chunk_size=args.chunk_size, preview_rows=args.preview_rows)

    if report.get("error"):
        print(f"[!] Inspection Error: {report['error']}")
        sys.exit(1)

    print("\n" + "=" * 60)
    print(" DATASET INSPECTION REPORT")
    print("=" * 60)
    print(f"Total Rows:         {report['row_count']:,}")
    print(f"Total Columns:      {report['column_count']}")
    print(f"Detected Label Col: {report['label_column']}")
    print(f"Total Missing:      {report['missing_values_total']:,}")
    print(f"Duplicate Rows:     {report['duplicate_count']:,}")

    print("\n[+] Class Label Distribution:")
    for lbl, cnt in report["label_counts"].items():
        print(f"  - {lbl:<25}: {cnt:>10,}")

    if report["missing_by_column"]:
        print("\n[+] Top Columns with Missing Values:")
        for col, cnt in list(report["missing_by_column"].items())[:10]:
            print(f"  - {col:<30}: {cnt:>10,}")

    print("\n[+] Preview:")
    print(report["preview_df"])
    print("=" * 60)


if __name__ == "__main__":
    main()

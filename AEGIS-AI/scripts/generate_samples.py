"""Script to generate realistic offline synthetic sample datasets matching CIC-DDoS2019 features."""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import RAW_DATA_DIR, SAMPLES_DATA_DIR
from src.feature_engineering import generate_sample_training_dataset


def main() -> None:
    print("[*] Generating synthetic sample dataset for offline demonstration & training...")
    sample_df = generate_sample_training_dataset(rows_per_class=500, seed=42)

    sample_out = SAMPLES_DATA_DIR / "cic_ddos2019_sample.csv"
    sample_df.to_csv(sample_out, index=False)
    print(f"[✓] Saved sample dataset to: {sample_out} ({len(sample_df):,} rows)")

    raw_sample_out = RAW_DATA_DIR / "cic_ddos2019_demo_raw.csv"
    sample_df.to_csv(raw_sample_out, index=False)
    print(f"[✓] Saved raw demo dataset to: {raw_sample_out} ({len(sample_df):,} rows)")


if __name__ == "__main__":
    main()

"""Helper script to create a sample demonstration ZIP archive for testing ZIP extraction."""

import sys
import zipfile
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import RAW_DATA_DIR, SAMPLES_DATA_DIR
from src.feature_engineering import generate_synthetic_scenario


def main() -> None:
    zip_dest = RAW_DATA_DIR / "CSV-01-12-demo.zip"
    print(f"[*] Packaging sample CSVs into demonstration ZIP: {zip_dest} ...")

    scenarios = [
        ("Normal Banking Activity", "benign_traffic.csv"),
        ("SYN-Labelled Demonstration Pattern", "syn_flood.csv"),
        ("UDP-Labelled Demonstration Pattern", "udp_flood.csv"),
        ("DNS-Labelled Demonstration Pattern", "dns_amplification.csv"),
    ]

    with zipfile.ZipFile(zip_dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for scen_name, csv_name in scenarios:
            df = generate_synthetic_scenario(scen_name, n_rows=150)
            df["Label"] = scen_name.split()[0].upper()
            csv_str = df.to_csv(index=False)
            zf.writestr(f"CIC-DDoS2019/{csv_name}", csv_str)

    print(f"[✓] Demonstration ZIP archive ready at: {zip_dest}")


if __name__ == "__main__":
    main()

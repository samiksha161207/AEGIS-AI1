"""Central configuration for AEGIS AI (Adaptive Explainable Guardian for Intelligent Security)."""

from pathlib import Path
from typing import Dict, List

# ---------------------------------------------------------------------------
# Project Paths
# ---------------------------------------------------------------------------
BASE_DIR: Path = Path(__file__).resolve().parent

DATA_DIR: Path = BASE_DIR / "data"
RAW_DATA_DIR: Path = DATA_DIR / "raw"
PROCESSED_DATA_DIR: Path = DATA_DIR / "processed"
SAMPLES_DATA_DIR: Path = DATA_DIR / "samples"
EXTRACTED_DATA_DIR: Path = RAW_DATA_DIR / "extracted"

MODELS_DIR: Path = BASE_DIR / "models"
REPORTS_DIR: Path = BASE_DIR / "reports"
DATABASE_DIR: Path = BASE_DIR / "database"
DATABASE_PATH: Path = DATABASE_DIR / "aegis.db"

for _directory in (
    RAW_DATA_DIR,
    PROCESSED_DATA_DIR,
    SAMPLES_DATA_DIR,
    EXTRACTED_DATA_DIR,
    MODELS_DIR,
    REPORTS_DIR,
    DATABASE_DIR,
):
    _directory.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Identity & Safety Constants
# ---------------------------------------------------------------------------
APP_NAME: str = "AEGIS AI"
APP_FULL_NAME: str = "Adaptive Explainable Guardian for Intelligent Security"
APP_VERSION: str = "1.0.0"
APP_MODE: str = "ISOLATED_ADVISORY_ONLY"  # Never performs active network blocking

# ---------------------------------------------------------------------------
# Upload & Security Limits
# ---------------------------------------------------------------------------
ALLOWED_UPLOAD_EXTENSIONS: tuple[str, ...] = (".csv", ".zip")
MAX_UPLOAD_SIZE_BYTES: int = 500 * 1024 * 1024  # 500 MB per uploaded file
MAX_EXTRACTED_FILE_SIZE_BYTES: int = 1024 * 1024 * 1024  # 1 GB per extracted CSV
MAX_TOTAL_EXTRACTED_SIZE_BYTES: int = 2 * 1024 * 1024 * 1024  # 2 GB per archive
MAX_ZIP_FILES: int = 100
CSV_CHUNK_SIZE: int = 50_000

# ---------------------------------------------------------------------------
# CIC-DDoS2019 Label Mapping Configuration
# ---------------------------------------------------------------------------
TARGET_CLASSES_INITIAL: List[str] = ["BENIGN", "SYN", "UDP", "DNS"]

DEFAULT_LABEL_MAPPING: Dict[str, str] = {
    "BENIGN": "BENIGN",
    "SYN": "SYN",
    "SYN FLOOD": "SYN",
    "DRDOS_UDP": "UDP",
    "UDP": "UDP",
    "UDP-LAG": "UDP-LAG",
    "UDPLAG": "UDP-LAG",
    "DRDOS_DNS": "DNS",
    "DNS": "DNS",
    "DRDOS_LDAP": "LDAP",
    "LDAP": "LDAP",
    "DRDOS_MSSQL": "MSSQL",
    "MSSQL": "MSSQL",
    "DRDOS_NETBIOS": "NETBIOS",
    "NETBIOS": "NETBIOS",
    "DRDOS_NTP": "NTP",
    "NTP": "NTP",
    "DRDOS_SNMP": "SNMP",
    "SNMP": "SNMP",
    "DRDOS_SSDP": "SSDP",
    "SSDP": "SSDP",
    "TFTP": "TFTP",
    "WEBDDOS": "WEBDDOS",
    "PORTMAP": "PORTMAP",
}

DEFAULT_SAMPLE_TARGETS: Dict[str, int] = {
    "BENIGN": 5000,
    "SYN": 5000,
    "UDP": 5000,
    "DNS": 5000,
}

# Candidate label column names in CIC-DDoS2019 CSVs (after whitespace strip)
LABEL_COLUMN_CANDIDATES: List[str] = [
    "label",
    "attack_cat",
    "attack",
    "class",
    "traffic_type",
]

# Identifier / leakage columns commonly present in CIC-DDoS2019 that should be
# excluded from model features (case-insensitive normalized names)
IDENTIFIER_COLUMNS: List[str] = [
    "unnamed: 0",
    "flow id",
    "source ip",
    "src ip",
    "destination ip",
    "dst ip",
    "source port",
    "src port",
    "destination port",
    "dst port",
    "timestamp",
    "simillarhttp",
    "similarhttp",
    "source_file",
    "capture_id",
    "original_label",
]

# Canonical feature set used for synthetic scenarios and fallback schemas
CANONICAL_NUMERIC_FEATURES: List[str] = [
    "flow_duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "flow_bytes_s",
    "flow_packets_s",
    "flow_iat_mean",
    "flow_iat_std",
    "fwd_iat_mean",
    "bwd_iat_mean",
    "fwd_psh_flags",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "urg_flag_count",
    "down_up_ratio",
    "average_packet_size",
    "avg_fwd_segment_size",
    "avg_bwd_segment_size",
    "init_win_bytes_forward",
    "init_win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "active_mean",
    "idle_mean",
]

# ---------------------------------------------------------------------------
# Machine Learning & Anomaly Detection Defaults
# ---------------------------------------------------------------------------
DEFAULT_TEST_SIZE: float = 0.20
DEFAULT_RANDOM_STATE: int = 42
DEFAULT_ISOLATION_CONTAMINATION: float = 0.05

MODEL_BUNDLE_FILENAME: str = "aegis_model_bundle.joblib"
PREPROCESSOR_FILENAME: str = "aegis_preprocessor.joblib"
ANOMALY_MODEL_FILENAME: str = "aegis_isolation_forest.joblib"
EVALUATION_REPORT_FILENAME: str = "aegis_evaluation_report.json"

# ---------------------------------------------------------------------------
# Flash-Crowd & Mitigation Thresholds (Transparent Heuristics)
# ---------------------------------------------------------------------------
FLASHCROWD_DEFAULT_CONFIG: Dict[str, float] = {
    "high_volume_packets_s": 5000.0,
    "surge_record_count": 20,
    "benign_ratio_for_flash_crowd": 0.55,
    "attack_ratio_for_suspicious": 0.35,
    "anomaly_ratio_for_unknown": 0.45,
    "high_repetition_ratio": 0.65,
    "low_diversity_ratio": 0.25,
    "high_confidence_threshold": 0.75,
    "low_confidence_threshold": 0.50,
}

# ---------------------------------------------------------------------------
# UI Palette (Deep Navy / Electric Blue / Cyan Cybersecurity Theme)
# ---------------------------------------------------------------------------
THEME_COLORS: Dict[str, str] = {
    "bg_primary": "#050A18",
    "bg_panel": "#0B132B",
    "bg_card": "#111D3C",
    "border": "#1E3A5F",
    "accent_electric": "#00A8FF",
    "accent_cyan": "#00F5D4",
    "text_primary": "#F8FAFC",
    "text_muted": "#94A3B8",
    "success": "#10B981",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    "info": "#38BDF8",
}

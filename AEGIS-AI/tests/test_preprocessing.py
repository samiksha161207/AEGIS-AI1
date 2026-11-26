"""Unit tests for dataset ingestion, label mapping, and leakage-safe preprocessing."""

import sys
from pathlib import Path

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import pytest

from src.data_loader import detect_label_column, sanitize_filename, validate_upload
from src.label_mapping import apply_label_mapping, suggest_label_mapping, validate_label_mapping
from src.preprocessing import AegisPreprocessor, clean_dataset_records, normalize_column_name, sample_by_class


def test_sanitize_filename_and_upload_validation():
    safe = sanitize_filename("../../malicious/file.csv")
    assert "/" not in safe and ".." not in safe
    assert safe.endswith("file.csv")

    valid, msg = validate_upload("dataset.csv", 1024)
    assert valid is True

    invalid_ext, _ = validate_upload("malware.exe", 1024)
    assert invalid_ext is False

    invalid_size, _ = validate_upload("huge.csv", 600 * 1024 * 1024)
    assert invalid_size is False


def test_label_detection_and_mapping():
    cols = ["Flow ID", "Source IP", " Label "]
    detected = detect_label_column(cols)
    assert detected == "Label"

    raw_labels = ["BENIGN", "DrDoS_DNS", "DrDoS_UDP", "SYN", "UnknownAttack"]
    suggestions = suggest_label_mapping(raw_labels)
    assert suggestions["BENIGN"] == "BENIGN"
    assert suggestions["DrDoS_DNS"] == "DNS"
    assert suggestions["DrDoS_UDP"] == "UDP"
    assert suggestions["SYN"] == "SYN"
    assert suggestions["UnknownAttack"] is None  # Never silently mapped to BENIGN

    is_valid, warnings = validate_label_mapping({"MaliciousTraffic": "BENIGN"})
    assert is_valid is False
    assert len(warnings) > 0


def test_clean_dataset_records_handles_inf_and_duplicates():
    df = pd.DataFrame({
        "Flow Duration": [1000, 2000, 1000, 4000],
        "Flow Bytes/s": [50.0, np.inf, 50.0, -np.inf],
        "Label": ["BENIGN", "SYN", "BENIGN", "DNS"],
    })
    cleaned, report = clean_dataset_records(df, label_col="label", drop_duplicates=True)
    assert report["processed_record_count"] == 3  # duplicate dropped
    assert report["infinite_value_count"] == 2
    assert not np.isinf(cleaned["flow_bytes_s"]).any()


def test_sampling_never_fabricates_records():
    df = pd.DataFrame({
        "feature_1": [1, 2, 3, 4],
        "label": ["BENIGN", "BENIGN", "SYN", "SYN"],
    })
    sampled, report = sample_by_class(df, label_col="label", target_counts={"BENIGN": 5000, "SYN": 1})
    assert len(sampled) == 3  # 2 BENIGN available + 1 SYN
    assert report["sampled"]["BENIGN"] == 2
    assert "never fabricated" in report["shortfalls"]["BENIGN"]


def test_preprocessor_fit_transform_isolation():
    train_df = pd.DataFrame({
        "Flow Duration": [100, 200, 300, 400],
        "Constant Feature": [1, 1, 1, 1],
        "Packet Count": [10, 20, 30, np.nan],
        "Source IP": ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"],
        "Label": ["BENIGN", "SYN", "UDP", "DNS"],
    })
    test_df = pd.DataFrame({
        "Flow Duration": [150, np.nan],
        "Constant Feature": [1, 1],
        "Packet Count": [15, 25],
        "Source IP": ["10.0.0.1", "10.0.0.2"],
        "Label": ["BENIGN", "SYN"],
    })

    prep = AegisPreprocessor(scale_features=True)
    X_train = prep.fit_transform(train_df)

    assert "constant_feature" not in prep.feature_columns_
    assert "source_ip" not in prep.feature_columns_
    assert "flow_duration" in prep.feature_columns_

    X_test = prep.transform(test_df)
    assert list(X_train.columns) == list(X_test.columns)
    assert not X_test.isna().any().any()

"""Unit tests for ML classifier training, prediction, anomaly detection, and flash crowd intelligence."""

import sys
from pathlib import Path

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import pytest

from src.anomaly_detection import score_anomalies, train_isolation_forest
from src.classifier import predict_traffic, train_classifier_pipeline
from src.feature_engineering import generate_sample_training_dataset
from src.flashcrowd import assess_flash_crowd


@pytest.fixture
def sample_dataset():
    # 40 rows per class for quick testing
    return generate_sample_training_dataset(rows_per_class=40, seed=123)


def test_train_classifier_and_inference(sample_dataset, tmp_path):
    result = train_classifier_pipeline(
        df=sample_dataset,
        label_col="Label",
        selected_classes=["BENIGN", "SYN", "UDP", "DNS"],
        test_size=0.25,
        n_estimators=30,
        max_depth=4,
        save_artifacts=True,
        models_dir=tmp_path,
    )

    eval_rep = result["evaluation_report"]
    assert eval_rep["accuracy"] > 0.70
    assert eval_rep["macro_f1"] > 0.70
    assert len(eval_rep["class_names"]) == 4

    # Run inference on test batch
    preds = predict_traffic(sample_dataset.head(10), result["bundle"], result["preprocessor"])
    assert len(preds["predicted_labels"]) == 10
    assert len(preds["confidence_scores"]) == 10
    assert preds["probabilities"].shape == (10, 4)


def test_isolation_forest_anomaly_detection():
    rng = np.random.default_rng(42)
    benign_features = pd.DataFrame({
        "f1": rng.normal(10, 2, 80),
        "f2": rng.normal(50, 5, 80),
    })
    iso = train_isolation_forest(benign_features, contamination=0.05, random_state=42)

    # Test normal features vs extreme outlier features
    outlier_features = pd.DataFrame({
        "f1": [9999.0, 10000.0],
        "f2": [9999.0, 10000.0],
    })
    anom_res = score_anomalies(iso, outlier_features)
    assert anom_res["anomaly_count"] == 2
    assert anom_res["anomaly_percentage"] == 100.0
    assert all(anom_res["anomaly_scores"] > 0.5)


def test_flashcrowd_assessment_distinguishes_flashcrowd_and_attacks():
    # 1. Flash crowd scenario: High volume, predominantly benign, diverse
    df_fc = pd.DataFrame({
        "flow_packets_s": [7000.0] * 30,
        "flow_bytes_s": [50000.0] * 30,
        "flow_duration": [200000.0] * 30,
        "total_fwd_packets": list(range(10, 40)),
        "total_backward_packets": list(range(10, 40)),
        "average_packet_size": [300.0] * 30,
        "syn_flag_count": [1.0] * 30,
        "ack_flag_count": [1.0] * 30,
    })
    res_fc = assess_flash_crowd(
        df_raw=df_fc,
        predicted_labels=["BENIGN"] * 30,
        confidence_scores=[0.95] * 30,
        is_anomaly_flags=[False] * 30,
        anomaly_scores=[0.1] * 30,
    )
    assert res_fc["state"] == "FLASH_CROWD_LIKELY"

    # 2. Attack scenario: High volume, attack predictions
    df_attack = pd.DataFrame({
        "flow_packets_s": [60000.0] * 30,
        "syn_flag_count": [50.0] * 30,
        "ack_flag_count": [0.0] * 30,
    })
    res_attack = assess_flash_crowd(
        df_raw=df_attack,
        predicted_labels=["SYN"] * 30,
        confidence_scores=[0.98] * 30,
        is_anomaly_flags=[True] * 30,
        anomaly_scores=[0.85] * 30,
    )
    assert res_attack["state"] == "SUSPICIOUS_SURGE"

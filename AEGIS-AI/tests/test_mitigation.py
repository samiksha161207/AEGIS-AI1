"""Unit tests for mitigation advisory engine, database logging, and report generation."""

import sys
from pathlib import Path

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import sqlite3
import pandas as pd
import pytest

from src.history import fetch_detection_history, get_dashboard_summary, init_db, log_detection_event
from src.mitigation import ADVISORY_DISCLAIMER, recommend_mitigation


def test_mitigation_recommendation_modes():
    # 1. Benign recommendation
    rec_benign = recommend_mitigation(
        predicted_class="BENIGN",
        confidence=0.95,
        anomaly_score=0.10,
        is_anomaly=False,
        flashcrowd_state="NORMAL_TRAFFIC",
    )
    assert rec_benign["category"] == "BENIGN"
    assert rec_benign["risk_level"] == "LOW"
    assert "Allow traffic" in rec_benign["recommended_action"]
    assert rec_benign["advisory_disclaimer"] == ADVISORY_DISCLAIMER

    # 2. Flash crowd recommendation - protects legitimate users
    rec_fc = recommend_mitigation(
        predicted_class="BENIGN",
        confidence=0.88,
        anomaly_score=0.15,
        is_anomaly=False,
        flashcrowd_state="FLASH_CROWD_LIKELY",
    )
    assert rec_fc["category"] == "FLASH_CROWD_LIKELY"
    assert "Preserve legitimate customer access" in rec_fc["recommended_action"]

    # 3. High-confidence SYN attack recommendation
    rec_syn = recommend_mitigation(
        predicted_class="SYN",
        confidence=0.98,
        anomaly_score=0.80,
        is_anomaly=True,
        flashcrowd_state="SUSPICIOUS_SURGE",
    )
    assert rec_syn["risk_level"] == "HIGH"
    assert "SYN cookies" in rec_syn["recommended_action"]

    # 4. Low-confidence recommendation
    rec_low = recommend_mitigation(
        predicted_class="UDP",
        confidence=0.42,
        anomaly_score=0.30,
        is_anomaly=False,
        flashcrowd_state="NORMAL_TRAFFIC",
    )
    assert rec_low["category"] == "LOW_CONFIDENCE"
    assert "Avoid aggressive mitigation" in rec_low["recommended_action"]


def test_database_logging_and_kpi_summary(tmp_path):
    db_file = tmp_path / "test_aegis.db"
    init_db(db_file)

    row_id = log_detection_event(
        source="Synthetic Simulation",
        record_count=100,
        predicted_class="SYN",
        confidence=0.96,
        anomaly_result="ANOMALY",
        anomaly_score=0.75,
        anomaly_percentage=15.0,
        flashcrowd_assessment="SUSPICIOUS_SURGE",
        risk_level="HIGH",
        recommendation="Enable SYN cookies",
        db_path=db_file,
    )
    assert row_id == 1

    df = fetch_detection_history(db_path=db_file)
    assert len(df) == 1
    assert df.iloc[0]["predicted_class"] == "SYN"

    summary = get_dashboard_summary(db_path=db_file)
    assert summary["total_events"] == 1
    assert summary["total_records_analyzed"] == 100
    assert summary["suspicious_records"] == 100

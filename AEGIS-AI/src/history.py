"""SQLite persistence for detection history, training runs, CSV export, and PDF incident reports."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from config import APP_FULL_NAME, APP_NAME, DATABASE_PATH, REPORTS_DIR

try:
    from fpdf import FPDF

    FPDF_AVAILABLE = True
except Exception:
    FPDF = None  # type: ignore
    FPDF_AVAILABLE = False


def init_db(db_path: Path = DATABASE_PATH) -> None:
    """Initialize SQLite tables for detection events and model training runs."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS detection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                source TEXT NOT NULL,
                record_count INTEGER NOT NULL,
                predicted_class TEXT NOT NULL,
                confidence REAL NOT NULL,
                anomaly_result TEXT NOT NULL,
                anomaly_score REAL NOT NULL,
                anomaly_percentage REAL NOT NULL,
                flashcrowd_assessment TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                details_json TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS training_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                model_type TEXT NOT NULL,
                train_records INTEGER NOT NULL,
                test_records INTEGER NOT NULL,
                accuracy REAL NOT NULL,
                macro_f1 REAL NOT NULL,
                weighted_f1 REAL NOT NULL,
                classes_json TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_detection_event(
    source: str,
    record_count: int,
    predicted_class: str,
    confidence: float,
    anomaly_result: str,
    anomaly_score: float,
    anomaly_percentage: float,
    flashcrowd_assessment: str,
    risk_level: str,
    recommendation: str,
    details: Optional[Dict[str, Any]] = None,
    db_path: Path = DATABASE_PATH,
) -> int:
    """Insert a detection assessment record into SQLite."""
    init_db(db_path)
    ts = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO detection_history (
                timestamp_utc, source, record_count, predicted_class, confidence,
                anomaly_result, anomaly_score, anomaly_percentage,
                flashcrowd_assessment, risk_level, recommendation, details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                str(source),
                int(record_count),
                str(predicted_class),
                float(confidence),
                str(anomaly_result),
                float(anomaly_score),
                float(anomaly_percentage),
                str(flashcrowd_assessment),
                str(risk_level),
                str(recommendation),
                json.dumps(details or {}, default=str),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def log_training_run(
    eval_report: Dict[str, Any],
    db_path: Path = DATABASE_PATH,
) -> int:
    """Record a model training run in SQLite."""
    init_db(db_path)
    ts = eval_report.get("trained_at_utc", datetime.now(timezone.utc).isoformat())
    with sqlite3.connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO training_runs (
                timestamp_utc, model_type, train_records, test_records,
                accuracy, macro_f1, weighted_f1, classes_json, report_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(ts),
                str(eval_report.get("model_type", "Unknown")),
                int(eval_report.get("train_record_count", 0)),
                int(eval_report.get("test_record_count", 0)),
                float(eval_report.get("accuracy", 0.0)),
                float(eval_report.get("macro_f1", 0.0)),
                float(eval_report.get("weighted_f1", 0.0)),
                json.dumps(eval_report.get("class_names", [])),
                json.dumps(eval_report, default=str),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def fetch_detection_history(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    predicted_class: Optional[str] = None,
    risk_level: Optional[str] = None,
    limit: int = 500,
    db_path: Path = DATABASE_PATH,
) -> pd.DataFrame:
    """Query detection history with optional date, class, and risk-level filters."""
    init_db(db_path)
    clauses: List[str] = []
    params: List[Any] = []

    if start_date:
        clauses.append("substr(timestamp_utc, 1, 10) >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("substr(timestamp_utc, 1, 10) <= ?")
        params.append(end_date)
    if predicted_class and predicted_class != "ALL":
        clauses.append("predicted_class = ?")
        params.append(predicted_class)
    if risk_level and risk_level != "ALL":
        clauses.append("risk_level = ?")
        params.append(risk_level)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT id, timestamp_utc, source, record_count, predicted_class, confidence,
               anomaly_result, anomaly_score, anomaly_percentage,
               flashcrowd_assessment, risk_level, recommendation
        FROM detection_history
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(int(limit))

    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query(query, conn, params=params)


def clear_detection_history(db_path: Path = DATABASE_PATH) -> None:
    """Clear stored detection events (utility for demo resets/tests)."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM detection_history")
        conn.commit()


def get_dashboard_summary(db_path: Path = DATABASE_PATH) -> Dict[str, Any]:
    """Compute real aggregated statistics from stored detection events."""
    df = fetch_detection_history(limit=5000, db_path=db_path)
    if df.empty:
        return {
            "total_events": 0,
            "total_records_analyzed": 0,
            "suspicious_records": 0,
            "benign_records": 0,
            "mean_anomaly_percentage": 0.0,
            "history_df": df,
        }

    total_records = int(df["record_count"].sum())
    benign_mask = df["predicted_class"].str.upper() == "BENIGN"
    benign_records = int(df.loc[benign_mask, "record_count"].sum())
    suspicious_records = total_records - benign_records
    mean_anom_pct = float(df["anomaly_percentage"].mean())

    return {
        "total_events": int(len(df)),
        "total_records_analyzed": total_records,
        "suspicious_records": suspicious_records,
        "benign_records": benign_records,
        "mean_anomaly_percentage": round(mean_anom_pct, 2),
        "history_df": df,
    }


def export_history_csv(
    df: pd.DataFrame,
    filename: str = "aegis_detection_history.csv",
    reports_dir: Path = REPORTS_DIR,
) -> Path:
    """Save filtered detection history DataFrame as CSV in reports/."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = reports_dir / filename
    df.to_csv(out_path, index=False)
    return out_path


def _pdf_safe_text(text: Any) -> str:
    """Strip non-latin1 characters cleanly for built-in PDF Helvetica fonts."""
    return str(text).encode("latin-1", errors="replace").decode("latin-1")


def generate_pdf_incident_report(
    history_df: pd.DataFrame,
    filename: str = "aegis_incident_report.pdf",
    reports_dir: Path = REPORTS_DIR,
) -> Optional[Path]:
    """Generate a cybersecurity PDF incident report using fpdf2 if available."""
    if not FPDF_AVAILABLE or FPDF is None:
        return None

    reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = reports_dir / filename

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(5, 10, 24)
    pdf.set_text_color(0, 245, 212)
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 12, _pdf_safe_text(f"{APP_NAME} - Incident & Traffic Assessment Report"), ln=True, fill=True)

    pdf.set_text_color(60, 70, 90)
    pdf.set_font("Helvetica", "", 10)
    pdf.ln(2)
    pdf.cell(0, 6, _pdf_safe_text(APP_FULL_NAME), ln=True)
    pdf.cell(
        0,
        6,
        _pdf_safe_text(f"Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"),
        ln=True,
    )
    pdf.cell(
        0,
        6,
        _pdf_safe_text("Operating Mode: Isolated Advisory-Only (No automated blocking executed)"),
        ln=True,
    )
    pdf.ln(4)

    if history_df.empty:
        pdf.set_font("Helvetica", "I", 11)
        pdf.cell(0, 10, "No detection records match the current filter selection.", ln=True)
        pdf.output(str(out_path))
        return out_path

    # Summary KPIs
    total_events = len(history_df)
    total_flows = int(history_df["record_count"].sum())
    benign_flows = int(history_df.loc[history_df["predicted_class"].str.upper() == "BENIGN", "record_count"].sum())
    suspicious_flows = total_flows - benign_flows
    avg_anom = float(history_df["anomaly_percentage"].mean())

    pdf.set_text_color(10, 20, 45)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Executive Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"Total Detection Events: {total_events} | Total Traffic Flows Analyzed: {total_flows:,}", ln=True)
    pdf.cell(0, 6, f"Benign Flows: {benign_flows:,} | Suspicious/Attack-Labelled Flows: {suspicious_flows:,}", ln=True)
    pdf.cell(0, 6, f"Average Isolation Forest Anomaly Rate: {avg_anom:.2f}%", ln=True)
    pdf.ln(4)

    # Recent Events Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Detection & Mitigation Log (Latest 25 Events)", ln=True)
    pdf.set_font("Helvetica", "", 8)

    for _, row in history_df.head(25).iterrows():
        line_head = (
            f"[{row['timestamp_utc'][:19]}] Source: {row['source']} | "
            f"Flows: {row['record_count']} | Class: {row['predicted_class']} "
            f"({float(row['confidence']) * 100:.1f}%) | Risk: {row['risk_level']}"
        )
        line_sub = (
            f"  FlashCrowd: {row['flashcrowd_assessment']} | Anomaly: {row['anomaly_result']} | "
            f"Action: {row['recommendation']}"
        )
        pdf.set_font("Helvetica", "B", 8)
        pdf.multi_cell(0, 5, _pdf_safe_text(line_head))
        pdf.set_font("Helvetica", "", 8)
        pdf.multi_cell(0, 5, _pdf_safe_text(line_sub))
        pdf.ln(1)

    pdf.output(str(out_path))
    return out_path

"""Isolation Forest anomaly detection module trained exclusively on BENIGN traffic."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from config import ANOMALY_MODEL_FILENAME, DEFAULT_ISOLATION_CONTAMINATION, DEFAULT_RANDOM_STATE, MODELS_DIR


def train_isolation_forest(
    X_train_benign: pd.DataFrame,
    contamination: float = DEFAULT_ISOLATION_CONTAMINATION,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> IsolationForest:
    """Fit Isolation Forest on preprocessed BENIGN training features only."""
    if X_train_benign.empty:
        raise ValueError("Cannot train Isolation Forest on empty BENIGN training features.")

    safe_contam = float(np.clip(contamination, 0.001, 0.49))
    iso = IsolationForest(
        n_estimators=150,
        contamination=safe_contam,
        random_state=random_state,
        n_jobs=-1,
    )
    iso.fit(X_train_benign.to_numpy(dtype=np.float64))
    return iso


def score_anomalies(
    iso_model: IsolationForest,
    X_features: pd.DataFrame,
) -> Dict[str, Any]:
    """Score records for anomalies and return flags, normalized scores, and percentage."""
    if X_features.empty:
        return {
            "is_anomaly": np.array([], dtype=bool),
            "anomaly_scores": np.array([], dtype=float),
            "raw_decision_scores": np.array([], dtype=float),
            "anomaly_count": 0,
            "anomaly_percentage": 0.0,
            "flagged_indices": [],
        }

    X_mat = X_features.to_numpy(dtype=np.float64)
    preds = iso_model.predict(X_mat)  # -1 = anomaly, 1 = normal
    raw_scores = iso_model.decision_function(X_mat)  # lower/negative = more anomalous

    # Convert decision_function into intuitive [0, 1] anomaly score (higher = more anomalous)
    # Using smooth sigmoid around 0 after negating raw_scores
    normalized_scores = 1.0 / (1.0 + np.exp(raw_scores * 5.0))
    is_anomaly = preds == -1
    anomaly_count = int(np.sum(is_anomaly))
    anomaly_pct = (anomaly_count / len(X_features)) * 100.0

    return {
        "is_anomaly": is_anomaly,
        "anomaly_scores": np.round(normalized_scores, 4),
        "raw_decision_scores": np.round(raw_scores, 4),
        "anomaly_count": anomaly_count,
        "anomaly_percentage": round(float(anomaly_pct), 2),
        "flagged_indices": np.where(is_anomaly)[0].tolist(),
    }


def combine_classification_and_anomaly(
    predicted_class: str,
    confidence: float,
    is_anomaly: bool,
    anomaly_score: float,
) -> str:
    """Combine classifier output and anomaly status without conflating anomalies with DDoS."""
    cls_upper = str(predicted_class).strip().upper()
    if cls_upper == "BENIGN":
        if is_anomaly or anomaly_score >= 0.65:
            return "UNFAMILIAR_BENIGN_ANOMALY"
        return "CONFIRMED_BENIGN"

    if confidence < 0.50:
        return "LOW_CONFIDENCE_ANOMALY" if is_anomaly else "LOW_CONFIDENCE_SUSPICIOUS"

    if is_anomaly:
        return f"ANOMALOUS_{cls_upper}_PATTERN"
    return f"KNOWN_{cls_upper}_PATTERN"


def save_anomaly_model(
    iso_model: IsolationForest,
    path: Path = MODELS_DIR / ANOMALY_MODEL_FILENAME,
) -> Path:
    """Persist fitted IsolationForest model."""
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(iso_model, path)
    return path


def load_anomaly_model(
    path: Path = MODELS_DIR / ANOMALY_MODEL_FILENAME,
) -> IsolationForest:
    """Load persisted IsolationForest model."""
    if not path.exists():
        raise FileNotFoundError(f"Isolation Forest model not found at {path}")
    model = joblib.load(path)
    if not isinstance(model, IsolationForest):
        raise TypeError("Loaded object is not an IsolationForest instance.")
    return model

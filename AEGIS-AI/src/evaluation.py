"""Model evaluation metrics, confusion matrix breakdown, and report persistence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from config import EVALUATION_REPORT_FILENAME, MODELS_DIR


def evaluate_classifier_predictions(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    class_names: Sequence[str],
) -> Dict[str, Any]:
    """Compute real, unfabricated multiclass evaluation metrics and confusion matrix."""
    y_true_arr = np.asarray(list(y_true), dtype=object)
    y_pred_arr = np.asarray(list(y_pred), dtype=object)
    labels = list(class_names)

    total = int(len(y_true_arr))
    correct = int(np.sum(y_true_arr == y_pred_arr)) if total > 0 else 0
    incorrect = total - correct

    acc = float(accuracy_score(y_true_arr, y_pred_arr)) if total > 0 else 0.0
    prec_macro = float(precision_score(y_true_arr, y_pred_arr, labels=labels, average="macro", zero_division=0))
    prec_weighted = float(precision_score(y_true_arr, y_pred_arr, labels=labels, average="weighted", zero_division=0))
    rec_macro = float(recall_score(y_true_arr, y_pred_arr, labels=labels, average="macro", zero_division=0))
    rec_weighted = float(recall_score(y_true_arr, y_pred_arr, labels=labels, average="weighted", zero_division=0))
    f1_macro = float(f1_score(y_true_arr, y_pred_arr, labels=labels, average="macro", zero_division=0))
    f1_weighted = float(f1_score(y_true_arr, y_pred_arr, labels=labels, average="weighted", zero_division=0))

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=labels).tolist()
    cls_report = classification_report(
        y_true_arr,
        y_pred_arr,
        labels=labels,
        output_dict=True,
        zero_division=0,
    )

    actual_counts = {lbl: int(np.sum(y_true_arr == lbl)) for lbl in labels}
    predicted_counts = {lbl: int(np.sum(y_pred_arr == lbl)) for lbl in labels}

    return {
        "total_test_records": total,
        "correct_predictions": correct,
        "incorrect_predictions": incorrect,
        "accuracy": round(acc, 6),
        "precision_macro": round(prec_macro, 6),
        "precision_weighted": round(prec_weighted, 6),
        "recall_macro": round(rec_macro, 6),
        "recall_weighted": round(rec_weighted, 6),
        "macro_f1": round(f1_macro, 6),
        "weighted_f1": round(f1_weighted, 6),
        "class_names": labels,
        "confusion_matrix": cm,
        "per_class_report": cls_report,
        "actual_class_counts": actual_counts,
        "predicted_class_counts": predicted_counts,
    }


def save_evaluation_report(
    report: Dict[str, Any],
    path: Path = MODELS_DIR / EVALUATION_REPORT_FILENAME,
) -> Path:
    """Save evaluation report JSON cleanly to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    return path


def load_evaluation_report(
    path: Path = MODELS_DIR / EVALUATION_REPORT_FILENAME,
) -> Dict[str, Any]:
    """Load persisted evaluation report JSON if it exists."""
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)

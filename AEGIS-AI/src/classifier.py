"""Multiclass DDoS classifier (XGBoost primary, Random Forest fallback) and leakage-safe training."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import LabelEncoder

from config import (
    DEFAULT_ISOLATION_CONTAMINATION,
    DEFAULT_RANDOM_STATE,
    DEFAULT_TEST_SIZE,
    MODEL_BUNDLE_FILENAME,
    MODELS_DIR,
)
from src.anomaly_detection import save_anomaly_model, train_isolation_forest
from src.evaluation import evaluate_classifier_predictions, save_evaluation_report
from src.preprocessing import (
    AegisPreprocessor,
    normalize_column_name,
    normalize_dataframe_columns,
    save_preprocessor,
)

try:
    from xgboost import XGBClassifier

    XGBOOST_AVAILABLE = True
except Exception:
    XGBClassifier = None  # type: ignore
    XGBOOST_AVAILABLE = False


ProgressCallback = Optional[Callable[[float, str], None]]


def _emit_progress(cb: ProgressCallback, progress: float, message: str) -> None:
    if cb is not None:
        cb(min(1.0, max(0.0, progress)), message)


def build_classifier(
    num_classes: int,
    prefer_xgboost: bool = True,
    random_state: int = DEFAULT_RANDOM_STATE,
    n_estimators: int = 120,
    max_depth: int = 6,
) -> Tuple[Any, str]:
    """Instantiate XGBoost multiclass classifier or RandomForest fallback."""
    if prefer_xgboost and XGBOOST_AVAILABLE and XGBClassifier is not None:
        objective = "multi:softprob" if num_classes > 2 else "binary:logistic"
        model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=0.1,
            subsample=0.85,
            colsample_bytree=0.85,
            objective=objective,
            eval_metric="mlogloss" if num_classes > 2 else "logloss",
            random_state=random_state,
            n_jobs=-1,
        )
        return model, "XGBoost"

    model = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth * 2 if max_depth else None,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced_subsample",
    )
    return model, "RandomForest (Fallback)"


def split_dataset_safely(
    df: pd.DataFrame,
    label_col: str,
    test_size: float = DEFAULT_TEST_SIZE,
    split_mode: str = "stratified",
    group_col: str = "source_file",
    random_state: int = DEFAULT_RANDOM_STATE,
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Split dataset using stratified sampling or capture/file-aware group splitting."""
    norm_df = normalize_dataframe_columns(df)
    norm_label = normalize_column_name(label_col)
    norm_group = normalize_column_name(group_col)

    split_meta: Dict[str, Any] = {
        "requested_mode": split_mode,
        "actual_mode": "stratified",
        "leakage_note": (
            "Random/stratified row splitting evaluates within-capture performance and does not "
            "by itself prove generalization to unseen capture sessions."
        ),
    }

    if split_mode == "capture_aware" and norm_group in norm_df.columns:
        unique_groups = norm_df[norm_group].dropna().nunique()
        if unique_groups >= 2:
            splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
            train_idx, test_idx = next(splitter.split(norm_df, norm_df[norm_label], groups=norm_df[norm_group]))
            train_df = norm_df.iloc[train_idx].reset_index(drop=True)
            test_df = norm_df.iloc[test_idx].reset_index(drop=True)
            # Ensure all classes exist in train; otherwise note and fall back to stratified
            if set(train_df[norm_label].unique()) == set(norm_df[norm_label].unique()):
                split_meta["actual_mode"] = "capture_aware"
                split_meta["group_column"] = norm_group
                split_meta["train_groups"] = sorted(train_df[norm_group].astype(str).unique().tolist())
                split_meta["test_groups"] = sorted(test_df[norm_group].astype(str).unique().tolist())
                split_meta["leakage_note"] = (
                    "Capture-aware GroupShuffleSplit separated source files between train and test "
                    "to reduce session leakage."
                )
                return train_df, test_df, split_meta
            split_meta["fallback_reason"] = (
                "Capture-aware split omitted at least one target class from training; "
                "reverted to stratified row split."
            )
        else:
            split_meta["fallback_reason"] = (
                "Fewer than 2 distinct capture/source files present; reverted to stratified row split."
            )

    class_counts = norm_df[norm_label].value_counts()
    can_stratify = len(class_counts) > 1 and int(class_counts.min()) >= 2
    stratify_arg = norm_df[norm_label] if can_stratify else None
    train_df, test_df = train_test_split(
        norm_df,
        test_size=test_size,
        random_state=random_state,
        stratify=stratify_arg,
    )
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True), split_meta


def train_classifier_pipeline(
    df: pd.DataFrame,
    label_col: str = "label",
    selected_classes: Optional[Sequence[str]] = None,
    test_size: float = DEFAULT_TEST_SIZE,
    split_mode: str = "stratified",
    prefer_xgboost: bool = True,
    n_estimators: int = 120,
    max_depth: int = 6,
    isolation_contamination: float = DEFAULT_ISOLATION_CONTAMINATION,
    random_state: int = DEFAULT_RANDOM_STATE,
    save_artifacts: bool = True,
    models_dir: Path = MODELS_DIR,
    progress_callback: ProgressCallback = None,
) -> Dict[str, Any]:
    """Train classifier + Isolation Forest (on train BENIGN only) + preprocessor without leakage."""
    _emit_progress(progress_callback, 0.05, "Validating dataset and target classes...")
    work_df = normalize_dataframe_columns(df)
    norm_label = normalize_column_name(label_col)
    if norm_label not in work_df.columns:
        raise KeyError(f"Label column '{label_col}' not found in dataset.")

    work_df[norm_label] = work_df[norm_label].astype(str).str.strip()
    if selected_classes:
        allowed = {c.strip() for c in selected_classes}
        work_df = work_df[work_df[norm_label].isin(allowed)].copy()

    if len(work_df) < 20:
        raise ValueError("Insufficient records (< 20) to train and evaluate the classifier.")

    if work_df[norm_label].nunique() < 2:
        raise ValueError("At least 2 distinct target classes are required for multiclass training.")

    _emit_progress(progress_callback, 0.15, "Splitting dataset (train/test isolation)...")
    train_df, test_df, split_meta = split_dataset_safely(
        work_df,
        label_col=norm_label,
        test_size=test_size,
        split_mode=split_mode,
        random_state=random_state,
    )

    _emit_progress(progress_callback, 0.30, "Fitting preprocessing pipeline on training split only...")
    preprocessor = AegisPreprocessor(scale_features=True)
    X_train = preprocessor.fit_transform(train_df)
    X_test = preprocessor.transform(test_df)

    label_encoder = LabelEncoder()
    y_train = label_encoder.fit_transform(train_df[norm_label].to_numpy())
    y_test_raw = test_df[norm_label].to_numpy()

    class_names = list(label_encoder.classes_)
    _emit_progress(progress_callback, 0.48, "Training multiclass classifier...")
    model, model_type = build_classifier(
        num_classes=len(class_names),
        prefer_xgboost=prefer_xgboost,
        random_state=random_state,
        n_estimators=n_estimators,
        max_depth=max_depth,
    )
    model.fit(X_train.to_numpy(), y_train)

    _emit_progress(progress_callback, 0.68, "Training Isolation Forest on BENIGN training traffic only...")
    benign_mask = train_df[norm_label].str.upper() == "BENIGN"
    if int(benign_mask.sum()) >= 10:
        X_train_benign = X_train.loc[benign_mask.to_numpy()]
        anomaly_source_note = "Fitted exclusively on training BENIGN records."
    else:
        X_train_benign = X_train
        anomaly_source_note = (
            "Fewer than 10 BENIGN records in training split; fitted Isolation Forest on full "
            "training features as fallback."
        )

    iso_model = train_isolation_forest(
        X_train_benign,
        contamination=isolation_contamination,
        random_state=random_state,
    )

    _emit_progress(progress_callback, 0.82, "Evaluating model on held-out test split...")
    y_pred_idx = model.predict(X_test.to_numpy())
    y_pred_labels = label_encoder.inverse_transform(np.asarray(y_pred_idx, dtype=int))
    y_proba = model.predict_proba(X_test.to_numpy())

    eval_report = evaluate_classifier_predictions(
        y_true=y_test_raw,
        y_pred=y_pred_labels,
        class_names=class_names,
    )
    eval_report.update(
        {
            "model_type": model_type,
            "trained_at_utc": datetime.now(timezone.utc).isoformat(),
            "train_record_count": int(len(train_df)),
            "test_record_count": int(len(test_df)),
            "feature_count": len(preprocessor.feature_columns_),
            "feature_schema": list(preprocessor.feature_columns_),
            "split_metadata": split_meta,
            "anomaly_detector_note": anomaly_source_note,
            "train_class_distribution": train_df[norm_label].value_counts().to_dict(),
            "test_class_distribution": test_df[norm_label].value_counts().to_dict(),
        }
    )

    bundle: Dict[str, Any] = {
        "model": model,
        "model_type": model_type,
        "label_encoder": label_encoder,
        "class_names": class_names,
        "feature_schema": list(preprocessor.feature_columns_),
        "trained_at_utc": eval_report["trained_at_utc"],
        "split_metadata": split_meta,
        "X_train_sample": X_train.sample(n=min(300, len(X_train)), random_state=random_state),
    }

    if save_artifacts:
        _emit_progress(progress_callback, 0.93, "Saving model bundle, preprocessor, and reports...")
        models_dir.mkdir(parents=True, exist_ok=True)
        save_model_bundle(bundle, models_dir / MODEL_BUNDLE_FILENAME)
        save_preprocessor(preprocessor, models_dir / "aegis_preprocessor.joblib")
        save_anomaly_model(iso_model, models_dir / "aegis_isolation_forest.joblib")
        save_evaluation_report(eval_report, models_dir / "aegis_evaluation_report.json")

    _emit_progress(progress_callback, 1.0, "Training complete.")
    return {
        "bundle": bundle,
        "preprocessor": preprocessor,
        "isolation_forest": iso_model,
        "evaluation_report": eval_report,
        "X_test": X_test,
        "y_test_true": y_test_raw,
        "y_test_pred": y_pred_labels,
        "y_test_proba": y_proba,
    }


def predict_traffic(
    df: pd.DataFrame,
    bundle: Dict[str, Any],
    preprocessor: AegisPreprocessor,
) -> Dict[str, Any]:
    """Run batch inference using exact fitted preprocessor and feature schema."""
    if df.empty:
        return {
            "predicted_labels": np.array([], dtype=object),
            "confidence_scores": np.array([], dtype=float),
            "probabilities": np.empty((0, len(bundle["class_names"]))),
            "X_transformed": pd.DataFrame(columns=bundle["feature_schema"]),
        }

    X_transformed = preprocessor.transform(df)
    expected_cols = list(bundle["feature_schema"])
    X_aligned = X_transformed[expected_cols]

    model = bundle["model"]
    label_encoder: LabelEncoder = bundle["label_encoder"]

    proba = np.asarray(model.predict_proba(X_aligned.to_numpy()), dtype=float)
    pred_idx = np.argmax(proba, axis=1)
    pred_labels = label_encoder.inverse_transform(pred_idx)
    confidence = np.max(proba, axis=1)

    return {
        "predicted_labels": pred_labels,
        "confidence_scores": confidence,
        "probabilities": proba,
        "class_names": list(label_encoder.classes_),
        "X_transformed": X_aligned,
    }


def save_model_bundle(
    bundle: Dict[str, Any],
    path: Path = MODELS_DIR / MODEL_BUNDLE_FILENAME,
) -> Path:
    """Persist trained classifier bundle with joblib."""
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)
    return path


def load_model_bundle(
    path: Path = MODELS_DIR / MODEL_BUNDLE_FILENAME,
) -> Dict[str, Any]:
    """Load trained classifier bundle from local trusted models directory."""
    if not path.exists():
        raise FileNotFoundError(f"Model bundle not found at {path}")
    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or "model" not in bundle or "label_encoder" not in bundle:
        raise ValueError("Invalid AEGIS AI model bundle structure.")
    return bundle

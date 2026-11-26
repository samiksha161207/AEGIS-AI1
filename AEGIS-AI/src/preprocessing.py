"""Leakage-safe data cleaning, class sampling, normalization, and preprocessing pipeline."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from config import (
    DEFAULT_RANDOM_STATE,
    IDENTIFIER_COLUMNS,
    MODELS_DIR,
    PREPROCESSOR_FILENAME,
)

PROTECTED_NON_FEATURE_COLUMNS = {
    "label",
    "mapped_label",
    "original_label",
    "source_file",
    "capture_id",
    "is_synthetic",
    "scenario_name",
    "expected_reference_class",
}


def normalize_column_name(col: str) -> str:
    """Normalize a raw CIC-DDoS2019 column name into snake_case."""
    cleaned = str(col).strip().lower()
    cleaned = re.sub(r"[/\s.\-]+", "_", cleaned)
    cleaned = re.sub(r"[^a-z0-9_]", "", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned or "unnamed_col"


def normalize_dataframe_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize all column names cleanly while resolving any collisions."""
    out = df.copy()
    seen: Dict[str, int] = {}
    new_cols: List[str] = []
    for raw_col in out.columns:
        norm = normalize_column_name(str(raw_col))
        if norm in seen:
            seen[norm] += 1
            new_cols.append(f"{norm}_{seen[norm]}")
        else:
            seen[norm] = 0
            new_cols.append(norm)
    out.columns = new_cols
    return out


def identify_column_types(df: pd.DataFrame) -> Dict[str, List[str]]:
    """Classify columns into numeric, non-numeric, identifier, and target columns."""
    norm_identifiers = {normalize_column_name(c) for c in IDENTIFIER_COLUMNS}
    numeric_cols: List[str] = []
    non_numeric_cols: List[str] = []
    identifier_cols: List[str] = []
    protected_cols: List[str] = []

    for col in df.columns:
        norm = normalize_column_name(col)
        if norm in PROTECTED_NON_FEATURE_COLUMNS:
            protected_cols.append(col)
            continue
        if norm in norm_identifiers:
            identifier_cols.append(col)
            continue
        if pd.api.types.is_numeric_dtype(df[col]):
            numeric_cols.append(col)
        else:
            # Check if object column is actually numeric strings
            coerced = pd.to_numeric(df[col], errors="coerce")
            valid_ratio = float(coerced.notna().mean()) if len(df) > 0 else 0.0
            if valid_ratio >= 0.80:
                numeric_cols.append(col)
            else:
                non_numeric_cols.append(col)

    return {
        "numeric": numeric_cols,
        "non_numeric": non_numeric_cols,
        "identifiers": identifier_cols,
        "protected": protected_cols,
    }


def clean_dataset_records(
    df: pd.DataFrame,
    label_col: str = "label",
    drop_duplicates: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Perform record-level cleaning before train/test splitting without leakage."""
    if df.empty:
        return df.copy(), {
            "original_record_count": 0,
            "processed_record_count": 0,
            "removed_records": 0,
            "removed_missing_label": 0,
            "removed_duplicates": 0,
            "missing_value_count": 0,
            "infinite_value_count": 0,
            "class_distribution": {},
        }

    out = normalize_dataframe_columns(df)
    norm_label_col = normalize_column_name(label_col)
    if norm_label_col not in out.columns:
        raise KeyError(f"Target label column '{label_col}' not found after normalization.")

    original_count = len(out)

    # Standardize target label strings and remove rows with missing/invalid labels
    out[norm_label_col] = out[norm_label_col].astype(str).str.strip()
    invalid_label_mask = (
        out[norm_label_col].isna()
        | out[norm_label_col].isin(["", "nan", "None", "NULL", "UNKNOWN_MISSING_LABEL"])
    )
    removed_missing_label = int(invalid_label_mask.sum())
    out = out[~invalid_label_mask].copy()

    # Count infinite values and missing values on numeric-coercible columns
    col_types = identify_column_types(out)
    inf_count = 0
    for col in col_types["numeric"]:
        series = pd.to_numeric(out[col], errors="coerce")
        inf_mask = np.isinf(series.to_numpy(dtype=np.float64, na_value=np.nan))
        inf_count += int(np.sum(inf_mask))
        out[col] = series.replace([np.inf, -np.inf], np.nan)

    missing_count = int(out.isna().sum().sum())

    removed_duplicates = 0
    if drop_duplicates and len(out) > 0:
        before_dup = len(out)
        subset_cols = [c for c in out.columns if c not in ("source_file",)]
        out = out.drop_duplicates(subset=subset_cols if subset_cols else None).reset_index(drop=True)
        removed_duplicates = before_dup - len(out)
    else:
        out = out.reset_index(drop=True)

    processed_count = len(out)
    class_dist = out[norm_label_col].value_counts().to_dict()

    report: Dict[str, Any] = {
        "original_record_count": original_count,
        "processed_record_count": processed_count,
        "removed_records": original_count - processed_count,
        "removed_missing_label": removed_missing_label,
        "removed_duplicates": removed_duplicates,
        "missing_value_count": missing_count,
        "infinite_value_count": inf_count,
        "class_distribution": class_dist,
        "column_types": col_types,
    }
    return out, report


def sample_by_class(
    df: pd.DataFrame,
    label_col: str = "label",
    target_counts: Optional[Dict[str, int]] = None,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Sample up to target_counts per class without ever fabricating missing records."""
    if df.empty:
        return df.copy(), {"requested": target_counts or {}, "available": {}, "sampled": {}}

    norm_label = normalize_column_name(label_col)
    if norm_label not in df.columns:
        raise KeyError(f"Label column '{label_col}' not found in dataframe.")

    available = df[norm_label].value_counts().to_dict()
    if not target_counts:
        return df.copy(), {
            "requested": available,
            "available": available,
            "sampled": available,
            "shortfalls": {},
        }

    sampled_parts: List[pd.DataFrame] = []
    sampled_counts: Dict[str, int] = {}
    shortfalls: Dict[str, str] = {}

    for cls, target_n in target_counts.items():
        cls_df = df[df[norm_label] == cls]
        avail_n = len(cls_df)
        if avail_n == 0:
            sampled_counts[cls] = 0
            shortfalls[cls] = f"Requested {target_n}, but 0 records available."
            continue
        take_n = min(avail_n, max(0, int(target_n)))
        if take_n < target_n:
            shortfalls[cls] = (
                f"Requested {target_n}, sampled {take_n} (only {avail_n} available; never fabricated)."
            )
        if take_n > 0:
            sampled_parts.append(cls_df.sample(n=take_n, random_state=random_state))
        sampled_counts[cls] = take_n

    if not sampled_parts:
        return df.iloc[0:0].copy(), {
            "requested": target_counts,
            "available": available,
            "sampled": sampled_counts,
            "shortfalls": shortfalls,
        }

    combined = (
        pd.concat(sampled_parts, ignore_index=True)
        .sample(frac=1.0, random_state=random_state)
        .reset_index(drop=True)
    )
    return combined, {
        "requested": target_counts,
        "available": available,
        "sampled": sampled_counts,
        "shortfalls": shortfalls,
    }


class AegisPreprocessor:
    """Fit-on-train-only preprocessor preserving exact feature schema and ordering."""

    def __init__(self, scale_features: bool = True) -> None:
        self.scale_features: bool = scale_features
        self.feature_columns_: List[str] = []
        self.constant_columns_: List[str] = []
        self.dropped_identifier_columns_: List[str] = []
        self.non_numeric_columns_: List[str] = []
        self.medians_: Dict[str, float] = {}
        self.scaler_: Optional[StandardScaler] = None
        self.is_fitted_: bool = False
        self.fit_summary_: Dict[str, Any] = {}

    def fit(self, df_train: pd.DataFrame, y_train: Optional[Sequence[Any]] = None) -> "AegisPreprocessor":
        """Fit imputation medians, constant-feature filter, and scaler on training rows only."""
        del y_train  # Unused; kept for scikit-learn style signature compatibility
        norm_df = normalize_dataframe_columns(df_train)
        col_types = identify_column_types(norm_df)

        self.dropped_identifier_columns_ = col_types["identifiers"]
        self.non_numeric_columns_ = col_types["non_numeric"]
        candidate_numeric = col_types["numeric"]

        if not candidate_numeric:
            raise ValueError("No numeric feature columns remain after removing identifiers and targets.")

        work = pd.DataFrame(index=norm_df.index)
        for col in candidate_numeric:
            s = pd.to_numeric(norm_df[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
            work[col] = s

        # Compute training medians and impute before constant-column check
        medians: Dict[str, float] = {}
        constant_cols: List[str] = []
        selected_cols: List[str] = []

        for col in candidate_numeric:
            col_series = work[col]
            if col_series.notna().sum() == 0:
                constant_cols.append(col)
                continue
            med = float(col_series.median())
            if not np.isfinite(med):
                med = 0.0
            filled = col_series.fillna(med)
            # Clip extreme float64 overflow values safely
            filled = filled.clip(lower=-1e12, upper=1e12)
            if float(filled.std(ddof=0)) <= 1e-12:
                constant_cols.append(col)
                continue
            medians[col] = med
            work[col] = filled
            selected_cols.append(col)

        if not selected_cols:
            raise ValueError("All numeric columns had zero variance or only invalid values.")

        self.constant_columns_ = constant_cols
        self.feature_columns_ = selected_cols
        self.medians_ = medians

        X_mat = work[self.feature_columns_].to_numpy(dtype=np.float64)
        if self.scale_features:
            self.scaler_ = StandardScaler()
            self.scaler_.fit(X_mat)
        else:
            self.scaler_ = None

        self.is_fitted_ = True
        self.fit_summary_ = {
            "train_rows": len(norm_df),
            "selected_feature_count": len(self.feature_columns_),
            "dropped_constant_count": len(self.constant_columns_),
            "dropped_identifier_count": len(self.dropped_identifier_columns_),
            "dropped_non_numeric_count": len(self.non_numeric_columns_),
            "feature_columns": list(self.feature_columns_),
        }
        return self

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Transform input rows strictly aligning to the fitted feature schema and ordering."""
        if not self.is_fitted_:
            raise RuntimeError("AegisPreprocessor must be fitted before calling transform().")

        norm_df = normalize_dataframe_columns(df)
        aligned = pd.DataFrame(index=norm_df.index)

        for col in self.feature_columns_:
            med = self.medians_.get(col, 0.0)
            if col in norm_df.columns:
                series = pd.to_numeric(norm_df[col], errors="coerce")
                series = series.replace([np.inf, -np.inf], np.nan).fillna(med)
                series = series.clip(lower=-1e12, upper=1e12)
                aligned[col] = series.astype(np.float64)
            else:
                aligned[col] = np.full(len(norm_df), med, dtype=np.float64)

        X_mat = aligned[self.feature_columns_].to_numpy(dtype=np.float64)
        if self.scaler_ is not None:
            X_mat = self.scaler_.transform(X_mat)

        return pd.DataFrame(X_mat, columns=self.feature_columns_, index=norm_df.index)

    def fit_transform(self, df_train: pd.DataFrame, y_train: Optional[Sequence[Any]] = None) -> pd.DataFrame:
        """Fit on df_train and return the transformed training feature matrix."""
        self.fit(df_train, y_train)
        return self.transform(df_train)


def save_preprocessor(
    preprocessor: AegisPreprocessor,
    path: Path = MODELS_DIR / PREPROCESSOR_FILENAME,
) -> Path:
    """Persist fitted AegisPreprocessor with joblib."""
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(preprocessor, path)
    return path


def load_preprocessor(
    path: Path = MODELS_DIR / PREPROCESSOR_FILENAME,
) -> AegisPreprocessor:
    """Load persisted AegisPreprocessor from disk."""
    if not path.exists():
        raise FileNotFoundError(f"Preprocessor artifact not found at {path}")
    obj = joblib.load(path)
    if not isinstance(obj, AegisPreprocessor):
        raise TypeError("Loaded object is not a valid AegisPreprocessor instance.")
    return obj

"""Explainable AI module: SHAP global/local explanations with permutation & native fallbacks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance

try:
    import shap

    SHAP_AVAILABLE = True
except Exception:
    shap = None  # type: ignore
    SHAP_AVAILABLE = False


def _extract_class_shap_matrix(shap_values: Any, class_idx: int, n_samples: int, n_features: int) -> np.ndarray:
    """Normalize SHAP output across versions (list of 2D arrays, 3D ndarray, or 2D ndarray)."""
    if isinstance(shap_values, list):
        chosen = shap_values[min(class_idx, len(shap_values) - 1)]
        return np.asarray(chosen, dtype=float)

    arr = np.asarray(shap_values, dtype=float)
    if arr.ndim == 3:
        # shape (n_samples, n_features, n_classes)
        if arr.shape[0] == n_samples and arr.shape[1] == n_features:
            return arr[:, :, min(class_idx, arr.shape[2] - 1)]
        # shape (n_classes, n_samples, n_features)
        return arr[min(class_idx, arr.shape[0] - 1), :, :]
    if arr.ndim == 2:
        # Binary classification: positive class SHAP; invert sign if class_idx == 0
        return arr if class_idx == 1 else -arr
    return np.zeros((n_samples, n_features), dtype=float)


def compute_global_feature_importance(
    model: Any,
    X_sample: pd.DataFrame,
    y_sample: Optional[np.ndarray] = None,
    max_samples: int = 150,
    top_k: int = 15,
) -> Tuple[pd.DataFrame, str, Optional[np.ndarray]]:
    """Compute global feature importance via SHAP TreeExplainer with native/permutation fallback.

    Returns (importance_df, method_name, shap_values_2d_or_none).
    """
    if X_sample.empty:
        return pd.DataFrame(columns=["feature", "importance", "method"]), "None", None

    X_sub = X_sample.iloc[:max_samples].copy()
    feature_names = list(X_sub.columns)

    if SHAP_AVAILABLE and shap is not None:
        try:
            explainer = shap.TreeExplainer(model)
            raw_shap = explainer.shap_values(X_sub)
            if isinstance(raw_shap, list):
                stacked = np.stack([np.abs(np.asarray(s, dtype=float)) for s in raw_shap], axis=0)
                mean_abs = np.mean(stacked, axis=(0, 1))
                shap_2d = np.mean(np.stack([np.asarray(s, dtype=float) for s in raw_shap], axis=0), axis=0)
            else:
                arr = np.asarray(raw_shap, dtype=float)
                if arr.ndim == 3:
                    mean_abs = np.mean(np.abs(arr), axis=(0, 2))
                    shap_2d = np.mean(arr, axis=2)
                else:
                    mean_abs = np.mean(np.abs(arr), axis=0)
                    shap_2d = arr

            df_imp = (
                pd.DataFrame(
                    {
                        "feature": feature_names,
                        "importance": mean_abs,
                        "method": "SHAP TreeExplainer (Mean |SHAP|)",
                    }
                )
                .sort_values("importance", ascending=False)
                .head(top_k)
                .reset_index(drop=True)
            )
            return df_imp, "SHAP TreeExplainer", shap_2d
        except Exception:
            pass

    # Fallback 1: Permutation importance if labels are provided
    if y_sample is not None and len(y_sample) >= len(X_sub):
        try:
            perm = permutation_importance(
                model,
                X_sub.to_numpy(),
                y_sample[: len(X_sub)],
                n_repeats=5,
                random_state=42,
                n_jobs=1,
            )
            df_imp = (
                pd.DataFrame(
                    {
                        "feature": feature_names,
                        "importance": np.maximum(0.0, perm.importances_mean),
                        "method": "Permutation Importance (Fallback)",
                    }
                )
                .sort_values("importance", ascending=False)
                .head(top_k)
                .reset_index(drop=True)
            )
            return df_imp, "Permutation Importance (Fallback)", None
        except Exception:
            pass

    # Fallback 2: Model-native feature_importances_
    if hasattr(model, "feature_importances_"):
        importances = np.asarray(model.feature_importances_, dtype=float)
        df_imp = (
            pd.DataFrame(
                {
                    "feature": feature_names,
                    "importance": importances,
                    "method": "Model Native Feature Importance (Fallback)",
                }
            )
            .sort_values("importance", ascending=False)
            .head(top_k)
            .reset_index(drop=True)
        )
        return df_imp, "Model Native Feature Importance (Fallback)", None

    return pd.DataFrame(columns=["feature", "importance", "method"]), "Unavailable", None


def explain_single_prediction(
    model: Any,
    label_encoder: Any,
    X_transformed: pd.DataFrame,
    row_index: int = 0,
    top_k: int = 10,
) -> Dict[str, Any]:
    """Explain an individual prediction with local SHAP values (or native fallback)."""
    if X_transformed.empty:
        raise ValueError("Cannot explain prediction on an empty feature matrix.")

    idx = max(0, min(int(row_index), len(X_transformed) - 1))
    row_df = X_transformed.iloc[[idx]]
    feature_names = list(X_transformed.columns)

    proba = np.asarray(model.predict_proba(row_df.to_numpy()), dtype=float)[0]
    pred_class_idx = int(np.argmax(proba))
    predicted_class = str(label_encoder.inverse_transform([pred_class_idx])[0])
    confidence = float(proba[pred_class_idx])
    class_probs = {
        str(cls_name): round(float(p), 4)
        for cls_name, p in zip(label_encoder.classes_, proba)
    }

    method_used = "Model Native Feature Importance (Fallback)"
    contributions: np.ndarray

    if SHAP_AVAILABLE and shap is not None:
        try:
            explainer = shap.TreeExplainer(model)
            raw_shap = explainer.shap_values(row_df)
            mat = _extract_class_shap_matrix(raw_shap, pred_class_idx, 1, len(feature_names))
            contributions = mat[0]
            method_used = "SHAP Local Attribution"
        except Exception:
            contributions = _fallback_local_scores(model, row_df)
    else:
        contributions = _fallback_local_scores(model, row_df)

    records: List[Dict[str, Any]] = []
    row_vals = row_df.iloc[0].to_numpy(dtype=float)
    for fname, fval, contrib in zip(feature_names, row_vals, contributions):
        records.append(
            {
                "feature": fname,
                "scaled_value": round(float(fval), 4),
                "contribution": round(float(contrib), 5),
                "abs_contribution": abs(float(contrib)),
                "direction": "Supports Class" if contrib >= 0 else "Pushes Away",
            }
        )

    contrib_df = (
        pd.DataFrame(records)
        .sort_values("abs_contribution", ascending=False)
        .head(top_k)
        .drop(columns=["abs_contribution"])
        .reset_index(drop=True)
    )

    top_3 = contrib_df.head(3).to_dict(orient="records")
    top_desc = ", ".join(
        f"{item['feature']} ({'+' if item['contribution'] >= 0 else ''}{item['contribution']:.3f})"
        for item in top_3
    )
    narrative = (
        f"The classifier predicted '{predicted_class}' with {confidence * 100:.1f}% confidence "
        f"using {method_used}. Top local drivers for this record: {top_desc}."
    )

    return {
        "row_index": idx,
        "predicted_class": predicted_class,
        "confidence": round(confidence, 4),
        "class_probabilities": class_probs,
        "method": method_used,
        "top_features_df": contrib_df,
        "narrative": narrative,
    }


def _fallback_local_scores(model: Any, row_df: pd.DataFrame) -> np.ndarray:
    """Compute signed proxy attribution using feature_importances_ * standardized value."""
    n_features = row_df.shape[1]
    vals = row_df.iloc[0].to_numpy(dtype=float)
    if hasattr(model, "feature_importances_"):
        weights = np.asarray(model.feature_importances_, dtype=float)
        return weights * vals
    return np.zeros(n_features, dtype=float)

"""Configurable label mapping system for CIC-DDoS2019 and traffic datasets."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

import pandas as pd

from config import DEFAULT_LABEL_MAPPING, TARGET_CLASSES_INITIAL


def normalize_raw_label(label: Any) -> str:
    """Normalize raw label text without altering semantic identity."""
    if pd.isna(label):
        return "UNKNOWN_MISSING_LABEL"
    text = str(label).strip()
    if not text or text.lower() in ("nan", "none", "null"):
        return "UNKNOWN_MISSING_LABEL"
    return text


def suggest_label_mapping(
    raw_labels: Sequence[str],
    custom_mapping: Optional[Dict[str, str]] = None,
) -> Dict[str, Optional[str]]:
    """Suggest canonical labels for raw labels without silently mapping unknowns to BENIGN."""
    lookup = dict(DEFAULT_LABEL_MAPPING)
    if custom_mapping:
        for k, v in custom_mapping.items():
            lookup[str(k).strip().upper()] = str(v).strip().upper()

    suggestions: Dict[str, Optional[str]] = {}
    for raw in raw_labels:
        clean_raw = normalize_raw_label(raw)
        upper_key = clean_raw.upper()
        if upper_key in lookup:
            suggestions[clean_raw] = lookup[upper_key]
        else:
            # Explicit None indicates unmapped; never silently default to BENIGN
            suggestions[clean_raw] = None
    return suggestions


def validate_label_mapping(
    mapping: Dict[str, Optional[str]],
    allow_explicit_benign_aliases: Optional[Sequence[str]] = None,
) -> Tuple[bool, List[str]]:
    """Validate that unknown or attack-like labels are not silently mapped to BENIGN."""
    warnings: List[str] = []
    allowed_benign = {"BENIGN", "NORMAL"}
    if allow_explicit_benign_aliases:
        allowed_benign.update(a.strip().upper() for a in allow_explicit_benign_aliases)

    for raw_label, mapped in mapping.items():
        if mapped is None:
            continue
        raw_upper = str(raw_label).strip().upper()
        mapped_upper = str(mapped).strip().upper()
        if mapped_upper == "BENIGN" and raw_upper not in allowed_benign:
            warnings.append(
                f"Suspicious mapping: raw label '{raw_label}' is mapped to 'BENIGN'."
            )
    return len(warnings) == 0, warnings


def apply_label_mapping(
    df: pd.DataFrame,
    label_col: str,
    mapping: Dict[str, Optional[str]],
    target_classes: Optional[Sequence[str]] = None,
    drop_unmapped: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Apply user-confirmed label mapping while preserving original labels."""
    if df.empty:
        return df.copy(), {"original_rows": 0, "mapped_rows": 0, "dropped_unmapped": 0}

    if label_col not in df.columns:
        raise KeyError(f"Label column '{label_col}' not found in dataframe.")

    out = df.copy()
    out["original_label"] = out[label_col].apply(normalize_raw_label)

    normalized_mapping = {
        normalize_raw_label(k): (str(v).strip().upper() if v is not None and str(v).strip() else None)
        for k, v in mapping.items()
    }

    def _map_one(raw_val: str) -> Optional[str]:
        if raw_val in normalized_mapping:
            return normalized_mapping[raw_val]
        # Case-insensitive fallback ONLY for exact matches in mapping keys
        for mk, mv in normalized_mapping.items():
            if mk.upper() == raw_val.upper():
                return mv
        return None

    out["mapped_label"] = out["original_label"].apply(_map_one)

    unmapped_mask = out["mapped_label"].isna()
    unmapped_counts = out.loc[unmapped_mask, "original_label"].value_counts().to_dict()
    dropped_unmapped = int(unmapped_mask.sum())

    if drop_unmapped:
        out = out[~unmapped_mask].copy()
    else:
        out["mapped_label"] = out["mapped_label"].fillna("UNMAPPED")

    dropped_non_target = 0
    if target_classes:
        target_upper = {c.strip().upper() for c in target_classes}
        in_target = out["mapped_label"].isin(target_upper)
        dropped_non_target = int((~in_target).sum())
        out = out[in_target].copy()

    out["label"] = out["mapped_label"]

    report: Dict[str, Any] = {
        "original_rows": len(df),
        "mapped_rows": len(out),
        "dropped_unmapped": dropped_unmapped,
        "dropped_non_target": dropped_non_target,
        "unmapped_label_counts": unmapped_counts,
        "mapped_class_distribution": out["label"].value_counts().to_dict(),
        "original_class_distribution": out["original_label"].value_counts().to_dict(),
        "target_classes": list(target_classes) if target_classes else list(TARGET_CLASSES_INITIAL),
    }
    return out, report

"""Data ingestion, safe ZIP extraction, chunked CSV inspection, and dataset merging."""

from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pandas as pd

from config import (
    ALLOWED_UPLOAD_EXTENSIONS,
    CSV_CHUNK_SIZE,
    EXTRACTED_DATA_DIR,
    LABEL_COLUMN_CANDIDATES,
    MAX_EXTRACTED_FILE_SIZE_BYTES,
    MAX_TOTAL_EXTRACTED_SIZE_BYTES,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_ZIP_FILES,
    RAW_DATA_DIR,
)


def sanitize_filename(filename: str) -> str:
    """Return a safe single-segment filename without path traversal characters."""
    base = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "uploaded_file"


def validate_upload(filename: str, size_bytes: int) -> Tuple[bool, str]:
    """Validate uploaded file extension and size against security limits."""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        return False, f"Unsupported file type '{ext}'. Allowed: {', '.join(ALLOWED_UPLOAD_EXTENSIONS)}."
    if size_bytes <= 0:
        return False, "Uploaded file is empty."
    if size_bytes > MAX_UPLOAD_SIZE_BYTES:
        max_mb = MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
        return False, f"File exceeds maximum allowed upload size of {max_mb} MB."
    return True, "Valid upload."


def save_uploaded_raw_file(
    file_bytes: bytes,
    filename: str,
    dest_dir: Path = RAW_DATA_DIR,
) -> Path:
    """Save uploaded bytes to dest_dir without overwriting existing original files."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename)
    candidate = dest_dir / safe_name
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while candidate.exists():
        candidate = dest_dir / f"{stem}_{counter}{suffix}"
        counter += 1
    candidate.write_bytes(file_bytes)
    return candidate


def safe_extract_zip(
    zip_path: Path,
    extract_root: Path = EXTRACTED_DATA_DIR,
) -> Dict[str, Any]:
    """Safely extract CSV files from a ZIP archive with path-traversal and size guards."""
    result: Dict[str, Any] = {
        "extracted_files": [],
        "skipped": [],
        "errors": [],
        "extract_dir": "",
    }

    if not zip_path.exists() or not zipfile.is_zipfile(zip_path):
        result["errors"].append(f"'{zip_path.name}' is not a valid ZIP archive.")
        return result

    target_dir = extract_root / sanitize_filename(zip_path.stem)
    counter = 1
    while target_dir.exists():
        target_dir = extract_root / f"{sanitize_filename(zip_path.stem)}_{counter}"
        counter += 1
    target_dir.mkdir(parents=True, exist_ok=True)
    result["extract_dir"] = str(target_dir)
    resolved_root = target_dir.resolve()

    total_extracted_bytes = 0
    extracted_count = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_FILES * 5:
                result["errors"].append(
                    f"ZIP archive contains too many entries ({len(infos)}). Extraction aborted."
                )
                return result

            for info in infos:
                if info.is_dir():
                    continue

                member_name = info.filename
                if not member_name.lower().endswith(".csv"):
                    result["skipped"].append(f"{member_name} (non-CSV)")
                    continue

                if extracted_count >= MAX_ZIP_FILES:
                    result["errors"].append(
                        f"Maximum extracted CSV count ({MAX_ZIP_FILES}) reached."
                    )
                    break

                if info.file_size > MAX_EXTRACTED_FILE_SIZE_BYTES:
                    result["skipped"].append(
                        f"{member_name} (exceeds per-file extraction limit)"
                    )
                    continue

                # Flatten or preserve relative path safely, checking for Zip Slip
                safe_parts = [
                    sanitize_filename(p)
                    for p in Path(member_name).parts
                    if p not in ("", ".", "..", "/", "\\")
                ]
                if not safe_parts:
                    result["skipped"].append(f"{member_name} (invalid path)")
                    continue

                dest_path = (target_dir / Path(*safe_parts)).resolve()
                try:
                    dest_path.relative_to(resolved_root)
                except ValueError:
                    result["errors"].append(f"Blocked path traversal attempt: {member_name}")
                    continue

                dest_path.parent.mkdir(parents=True, exist_ok=True)

                written_bytes = 0
                aborted_file = False
                with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        written_bytes += len(chunk)
                        total_extracted_bytes += len(chunk)
                        if written_bytes > MAX_EXTRACTED_FILE_SIZE_BYTES:
                            result["errors"].append(
                                f"Aborted '{member_name}': actual uncompressed size exceeded limit."
                            )
                            aborted_file = True
                            break
                        if total_extracted_bytes > MAX_TOTAL_EXTRACTED_SIZE_BYTES:
                            result["errors"].append(
                                "Aborted archive extraction: total uncompressed size limit exceeded."
                            )
                            aborted_file = True
                            break
                        dst.write(chunk)

                if aborted_file:
                    if dest_path.exists():
                        dest_path.unlink(missing_ok=True)
                    if total_extracted_bytes > MAX_TOTAL_EXTRACTED_SIZE_BYTES:
                        break
                    continue

                extracted_count += 1
                result["extracted_files"].append(dest_path)

    except zipfile.BadZipFile:
        result["errors"].append(f"'{zip_path.name}' is corrupted or invalid ZIP data.")
    except Exception as exc:
        result["errors"].append(f"Failed to extract '{zip_path.name}': {exc}")

    return result


def detect_label_column(columns: Sequence[str]) -> Optional[str]:
    """Detect the likely target label column in a CIC-DDoS2019 or traffic CSV."""
    stripped_map = {str(col).strip().lower(): str(col).strip() for col in columns}
    for candidate in LABEL_COLUMN_CANDIDATES:
        if candidate in stripped_map:
            return stripped_map[candidate]
    for lower_name, original in stripped_map.items():
        if "label" in lower_name:
            return original
    return None


def _read_csv_chunks(
    csv_path: Path,
    chunk_size: int = CSV_CHUNK_SIZE,
    usecols: Optional[List[str]] = None,
):
    """Yield DataFrame chunks from CSV with encoding fallback."""
    last_exc: Optional[Exception] = None
    for encoding in ("utf-8", "latin-1", "cp1252"):
        try:
            reader = pd.read_csv(
                csv_path,
                chunksize=chunk_size,
                low_memory=False,
                encoding=encoding,
                usecols=usecols,
                on_bad_lines="skip",
            )
            for chunk in reader:
                chunk.columns = [str(c).strip() for c in chunk.columns]
                yield chunk
            return
        except UnicodeDecodeError as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc


def inspect_csv_file(
    csv_path: Path,
    chunk_size: int = CSV_CHUNK_SIZE,
    preview_rows: int = 10,
) -> Dict[str, Any]:
    """Inspect a CSV file using chunked reading without loading the full file into memory."""
    report: Dict[str, Any] = {
        "file_path": str(csv_path),
        "file_name": csv_path.name,
        "file_size_mb": round(csv_path.stat().st_size / (1024 * 1024), 3)
        if csv_path.exists()
        else 0.0,
        "row_count": 0,
        "column_count": 0,
        "columns": [],
        "label_column": None,
        "label_counts": {},
        "missing_values_total": 0,
        "missing_by_column": {},
        "duplicate_count": 0,
        "preview_df": pd.DataFrame(),
        "dtypes": {},
        "error": None,
    }

    if not csv_path.exists():
        report["error"] = f"File not found: {csv_path}"
        return report

    seen_hashes: set[bytes] = set()
    label_counts: Dict[str, int] = {}
    missing_by_col: Dict[str, int] = {}
    duplicate_count = 0
    total_rows = 0

    try:
        for idx, chunk in enumerate(_read_csv_chunks(csv_path, chunk_size=chunk_size)):
            if idx == 0:
                cols = list(chunk.columns)
                report["columns"] = cols
                report["column_count"] = len(cols)
                report["label_column"] = detect_label_column(cols)
                report["preview_df"] = chunk.head(preview_rows).copy()
                report["dtypes"] = {c: str(dt) for c, dt in chunk.dtypes.items()}
                missing_by_col = {c: 0 for c in cols}

            total_rows += len(chunk)

            # Missing values per column
            chunk_missing = chunk.isna().sum()
            for col, cnt in chunk_missing.items():
                missing_by_col[col] = missing_by_col.get(col, 0) + int(cnt)

            # Label counts
            lbl_col = report["label_column"]
            if lbl_col and lbl_col in chunk.columns:
                vc = chunk[lbl_col].fillna("MISSING_LABEL").astype(str).str.strip().value_counts()
                for lbl, cnt in vc.items():
                    label_counts[lbl] = label_counts.get(lbl, 0) + int(cnt)

            # Memory-bounded duplicate detection via row hashing
            row_hashes = pd.util.hash_pandas_object(chunk, index=False)
            for h_val in row_hashes.to_numpy():
                digest = hashlib.blake2b(int(h_val).to_bytes(8, "little", signed=False), digest_size=8).digest()
                if digest in seen_hashes:
                    duplicate_count += 1
                else:
                    # Cap hash set to avoid unbounded memory on huge files (>2M unique rows)
                    if len(seen_hashes) < 1_000_000:
                        seen_hashes.add(digest)

        report["row_count"] = total_rows
        report["label_counts"] = dict(sorted(label_counts.items(), key=lambda x: -x[1]))
        report["missing_by_column"] = {k: v for k, v in missing_by_col.items() if v > 0}
        report["missing_values_total"] = int(sum(missing_by_col.values()))
        report["duplicate_count"] = duplicate_count
    except Exception as exc:
        report["error"] = f"Error inspecting '{csv_path.name}': {exc}"

    return report


def load_and_combine_csvs(
    csv_paths: Sequence[Path],
    selected_raw_labels: Optional[Sequence[str]] = None,
    max_rows_per_file: Optional[int] = None,
    chunk_size: int = CSV_CHUNK_SIZE,
    add_source_column: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Load multiple CSV files in chunks, handle schema differences, and combine safely."""
    summary: Dict[str, Any] = {
        "files_requested": len(csv_paths),
        "files_loaded": 0,
        "files_failed": [],
        "schema_warnings": [],
        "rows_read_total": 0,
        "rows_kept_total": 0,
        "detected_label_columns": {},
    }

    if not csv_paths:
        return pd.DataFrame(), summary

    selected_set = {str(lbl).strip() for lbl in selected_raw_labels} if selected_raw_labels else None
    collected_frames: List[pd.DataFrame] = []
    reference_columns: Optional[set[str]] = None

    for path in csv_paths:
        if not path.exists():
            summary["files_failed"].append({"file": str(path), "reason": "File not found"})
            continue

        file_rows_kept = 0
        file_label_col: Optional[str] = None
        try:
            for chunk_idx, chunk in enumerate(_read_csv_chunks(path, chunk_size=chunk_size)):
                summary["rows_read_total"] += len(chunk)

                if chunk_idx == 0:
                    file_label_col = detect_label_column(list(chunk.columns))
                    summary["detected_label_columns"][path.name] = file_label_col
                    col_set = set(chunk.columns)
                    if reference_columns is None:
                        reference_columns = col_set
                    elif col_set != reference_columns:
                        missing_cols = sorted(reference_columns - col_set)
                        extra_cols = sorted(col_set - reference_columns)
                        summary["schema_warnings"].append(
                            f"Schema difference in '{path.name}': "
                            f"{len(missing_cols)} missing vs first file, {len(extra_cols)} extra."
                        )

                # Standardize label column name to 'Label' during combination
                if file_label_col and file_label_col in chunk.columns:
                    chunk[file_label_col] = chunk[file_label_col].astype(str).str.strip()
                    if selected_set is not None:
                        chunk = chunk[chunk[file_label_col].isin(selected_set)]
                    if file_label_col != "Label":
                        chunk = chunk.rename(columns={file_label_col: "Label"})

                if chunk.empty:
                    continue

                if max_rows_per_file is not None:
                    remaining = max_rows_per_file - file_rows_kept
                    if remaining <= 0:
                        break
                    if len(chunk) > remaining:
                        chunk = chunk.iloc[:remaining].copy()

                if add_source_column:
                    chunk["source_file"] = path.name

                file_rows_kept += len(chunk)
                collected_frames.append(chunk)

                if max_rows_per_file is not None and file_rows_kept >= max_rows_per_file:
                    break

            summary["files_loaded"] += 1
        except Exception as exc:
            summary["files_failed"].append({"file": path.name, "reason": str(exc)})

    if not collected_frames:
        return pd.DataFrame(), summary

    combined = pd.concat(collected_frames, ignore_index=True, sort=False)
    summary["rows_kept_total"] = len(combined)
    return combined, summary


def list_available_data_files() -> List[Path]:
    """List CSV files stored in raw, extracted, and sample directories."""
    files: List[Path] = []
    for base in (RAW_DATA_DIR, EXTRACTED_DATA_DIR):
        if base.exists():
            files.extend(sorted(base.rglob("*.csv")))
    return files

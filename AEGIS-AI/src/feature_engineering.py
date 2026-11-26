"""Traffic feature engineering, statistics aggregation, and isolated synthetic scenario generator."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
import pandas as pd

from config import CANONICAL_NUMERIC_FEATURES
from src.preprocessing import normalize_dataframe_columns


SYNTHETIC_SCENARIOS: List[str] = [
    "Normal Banking Activity",
    "Legitimate Flash Crowd",
    "SYN-Labelled Demonstration Pattern",
    "UDP-Labelled Demonstration Pattern",
    "DNS-Labelled Demonstration Pattern",
    "Unfamiliar Synthetic Pattern",
]


def compute_traffic_summary_stats(df: pd.DataFrame) -> Dict[str, Any]:
    """Compute aggregate traffic statistics used by FlashCrowd Intelligence and UI panels."""
    if df.empty:
        return {
            "record_count": 0,
            "mean_flow_packets_s": 0.0,
            "std_flow_packets_s": 0.0,
            "cv_flow_packets_s": 0.0,
            "mean_flow_bytes_s": 0.0,
            "mean_flow_duration": 0.0,
            "mean_packet_size": 0.0,
            "syn_to_ack_ratio": 0.0,
            "fwd_to_bwd_packet_ratio": 0.0,
            "session_diversity_proxy": 0.0,
            "request_repetition_proxy": 0.0,
        }

    norm = normalize_dataframe_columns(df)

    def _col(name: str, default: float = 0.0) -> pd.Series:
        if name in norm.columns:
            s = pd.to_numeric(norm[name], errors="coerce").replace([np.inf, -np.inf], np.nan)
            return s.fillna(default)
        return pd.Series(np.full(len(norm), default, dtype=np.float64), index=norm.index)

    pkt_rate = _col("flow_packets_s")
    byte_rate = _col("flow_bytes_s")
    duration = _col("flow_duration")
    avg_pkt_size = _col("average_packet_size")
    syn_flags = _col("syn_flag_count")
    ack_flags = _col("ack_flag_count")
    fwd_pkts = _col("total_fwd_packets")
    bwd_pkts = _col("total_backward_packets")

    mean_pkt_rate = float(pkt_rate.mean())
    std_pkt_rate = float(pkt_rate.std(ddof=0))
    cv_pkt_rate = std_pkt_rate / (abs(mean_pkt_rate) + 1e-6)

    syn_sum = float(syn_flags.sum())
    ack_sum = float(ack_flags.sum())
    syn_to_ack = syn_sum / (ack_sum + 1.0)

    fwd_sum = float(fwd_pkts.sum())
    bwd_sum = float(bwd_pkts.sum())
    fwd_to_bwd = fwd_sum / (bwd_sum + 1.0)

    # Diversity proxy: normalized uniqueness across key flow characteristics
    diversity_cols = [
        c
        for c in (
            "flow_duration",
            "average_packet_size",
            "total_fwd_packets",
            "total_backward_packets",
            "init_win_bytes_forward",
        )
        if c in norm.columns
    ]
    if diversity_cols:
        rounded = norm[diversity_cols].apply(pd.to_numeric, errors="coerce").round(2)
        unique_patterns = len(rounded.drop_duplicates())
        session_diversity = min(1.0, max(0.0, unique_patterns / max(len(norm), 1)))
    else:
        session_diversity = 0.5

    request_repetition = float(np.clip(1.0 - session_diversity, 0.0, 1.0))

    return {
        "record_count": int(len(norm)),
        "mean_flow_packets_s": round(mean_pkt_rate, 3),
        "std_flow_packets_s": round(std_pkt_rate, 3),
        "cv_flow_packets_s": round(cv_pkt_rate, 3),
        "mean_flow_bytes_s": round(float(byte_rate.mean()), 3),
        "mean_flow_duration": round(float(duration.mean()), 3),
        "mean_packet_size": round(float(avg_pkt_size.mean()), 3),
        "syn_to_ack_ratio": round(syn_to_ack, 3),
        "fwd_to_bwd_packet_ratio": round(fwd_to_bwd, 3),
        "session_diversity_proxy": round(session_diversity, 3),
        "request_repetition_proxy": round(request_repetition, 3),
    }


def generate_synthetic_scenario(
    scenario_name: str,
    n_rows: int = 60,
    seed: int = 42,
) -> pd.DataFrame:
    """Generate isolated, clearly-labelled synthetic feature-level traffic records.

    No real packets or network operations are generated. Intended solely for safe
    hackathon demonstration and testing.
    """
    if scenario_name not in SYNTHETIC_SCENARIOS:
        raise ValueError(f"Unknown synthetic scenario '{scenario_name}'. Valid: {SYNTHETIC_SCENARIOS}")

    rng = np.random.default_rng(seed)
    n = max(1, int(n_rows))

    def _clip_pos(arr: np.ndarray, low: float = 0.0) -> np.ndarray:
        return np.clip(arr, low, None)

    if scenario_name == "Normal Banking Activity":
        expected_label = "BENIGN"
        flow_duration = _clip_pos(rng.normal(220_000, 75_000, n), 1_000)
        fwd_pkts = _clip_pos(rng.normal(12, 4, n), 2).round()
        bwd_pkts = _clip_pos(rng.normal(10, 4, n), 1).round()
        fwd_len_mean = _clip_pos(rng.normal(180, 45, n), 40)
        bwd_len_mean = _clip_pos(rng.normal(320, 90, n), 40)
        flow_pkts_s = _clip_pos(rng.normal(120, 40, n), 10)
        flow_bytes_s = flow_pkts_s * ((fwd_len_mean + bwd_len_mean) / 2.0)
        syn_flags = rng.binomial(1, 0.25, n).astype(float)
        ack_flags = _clip_pos(rng.normal(6, 2, n), 1).round()
        rst_flags = rng.binomial(1, 0.05, n).astype(float)
        down_up = _clip_pos(rng.normal(1.1, 0.3, n), 0.1)
        init_win_fwd = rng.choice([8192, 16384, 65535], size=n).astype(float)
        init_win_bwd = rng.choice([8192, 16384, 65535], size=n).astype(float)

    elif scenario_name == "Legitimate Flash Crowd":
        expected_label = "BENIGN"
        # High volume of diverse, complete bidirectional TLS/banking sessions (e.g., salary day)
        flow_duration = _clip_pos(rng.normal(185_000, 85_000, n), 1_500)
        fwd_pkts = _clip_pos(rng.normal(15, 6, n), 3).round()
        bwd_pkts = _clip_pos(rng.normal(13, 5, n), 2).round()
        fwd_len_mean = _clip_pos(rng.normal(210, 60, n), 50)
        bwd_len_mean = _clip_pos(rng.normal(380, 120, n), 60)
        # High burst volume but varied packet rates and healthy ACK replies
        flow_pkts_s = _clip_pos(rng.normal(6_800, 2_400, n), 500)
        flow_bytes_s = flow_pkts_s * ((fwd_len_mean + bwd_len_mean) / 2.0)
        syn_flags = rng.binomial(1, 0.30, n).astype(float)
        ack_flags = _clip_pos(rng.normal(8, 3, n), 2).round()
        rst_flags = rng.binomial(1, 0.05, n).astype(float)
        down_up = _clip_pos(rng.normal(1.2, 0.35, n), 0.2)
        init_win_fwd = rng.choice([8192, 16384, 32768, 65535], size=n).astype(float)
        init_win_bwd = rng.choice([8192, 16384, 32768, 65535], size=n).astype(float)

    elif scenario_name == "SYN-Labelled Demonstration Pattern":
        expected_label = "SYN"
        # Short duration, repetitive tiny packets, high SYN, minimal backward traffic/ACKs
        flow_duration = _clip_pos(rng.normal(8_500, 1_500, n), 50)
        fwd_pkts = _clip_pos(rng.normal(6, 1, n), 2).round()
        bwd_pkts = rng.binomial(1, 0.15, n).astype(float)
        fwd_len_mean = _clip_pos(rng.normal(54, 4, n), 40)
        bwd_len_mean = _clip_pos(rng.normal(10, 8, n), 0)
        flow_pkts_s = _clip_pos(rng.normal(42_000, 3_200, n), 10_000)
        flow_bytes_s = flow_pkts_s * fwd_len_mean
        syn_flags = _clip_pos(rng.normal(5, 1, n), 2).round()
        ack_flags = rng.binomial(1, 0.10, n).astype(float)
        rst_flags = rng.binomial(1, 0.20, n).astype(float)
        down_up = _clip_pos(rng.normal(0.05, 0.04, n), 0.0)
        init_win_fwd = np.full(n, 5840.0)
        init_win_bwd = np.zeros(n)

    elif scenario_name == "UDP-Labelled Demonstration Pattern":
        expected_label = "UDP"
        # One-way high-rate UDP volumetric burst with repetitive packet sizes
        flow_duration = _clip_pos(rng.normal(12_000, 2_000, n), 100)
        fwd_pkts = _clip_pos(rng.normal(24, 3, n), 8).round()
        bwd_pkts = np.zeros(n)
        fwd_len_mean = _clip_pos(rng.normal(400, 15, n), 200)
        bwd_len_mean = np.zeros(n)
        flow_pkts_s = _clip_pos(rng.normal(55_000, 4_000, n), 15_000)
        flow_bytes_s = flow_pkts_s * fwd_len_mean
        syn_flags = np.zeros(n)
        ack_flags = np.zeros(n)
        rst_flags = np.zeros(n)
        down_up = np.zeros(n)
        init_win_fwd = np.full(n, -1.0)
        init_win_bwd = np.full(n, -1.0)

    elif scenario_name == "DNS-Labelled Demonstration Pattern":
        expected_label = "DNS"
        # Amplification-style large payload / high downstream ratio
        flow_duration = _clip_pos(rng.normal(18_000, 3_000, n), 100)
        fwd_pkts = _clip_pos(rng.normal(4, 1, n), 1).round()
        bwd_pkts = _clip_pos(rng.normal(18, 3, n), 4).round()
        fwd_len_mean = _clip_pos(rng.normal(68, 8, n), 30)
        bwd_len_mean = _clip_pos(rng.normal(1_150, 80, n), 500)
        flow_pkts_s = _clip_pos(rng.normal(38_000, 2_800, n), 8_000)
        flow_bytes_s = flow_pkts_s * bwd_len_mean
        syn_flags = np.zeros(n)
        ack_flags = np.zeros(n)
        rst_flags = np.zeros(n)
        down_up = _clip_pos(rng.normal(4.5, 0.5, n), 2.0)
        init_win_fwd = np.full(n, -1.0)
        init_win_bwd = np.full(n, -1.0)

    else:  # Unfamiliar Synthetic Pattern (Zero-day / out-of-distribution anomaly)
        expected_label = "UNKNOWN_ANOMALY"
        flow_duration = _clip_pos(rng.normal(950_000, 45_000, n), 500_000)
        fwd_pkts = _clip_pos(rng.normal(140, 12, n), 80).round()
        bwd_pkts = _clip_pos(rng.normal(140, 12, n), 80).round()
        fwd_len_mean = _clip_pos(rng.normal(1_420, 20, n), 1_200)
        bwd_len_mean = _clip_pos(rng.normal(1_420, 20, n), 1_200)
        flow_pkts_s = _clip_pos(rng.normal(18_000, 1_500, n), 8_000)
        flow_bytes_s = flow_pkts_s * 1_420.0
        syn_flags = _clip_pos(rng.normal(12, 2, n), 5).round()
        ack_flags = _clip_pos(rng.normal(12, 2, n), 5).round()
        rst_flags = _clip_pos(rng.normal(9, 2, n), 3).round()
        down_up = _clip_pos(rng.normal(1.0, 0.05, n), 0.8)
        init_win_fwd = np.full(n, 1234.0)
        init_win_bwd = np.full(n, 1234.0)

    data: Dict[str, Any] = {
        "flow_duration": flow_duration,
        "total_fwd_packets": fwd_pkts,
        "total_backward_packets": bwd_pkts,
        "total_length_of_fwd_packets": fwd_pkts * fwd_len_mean,
        "total_length_of_bwd_packets": bwd_pkts * bwd_len_mean,
        "fwd_packet_length_max": fwd_len_mean * rng.uniform(1.05, 1.35, n),
        "fwd_packet_length_mean": fwd_len_mean,
        "bwd_packet_length_mean": bwd_len_mean,
        "flow_bytes_s": flow_bytes_s,
        "flow_packets_s": flow_pkts_s,
        "flow_iat_mean": flow_duration / (fwd_pkts + bwd_pkts + 1.0),
        "flow_iat_std": (flow_duration / (fwd_pkts + bwd_pkts + 1.0)) * rng.uniform(0.1, 0.4, n),
        "fwd_iat_mean": flow_duration / (fwd_pkts + 1.0),
        "bwd_iat_mean": flow_duration / (bwd_pkts + 1.0),
        "fwd_psh_flags": rng.binomial(1, 0.15, n).astype(float),
        "syn_flag_count": syn_flags,
        "ack_flag_count": ack_flags,
        "rst_flag_count": rst_flags,
        "urg_flag_count": np.zeros(n),
        "down_up_ratio": down_up,
        "average_packet_size": (fwd_len_mean + bwd_len_mean) / 2.0,
        "avg_fwd_segment_size": fwd_len_mean,
        "avg_bwd_segment_size": bwd_len_mean,
        "init_win_bytes_forward": init_win_fwd,
        "init_win_bytes_backward": init_win_bwd,
        "act_data_pkt_fwd": np.maximum(0.0, fwd_pkts - 1.0),
        "min_seg_size_forward": np.full(n, 20.0),
        "active_mean": flow_duration * 0.65,
        "idle_mean": flow_duration * 0.35,
        "is_synthetic": np.full(n, True),
        "scenario_name": np.full(n, f"[SYNTHETIC] {scenario_name}"),
        "expected_reference_class": np.full(n, expected_label),
    }

    df = pd.DataFrame(data)
    # Guarantee canonical ordering first, followed by synthetic metadata columns
    ordered = CANONICAL_NUMERIC_FEATURES + [
        "is_synthetic",
        "scenario_name",
        "expected_reference_class",
    ]
    return df[ordered]


def generate_sample_training_dataset(
    rows_per_class: int = 300,
    seed: int = 42,
) -> pd.DataFrame:
    """Create a labelled synthetic sample dataset for quick local testing & demo."""
    mapping = [
        ("Normal Banking Activity", "BENIGN"),
        ("SYN-Labelled Demonstration Pattern", "SYN"),
        ("UDP-Labelled Demonstration Pattern", "UDP"),
        ("DNS-Labelled Demonstration Pattern", "DNS"),
    ]
    frames: List[pd.DataFrame] = []
    for idx, (scenario, label) in enumerate(mapping):
        part = generate_synthetic_scenario(scenario, n_rows=rows_per_class, seed=seed + idx)
        part["Label"] = label
        part["source_file"] = f"synthetic_sample_{label.lower()}.csv"
        frames.append(part)
    combined = pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return combined

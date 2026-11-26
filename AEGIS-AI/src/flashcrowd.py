"""FlashCrowd Intelligence: distinguish likely legitimate surges from suspicious DDoS surges."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from config import FLASHCROWD_DEFAULT_CONFIG
from src.feature_engineering import compute_traffic_summary_stats

FLASHCROWD_STATES = (
    "NORMAL_TRAFFIC",
    "FLASH_CROWD_LIKELY",
    "SUSPICIOUS_SURGE",
    "UNKNOWN_PATTERN",
)


def assess_flash_crowd(
    df_raw,
    predicted_labels: Sequence[str],
    confidence_scores: Sequence[float],
    is_anomaly_flags: Sequence[bool],
    anomaly_scores: Sequence[float],
    thresholds: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """Assess whether observed traffic represents normal activity, a legitimate flash crowd,
    a suspicious surge, or an unfamiliar/unknown pattern using transparent heuristics.
    """
    cfg = dict(FLASHCROWD_DEFAULT_CONFIG)
    if thresholds:
        cfg.update(thresholds)

    n = len(predicted_labels)
    if n == 0:
        return {
            "state": "NORMAL_TRAFFIC",
            "score_flash_crowd": 0.0,
            "score_suspicious": 0.0,
            "indicators": [],
            "metrics": {},
            "summary": "No traffic records supplied for flash-crowd evaluation.",
            "caveat": (
                "Flow-level heuristics cannot perfectly separate all legitimate flash crowds "
                "from sophisticated application-layer DDoS without deeper L7 telemetry."
            ),
        }

    traffic_stats = compute_traffic_summary_stats(df_raw)
    labels_upper = [str(lbl).strip().upper() for lbl in predicted_labels]
    conf_arr = np.asarray(list(confidence_scores), dtype=float)
    anom_flags = np.asarray(list(is_anomaly_flags), dtype=bool)
    anom_arr = np.asarray(list(anomaly_scores), dtype=float)

    benign_ratio = float(sum(1 for l in labels_upper if l == "BENIGN") / n)
    attack_ratio = 1.0 - benign_ratio
    anomaly_ratio = float(np.mean(anom_flags))
    mean_anomaly_score = float(np.mean(anom_arr))
    mean_confidence = float(np.mean(conf_arr))

    pkt_rate = float(traffic_stats["mean_flow_packets_s"])
    cv_pkt_rate = float(traffic_stats["cv_flow_packets_s"])
    diversity = float(traffic_stats["session_diversity_proxy"])
    repetition = float(traffic_stats["request_repetition_proxy"])
    mean_duration = float(traffic_stats["mean_flow_duration"])
    syn_to_ack = float(traffic_stats["syn_to_ack_ratio"])
    fwd_to_bwd = float(traffic_stats["fwd_to_bwd_packet_ratio"])

    is_high_volume = (
        pkt_rate >= cfg["high_volume_packets_s"]
        or n >= cfg["surge_record_count"] and pkt_rate >= 2_500.0
    )

    indicators: List[Dict[str, Any]] = [
        {
            "indicator": "Traffic Volume (Packets/sec)",
            "value": f"{pkt_rate:,.1f} pkt/s ({n} flows)",
            "signal": "Surge Volume" if is_high_volume else "Moderate/Baseline Volume",
            "supports": "SURGE" if is_high_volume else "NORMAL",
        },
        {
            "indicator": "Classifier Benign Ratio",
            "value": f"{benign_ratio * 100:.1f}% BENIGN / {attack_ratio * 100:.1f}% Attack-Labelled",
            "signal": (
                "Predominantly Benign"
                if benign_ratio >= cfg["benign_ratio_for_flash_crowd"]
                else "Attack-Dominated"
            ),
            "supports": "FLASH_CROWD" if benign_ratio >= cfg["benign_ratio_for_flash_crowd"] else "SUSPICIOUS",
        },
        {
            "indicator": "Session Diversity Proxy",
            "value": f"{diversity:.2f} (1.0 = diverse)",
            "signal": "High Diversity" if diversity >= 0.45 else "Low / Repetitive",
            "supports": "FLASH_CROWD" if diversity >= 0.45 else "SUSPICIOUS",
        },
        {
            "indicator": "Packet-Rate Variation (CV)",
            "value": f"{cv_pkt_rate:.2f}",
            "signal": "Natural Human/Session Variance" if cv_pkt_rate >= 0.18 else "Uniform/Scripted Rate",
            "supports": "FLASH_CROWD" if cv_pkt_rate >= 0.18 else "SUSPICIOUS",
        },
        {
            "indicator": "Request Repetition Proxy",
            "value": f"{repetition:.2f}",
            "signal": "High Repetition" if repetition >= cfg["high_repetition_ratio"] else "Varied Requests",
            "supports": "SUSPICIOUS" if repetition >= cfg["high_repetition_ratio"] else "FLASH_CROWD",
        },
        {
            "indicator": "TCP Handshake Balance (SYN/ACK)",
            "value": f"{syn_to_ack:.2f}",
            "signal": "Healthy ACKs" if syn_to_ack <= 1.2 else "Elevated Unanswered SYN",
            "supports": "FLASH_CROWD" if syn_to_ack <= 1.2 else "SUSPICIOUS",
        },
        {
            "indicator": "Isolation Forest Anomaly Rate",
            "value": f"{anomaly_ratio * 100:.1f}% flagged (mean score {mean_anomaly_score:.2f})",
            "signal": (
                "High Unfamiliarity"
                if anomaly_ratio >= cfg["anomaly_ratio_for_unknown"]
                else "Within Known Baseline"
            ),
            "supports": "UNKNOWN" if anomaly_ratio >= cfg["anomaly_ratio_for_unknown"] else "KNOWN",
        },
        {
            "indicator": "Average Flow Duration",
            "value": f"{mean_duration:,.0f} us",
            "signal": "Sustained Sessions" if mean_duration >= 50_000 else "Short Burst Flows",
            "supports": "FLASH_CROWD" if mean_duration >= 50_000 else "SUSPICIOUS",
        },
    ]

    # Transparent decision rules
    # 1) High anomaly rate with either benign predictions or low classifier confidence -> UNKNOWN_PATTERN
    if (
        anomaly_ratio >= cfg["anomaly_ratio_for_unknown"]
        and (benign_ratio >= 0.50 or mean_confidence < cfg["high_confidence_threshold"])
    ):
        state = "UNKNOWN_PATTERN"
        summary = (
            f"Unfamiliar traffic pattern detected: {anomaly_ratio * 100:.1f}% of flows were flagged "
            f"as anomalous by Isolation Forest with mean score {mean_anomaly_score:.2f}. "
            "Recommend human analyst review before disruptive action."
        )
    # 2) Attack-labelled surge
    elif attack_ratio >= cfg["attack_ratio_for_suspicious"]:
        state = "SUSPICIOUS_SURGE"
        summary = (
            f"Suspicious surge detected: {attack_ratio * 100:.1f}% of flows matched known attack "
            f"signatures (mean confidence {mean_confidence * 100:.1f}%), with SYN/ACK ratio {syn_to_ack:.2f}."
        )
    # 3) High-volume traffic that looks benign, diverse, and bidirectional -> FLASH_CROWD_LIKELY
    elif is_high_volume and benign_ratio >= cfg["benign_ratio_for_flash_crowd"] and (
        diversity >= 0.40 or cv_pkt_rate >= 0.15
    ):
        state = "FLASH_CROWD_LIKELY"
        summary = (
            f"High-volume surge ({pkt_rate:,.0f} pkt/s) shows predominantly benign flows "
            f"({benign_ratio * 100:.1f}%), diverse session characteristics ({diversity:.2f}), "
            "and natural packet-rate variation—consistent with a legitimate customer flash crowd."
        )
    # 4) High volume but low diversity / suspicious repetition even if classified benign -> UNKNOWN or SUSPICIOUS
    elif is_high_volume and repetition >= cfg["high_repetition_ratio"] and diversity < cfg["low_diversity_ratio"]:
        state = "UNKNOWN_PATTERN"
        summary = (
            "Elevated traffic volume exhibits unusually low session diversity and high repetition, "
            "warranting cautious inspection despite benign classifier votes."
        )
    else:
        state = "NORMAL_TRAFFIC"
        summary = (
            f"Baseline banking traffic observed: {benign_ratio * 100:.1f}% BENIGN, "
            f"anomaly rate {anomaly_ratio * 100:.1f}%, mean rate {pkt_rate:,.1f} pkt/s."
        )

    metrics = {
        **traffic_stats,
        "benign_ratio": round(benign_ratio, 4),
        "attack_ratio": round(attack_ratio, 4),
        "anomaly_ratio": round(anomaly_ratio, 4),
        "mean_anomaly_score": round(mean_anomaly_score, 4),
        "mean_confidence": round(mean_confidence, 4),
        "fwd_to_bwd_packet_ratio": round(fwd_to_bwd, 4),
    }

    return {
        "state": state,
        "indicators": indicators,
        "metrics": metrics,
        "summary": summary,
        "caveat": (
            "Heuristic caveat: FlashCrowd Intelligence combines flow statistics, classifier "
            "outputs, and Isolation Forest scores. Legitimate flash crowds and subtle attacks "
            "cannot be separated with 100% certainty from flow-level metadata alone."
        ),
    }

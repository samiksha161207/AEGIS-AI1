"""Mitigation Advisor: transparent, recommendation-only defensive decision engine."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from config import FLASHCROWD_DEFAULT_CONFIG


ADVISORY_DISCLAIMER = (
    "RECOMMENDATION-ONLY MODE: AEGIS AI never automatically modifies firewalls, "
    "blocks IP addresses, or disrupts network services. All actions require human review."
)

ATTACK_SPECIFIC_GUIDANCE: Dict[str, str] = {
    "SYN": (
        "Recommend targeted SYN-flood mitigations: enable/verify SYN cookies on edge load balancers, "
        "tighten half-open TCP backlog timeouts, and review upstream rate-limiting policies."
    ),
    "UDP": (
        "Recommend UDP-specific controls: apply targeted UDP rate-shaping on non-essential ports, "
        "verify upstream scrubbing readiness, and inspect packet-size anomalies."
    ),
    "DNS": (
        "Recommend DNS amplification defenses: enforce Response Rate Limiting (RRL), audit open "
        "recursive resolvers, and apply upstream ACL/rate review for oversized UDP/53 replies."
    ),
}


def recommend_mitigation(
    predicted_class: str,
    confidence: float,
    anomaly_score: float = 0.0,
    is_anomaly: bool = False,
    flashcrowd_state: str = "NORMAL_TRAFFIC",
    traffic_stats: Optional[Dict[str, Any]] = None,
    high_confidence_threshold: float = FLASHCROWD_DEFAULT_CONFIG["high_confidence_threshold"],
    low_confidence_threshold: float = FLASHCROWD_DEFAULT_CONFIG["low_confidence_threshold"],
) -> Dict[str, Any]:
    """Generate a structured, non-destructive defensive recommendation."""
    cls_upper = str(predicted_class).strip().upper()
    fc_state = str(flashcrowd_state).strip().upper()
    conf = float(confidence)
    anom = float(anomaly_score)
    stats = traffic_stats or {}

    indicators_considered: List[str] = [
        f"Predicted Class: {cls_upper} ({conf * 100:.1f}% confidence)",
        f"Anomaly Score: {anom:.2f} (Flagged: {'Yes' if is_anomaly else 'No'})",
        f"FlashCrowd Assessment: {fc_state}",
    ]
    if stats:
        if "mean_flow_packets_s" in stats:
            indicators_considered.append(f"Mean Packet Rate: {stats['mean_flow_packets_s']:,.1f} pkt/s")
        if "session_diversity_proxy" in stats:
            indicators_considered.append(f"Session Diversity Proxy: {stats['session_diversity_proxy']:.2f}")
        if "syn_to_ack_ratio" in stats:
            indicators_considered.append(f"SYN/ACK Ratio: {stats['syn_to_ack_ratio']:.2f}")

    # 1. Legitimate Flash Crowd takes precedence to protect banking customer access
    if fc_state == "FLASH_CROWD_LIKELY" and (cls_upper == "BENIGN" or conf < high_confidence_threshold):
        return {
            "category": "FLASH_CROWD_LIKELY",
            "risk_level": "MODERATE",
            "recommended_action": (
                "Preserve legitimate customer access, monitor closely, and consider "
                "capacity-aware auto-scaling or graceful waiting-room queuing."
            ),
            "reason": (
                "Traffic surge exhibits diverse, predominantly benign bidirectional flows consistent "
                "with a legitimate customer flash crowd rather than a coordinated DDoS attack."
            ),
            "confidence": round(conf, 4),
            "potential_customer_impact": (
                "Low — avoids false-positive blocking of genuine banking and payment customers."
            ),
            "indicators_considered": indicators_considered,
            "advisory_disclaimer": ADVISORY_DISCLAIMER,
        }

    # 2. Unknown / Unfamiliar pattern -> Human SOC triage, no aggressive auto-blocking
    if fc_state == "UNKNOWN_PATTERN" or (cls_upper == "BENIGN" and is_anomaly and anom >= 0.65):
        return {
            "category": "UNKNOWN_PATTERN",
            "risk_level": "ELEVATED",
            "recommended_action": (
                "Continue passive monitoring, capture sample telemetry in an isolated sandbox, "
                "and escalate to the security operations team for manual investigation."
            ),
            "reason": (
                "Isolation Forest flagged unfamiliar traffic characteristics outside the benign "
                "baseline, without conclusive high-confidence known-attack confirmation."
            ),
            "confidence": round(conf, 4),
            "potential_customer_impact": (
                "Low — passive investigation prevents accidental disruption if traffic is a new "
                "legitimate client behavior."
            ),
            "indicators_considered": indicators_considered,
            "advisory_disclaimer": ADVISORY_DISCLAIMER,
        }

    # 3. Low-confidence prediction -> Caution before aggressive mitigation
    if conf < low_confidence_threshold:
        return {
            "category": "LOW_CONFIDENCE",
            "risk_level": "MODERATE",
            "recommended_action": (
                "Avoid aggressive mitigation until additional corroborating telemetry or "
                "multi-window evidence is available; maintain enhanced observation."
            ),
            "reason": (
                f"Classifier confidence ({conf * 100:.1f}%) is below the {low_confidence_threshold * 100:.0f}% "
                "decision threshold, making strict enforcement risky."
            ),
            "confidence": round(conf, 4),
            "potential_customer_impact": (
                "Low — conservative posture protects legitimate users during ambiguous traffic."
            ),
            "indicators_considered": indicators_considered,
            "advisory_disclaimer": ADVISORY_DISCLAIMER,
        }

    # 4. Confirmed Benign
    if cls_upper == "BENIGN" and not is_anomaly:
        return {
            "category": "BENIGN",
            "risk_level": "LOW",
            "recommended_action": "Allow traffic normally and continue baseline telemetry monitoring.",
            "reason": (
                "Flows match learned benign banking behavior with low anomaly scores."
            ),
            "confidence": round(conf, 4),
            "potential_customer_impact": "None — normal customer service preserved.",
            "indicators_considered": indicators_considered,
            "advisory_disclaimer": ADVISORY_DISCLAIMER,
        }

    # 5. High-confidence suspicious / known attack class
    specific_guidance = ATTACK_SPECIFIC_GUIDANCE.get(
        cls_upper,
        "Recommend targeted rate controls, upstream traffic review, and security investigation.",
    )
    is_high = conf >= high_confidence_threshold or fc_state == "SUSPICIOUS_SURGE"
    return {
        "category": "HIGH_CONFIDENCE_SUSPICIOUS" if is_high else "MODERATE_SUSPICIOUS",
        "risk_level": "HIGH" if is_high else "ELEVATED",
        "recommended_action": (
            f"{specific_guidance} Coordinate with upstream ISP/WAF operators before applying "
            "targeted rate controls."
        ),
        "reason": (
            f"Traffic matched '{cls_upper}' attack indicators with {conf * 100:.1f}% confidence "
            f"and flash-crowd state '{fc_state}'."
        ),
        "confidence": round(conf, 4),
        "potential_customer_impact": (
            "Moderate if targeted rate limits are mis-scoped; verify source/endpoint allowlists "
            "for critical banking APIs before applying controls."
        ),
        "indicators_considered": indicators_considered,
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
    }

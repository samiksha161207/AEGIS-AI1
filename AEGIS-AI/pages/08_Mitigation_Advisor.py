"""Mitigation Advisor Page - Defensive Playbooks and Recommendations."""

import streamlit as st

from config import FLASHCROWD_DEFAULT_CONFIG
from src.mitigation import ADVISORY_DISCLAIMER, ATTACK_SPECIFIC_GUIDANCE, recommend_mitigation
from src.ui_theme import apply_aegis_theme, render_kpi_card, render_page_header

apply_aegis_theme(page_title="Mitigation Advisor", page_icon="🛡️")

render_page_header(
    title="🛡️ Intelligent Mitigation Advisor",
    subtitle="Actionable, Non-Disruptive Defensive Playbooks for Financial Services Infrastructure",
)

st.markdown(
    f"""
    <div style="background: rgba(239, 68, 68, 0.12); border: 1px solid #EF4444; border-radius: 8px; padding: 1rem; margin-bottom: 1.5rem;">
        <strong style="color: #EF4444;">SECURITY GOVERNANCE DISCLAIMER:</strong><br/>
        <span style="color: #F8FAFC; font-size: 0.92rem;">{ADVISORY_DISCLAIMER}</span>
    </div>
    """,
    unsafe_allow_html=True,
)

st.subheader("Interactive Defensive Playbook Generator")
st.caption("Test how the advisory engine responds to different traffic conditions and threat levels.")

c1, c2 = st.columns(2)
with c1:
    pred_class = st.selectbox("Simulated Classification", ["BENIGN", "SYN", "UDP", "DNS"])
    confidence = st.slider("Model Confidence", 0.10, 1.0, 0.92, 0.02)
    fc_state = st.selectbox("FlashCrowd Assessment", ["NORMAL_TRAFFIC", "FLASH_CROWD_LIKELY", "SUSPICIOUS_SURGE", "UNKNOWN_PATTERN"])

with c2:
    is_anomaly = st.checkbox("Flagged by Isolation Forest", value=False)
    anomaly_score = st.slider("Isolation Forest Anomaly Score", 0.0, 1.0, 0.25, 0.05)
    mean_pkt_rate = st.number_input("Mean Packet Rate (pkt/s)", min_value=10.0, max_value=200000.0, value=45000.0, step=5000.0)

if st.button("Generate Mitigation Advisory", type="primary"):
    stats = {"mean_flow_packets_s": mean_pkt_rate, "session_diversity_proxy": 0.35, "syn_to_ack_ratio": 4.5}
    rec = recommend_mitigation(
        predicted_class=pred_class,
        confidence=confidence,
        anomaly_score=anomaly_score,
        is_anomaly=is_anomaly,
        flashcrowd_state=fc_state,
        traffic_stats=stats,
    )

    st.markdown("---")
    k1, k2 = st.columns(2)
    with k1:
        render_kpi_card("Triage Category", rec["category"], "Decision Engine", "#00A8FF")
    with k2:
        risk_color = "#10B981" if rec["risk_level"] == "LOW" else ("#EF4444" if rec["risk_level"] == "HIGH" else "#F59E0B")
        render_kpi_card("Risk Level", rec["risk_level"], "Impact Assessment", risk_color)

    st.markdown("### 📋 Recommended Defensive Action")
    st.success(rec["recommended_action"])

    st.markdown("### 💡 Root Cause Reasoning")
    st.info(rec["reason"])

    st.markdown("### 👥 Potential Customer Impact")
    st.write(rec["potential_customer_impact"])

    st.markdown("### 📌 Evaluated Indicators")
    for ind in rec["indicators_considered"]:
        st.markdown(f"- {ind}")

st.markdown("---")
st.subheader("📚 Attack-Specific Knowledge Base")
for attack_type, guidance in ATTACK_SPECIFIC_GUIDANCE.items():
    with st.expander(f"🛡️ Defensive Playbook for {attack_type} Floods"):
        st.write(guidance)

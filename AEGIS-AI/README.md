# 🛡️ AEGIS AI — Adaptive Explainable Guardian for Intelligent Security

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Machine Learning](https://img.shields.io/badge/ML-XGBoost%20%7C%20Isolation%20Forest-green)
![Explainability](https://img.shields.io/badge/XAI-SHAP%20TreeExplainer-purple)
![Interface](https://img.shields.io/badge/UI-Streamlit-red)
![Domain](https://img.shields.io/badge/Domain-Fintech%20%26%20Banking%20Security-orange)
![Safety](https://img.shields.io/badge/Operating%20Mode-Isolated%20Advisory%20Only-teal)

---

## 📌 1. Project Overview & Context

**AEGIS AI** (**A**daptive **E**xplainable **G**uardian for **I**ntelligent **S**ecurity) is an end-to-end, AI-powered DDoS detection, behavioral flash-crowd triage, and mitigation advisor platform specifically designed for **online banking, payment gateways, and fintech services**.

### The Problem
* **Volumetric & Protocol Floods:** Malicious DDoS attacks (such as SYN floods, UDP amplification, and DNS reflection) exhaust network buffers and application pools, locking out legitimate banking customers.
* **The Flash-Crowd Dilemma:** Legitimate surges (such as monthly payroll distribution, retail flash sales, or sudden financial market breaking news) mimic volumetric DDoS surges. Standard automated firewalls mistakenly block high-value customers, causing immense business disruption.
* **Black-Box AI Decisions:** Security Operations Centers (SOCs) cannot blindly trust opaque neural networks without explainable justification and risk context.

### The AEGIS AI Solution
AEGIS AI provides a **dual-engine architecture**:
1. **XGBoost Multiclass Classifier:** Identifies known attack vectors (`BENIGN`, `SYN`, `UDP`, `DNS`).
2. **Isolation Forest Anomaly Detector:** Fitted **strictly on training BENIGN traffic** to flag unfamiliar, zero-day, or out-of-distribution patterns without conflating general anomalies with attacks.
3. **FlashCrowd Intelligence:** Evaluates session entropy, packet-rate variation (coefficient of variation), and bidirectional TCP handshake balance to discriminate legitimate customer rushes from coordinated attack floods.
4. **SHAP Explainability (XAI):** Unpacks global feature importance and granular per-flow local attribution.
5. **Intelligent Mitigation Advisor:** Delivers structured, non-disruptive defensive playbooks in **recommendation-only mode** (never executing automated blocking).

---

## 📂 2. Project Architecture & Modular Structure

```
AEGIS-AI/
│
├── app.py                             # Main Streamlit entrance & overview portal
├── config.py                          # Centralized paths, thresholds, safety limits & theme
├── requirements.txt                   # Complete locked dependencies
├── README.md                          # Full architectural & demonstration manual
│
├── pages/
│   ├── 01_Command_Center.py           # Real-time telemetry, KPI cards, and event stream
│   ├── 02_Dataset_Manager.py          # Safe upload, safe unzipping, chunked CSV inspection & label mapping
│   ├── 03_Data_Analysis.py            # Statistical exploration, class balances & feature distributions
│   ├── 04_Model_Training.py           # Leakage-safe ML training with XGBoost & Isolation Forest
│   ├── 05_Live_Detection.py           # Synthetic traffic replay & CSV batch detection interface
│   ├── 06_FlashCrowd_Intelligence.py  # Behavioral heuristics distinguishing flash crowds from DDoS
│   ├── 07_Explainable_AI.py           # Global & local SHAP tree attribution and explanations
│   ├── 08_Mitigation_Advisor.py       # Recommendation-only defensive playbooks and impact analysis
│   └── 09_Reports.py                  # SQLite event history, CSV export, and PDF incident reports
│
├── src/
│   ├── data_loader.py                 # Chunked CSV ingestion, safe ZIP extraction, Zip-Slip guards
│   ├── preprocessing.py               # Leakage-safe AegisPreprocessor, column normalization & sampling
│   ├── label_mapping.py               # Configurable mapping system (DrDoS_UDP->UDP, DrDoS_DNS->DNS)
│   ├── feature_engineering.py         # Summary stats aggregator & synthetic scenario generator
│   ├── classifier.py                  # XGBoost multiclass model pipeline & stratified/group splitting
│   ├── anomaly_detection.py           # Isolation Forest on BENIGN baseline & score normalization
│   ├── flashcrowd.py                  # Heuristic engine: NORMAL, FLASH_CROWD_LIKELY, SUSPICIOUS, UNKNOWN
│   ├── explainability.py              # SHAP TreeExplainer & permutation/native fallbacks
│   ├── mitigation.py                  # Recommendation engine, risk scoring, customer impact triage
│   ├── history.py                     # SQLite persistence, queries, and PDF report generation
│   ├── evaluation.py                  # Unfabricated accuracy, precision, recall, F1, and confusion matrix
│   └── ui_theme.py                    # Deep-navy cybersecurity styling, CSS injection, and Plotly theme
│
├── scripts/
│   ├── inspect_dataset.py             # CLI chunked inspection of raw CIC-DDoS2019 CSVs
│   ├── prepare_dataset.py             # CLI data cleaning, mapping, and balanced class sampling
│   └── generate_samples.py            # Generates offline demo datasets for quick hackathon evaluation
│
├── models/                            # Serialized model bundles, scalers, and evaluation JSONs
├── data/
│   ├── raw/                           # Raw uploaded or uncompressed CSV files
│   ├── processed/                     # Leakage-cleaned, mapped, and balanced CSV datasets
│   └── samples/                       # Offline synthetic sample datasets for quick testing
│
├── reports/                           # Exported CSVs and generated PDF incident reports
├── database/
│   └── aegis.db                       # Local SQLite database for detection events & training audits
│
└── tests/
    ├── test_preprocessing.py          # Data ingestion, Zip-Slip guard, mapping & preprocessor tests
    ├── test_classifier.py             # Model training, inference, anomaly, and flash crowd tests
    └── test_mitigation.py             # Mitigation rules, SQLite logging, and KPI calculation tests
```

---

## 👥 3. Team Responsibilities & Function Contracts

| Team Member | Subsystem & Files Owned | Key Deliverables & API Contracts |
| :--- | :--- | :--- |
| **Member 1 (Data & Preprocessing)** | `src/data_loader.py`<br>`src/preprocessing.py`<br>`src/label_mapping.py` | Ingestion, chunked inspection, safe extraction, label mapping without silent benign conversion, and `AegisPreprocessor` fit-on-train-only transformer. |
| **Member 2 (ML & Anomaly Detection)** | `src/classifier.py`<br>`src/anomaly_detection.py`<br>`src/flashcrowd.py` | Multiclass classifier (`predict_traffic`), `IsolationForest` fitted on BENIGN only, and `assess_flash_crowd` heuristic state classification. |
| **Member 3 (Frontend & Visuals)** | `app.py`<br>`pages/`<br>`src/ui_theme.py` | Streamlit command center, dark navy UI/UX styling, Plotly charts, and interactive demo controls. |
| **Member 4 (XAI & Mitigation)** | `src/explainability.py`<br>`src/mitigation.py`<br>`src/history.py` | SHAP TreeExplainer local/global attribution, `recommend_mitigation` defensive playbook engine, and SQLite/PDF reporting. |

---

## ⚙️ 4. Quick Installation & Launch

### 1. Prerequisites
* Python 3.10, 3.11, 3.12, or 3.13
* Virtual environment recommended

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Generate Demonstration Samples (Optional but Recommended)
```bash
python scripts/generate_samples.py
```

### 4. Launch the AEGIS AI Application
```bash
streamlit run app.py
```

---

## 🧪 5. Running the Test Suite

Run all verification unit tests across preprocessing, machine learning, and mitigation engines:
```bash
pytest tests/ -v
```

---

## 🛡️ 6. Ethical & Safety Governance

* **Isolated Advisory Mode:** AEGIS AI operates strictly in **advisory mode**. It provides actionable recommendations for SOC teams and network engineers. It **never** executes automated firewall modifications, IP null-routing, or active network blocking.
* **Zero Network Traffic Generation:** All demonstration scenarios are in-memory feature-level simulations; no real network packets are transmitted against external or live systems.
* **Zip-Slip & Path Traversal Guards:** File upload and archive decompression modules rigorously inspect file paths and enforce size limits to prevent denial-of-service or directory escape attacks.

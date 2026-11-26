# AEGIS AI

**Adaptive Explainable Guardian for Intelligent Security** is a Streamlit dashboard for analyzing network traffic, detecting suspicious activity, and helping security teams review possible DDoS events.

It is designed for fintech environments such as online banking and payment services, where a sudden increase in traffic may come from either an attack or a legitimate event such as a sale or payroll day.

> **Operating mode:** AEGIS AI provides recommendations for human review. It does not automatically change firewall rules or block network traffic.

## What the app does

- Loads and inspects network traffic datasets.
- Explores traffic labels, feature distributions, and relationships.
- Trains a classifier for known traffic categories and an anomaly detector based on benign traffic.
- Analyzes simulated scenarios or uploaded batches in the Live Detection page.
- Uses behavioral indicators to help distinguish a legitimate traffic surge from a coordinated flood.
- Explains model predictions with SHAP feature attributions.
- Provides mitigation recommendations and keeps an audit history with report exports.

## Models and analysis tools

| Component | What it does |
| --- | --- |
| **XGBoost multiclass classifier** | Classifies traffic into the supported labels: `BENIGN`, `SYN`, `UDP`, and `DNS`. |
| **Isolation Forest** | Learns a baseline from benign training traffic and flags flows that differ from it. An anomaly is unusual activity, not proof of an attack. |
| **FlashCrowd Intelligence** | Applies behavioral checks, including session entropy, packet-rate variation, and bidirectional TCP handshake balance, to help assess traffic surges. |
| **SHAP TreeExplainer** | Shows which features influenced a model prediction, both across the dataset and for an individual flow. SHAP explains predictions; it does not classify traffic itself. |
| **Mitigation Advisor** | Produces defensive recommendations for a person to review. It does not apply them automatically. |

The project describes its model training pipeline as leakage-aware: preprocessing is fitted on training data, and Isolation Forest is fitted only on benign training traffic.

## Project structure

```text
AEGIS-AI/
├── app.py                      # Streamlit app entry point and overview
├── config.py                   # Shared paths, thresholds, and settings
├── requirements.txt            # Python dependencies
├── pages/                      # Streamlit pages
│   ├── 01_Command_Center.py
│   ├── 02_Dataset_Manager.py
│   ├── 03_Data_Analysis.py
│   ├── 04_Model_Training.py
│   ├── 05_Live_Detection.py
│   ├── 06_FlashCrowd_Intelligence.py
│   ├── 07_Explainable_AI.py
│   ├── 08_Mitigation_Advisor.py
│   └── 09_Reports.py
├── src/                        # Data, model, reporting, and UI modules
├── scripts/                    # Dataset and sample-data utilities
├── models/                     # Saved model artifacts (if generated)
├── data/                       # Raw, processed, and sample datasets
├── reports/                    # Exported reports
├── database/                   # Local SQLite history database
└── tests/                      # Automated tests
```

## Requirements

- Python 3.10 or newer (the project README specifies Python 3.10–3.13)
- The packages listed in `requirements.txt`

A virtual environment is recommended so project dependencies stay separate from other Python projects.

## Run locally

Open a terminal in the project folder and run:

```bash
python -m venv .venv
```

Activate the environment:

```bash
# Windows Command Prompt
.venv\Scripts\activate

# macOS or Linux
source .venv/bin/activate
```

Install dependencies and start the app:

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

Open the local address printed in the terminal, usually `http://localhost:8501`.

## Optional: generate sample data

To generate the project's offline demonstration samples, run:

```bash
python scripts/generate_samples.py
```

## Run tests

If the project dependencies include `pytest`, run the test suite from the project folder:

```bash
pytest tests/ -v
```

## Main pages

1. **Command Center** — summarizes traffic and security events.
2. **Dataset Manager** — loads datasets, inspects columns, and maps labels.
3. **Data Analysis** — explores class balance and traffic features.
4. **Model Training** — configures and trains the detection models.
5. **Live Detection** — analyzes simulated traffic or uploaded test batches.
6. **FlashCrowd Intelligence** — reviews indicators associated with traffic surges.
7. **Explainable AI** — displays global and per-flow SHAP explanations.
8. **Mitigation Advisor** — presents suggested defensive playbooks.
9. **Reports** — reviews audit records and exports reports.

## Safety and data handling

- Demonstration scenarios are described as in-memory, feature-level simulations; they do not send real network packets.
- Detection and mitigation results are intended for review by a security professional.
- Do not commit credentials, `.env` files, private datasets, or generated database contents to a public repository unless they are safe to share.
- Review uploaded files and datasets according to your organization’s data-handling rules.

## Disclaimer

AEGIS AI is a project for network traffic analysis and security triage. Its outputs depend on the data, features, and model configuration used. Validate model performance and review recommendations before using them in operational security decisions.

"""Python bridge script for Node.js Express server to communicate with AEGIS AI ML pipelines."""

import argparse
import json
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import MODEL_BUNDLE_FILENAME, MODELS_DIR, PREPROCESSOR_FILENAME, SAMPLES_DATA_DIR
from src.anomaly_detection import load_anomaly_model, score_anomalies
from src.classifier import load_model_bundle, predict_traffic, train_classifier_pipeline
from src.evaluation import load_evaluation_report
from src.explainability import compute_global_feature_importance, explain_single_prediction
from src.feature_engineering import SYNTHETIC_SCENARIOS, generate_sample_training_dataset, generate_synthetic_scenario
from src.flashcrowd import assess_flash_crowd
from src.history import fetch_detection_history, get_dashboard_summary, log_detection_event
from src.mitigation import recommend_mitigation
from src.preprocessing import load_preprocessor
import pandas as pd
import numpy as np


def handle_kpis() -> dict:
    summary = get_dashboard_summary()
    eval_rep = load_evaluation_report()
    model_exists = (MODELS_DIR / MODEL_BUNDLE_FILENAME).exists()
    return {
        "status": "ready" if model_exists else "no_model",
        "total_records_analyzed": summary["total_records_analyzed"],
        "benign_records": summary["benign_records"],
        "suspicious_records": summary["suspicious_records"],
        "mean_anomaly_percentage": summary["mean_anomaly_percentage"],
        "model_accuracy": eval_rep.get("accuracy", 0.0),
        "macro_f1": eval_rep.get("macro_f1", 0.0),
        "model_type": eval_rep.get("model_type", "None"),
    }


def handle_train(n_samples: int = 200, n_estimators: int = 100) -> dict:
    data_file = SAMPLES_DATA_DIR / "cic_ddos2019_sample.csv"
    if data_file.exists():
        df = pd.read_csv(data_file)
    else:
        df = generate_sample_training_dataset(rows_per_class=n_samples)

    res = train_classifier_pipeline(
        df=df,
        label_col="Label",
        selected_classes=["BENIGN", "SYN", "UDP", "DNS"],
        test_size=0.25,
        n_estimators=n_estimators,
        save_artifacts=True,
    )
    return res["evaluation_report"]


def handle_detect(scenario_name: str, n_rows: int = 40) -> dict:
    model_file = MODELS_DIR / MODEL_BUNDLE_FILENAME
    prep_file = MODELS_DIR / PREPROCESSOR_FILENAME
    if not model_file.exists():
        # Train temporary baseline model if none exists
        handle_train(n_samples=50, n_estimators=40)

    bundle = load_model_bundle(model_file)
    preprocessor = load_preprocessor(prep_file)
    iso = load_anomaly_model()

    sim_df = generate_synthetic_scenario(scenario_name, n_rows=n_rows)
    pred_res = predict_traffic(sim_df, bundle, preprocessor)
    anom_res = score_anomalies(iso, pred_res["X_transformed"])

    fc_res = assess_flash_crowd(
        df_raw=sim_df,
        predicted_labels=pred_res["predicted_labels"],
        confidence_scores=pred_res["confidence_scores"],
        is_anomaly_flags=anom_res["is_anomaly"],
        anomaly_scores=anom_res["anomaly_scores"],
    )

    top_class = str(pd.Series(pred_res["predicted_labels"]).mode()[0])
    avg_conf = float(np.mean(pred_res["confidence_scores"]))
    avg_anom = float(np.mean(anom_res["anomaly_scores"]))

    mit_res = recommend_mitigation(
        predicted_class=top_class,
        confidence=avg_conf,
        anomaly_score=avg_anom,
        is_anomaly=bool(anom_res["anomaly_count"] > 0),
        flashcrowd_state=fc_res["state"],
        traffic_stats=fc_res["metrics"],
    )

    log_detection_event(
        source=f"[NodeAPI] {scenario_name}",
        record_count=n_rows,
        predicted_class=top_class,
        confidence=avg_conf,
        anomaly_result="ANOMALY" if anom_res["anomaly_count"] > 0 else "NORMAL",
        anomaly_score=avg_anom,
        anomaly_percentage=anom_res["anomaly_percentage"],
        flashcrowd_assessment=fc_res["state"],
        risk_level=mit_res["risk_level"],
        recommendation=mit_res["recommended_action"],
    )

    return {
        "scenario": scenario_name,
        "record_count": n_rows,
        "dominant_class": top_class,
        "confidence": round(avg_conf, 4),
        "anomaly_percentage": anom_res["anomaly_percentage"],
        "flashcrowd_state": fc_res["state"],
        "flashcrowd_summary": fc_res["summary"],
        "indicators": fc_res["indicators"],
        "mitigation": mit_res,
        "breakdown": pd.Series(pred_res["predicted_labels"]).value_counts().to_dict(),
    }


def handle_explain(scenario_name: str) -> dict:
    model_file = MODELS_DIR / MODEL_BUNDLE_FILENAME
    prep_file = MODELS_DIR / PREPROCESSOR_FILENAME
    if not model_file.exists():
        handle_train(n_samples=50, n_estimators=40)

    bundle = load_model_bundle(model_file)
    preprocessor = load_preprocessor(prep_file)

    sample_pool = bundle.get("X_train_sample", pd.DataFrame())
    if sample_pool.empty:
        sample_pool = preprocessor.transform(generate_synthetic_scenario("SYN-Labelled Demonstration Pattern", n_rows=30))

    df_imp, method_name, _ = compute_global_feature_importance(bundle["model"], sample_pool, top_k=10)

    # Local flow explanation
    flow_df = generate_synthetic_scenario(scenario_name, n_rows=3)
    X_trans = preprocessor.transform(flow_df)
    local_res = explain_single_prediction(bundle["model"], bundle["label_encoder"], X_trans, row_index=0, top_k=6)

    return {
        "method": method_name,
        "global_importance": df_imp.to_dict(orient="records"),
        "local_explanation": {
            "predicted_class": local_res["predicted_class"],
            "confidence": local_res["confidence"],
            "narrative": local_res["narrative"],
            "top_features": local_res["top_features_df"].to_dict(orient="records"),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["kpis", "train", "detect", "explain", "history", "scenarios"])
    parser.add_argument("--scenario", default="Legitimate Flash Crowd")
    parser.add_argument("--rows", type=int, default=40)
    parser.add_argument("--estimators", type=int, default=100)
    args = parser.parse_args()

    try:
        if args.command == "kpis":
            out = handle_kpis()
        elif args.command == "train":
            out = handle_train(n_estimators=args.estimators)
        elif args.command == "detect":
            out = handle_detect(args.scenario, n_rows=args.rows)
        elif args.command == "explain":
            out = handle_explain(args.scenario)
        elif args.command == "history":
            df = fetch_detection_history(limit=50)
            out = df.to_dict(orient="records")
        elif args.command == "scenarios":
            out = {"scenarios": SYNTHETIC_SCENARIOS}
        else:
            out = {"error": "Invalid command"}
        print(json.dumps(out))
    except Exception as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)


if __name__ == "__main__":
    main()

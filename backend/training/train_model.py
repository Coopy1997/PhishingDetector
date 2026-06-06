from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

sys.path.append(str(Path(__file__).resolve().parents[1]))

from app.feature_extractor import FEATURE_NAMES, extract_url_features  # noqa: E402
from training.prepare_dataset import load_dataset  # noqa: E402


def train(dataset_path: Path) -> None:
    urls, labels = load_dataset(dataset_path)
    rows = [extract_url_features(url) for url in urls]
    features = pd.DataFrame(rows, columns=FEATURE_NAMES)

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )

    candidates = {
        "Logistic Regression": Pipeline(
            [("scaler", StandardScaler()), ("model", LogisticRegression(max_iter=1000, class_weight="balanced"))]
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=220, max_depth=None, min_samples_leaf=2, random_state=42, class_weight="balanced"
        ),
    }

    results = []
    best_name = ""
    best_model = None
    best_f1 = -1.0

    for name, estimator in candidates.items():
        estimator.fit(x_train, y_train)
        predictions = estimator.predict(x_test)
        result = {
            "model": name,
            "accuracy": accuracy_score(y_test, predictions),
            "precision": precision_score(y_test, predictions, zero_division=0),
            "recall": recall_score(y_test, predictions, zero_division=0),
            "f1": f1_score(y_test, predictions, zero_division=0),
        }
        results.append(result)
        if result["f1"] > best_f1:
            best_f1 = result["f1"]
            best_name = name
            best_model = estimator

    models_dir = Path(__file__).resolve().parents[1] / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, models_dir / "phishing_url_model.joblib")
    (models_dir / "feature_names.json").write_text(json.dumps(FEATURE_NAMES, indent=2), encoding="utf-8")

    logistic_model = candidates["Logistic Regression"]
    scaler = logistic_model.named_steps["scaler"]
    classifier = logistic_model.named_steps["model"]
    model_payload = {
        "model_source": "URL logistic model",
        "feature_names": FEATURE_NAMES,
        "mean": {name: float(value) for name, value in zip(FEATURE_NAMES, scaler.mean_)},
        "scale": {name: float(value) for name, value in zip(FEATURE_NAMES, scaler.scale_)},
        "coefficients": {name: float(value) for name, value in zip(FEATURE_NAMES, classifier.coef_[0])},
        "intercept": float(classifier.intercept_[0]),
        "training_rows": int(len(labels)),
        "positive_rows": int(labels.sum()),
        "negative_rows": int(len(labels) - labels.sum()),
        "selected_sklearn_model": best_name,
        "metrics": results,
        "data_sources": [
            "synthetic phishing and legitimate coverage",
            "URLhaus online malicious URL CSV when reachable",
            "Phishing.Database active phishing list when reachable",
            "Tranco top domains when reachable",
        ],
    }
    (models_dir / "phishing_url_model.json").write_text(json.dumps(model_payload, indent=2), encoding="utf-8")

    print("\nURL-only phishing model training report")
    print("=" * 44)
    for result in results:
        print(
            f"{result['model']}: accuracy={result['accuracy']:.4f}, "
            f"precision={result['precision']:.4f}, recall={result['recall']:.4f}, f1={result['f1']:.4f}"
        )
    print(f"\nSelected model: {best_name} (F1={best_f1:.4f})")
    print(f"Saved model to {models_dir / 'phishing_url_model.joblib'}")
    print(f"Saved portable model to {models_dir / 'phishing_url_model.json'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train a URL-only phishing detection model.")
    parser.add_argument("--dataset", type=Path, default=Path(__file__).resolve().parent / "data" / "urls.csv")
    args = parser.parse_args()
    try:
        train(args.dataset)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Training error: {exc}")
        raise SystemExit(1)

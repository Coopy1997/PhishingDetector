from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Dict, Tuple

from app.feature_extractor import FEATURE_NAMES


BASE_DIR = Path(__file__).resolve().parents[1]
MODELS_DIR = BASE_DIR / "models"
MODEL_JSON_PATH = MODELS_DIR / "phishing_url_model.json"
MODEL_PATH = MODELS_DIR / "phishing_url_model.joblib"
FEATURE_NAMES_PATH = MODELS_DIR / "feature_names.json"


def prediction_label(score: int) -> str:
    if score < 30:
        return "Likely Legitimate"
    if score < 60:
        return "Suspicious"
    return "Likely Phishing"


def confidence_label(probability: float) -> str:
    distance = abs(probability - 0.5)
    if distance < 0.15:
        return "Low"
    if distance < 0.35:
        return "Medium"
    return "High"


class URLModel:
    def __init__(self) -> None:
        self.model = None
        self.json_model = None
        self.model_metadata: dict[str, object] = {}
        self.feature_names = FEATURE_NAMES
        self.model_loaded = False
        self.model_source = "fallback heuristic"
        self._load()

    def _load(self) -> None:
        if MODEL_JSON_PATH.exists():
            data = json.loads(MODEL_JSON_PATH.read_text(encoding="utf-8"))
            self.json_model = data
            self.model_metadata = data
            self.feature_names = [str(name) for name in data.get("feature_names", FEATURE_NAMES)]
            self.model_loaded = True
            self.model_source = str(data.get("model_source", "URL logistic model"))
        elif MODEL_PATH.exists():
            import joblib

            self.model = joblib.load(MODEL_PATH)
            if FEATURE_NAMES_PATH.exists():
                self.feature_names = json.loads(FEATURE_NAMES_PATH.read_text(encoding="utf-8"))
            self.model_loaded = True
            self.model_source = "ML model"

    def predict_probability(self, url: str, features: Dict[str, float]) -> Tuple[float, str]:
        if self.json_model is not None:
            probability = self._predict_json_model(features)
            return max(0.0, min(1.0, probability)), self.model_source

        if self.model_loaded and self.model is not None:
            import numpy as np

            values = np.array([[float(features[name]) for name in self.feature_names]])
            if hasattr(self.model, "predict_proba"):
                probability = float(self.model.predict_proba(values)[0][1])
            else:
                probability = float(self.model.predict(values)[0])
            return max(0.0, min(1.0, probability)), self.model_source

        return self._fallback_probability(features), self.model_source

    def _predict_json_model(self, features: Dict[str, float]) -> float:
        model_data = self.json_model or {}
        means = model_data.get("mean", {})
        scales = model_data.get("scale", {})
        coefficients = model_data.get("coefficients", {})
        logit = float(model_data.get("intercept", 0.0))
        for name in self.feature_names:
            scale = float(scales.get(name, 1.0)) or 1.0
            centered = (float(features.get(name, 0.0)) - float(means.get(name, 0.0))) / scale
            logit += centered * float(coefficients.get(name, 0.0))

        if logit >= 0:
            return 1.0 / (1.0 + math.exp(-logit))
        exp_value = math.exp(logit)
        return exp_value / (1.0 + exp_value)

    @staticmethod
    def _fallback_probability(features: Dict[str, float]) -> float:
        score = 0.08
        weights = {
            "has_https": -0.16,
            "has_http": 0.06,
            "has_ip_address": 0.22,
            "has_at_symbol": 0.18,
            "has_double_slash_redirect": 0.16,
            "has_port": 0.08,
            "has_suspicious_keyword": 0.16,
            "has_url_shortener": 0.14,
            "contains_percent_encoding": 0.09,
            "contains_punycode": 0.08,
        }
        for name, weight in weights.items():
            score += weight * float(features.get(name, 0))
        if features["url_length"] > 90:
            score += 0.12
        if features["num_subdomains"] >= 3:
            score += 0.12
        if features["num_hyphens"] >= 3:
            score += 0.08
        if features["num_digits"] >= 8:
            score += 0.07
        if features["suspicious_keyword_count"] >= 3:
            score += 0.12
        if features["entropy_score"] > 4.7:
            score += 0.08
        if features.get("has_suspicious_tld"):
            score += 0.10
        if features.get("brand_keyword_in_subdomain"):
            score += 0.16
        if features.get("brand_impersonation_domain"):
            score += 0.18
        if features.get("contains_url_in_query"):
            score += 0.16
        if features.get("path_depth", 0) >= 5:
            score += 0.06
        if features.get("hostname_digit_ratio", 0) > 0.25:
            score += 0.07
        return round(max(0.01, min(0.99, score)), 4)


model = URLModel()

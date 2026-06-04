from __future__ import annotations

import asyncio

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.explain import build_reasons
from app.feature_extractor import FEATURE_NAMES, extract_url_features
from app.model_loader import confidence_label, model, prediction_label
from app.page_inspector import inspect_url
from app.schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse


app = FastAPI(
    title="Full Service Phishing Detection API",
    description="Trust scoring API that combines URL intelligence, model scoring, and safe live website inspection.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root() -> dict[str, str]:
    return {"status": "ok", "message": "Full service phishing detection backend is running."}


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", model_loaded=model.model_loaded, model_source=model.model_source)


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    features = extract_url_features(request.url)
    probability, source = model.predict_probability(request.url, features)
    inspection = await asyncio.to_thread(inspect_url, request.url)
    combined_probability = max(0.01, min(0.99, probability + inspection.risk_adjustment))
    risk_score = int(round(combined_probability * 100))
    trust_score = 100 - risk_score
    reasons = build_reasons(features)
    reasons.extend(inspection.warnings[:5])
    if not inspection.warnings and inspection.positives:
        reasons.extend(inspection.positives[:3])
    inspection_details = inspection.to_dict()
    static_factors = _static_risk_factors(features)
    inspection_details["static_risk_factors"] = static_factors
    inspection_details["risk_factors"] = [*static_factors, *inspection.risk_factors]
    inspection_details["url_brand_impersonation"] = bool(features.get("brand_impersonation_domain"))

    return AnalyzeResponse(
        url=request.url,
        final_url=inspection.final_url,
        prediction=prediction_label(risk_score),
        trust_score=trust_score,
        risk_score=risk_score,
        confidence=confidence_label(combined_probability),
        probability=round(combined_probability, 4),
        features=features,
        inspection=inspection_details,
        reasons=reasons[:9],
        warnings=inspection.warnings,
        positives=inspection.positives,
        model_source=source,
        summary=_summary(trust_score, inspection.checked, inspection.reachable),
    )


@app.get("/api/model-info")
def model_info() -> dict[str, object]:
    return {
        "model_type": "URL classifier + live page inspection" if model.model_loaded else "Fallback heuristic + live page inspection",
        "model_loaded": model.model_loaded,
        "feature_count": len(FEATURE_NAMES),
        "features": FEATURE_NAMES,
        "training_info": "Run backend/training/train_model.py with a CSV containing url/URL and label/Label/status columns.",
        "capabilities": "Checks URL structure, redirects, reachability, TLS, forms, password fields, external form posts, scripts, and common security headers.",
        "limitations": "The scanner uses safe HTTP inspection and blocks private/local network targets. It does not exploit systems, bypass protections, or submit forms.",
    }


def _summary(trust_score: int, checked: bool, reachable: bool) -> str:
    if trust_score >= 75:
        return "This link currently shows strong trust signals."
    if trust_score >= 45:
        return "This link has mixed signals and should be treated carefully."
    if checked and not reachable:
        return "This link could not be fully inspected and has elevated risk."
    return "This link shows multiple phishing-risk signals."


def _static_risk_factors(features: dict[str, float]) -> list[str]:
    factors: list[str] = []
    mapping = {
        "has_ip_address": "ip_address_host",
        "has_at_symbol": "at_symbol",
        "has_double_slash_redirect": "double_slash_redirect",
        "has_suspicious_keyword": "suspicious_keywords",
        "has_url_shortener": "url_shortener",
        "has_suspicious_tld": "suspicious_tld",
        "brand_keyword_in_subdomain": "brand_in_subdomain",
        "brand_impersonation_domain": "brand_impersonation_domain",
        "contains_url_in_query": "url_embedded_in_query",
        "contains_percent_encoding": "percent_encoding",
        "contains_punycode": "punycode_hostname",
    }
    for feature_name, factor in mapping.items():
        if features.get(feature_name):
            factors.append(factor)
    if features.get("path_depth", 0) >= 5:
        factors.append("deep_path")
    if features.get("entropy_score", 0) > 4.7:
        factors.append("high_url_entropy")
    return factors

from __future__ import annotations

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
    inspection = inspect_url(request.url)
    combined_probability = max(0.01, min(0.99, probability + inspection.risk_adjustment))
    risk_score = int(round(combined_probability * 100))
    trust_score = 100 - risk_score
    reasons = build_reasons(features)
    reasons.extend(inspection.warnings[:5])
    if not inspection.warnings and inspection.positives:
        reasons.extend(inspection.positives[:3])

    return AnalyzeResponse(
        url=request.url,
        final_url=inspection.final_url,
        prediction=prediction_label(risk_score),
        trust_score=trust_score,
        risk_score=risk_score,
        confidence=confidence_label(combined_probability),
        probability=round(combined_probability, 4),
        features=features,
        inspection=inspection.to_dict(),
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

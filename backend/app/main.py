from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.explain import build_reasons
from app.feature_extractor import FEATURE_NAMES, extract_url_features
from app.model_loader import confidence_label, model, prediction_label
from app.schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse


app = FastAPI(
    title="Phishing Detection AI Web App",
    description="URL-only phishing risk analysis API for Cooper Timmins' bachelor thesis demo.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DISCLAIMER = "This tool analyzes URL features only and does not visit the website."


@app.get("/")
def root() -> dict[str, str]:
    return {"status": "ok", "message": "Phishing Detection AI backend is running."}


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", model_loaded=model.model_loaded, model_source=model.model_source)


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    features = extract_url_features(request.url)
    probability, source = model.predict_probability(request.url, features)
    risk_score = int(round(probability * 100))

    return AnalyzeResponse(
        url=request.url,
        prediction=prediction_label(risk_score),
        risk_score=risk_score,
        confidence=confidence_label(probability),
        probability=round(probability, 4),
        features=features,
        reasons=build_reasons(features),
        model_source=source,
        disclaimer=DISCLAIMER,
    )


@app.get("/api/model-info")
def model_info() -> dict[str, object]:
    return {
        "model_type": "URL-only classifier" if model.model_loaded else "Fallback heuristic",
        "model_loaded": model.model_loaded,
        "feature_count": len(FEATURE_NAMES),
        "features": FEATURE_NAMES,
        "training_info": "Run backend/training/train_model.py with a CSV containing url/URL and label/Label/status columns.",
        "limitations": "The deployed app analyzes URL text only. It does not scrape, visit URLs, call external APIs, or replace professional security tools.",
    }


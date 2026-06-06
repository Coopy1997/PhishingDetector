from __future__ import annotations

import asyncio
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.domain_intelligence import analyze_domain
from app.explain import build_reasons
from app.feature_extractor import FEATURE_NAMES, extract_url_features
from app.model_loader import model, prediction_label
from app.page_inspector import inspect_url
from app.scoring_engine import calculate_score
from app.schemas import AnalyzeRequest, AnalyzeResponse, HealthResponse


app = FastAPI(
    title="Full Service Phishing Detection API",
    description="Trust scoring API that combines URL intelligence, model scoring, and safe live website inspection.",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60
_requests_by_client: dict[str, deque[float]] = defaultdict(deque)
_analysis_cache: dict[str, tuple[float, AnalyzeResponse]] = {}
_CACHE_SECONDS = 120
_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
_FRONTEND_INDEX = _FRONTEND_DIST / "index.html"
_NO_STORE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}

if (_FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=_FRONTEND_DIST / "assets"), name="frontend-assets")

@app.get("/", response_model=None)
def root():
    if _FRONTEND_INDEX.exists():
        return _frontend_index_response()
    return {"status": "ok", "message": "Full service phishing detection backend is running."}


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", model_loaded=model.model_loaded, model_source=model.model_source)


@app.get("/api/health", response_model=HealthResponse)
def api_health() -> HealthResponse:
    return health()


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest, http_request: Request) -> AnalyzeResponse:
    client_key = http_request.client.host if http_request.client else "local"
    _check_rate_limit(client_key)
    return await analyze_link(request)


async def analyze_link(request: AnalyzeRequest) -> AnalyzeResponse:
    cache_key = request.url.strip().lower()
    cached = _analysis_cache.get(cache_key)
    if cached and time.time() - cached[0] < _CACHE_SECONDS:
        response = cached[1].model_copy(deep=True)
        response.inspection["cache_hit"] = True
        return response

    features = extract_url_features(request.url)
    probability, source = model.predict_probability(request.url, features)
    inspection, domain = await asyncio.gather(
        asyncio.to_thread(inspect_url, request.url),
        asyncio.to_thread(analyze_domain, request.url),
    )
    score = calculate_score(features, inspection, domain, probability, source)
    risk_score = int(score["risk_score"])
    trust_score = int(score["trust_score"])
    reasons = build_reasons(features)
    reasons.extend(inspection.warnings[:5])
    reasons.extend(domain.warnings[:4])
    if not inspection.warnings and inspection.positives:
        reasons.extend(inspection.positives[:3])
    inspection_details = inspection.to_dict()
    domain_details = domain.to_dict()
    static_factors = _static_risk_factors(features)
    inspection_details["static_risk_factors"] = static_factors
    inspection_details["domain_intelligence"] = domain_details
    inspection_details["risk_factors"] = [*static_factors, *inspection.risk_factors, *domain.risk_factors]
    inspection_details["url_brand_impersonation"] = bool(features.get("brand_impersonation_domain"))
    inspection_details["cache_hit"] = False

    response = AnalyzeResponse(
        scan_id=str(uuid.uuid4()),
        scanned_at=datetime.now(timezone.utc).isoformat(),
        url=request.url,
        final_url=inspection.final_url,
        prediction=prediction_label(risk_score),
        trust_score=trust_score,
        risk_score=risk_score,
        confidence=str(score["confidence"]),
        probability=float(score["probability"]),
        features=features,
        inspection=inspection_details,
        reasons=reasons[:9],
        warnings=[*inspection.warnings, *domain.warnings],
        positives=[*inspection.positives, *domain.positives],
        score_breakdown=score,
        model_source=source,
        summary=_summary(trust_score, inspection.checked, inspection.reachable),
    )
    _analysis_cache[cache_key] = (time.time(), response.model_copy(deep=True))
    return response


@app.get("/api/model-info")
def model_info() -> dict[str, object]:
    model_metrics = model.model_metadata.get("metrics", []) if hasattr(model, "model_metadata") else []
    return {
        "model_type": "URL classifier + live page inspection" if model.model_loaded else "Fallback heuristic + live page inspection",
        "model_loaded": model.model_loaded,
        "model_source": model.model_source,
        "feature_count": len(FEATURE_NAMES),
        "features": FEATURE_NAMES,
        "training_rows": model.model_metadata.get("training_rows") if hasattr(model, "model_metadata") else None,
        "positive_rows": model.model_metadata.get("positive_rows") if hasattr(model, "model_metadata") else None,
        "negative_rows": model.model_metadata.get("negative_rows") if hasattr(model, "model_metadata") else None,
        "data_sources": model.model_metadata.get("data_sources", []) if hasattr(model, "model_metadata") else [],
        "metrics": model_metrics,
        "training_info": "Run backend/training/generate_seed_dataset.py, then backend/training/train_model.py with a CSV containing url/URL and label/Label/status columns.",
        "capabilities": "Checks URL structure, redirects, reachability, TLS, forms, password fields, external form posts, scripts, and common security headers.",
        "limitations": "The scanner uses safe HTTP inspection and blocks private/local network targets. It does not exploit systems, bypass protections, or submit forms.",
    }


@app.get("/{full_path:path}", include_in_schema=False)
def frontend_fallback(full_path: str) -> FileResponse:
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")

    requested_file = _FRONTEND_DIST / full_path
    if requested_file.is_file():
        return FileResponse(requested_file)

    if _FRONTEND_INDEX.exists():
        return _frontend_index_response()

    raise HTTPException(status_code=404, detail="Frontend build not found")


def _frontend_index_response() -> FileResponse:
    return FileResponse(_FRONTEND_INDEX, headers=_NO_STORE_HEADERS)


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
        "decoded_contains_url": "decoded_url_embedded",
        "has_nonstandard_port": "nonstandard_port",
        "has_many_subdomains": "many_subdomains",
        "has_long_label": "long_domain_label",
        "has_risky_file_extension": "risky_file_extension",
        "query_contains_email": "email_in_query",
        "path_contains_email": "email_in_path",
        "has_repeated_path_segments": "repeated_path_segments",
        "has_mixed_digit_letter_label": "mixed_digit_letter_label",
        "hostname_starts_with_www_dash": "misleading_www_dash",
        "uses_free_hosting_pattern": "free_hosting_pattern",
        "brand_similarity_domain": "brand_similarity_domain",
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


def _check_rate_limit(client_key: str) -> None:
    now = time.time()
    bucket = _requests_by_client[client_key]
    while bucket and now - bucket[0] > RATE_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again in a minute.")
    bucket.append(now)

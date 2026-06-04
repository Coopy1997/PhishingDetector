from __future__ import annotations

from typing import Dict, List

from pydantic import BaseModel, Field, HttpUrl


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class AnalyzeResponse(BaseModel):
    url: str
    prediction: str
    risk_score: int
    confidence: str
    probability: float
    features: Dict[str, float]
    reasons: List[str]
    model_source: str
    disclaimer: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_source: str


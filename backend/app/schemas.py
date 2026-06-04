from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class AnalyzeResponse(BaseModel):
    scan_id: str
    scanned_at: str
    url: str
    final_url: Optional[str] = None
    prediction: str
    trust_score: int
    risk_score: int
    confidence: str
    probability: float
    features: Dict[str, float]
    inspection: Dict[str, object]
    reasons: List[str]
    warnings: List[str]
    positives: List[str]
    score_breakdown: Dict[str, object]
    model_source: str
    summary: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_source: str

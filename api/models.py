"""Pydantic models for API request/response schemas."""

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=100000)
    language: str = Field(default="auto", max_length=50)


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "0.1.0"


class ScanHistoryItem(BaseModel):
    id: int
    language: str
    code_preview: str
    grade: str
    risk_score: float
    total_findings: int
    severity_counts: str
    created_at: str

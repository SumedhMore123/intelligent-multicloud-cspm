"""Read-only, advisory AIML endpoints. They cannot execute cloud actions."""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..auth_deps import current_user, require_roles
from ...db.models.domain import User

router = APIRouter(prefix="/aiml", tags=["aiml"])


class FindingInput(BaseModel):
    provider: str = Field(min_length=1, max_length=80)
    service: str = Field(min_length=1, max_length=160)
    resource_type: str = Field(min_length=1, max_length=160)
    finding_id: str | None = Field(default=None, max_length=128)
    finding_title: str | None = Field(default=None, max_length=1000)
    finding_description: str | None = Field(default=None, max_length=10000)
    observed_pattern: str | None = Field(default=None, max_length=4000)
    evidence: dict[str, Any] = Field(default_factory=dict)


class IAMInput(BaseModel):
    entity_type: str = Field(min_length=1, max_length=80)
    environment: str = Field(min_length=1, max_length=80)
    profile: dict[str, Any] = Field(default_factory=dict)


class RetrievalInput(FindingInput):
    top_k: int = Field(default=5, ge=1, le=20)


def _registry(request: Request):
    registry = request.app.state.aiml
    if not registry.available:
        raise HTTPException(status_code=503, detail="AIML models are unavailable.")
    return registry


@router.get("/status")
def status(request: Request, _: User = Depends(current_user)) -> dict[str, Any]:
    return request.app.state.aiml.status()


@router.post("/predict/cspm")
def predict_cspm(body: FindingInput, request: Request, _: User = Depends(require_roles("Admin", "Security Analyst", "Incident Responder"))) -> dict[str, Any]:
    registry = _registry(request); started = time.perf_counter()
    result = registry.predictor.predict_cspm_finding(body.model_dump())
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/assess-risk")
def assess_risk(body: FindingInput, request: Request, _: User = Depends(require_roles("Admin", "Security Analyst", "Incident Responder"))) -> dict[str, Any]:
    registry = _registry(request); started = time.perf_counter()
    result = registry.predictor.predict_contextual_risk(body.model_dump())
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/predict/iam")
def predict_iam(body: IAMInput, request: Request, _: User = Depends(require_roles("Admin", "Security Analyst", "Incident Responder"))) -> dict[str, Any]:
    registry = _registry(request); started = time.perf_counter()
    result = registry.predictor.predict_iam_profile({**body.profile, "entity_type": body.entity_type, "environment": body.environment})
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/analyze")
def analyze(body: FindingInput, request: Request, _: User = Depends(require_roles("Admin", "Security Analyst", "Incident Responder"))) -> dict[str, Any]:
    registry = _registry(request); started = time.perf_counter()
    finding = body.model_dump()
    result = registry.predictor.analyze_cloud_finding(finding)
    result["retrieval"] = registry.rag.retrieve_for_finding({**finding, "predicted_category": result["classification"]["predicted_category"]})
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/retrieve-remediation")
def retrieve_remediation(body: RetrievalInput, request: Request, _: User = Depends(require_roles("Admin", "Security Analyst", "Incident Responder"))) -> dict[str, Any]:
    registry = _registry(request); started = time.perf_counter()
    result = registry.rag.retrieve_for_finding(body.model_dump(), top_k=body.top_k)
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}

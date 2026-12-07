"""Authenticated AIML analysis, evidence retrieval and advisory conversations."""
from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth_deps import AIMLPrincipal, current_aiml_principal
from ..deps import get_db
from ...aiml.assistant_service import AssistantServiceError, chat
from ...aiml.conversation_store import SQLAlchemyConversationStore
from ...aiml.finding_analysis_service import (
    FindingAnalysisError,
    analyze_existing_finding as run_finding_analysis,
    build_result,
    finding_fingerprint,
    finding_owner_key,
    latest_matching_analysis,
    normalize_scanner_finding,
    security_finding_to_scanner_record,
)
from ...aiml.llm_explanation_service import (
    ExplanationServiceError,
    explain_existing_finding,
    explanation_fingerprint,
    get_latest_explanation,
)
from ...db.models.domain import AnalysisRun, MLPrediction, RiskAssessment, SecurityFinding
from ...aiml.remediation_service import compare_remediation_options
from ...aiml.registry import AIMLRegistry
from ...aiml.schemas import (
    AssistantChatInput,
    AssistantClearInput,
    FindingAnalysisInput,
    FindingExplanationInput,
    FindingInput,
    IAMInput,
    RemediationProposalInput,
    RetrievalInput,
)

logger = logging.getLogger("spidy_backend.aiml.api")
router = APIRouter(prefix="/aiml", tags=["aiml"])


def _registry(request: Request) -> AIMLRegistry:
    return request.app.state.aiml


def _require_models(registry: AIMLRegistry) -> None:
    if not registry.models_available:
        raise HTTPException(
            status_code=503,
            detail={"code": "models_unavailable", "message": "AIML models are unavailable."},
        )


def _inference_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ValueError):
        return HTTPException(
            status_code=422,
            detail={"code": "invalid_model_input", "message": "The model rejected the supplied feature values."},
        )
    logger.warning("AIML inference failed (%s).", type(exc).__name__)
    return HTTPException(
        status_code=503,
        detail={"code": "inference_failed", "message": "AIML inference could not be completed."},
    )


def _analyze_finding(
    registry: AIMLRegistry,
    finding: dict[str, Any],
    top_k: int = 5,
) -> dict[str, Any]:
    try:
        result = registry.predictor.analyze_cloud_finding(finding)
    except Exception as exc:
        raise _inference_error(exc) from None

    if registry.rag_available:
        try:
            result["retrieval"] = registry.rag.retrieve_for_finding(
                {**finding, "predicted_category": result["classification"]["predicted_category"]},
                top_k=top_k,
            )
        except Exception as exc:
            logger.warning("RAG retrieval degraded during analysis (%s).", type(exc).__name__)
            result["retrieval"] = {
                "status": "degraded",
                "available": False,
                "error_code": "retrieval_failed",
                "notice": "RAG retrieval failed; no evidence was returned.",
                "results": [],
            }
    else:
        result["retrieval"] = {
            "status": "degraded",
            "available": False,
            "error_code": "rag_unavailable",
            "notice": "RAG is unavailable; no evidence was returned.",
            "results": [],
        }
    result["remediation_comparison"] = compare_remediation_options(
        finding,
        result,
        result["retrieval"],
        str(finding.get("user_message") or ""),
    )
    return result


@router.get("/status")
def status(
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    return _registry(request).status()


@router.post("/predict/cspm")
def predict_cspm(
    body: FindingInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    _require_models(registry)
    started = time.perf_counter()
    try:
        result = registry.predictor.predict_cspm_finding(body.model_dump())
    except Exception as exc:
        raise _inference_error(exc) from None
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/assess-risk")
def assess_risk(
    body: FindingInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    _require_models(registry)
    started = time.perf_counter()
    try:
        result = registry.predictor.predict_contextual_risk(body.model_dump())
    except Exception as exc:
        raise _inference_error(exc) from None
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/predict/iam")
def predict_iam(
    body: IAMInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    _require_models(registry)
    profile = {
        **body.profile.model_dump(exclude_none=True),
        "entity_type": body.entity_type,
        "environment": body.environment,
    }
    started = time.perf_counter()
    try:
        result = registry.predictor.predict_iam_profile(profile)
    except Exception as exc:
        raise _inference_error(exc) from None
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/analyze")
def analyze(
    body: FindingInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    _require_models(registry)
    started = time.perf_counter()
    finding = body.model_dump()
    result = _analyze_finding(registry, finding)
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


@router.post("/remediation/propose")
def propose_remediation(
    body: RemediationProposalInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    _require_models(registry)
    started = time.perf_counter()
    finding = body.model_dump(exclude={"top_k", "user_message"})
    finding["user_message"] = body.user_message
    result = _analyze_finding(registry, finding, body.top_k)
    return {
        "proposal": result["remediation_comparison"],
        "classification": result["classification"],
        "risk_assessment": result["risk_assessment"],
        "retrieval": result["retrieval"],
        "human_approval_required": True,
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
    }


@router.post("/retrieve-remediation")
def retrieve_remediation(
    body: RetrievalInput,
    request: Request,
    _: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    registry = _registry(request)
    started = time.perf_counter()
    if not registry.rag_available:
        result = {
            "status": "degraded",
            "available": False,
            "error_code": "rag_unavailable",
            "notice": "RAG is unavailable; no evidence was returned.",
            "results": [],
        }
    else:
        try:
            result = registry.rag.retrieve_for_finding(body.model_dump(), top_k=body.top_k)
        except Exception as exc:
            logger.warning("RAG retrieval failed (%s).", type(exc).__name__)
            result = {
                "status": "degraded",
                "available": False,
                "error_code": "retrieval_failed",
                "notice": "RAG retrieval failed; no evidence was returned.",
                "results": [],
            }
    return {"result": result, "latency_ms": round((time.perf_counter() - started) * 1000, 2), "execution_status": "not_executed"}


def _owned_finding(
    db: Session,
    finding_id: str,
    principal: AIMLPrincipal,
) -> SecurityFinding:
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    owner_key = finding_owner_key(finding.cloud_account)
    if not owner_key or owner_key != principal.owner_key:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return finding


@router.post("/findings/{finding_id}/analyze", status_code=202)
def analyze_existing_finding(
    finding_id: str,
    request: Request,
    body: FindingAnalysisInput | None = None,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    iam_profile = None
    if body is not None and body.iam_profile is not None:
        iam_profile = {
            **body.iam_profile.profile.model_dump(exclude_none=True),
            "entity_type": body.iam_profile.entity_type,
            "environment": body.iam_profile.environment,
        }
    try:
        result = run_finding_analysis(
            db,
            finding,
            _registry(request),
            request.headers.get("X-Request-ID", "api"),
            iam_profile,
        )
        db.commit()
        return result
    except FindingAnalysisError as exc:
        db.rollback()
        raise HTTPException(
            status_code=exc.status_code,
            detail={
                "code": exc.code,
                "message": exc.message,
                "fields": exc.fields,
            },
        ) from None
    except Exception:
        db.rollback()
        logger.warning("Finding analysis persistence failed.")
        raise HTTPException(
            status_code=503,
            detail={
                "code": "analysis_persistence_failed",
                "message": "AIML analysis could not be persisted.",
            },
        ) from None


@router.get("/findings/{finding_id}/analysis")
def get_existing_finding_analysis(
    finding_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.finding_id == finding.id)
        .order_by(AnalysisRun.started_at.desc(), AnalysisRun.created_at.desc())
        .limit(1)
    )
    if run is None:
        raise HTTPException(
            status_code=404,
            detail={
                "code": "analysis_not_found",
                "message": "No ML analysis exists for this finding.",
            },
        )
    predictions = list(db.scalars(
        select(MLPrediction).where(MLPrediction.analysis_run_id == run.id)
    ))
    risks = list(db.scalars(
        select(RiskAssessment).where(RiskAssessment.analysis_run_id == run.id)
    ))
    try:
        normalized = normalize_scanner_finding(security_finding_to_scanner_record(finding))
        fingerprint = finding_fingerprint(normalized)
    except Exception:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "finding_features_missing",
                "message": "The finding could not be normalized.",
            },
        ) from None
    if run.status == "COMPLETED":
        matching_run, matching_predictions, matching_risks = latest_matching_analysis(
            db, finding, fingerprint
        )
        if matching_run is not None:
            return build_result(normalized, matching_run, matching_predictions, matching_risks)
    return {
        "finding_reference": {
            "finding_id": normalized["finding_id"],
            "database_finding_id": finding.id,
            "cloud_provider": normalized["cloud_provider"],
            "account_id": normalized["account_id"],
            "resource_id": normalized["resource_id"],
            "resource_type": normalized["resource_type"],
        },
        "processing_status": run.status,
        "warnings": list(run.warnings_json or []),
        "execution_status": "not_executed",
        "advisory": True,
        "analysis_run": {
            "id": run.id,
            "status": run.status,
            "started_at": run.started_at.isoformat(),
            "completed_at": run.completed_at.isoformat() if run.completed_at else None,
            "error_code": run.error_code,
        },
    }


@router.get("/findings/{finding_id}/analysis/status")
def get_existing_finding_analysis_status(
    finding_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.finding_id == finding.id)
        .order_by(AnalysisRun.started_at.desc(), AnalysisRun.created_at.desc())
        .limit(1)
    )
    if run is None:
        return {
            "finding_id": finding.id,
            "status": "NOT_ANALYZED",
            "execution_status": "not_executed",
        }
    return {
        "finding_id": finding.id,
        "analysis_run_id": run.id,
        "status": run.status,
        "started_at": run.started_at.isoformat(),
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "error_code": run.error_code,
        "execution_status": "not_executed",
    }


@router.post("/findings/{finding_id}/explain", status_code=202)
def explain_finding(
    finding_id: str,
    body: FindingExplanationInput,
    request: Request,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    try:
        result = explain_existing_finding(
            db=db,
            finding=finding,
            registry=_registry(request),
            question=body.question,
            top_k=body.top_k,
            request_id=request.headers.get("X-Request-ID", "api"),
        )
        db.commit()
        return result
    except ExplanationServiceError as exc:
        db.rollback()
        raise HTTPException(
            status_code=exc.status_code,
            detail={
                "code": exc.code,
                "message": exc.message,
            },
        ) from None
    except Exception:
        db.rollback()
        logger.warning("Finding explanation persistence failed.")
        raise HTTPException(
            status_code=503,
            detail={
                "code": "explanation_persistence_failed",
                "message": "The SPIDY explanation could not be persisted.",
            },
        ) from None


@router.post("/findings/{finding_id}/follow-up", status_code=202)
def follow_up_finding(
    finding_id: str,
    body: FindingExplanationInput,
    request: Request,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    return explain_finding(finding_id, body, request, db, principal)


@router.get("/findings/{finding_id}/explanation")
def get_finding_explanation(
    finding_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    row = db.scalar(
        select(MLPrediction)
        .where(
            MLPrediction.finding_id == finding.id,
            MLPrediction.model_name == "spidy_llm_explanation",
        )
        .order_by(MLPrediction.created_at.desc())
        .limit(1)
    )
    if row is None or not isinstance(row.metadata_json, dict):
        raise HTTPException(
            status_code=404,
            detail={
                "code": "explanation_not_found",
                "message": "No validated LLM explanation exists for this finding.",
            },
        )
    return row.metadata_json


@router.post("/assistant/chat")
def assistant_chat(
    body: AssistantChatInput,
    request: Request,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    try:
        response = chat(
            body,
            _registry(request),
            db,
            owner_key=principal.owner_key,
            user_id=principal.user_id,
        )
        db.commit()
        return response
    except AssistantServiceError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={
                "code": exc.code,
                "message": exc.message,
                "session_id": exc.session_id,
            },
        ) from None


@router.post("/assistant/clear")
def assistant_clear(
    body: AssistantClearInput,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    store = SQLAlchemyConversationStore(db, principal.owner_key, principal.user_id)
    store.clear_session(body.session_id)
    db.commit()
    return {"cleared": True, "session_id": body.session_id}


@router.post("/assistant/history")
def assistant_history(
    body: AssistantClearInput,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    store = SQLAlchemyConversationStore(db, principal.owner_key, principal.user_id)
    return {
        "session_id": body.session_id,
        "messages": store.get_history(body.session_id),
    }

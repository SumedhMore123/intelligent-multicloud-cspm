"""Authenticated AIML analysis, evidence retrieval and advisory conversations."""
from __future__ import annotations

import logging
import time
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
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
    model_finding_input,
    normalize_scanner_finding,
    security_finding_to_scanner_record,
)
from ...aiml.llm_explanation_service import (
    ExplanationServiceError,
    explain_existing_finding,
    explanation_fingerprint,
    get_latest_explanation,
)
from ...db.models.domain import (
    ApprovalDecision,
    ApprovalRequest,
    AnalysisRun,
    AuditEvent,
    CloudAccount,
    ExecutionJob,
    MLPrediction,
    RemediationAlternative,
    RemediationRecommendation,
    RemediationValidation,
    RiskAssessment,
    SecurityFinding,
    User,
)
from ...aiml.remediation_service import compare_remediation_options
from ...aiml.registry import AIMLRegistry
from ...aiml.handoff.spidy_safety_policy import validate_remediation_plan
from ...aiml.handoff.spidy_offline_execution_dispatch import infer_action_id
from ...aiml.execution_service import execute_approved_remediation
from .business import _plan_fingerprint, _require_current_eligible_validation, event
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


class RemediationApprovalInput(BaseModel):
    model_config = {"extra": "forbid"}
    remediation_id: str = Field(min_length=1, max_length=36)
    expires_in_hours: int = Field(default=24, ge=1, le=168)


class RemediationDecisionInput(BaseModel):
    model_config = {"extra": "forbid"}
    reason: str | None = Field(default=None, max_length=4000)


class RemediationDispatchInput(BaseModel):
    model_config = {"extra": "forbid"}
    approval_request_id: str = Field(min_length=1, max_length=36)
    action_id: str = Field(min_length=1, max_length=160)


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


def _normalize_classification_status(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    status = value.strip().casefold().replace("_", "-")
    if status == "compliant":
        return "compliant"
    if status in {"misconfigured", "non-compliant", "noncompliant"}:
        return "misconfigured"
    return "unknown"


def _analyze_finding(
    registry: AIMLRegistry,
    finding: dict[str, Any],
    top_k: int = 5,
) -> dict[str, Any]:
    try:
        result = registry.predictor.analyze_cloud_finding(finding)
    except Exception as exc:
        raise _inference_error(exc) from None

    classification = result.get("classification")
    if not isinstance(classification, dict):
        classification = {}
        result["classification"] = classification
    status = _normalize_classification_status(classification.get("status"))
    classification["status"] = status
    if status == "unknown":
        classification["status_notice"] = (
            "The classification status is missing or unsupported; remediation was not generated."
        )

    retrieval_finding = {
        **finding,
        "predicted_category": classification.get("predicted_category"),
        "status": status,
    }
    if status == "compliant":
        result["retrieval"] = {
            "status": "not_needed",
            "available": registry.rag_available,
            "query": "",
            "filters_used": {"provider": finding.get("provider"), "category": "COMPLIANT"},
            "fallback_used": False,
            "results": [],
            "result_count": 0,
            "retrieved_kb_ids": [],
            "notice": "The finding is classified as compliant; no remediation retrieval was performed.",
        }
    elif status == "misconfigured" and registry.rag_available:
        try:
            result["retrieval"] = registry.rag.retrieve_for_finding(
                retrieval_finding,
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
    elif status == "misconfigured":
        result["retrieval"] = {
            "status": "degraded",
            "available": False,
            "error_code": "rag_unavailable",
            "notice": "RAG is unavailable; no evidence was returned.",
            "results": [],
        }
    else:
        result["retrieval"] = {
            "status": "not_run",
            "available": registry.rag_available,
            "error_code": "classification_unavailable",
            "notice": "Classification status is unavailable; remediation retrieval was skipped.",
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
    resolved = _resolve_workflow_principal(db, principal)
    allowed_owner_keys = {principal.owner_key, resolved.owner_key}
    user = db.get(User, resolved.user_id) if resolved.user_id else None
    is_admin = bool(user and any(role.name == "Admin" for role in user.roles))
    if not owner_key or (owner_key not in allowed_owner_keys and not is_admin):
        raise HTTPException(status_code=404, detail="Finding not found.")
    return finding


def _resolve_workflow_principal(db: Session, principal: AIMLPrincipal) -> AIMLPrincipal:
    if principal.user_id:
        return principal
    if not principal.issuer:
        raise HTTPException(403, detail={
            "code": "user_mapping_required",
            "message": "A mapped SPIDY user identity is required for remediation workflow actions.",
        })
    user = db.scalar(select(User).where(
        User.issuer == principal.issuer,
        User.subject == principal.subject,
    ))
    allowed_roles = {"Admin", "Security Analyst", "Incident Responder"}
    if (
        user is None
        or not user.is_active
        or not allowed_roles.intersection(role.name for role in user.roles)
    ):
        raise HTTPException(403, detail={
            "code": "user_mapping_required",
            "message": "An active SPIDY user with an AIML workflow role is required.",
        })
    return AIMLPrincipal(
        owner_key=f"user:{user.id}",
        subject=user.subject,
        issuer=user.issuer,
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
    )


def _owned_finding_or_admin(
    db: Session,
    finding_id: str,
    principal: AIMLPrincipal,
) -> tuple[SecurityFinding, User]:
    user_principal = _resolve_workflow_principal(db, principal)
    user = db.get(User, user_principal.user_id)
    if user is None or not user.is_active:
        raise HTTPException(403, detail="An active SPIDY user is required.")
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(404, detail="Finding not found.")
    owner_key = finding_owner_key(finding.cloud_account)
    if owner_key != user_principal.owner_key and not any(
        role.name == "Admin" for role in user.roles
    ):
        raise HTTPException(404, detail="Finding not found.")
    return finding, user


def _impact_band(value: Any) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if not 0 <= score <= 10:
        return "UNKNOWN"
    if score <= 3:
        return "LOW"
    if score <= 5:
        return "MEDIUM"
    if score <= 7:
        return "HIGH"
    return "CRITICAL"


def _build_remediation_preview(
    db: Session,
    finding: SecurityFinding,
    registry: AIMLRegistry,
) -> dict[str, Any]:
    if str(finding.status).upper() != "OPEN":
        raise HTTPException(409, detail={
            "code": "finding_not_eligible",
            "message": "Only open findings can enter remediation preview.",
        })
    account = finding.cloud_account
    resource = finding.cloud_resource
    provider = account.provider.code if account and account.provider else None
    supported_providers = {"AWS", "AZURE", "GCP"}
    if provider not in supported_providers:
        raise HTTPException(409, detail={
            "code": "provider_unsupported",
            "message": "The finding provider is unsupported or unavailable.",
        })
    if resource is None or not resource.external_resource_id.strip():
        raise HTTPException(409, detail={
            "code": "resource_identity_missing",
            "message": "An exact persisted resource identity is required.",
        })
    if not registry.models_available or not registry.rag_available:
        raise HTTPException(503, detail={
            "code": "remediation_services_unavailable",
            "message": "ML and RAG must both be available to prepare a grounded remediation preview.",
        })

    try:
        analysis = run_finding_analysis(
            db,
            finding,
            registry,
            f"remediation-preview:{finding.id}",
        )
    except FindingAnalysisError as exc:
        raise HTTPException(exc.status_code, detail={
            "code": exc.code,
            "message": exc.message,
        }) from None

    classification = analysis.get("classification") or {}
    status = str(classification.get("predicted_classification") or "").strip().casefold()
    if status not in {"compliant", "misconfigured"}:
        return {
            "finding": {
                "id": finding.id,
                "source_finding_id": finding.source_finding_id,
                "title": finding.rule_id,
                "provider": provider,
                "resource_name": resource.resource_name,
                "resource_id": resource.external_resource_id,
                "severity": finding.severity,
                "status": finding.status,
                "description": finding.description,
            },
            "classification": {"status": "unknown", "notice": "ML classification is unavailable."},
            "workflow_status": "RECOMMENDATION_UNAVAILABLE",
            "recommendation": None,
            "retrieval": {"results": [], "notice": "No remediation was generated."},
            "approval_request_allowed": False,
            "execution_status": "not_executed",
            "cloud_changes_performed": False,
        }
    if status == "compliant":
        return {
            "finding": {
                "id": finding.id,
                "source_finding_id": finding.source_finding_id,
                "title": finding.rule_id,
                "provider": provider,
                "resource_name": resource.resource_name,
                "resource_id": resource.external_resource_id,
                "severity": finding.severity,
                "status": finding.status,
                "description": finding.description,
            },
            "classification": {"status": "compliant"},
            "workflow_status": "NOT_REQUIRED",
            "recommendation": None,
            "retrieval": {
                "results": [],
                "notice": "The finding is classified as compliant; no remediation recommendation was retrieved.",
            },
            "approval_request_allowed": False,
            "execution_status": "not_executed",
            "cloud_changes_performed": False,
        }

    normalized = normalize_scanner_finding(security_finding_to_scanner_record(finding))
    model_input = model_finding_input(normalized)
    retrieval_input = {
        **model_input,
        "status": status,
        "predicted_category": analysis.get("category"),
        "service": finding.service or model_input.get("service"),
        "resource_type": resource.resource_type,
        "resource_id": resource.external_resource_id,
    }
    try:
        retrieval = registry.rag.retrieve_for_finding(retrieval_input, top_k=5)
    except Exception as exc:
        logger.warning("RAG retrieval failed during remediation preview (%s).", type(exc).__name__)
        raise HTTPException(503, detail={
            "code": "retrieval_failed",
            "message": "RAG retrieval failed; no remediation preview was created.",
        }) from None

    records = [
        item for item in retrieval.get("results", [])
        if isinstance(item, dict)
        and isinstance(item.get("provider"), str)
        and item["provider"].upper() == provider
        and isinstance(item.get("recommended_remediation"), str)
        and item["recommended_remediation"].strip()
    ]
    if not records:
        return {
            "finding": {
                "id": finding.id,
                "source_finding_id": finding.source_finding_id,
                "title": finding.rule_id,
                "provider": provider,
                "resource_name": resource.resource_name,
                "resource_id": resource.external_resource_id,
                "severity": finding.severity,
                "status": finding.status,
                "description": finding.description,
            },
            "classification": {"status": status, "category": analysis.get("category")},
            "workflow_status": "RECOMMENDATION_UNAVAILABLE",
            "recommendation": None,
            "retrieval": {
                "results": [],
                "notice": "No provider-matched remediation record with a recommendation was retrieved.",
            },
            "approval_request_allowed": False,
            "execution_status": "not_executed",
            "cloud_changes_performed": False,
        }

    analysis_for_comparison = {
        "classification": {
            "status": status,
            "predicted_category": analysis.get("category"),
        },
        "risk_assessment": analysis.get("risk_assessment"),
    }
    comparison_result = compare_remediation_options(
        model_input,
        analysis_for_comparison,
        {"results": records},
    )
    comparison = comparison_result.get("comparison") or {}
    alternatives = comparison.get("alternatives") or []
    selected = next(
        (
            item for item in alternatives
            if item.get("alternative_id") == comparison.get("recommended_alternative_id")
            and item.get("eligible") is not False
        ),
        None,
    )
    record = records[0]
    plan = {
        "provider": provider,
        "resource_id": resource.external_resource_id,
        "resource_type": resource.resource_type,
        "resource_name": resource.resource_name,
        "finding_id": finding.id,
        "action_id": infer_action_id(provider, resource.resource_type, finding.rule_id),
        "steps": [record["recommended_remediation"]],
        "required_permissions": None,
        "availability_impact": selected.get("availability_impact") if selected else None,
        "requires_downtime": selected.get("requires_downtime") if selected else None,
        "rollback_plan": record.get("rollback_strategy"),
        "comparison": comparison,
        "knowledge_base_id": record.get("kb_id"),
    }
    policy_result = validate_remediation_plan(
        plan,
        comparison=comparison,
        context={
            "provider": provider,
            "resource_id": resource.external_resource_id,
            "environment": account.environment if account else None,
        },
    )
    availability_score = selected.get("availability_impact") if selected else None
    reversibility_score = selected.get("reversibility") if selected else None
    impact = {
        "overall_category": _impact_band(availability_score),
        "overall_reason": (
            f"Based on the comparison template's availability-impact score ({availability_score}/10); "
            "this is a heuristic, not a measured operational outcome."
            if availability_score is not None
            else "No overall impact score is available from the comparison template."
        ),
        "category_method": (
            "Heuristic template score bands (0-3 LOW, >3-5 MEDIUM, >5-7 HIGH, >7-10 CRITICAL); "
            "not measured operational outcomes."
        ),
        "security_risk": {
            "current": analysis.get("risk_assessment"),
            "expected_after": None,
            "reason": "No validated post-remediation measurement is available; model scores are synthetic scenario estimates.",
        },
        "security_risk_reduction": {
            "category": "UNKNOWN",
            "reason": "No measured post-change state or supported risk-delta model is available.",
        },
        "service_availability": {
            "category": _impact_band(availability_score),
            "reason": (
                f"Comparison template estimates availability impact at {availability_score}/10; this is heuristic, "
                "not measured downtime."
                if availability_score is not None
                else "Availability impact is not available from the selected comparison."
            ),
        },
        "potential_downtime": {
            "category": "HIGH" if selected and selected.get("requires_downtime") else "UNKNOWN",
            "reason": (
                "The selected template flags downtime as required."
                if selected and selected.get("requires_downtime")
                else "The template does not flag required downtime; actual downtime is unknown until dependencies are tested."
            ),
        },
        "data_integrity": {
            "category": "UNKNOWN",
            "reason": "No backup, consistency, or live data-integrity validation was performed.",
        },
        "resource_dependencies": {
            "category": "UNKNOWN",
            "reason": "Dependencies have not been verified against live provider state.",
            "checks": list(selected.get("preconditions") or []) if selected else [],
        },
        "iam_permission_changes": {
            "category": "UNKNOWN",
            "reason": "The retrieved record does not provide a verified before/after permission diff.",
        },
        "network_exposure_changes": {
            "category": "UNKNOWN",
            "reason": "The retrieved record does not provide a verified before/after network-state diff.",
        },
        "cost_implications": {
            "category": "UNKNOWN",
            "reason": "No provider pricing data or measurable cost estimate is available.",
        },
        "reversibility": {
            "category": _impact_band(
                10 - float(reversibility_score) if reversibility_score is not None else None
            ),
            "reason": (
                f"Comparison template estimates reversibility at {reversibility_score}/10; feasibility is not verified."
                if reversibility_score is not None
                else "Reversibility could not be estimated by the comparison template."
            ),
        },
        "rollback_feasibility": {
            "category": "UNKNOWN",
            "reason": (
                "A rollback description exists but has not been tested."
                if record.get("rollback_strategy")
                else "No rollback strategy was retrieved."
            ),
            "instructions": record.get("rollback_strategy"),
        },
        "human_review_required": True,
    }
    plan["impact_assessment"] = impact
    plan_fingerprint = _plan_fingerprint(plan)
    finding_view = {
        "id": finding.id,
        "source_finding_id": finding.source_finding_id,
        "title": finding.rule_id,
        "provider": provider,
        "resource_name": resource.resource_name,
        "resource_id": resource.external_resource_id,
        "resource_type": resource.resource_type,
        "severity": finding.severity,
        "status": finding.status,
        "description": finding.description,
        "root_cause": "Not independently determined from the available finding evidence.",
        "security_impact": "Not independently assessed from live provider state.",
    }

    existing = None
    for candidate in db.scalars(
        select(RemediationRecommendation)
        .where(RemediationRecommendation.finding_id == finding.id)
        .order_by(RemediationRecommendation.created_at.desc())
    ):
        metadata = candidate.retrieval_metadata_json or {}
        if metadata.get("workflow_plan_fingerprint") == plan_fingerprint and candidate.alternatives:
            existing = candidate
            break
    if existing is None:
        recommendation = RemediationRecommendation(
            finding_id=finding.id,
            knowledge_base_id=record.get("kb_id"),
            recommendation_text=record["recommended_remediation"],
            status=policy_result["decision"],
            retrieval_metadata_json={
                "source": "local_rag_knowledge_base",
                "source_type": record.get("source_type"),
                "retrieved_kb_id": record.get("kb_id"),
                "retrieval_notice": retrieval.get("notice"),
                "workflow_plan_fingerprint": plan_fingerprint,
                "execution_status": "not_executed",
            },
        )
        db.add(recommendation)
        db.flush()
        alternative = RemediationAlternative(
            recommendation_id=recommendation.id,
            alternative_key=str(record.get("kb_id") or "RAG-PRIMARY"),
            plan_json=plan,
            comparison_json=comparison_result,
            rank=1,
        )
        db.add(alternative)
        db.flush()
        validation = RemediationValidation(
            alternative_id=alternative.id,
            decision=policy_result["decision"],
            reasons_json=[*policy_result["errors"], *policy_result["warnings"]],
            plan_fingerprint=plan_fingerprint,
        )
        db.add(validation)
        event(db, None, "remediation.previewed", recommendation)
        db.flush()
    else:
        recommendation = existing
        alternative = existing.alternatives[0]
        validation = db.scalar(
            select(RemediationValidation)
            .where(RemediationValidation.alternative_id == alternative.id)
            .order_by(RemediationValidation.created_at.desc())
            .limit(1)
        )
        if validation is None:
            validation = RemediationValidation(
                alternative_id=alternative.id,
                decision=policy_result["decision"],
                reasons_json=[*policy_result["errors"], *policy_result["warnings"]],
                plan_fingerprint=plan_fingerprint,
            )
            db.add(validation)
            db.flush()

    db.commit()
    recommendation_record = {
        "remediation_id": recommendation.id,
        "alternative_id": alternative.id,
        "text": record["recommended_remediation"],
        "steps": [record["recommended_remediation"]],
        "required_permissions": None,
        "operational_risks": list(record.get("safety_checks") or [])
        + (list(selected.get("risks") or []) if selected else []),
        "preconditions": list(record.get("preconditions") or []),
        "verification": list(record.get("verification_steps") or []),
        "references": [{
            "kb_id": record.get("kb_id"),
            "source_type": record.get("source_type"),
            "finding_title_pattern": record.get("finding_title_pattern"),
            "notice": retrieval.get("notice"),
        }],
        "comparison": comparison_result,
    }
    return {
        "finding": finding_view,
        "classification": {
            "status": status,
            "category": analysis.get("category"),
            "notice": classification.get("model_notice"),
        },
        "current_risk": analysis.get("risk_assessment"),
        "recommendation": recommendation_record,
        "impact_assessment": impact,
        "safety_validation": {
            **policy_result,
            "id": validation.id,
            "decision": validation.decision,
        },
        "retrieval": {
            "results": records,
            "retrieved_kb_ids": [item.get("kb_id") for item in records],
            "notice": retrieval.get("notice"),
        },
        "workflow_status": (
            "PREVIEW_READY"
            if validation.decision == "ELIGIBLE_FOR_APPROVAL"
            else "SAFETY_REVIEW_REQUIRED"
        ),
        "approval_request_allowed": validation.decision == "ELIGIBLE_FOR_APPROVAL",
        "execution_status": "not_executed",
        "execution_readiness": {
            "status": "NOT_CONNECTED_IN_PART1",
            "provider": provider,
            "exact_resource_identity": True,
            "approval_required": True,
            "execution_status": "not_executed",
            "cloud_changes_performed": False,
            "message": "Provider connector preflight is deferred to the next remediation stage.",
        },
    }


def _approval_status(request_row: ApprovalRequest) -> str:
    if request_row.status == "PENDING":
        expires_at = request_row.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            return "EXPIRED"
    return request_row.status


def _approval_response(
    db: Session,
    request_row: ApprovalRequest,
    actor: User | None = None,
) -> dict[str, Any]:
    alternative = request_row.alternative
    recommendation = alternative.recommendation if alternative else None
    finding = recommendation.finding if recommendation else None
    requester = db.get(User, request_row.requester_user_id) if request_row.requester_user_id else None
    decisions = []
    for decision in request_row.decisions:
        reviewer = db.get(User, decision.reviewer_user_id) if decision.reviewer_user_id else None
        decisions.append({
            "decision": decision.decision,
            "reason": decision.reason,
            "approver_id": decision.reviewer_user_id,
            "approver": reviewer.display_name or reviewer.email if reviewer else None,
            "decided_at": decision.decided_at.isoformat(),
        })
    status = _approval_status(request_row)
    return {
        "id": request_row.id,
        "finding_id": finding.id if finding else None,
        "remediation_id": recommendation.id if recommendation else None,
        "requester_id": request_row.requester_user_id,
        "requester": requester.display_name or requester.email if requester else None,
        "status": status,
        "expires_at": request_row.expires_at.isoformat(),
        "plan_fingerprint": request_row.plan_fingerprint,
        "decisions": decisions,
        "execution_readiness": (
            "Approved – Ready for execution in the next remediation stage."
            if status == "APPROVED"
            else "Execution is not authorized."
        ),
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
        "can_cancel": bool(
            status == "PENDING"
            and actor
            and (
                actor.id == request_row.requester_user_id
                or any(role.name == "Admin" for role in actor.roles)
            )
        ),
        "can_decide": bool(
            status == "PENDING"
            and actor
            and actor.id != request_row.requester_user_id
            and any(role.name == "Admin" for role in actor.roles)
        ),
    }


@router.get("/findings")
def list_owned_findings(
    offset: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    if offset < 0 or not 1 <= limit <= 100:
        raise HTTPException(422, "Invalid pagination.")
    resolved_principal = _resolve_workflow_principal(db, principal)
    user = db.get(User, resolved_principal.user_id)
    findings_query = select(SecurityFinding)
    if user is None or not any(role.name == "Admin" for role in user.roles):
        owned_account_ids = select(CloudAccount.id).where(
            CloudAccount.metadata_json["_owner_key"].as_string().in_(
                {principal.owner_key, resolved_principal.owner_key}
            )
        )
        findings_query = findings_query.where(SecurityFinding.cloud_account_id.in_(owned_account_ids))
    rows = list(db.scalars(
        findings_query.order_by(SecurityFinding.detected_at.desc()).offset(offset).limit(limit)
    ))
    items = []
    for finding in rows:
        account = finding.cloud_account
        resource = finding.cloud_resource
        items.append({
            "finding_id": finding.id,
            "source_finding_id": finding.source_finding_id,
            "finding": finding.rule_id,
            "title": finding.rule_id,
            "description": finding.description,
            "rule_id": finding.rule_id,
            "cloud": account.provider.code if account and account.provider else None,
            "domain": finding.category,
            "category": finding.category,
            "resource_type": finding.resource_type or (resource.resource_type if resource else None),
            "resource_id": resource.external_resource_id if resource else None,
            "resource_name": resource.resource_name if resource else None,
            "severity": finding.severity,
            "status": finding.status,
            "evidence": finding.evidence_json,
            "recommendation": finding.recommendation,
            "detected_at": finding.detected_at.isoformat() if finding.detected_at else None,
            "database_finding_id": finding.id,
        })
    return {"items": items, "offset": offset, "limit": limit}


@router.post("/findings/{finding_id}/remediation/preview")
def preview_finding_remediation(
    finding_id: str,
    request: Request,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    try:
        preview = _build_remediation_preview(db, finding, _registry(request))
        remediation_id = (preview.get("recommendation") or {}).get("remediation_id")
        if remediation_id:
            pending = db.scalar(
                select(ApprovalRequest)
                .join(RemediationAlternative, ApprovalRequest.alternative_id == RemediationAlternative.id)
                .join(RemediationRecommendation, RemediationAlternative.recommendation_id == RemediationRecommendation.id)
                .where(
                    RemediationRecommendation.id == remediation_id,
                    ApprovalRequest.status == "PENDING",
                )
                .order_by(ApprovalRequest.created_at.desc())
                .limit(1)
            )
            if pending is not None:
                status_value = _approval_status(pending)
                if status_value == "EXPIRED":
                    pending.status = "EXPIRED"
                    event(db, None, "approval.expired", pending)
                    db.commit()
                actor = _resolve_workflow_principal(db, principal)
                preview["approval_request"] = _approval_response(
                    db, pending, db.get(User, actor.user_id)
                )
        return preview
    except Exception:
        db.rollback()
        raise


@router.post("/findings/{finding_id}/remediation/approval-request", status_code=201)
def request_finding_remediation_approval(
    finding_id: str,
    body: RemediationApprovalInput,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding = _owned_finding(db, finding_id, principal)
    resolved_principal = _resolve_workflow_principal(db, principal)
    if str(finding.status).upper() != "OPEN":
        raise HTTPException(409, "Only open findings may request remediation approval.")
    recommendation = db.get(RemediationRecommendation, body.remediation_id)
    if recommendation is None or recommendation.finding_id != finding.id or not recommendation.alternatives:
        raise HTTPException(404, "Remediation recommendation not found.")
    alternative = db.scalar(
        select(RemediationAlternative)
        .where(RemediationAlternative.recommendation_id == recommendation.id)
        .order_by(RemediationAlternative.rank)
        .with_for_update()
    )
    if alternative is None:
        raise HTTPException(404, "Remediation recommendation not found.")
    try:
        validation = _require_current_eligible_validation(db, alternative)
    except HTTPException:
        raise
    existing = db.scalar(
        select(ApprovalRequest)
        .where(
            ApprovalRequest.alternative_id == alternative.id,
            ApprovalRequest.plan_fingerprint == validation.plan_fingerprint,
            ApprovalRequest.status == "PENDING",
        )
        .with_for_update()
    )
    if existing is not None and _approval_status(existing) == "PENDING":
        raise HTTPException(409, detail={
            "code": "approval_already_pending",
            "message": "A pending approval request already exists for this remediation plan.",
        })
    now = datetime.now(timezone.utc)
    request_row = ApprovalRequest(
        alternative_id=alternative.id,
        requester_user_id=resolved_principal.user_id,
        status="PENDING",
        plan_fingerprint=validation.plan_fingerprint,
        expires_at=now + timedelta(hours=body.expires_in_hours),
    )
    db.add(request_row)
    event(db, db.get(User, resolved_principal.user_id), "approval.requested", request_row)
    db.commit()
    db.refresh(request_row)
    return _approval_response(db, request_row, db.get(User, resolved_principal.user_id))


@router.get("/approval-requests/{request_id}")
def get_finding_remediation_approval(
    request_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    request_row = db.get(ApprovalRequest, request_id)
    if request_row is None or request_row.alternative is None:
        raise HTTPException(404, "Approval request not found.")
    recommendation = request_row.alternative.recommendation
    finding = recommendation.finding if recommendation else None
    if finding is None:
        raise HTTPException(404, "Approval request not found.")
    _, actor = _owned_finding_or_admin(db, finding.id, principal)
    status_value = _approval_status(request_row)
    if status_value == "EXPIRED" and request_row.status != "EXPIRED":
        request_row.status = "EXPIRED"
        event(db, None, "approval.expired", request_row)
        db.commit()
    return _approval_response(db, request_row, actor)


@router.post("/approval-requests/{request_id}/cancel")
def cancel_finding_remediation_approval(
    request_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    request_row = db.get(ApprovalRequest, request_id)
    if request_row is None or request_row.alternative is None:
        raise HTTPException(404, "Approval request not found.")
    recommendation = request_row.alternative.recommendation
    finding = recommendation.finding if recommendation else None
    if finding is None:
        raise HTTPException(404, "Approval request not found.")
    _, user = _owned_finding_or_admin(db, finding.id, principal)
    is_admin = bool(user and any(role.name == "Admin" for role in user.roles))
    if request_row.requester_user_id != principal.user_id and not is_admin:
        raise HTTPException(403, "Only the requester or an administrator may cancel this approval.")
    if _approval_status(request_row) != "PENDING":
        raise HTTPException(409, "Only a pending approval request may be cancelled.")
    request_row.status = "CANCELLED"
    event(db, user, "approval.cancelled", request_row)
    db.commit()
    return _approval_response(db, request_row, user)


@router.post("/approval-requests/{request_id}/{decision}")
def decide_finding_remediation_approval(
    request_id: str,
    decision: str,
    body: RemediationDecisionInput,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    if decision not in {"approve", "reject"}:
        raise HTTPException(404, "Approval decision not found.")
    reviewer_principal = _resolve_workflow_principal(db, principal)
    reviewer = db.get(User, reviewer_principal.user_id)
    if not reviewer or not reviewer.is_active or not any(role.name == "Admin" for role in reviewer.roles):
        raise HTTPException(403, "An active Admin identity is required to decide remediation approval.")
    request_row = db.get(ApprovalRequest, request_id)
    if request_row is None or request_row.alternative is None:
        raise HTTPException(404, "Approval request not found.")
    recommendation = request_row.alternative.recommendation
    finding = recommendation.finding if recommendation else None
    if finding is None:
        raise HTTPException(404, "Approval request not found.")
    _owned_finding_or_admin(db, finding.id, principal)
    if request_row.requester_user_id == reviewer.id:
        raise HTTPException(403, "Requesters cannot approve their own remediation.")
    if decision == "reject" and not (body.reason or "").strip():
        raise HTTPException(422, "A rejection reason is required.")
    status_value = _approval_status(request_row)
    if status_value == "EXPIRED":
        request_row.status = "EXPIRED"
        event(db, reviewer, "approval.expired", request_row)
        db.commit()
        raise HTTPException(409, "Approval request has expired.")
    if status_value != "PENDING":
        raise HTTPException(409, "Approval request is no longer pending.")
    if request_row.plan_fingerprint != _plan_fingerprint(request_row.alternative.plan_json):
        raise HTTPException(409, "The remediation plan changed after approval was requested.")
    _require_current_eligible_validation(db, request_row.alternative)
    request_row.status = "APPROVED" if decision == "approve" else "REJECTED"
    decision_row = ApprovalDecision(
        approval_request_id=request_row.id,
        reviewer_user_id=reviewer.id,
        decision=request_row.status,
        reason=(body.reason or "").strip() or None,
    )
    db.add(decision_row)
    event(db, reviewer, "approval." + decision, request_row)
    db.commit()
    db.refresh(request_row)
    return _approval_response(db, request_row, reviewer)


@router.post("/findings/{finding_id}/remediation/dispatch", status_code=202)
def dispatch_finding_remediation(
    finding_id: str,
    body: RemediationDispatchInput,
    request: Request,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    """Server-side dispatch gate. This route can only prepare a BLOCKED job."""
    finding, user = _owned_finding_or_admin(db, finding_id, principal)
    request_row = db.get(ApprovalRequest, body.approval_request_id)
    if request_row is None or request_row.alternative is None:
        raise HTTPException(404, "Approval request not found.")
    recommendation = request_row.alternative.recommendation
    if recommendation is None or recommendation.finding_id != finding.id:
        raise HTTPException(404, "Approval request not found.")
    status_value = _approval_status(request_row)
    if status_value == "EXPIRED":
        request_row.status = "EXPIRED"
        event(db, user, "approval.expired", request_row)
        db.commit()
        raise HTTPException(409, "Approval request has expired.")
    if status_value != "APPROVED":
        raise HTTPException(409, "Approval request is not approved.")
    if request_row.plan_fingerprint != _plan_fingerprint(request_row.alternative.plan_json):
        raise HTTPException(409, "The remediation plan changed after approval was requested.")
    try:
        _require_current_eligible_validation(db, request_row.alternative)
    except HTTPException:
        raise HTTPException(409, "The remediation is no longer eligible for approval.")
    if not any(decision.decision == "APPROVED" for decision in request_row.decisions):
        raise HTTPException(409, "No approved decision exists for this request.")

    plan_action = request_row.alternative.plan_json.get("action_id")
    inferred_action = infer_action_id(
        finding.cloud_account.provider.code,
        finding.cloud_resource.resource_type if finding.cloud_resource else "",
        finding.rule_id,
    )
    if not plan_action:
        plan_action = inferred_action
    if body.action_id != plan_action or body.action_id != inferred_action:
        raise HTTPException(409, "Requested action differs from the approved remediation plan.")

    existing = execute_approved_remediation(
        db, finding=finding, approval_id=request_row.id, remediation_id=recommendation.id,
        action_id=body.action_id, actor_id=user.id, audit=event,
        # This attribute is intentionally unset outside isolated test fixtures.
        provider=getattr(request.app.state, "offline_execution_provider", None),
        rescan=getattr(request.app.state, "offline_rescan_adapter", None),
    )
    db.commit()
    db.refresh(existing)

    return {
        "job_id": existing.id,
        "request_id": request_row.id,
        "finding_id": finding.id,
        "remediation_id": recommendation.id,
        "provider": finding.cloud_account.provider.code,
        "resource_id": finding.cloud_resource.external_resource_id if finding.cloud_resource else None,
        "approved_action_id": body.action_id,
        "idempotency_key": existing.idempotency_key,
        "status": existing.status,
        "verification_status": existing.job_payload_json.get("rescan_status", "NOT_RUN"),
        "live_execution_disabled": getattr(request.app.state, "offline_execution_provider", None) is None,
        "execution_status": "not_executed" if existing.status == "BLOCKED" else existing.status.lower(),
        "cloud_changes_performed": False,
        "message": existing.job_payload_json.get("blocked_reason", "Offline fake execution result persisted; no real provider was contacted."),
    }


@router.get("/findings/{finding_id}/remediation/execution-status")
def get_finding_remediation_execution_status(
    finding_id: str,
    db: Session = Depends(get_db),
    principal: AIMLPrincipal = Depends(current_aiml_principal),
) -> dict[str, Any]:
    finding, _ = _owned_finding_or_admin(db, finding_id, principal)
    pending = db.scalar(
        select(ApprovalRequest)
        .join(RemediationAlternative, ApprovalRequest.alternative_id == RemediationAlternative.id)
        .join(RemediationRecommendation, RemediationAlternative.recommendation_id == RemediationRecommendation.id)
        .where(RemediationRecommendation.finding_id == finding.id)
        .order_by(ApprovalRequest.created_at.desc())
        .limit(1)
    )
    status = "PENDING_APPROVAL"
    approval_request_id = None
    if pending is not None:
        approval_request_id = pending.id
        status = _approval_status(pending)
    return {
        "finding_id": finding.id,
        "approval_request_id": approval_request_id,
        "status": status,
        "verification_status": "NOT_RUN",
        "live_execution_disabled": True,
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
        "message": "No live provider action is available. Human approval and the execution gate remain required.",
    }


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

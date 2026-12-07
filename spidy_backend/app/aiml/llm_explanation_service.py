"""RAG- and Gemini-backed explanations for already analyzed findings."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models.domain import MLPrediction, SecurityFinding
from .finding_adapter import redact_sensitive
from .finding_analysis_service import (
    FindingAnalysisError,
    analyze_existing_finding,
    model_finding_input,
    security_finding_to_scanner_record,
)
from .finding_adapter import normalize_scanner_finding


MODEL_NAME = "spidy_llm_explanation"


class ExplanationServiceError(RuntimeError):
    def __init__(self, code: str, message: str, status_code: int = 502):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def explanation_fingerprint(normalized: dict[str, Any], question: str) -> str:
    payload = {
        "finding_id": normalized["finding_id"],
        "cloud_provider": normalized["cloud_provider"],
        "resource_id": normalized["resource_id"],
        "resource_type": normalized["resource_type"],
        "title": normalized["title"],
        "description": normalized["description"],
        "configuration_evidence": normalized["configuration_evidence"],
        "question": question,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _classify_provider_error(exc: Exception) -> tuple[str, str, int]:
    text = (type(exc).__name__ + " " + str(exc)).lower()
    if "timeout" in text or "timed out" in text:
        return "gemini_timeout", "Gemini timed out; no explanation was generated.", 504
    if "429" in text or "quota" in text or "rate limit" in text or "resource exhausted" in text:
        return "gemini_quota_exceeded", "Gemini quota or rate limit was reached; no explanation was generated.", 429
    if "api key" in text or "unauth" in text or "401" in text or "403" in text:
        return "gemini_auth_failed", "Gemini rejected the backend provider configuration; no explanation was generated.", 502
    if "empty" in text or "malformed" in text or "json" in text or "schema" in text:
        return "gemini_response_invalid", "Gemini did not return a valid SPIDY response; no explanation was generated.", 502
    return "gemini_request_failed", "Gemini could not complete this request; no explanation was generated.", 502


def get_latest_explanation(db: Session, finding: SecurityFinding, fingerprint: str) -> dict[str, Any] | None:
    row = db.scalar(
        select(MLPrediction)
        .where(
            MLPrediction.finding_id == finding.id,
            MLPrediction.model_name == MODEL_NAME,
        )
        .order_by(MLPrediction.created_at.desc())
        .limit(1)
    )
    if row is None or not isinstance(row.metadata_json, dict):
        return None
    if row.metadata_json.get("finding_fingerprint") != fingerprint:
        return None
    return row.metadata_json


def explain_existing_finding(
    db: Session,
    finding: SecurityFinding,
    registry: Any,
    question: str,
    top_k: int = 5,
    request_id: str = "api",
    iam_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        normalized = normalize_scanner_finding(security_finding_to_scanner_record(finding))
    except Exception as exc:
        raise ExplanationServiceError(
            "finding_features_missing",
            "The finding could not be safely normalized.",
            422,
        ) from exc

    normalized = redact_sensitive(normalized)
    fingerprint = explanation_fingerprint(normalized, question)
    duplicate = get_latest_explanation(db, finding, fingerprint)
    if duplicate is not None:
        return duplicate

    ml_result = analyze_existing_finding(
        db,
        finding,
        registry,
        request_id,
        iam_profile,
    )
    base = {
        "finding_id": normalized["finding_id"],
        "database_finding_id": finding.id,
        "cloud_provider": normalized["cloud_provider"],
        "resource_id": normalized["resource_id"],
        "resource_type": normalized["resource_type"],
        "question": question,
        "status": "pending",
        "llm_status": "not_configured",
        "assistant_response": None,
        "rag_metadata": None,
        "prompt_metadata": None,
        "limitations": [
            "ML predictions use synthetic or scenario-defined training targets.",
            "RAG records are curated remediation templates, not verified official provider documentation.",
            "Retrieval similarity scores are not probabilities.",
            "Gemini-generated explanations require independent human and provider-documentation verification.",
        ],
        "execution_status": "not_executed",
        "advisory": True,
    }

    if not registry.rag_available:
        base.update({
            "status": "rag_unavailable",
            "rag_metadata": {
                "status": "degraded",
                "available": False,
                "error_code": "rag_unavailable",
                "notice": "RAG is unavailable; no evidence-backed explanation was generated.",
                "results": [],
            },
            "limitations": base["limitations"] + ["RAG retrieval was unavailable."],
        })
        return base

    classification = ml_result.get("classification") or {}
    predicted_status = classification.get("predicted_classification")
    compliant = predicted_status == "compliant"

    try:
        if compliant:
            retrieval = {
                "status": "not_needed",
                "available": True,
                "query": "",
                "filters_used": {},
                "fallback_used": False,
                "results": [],
                "result_count": 0,
                "backend": getattr(registry.rag, "backend", "unknown"),
                "backend_note": getattr(registry.rag, "backend_note", ""),
                "retrieved_kb_ids": [],
                "score_semantics": "similarity score only; not a probability",
                "notice": "The finding is classified as compliant; no remediation retrieval was performed.",
            }
        else:
            ml_predictions = {
                "classification": {
                    "status": predicted_status,
                    "predicted_category": classification.get("predicted_category"),
                },
                "risk_assessment": ml_result.get("risk_assessment"),
            }
            retrieval = registry.rag_bridge.retrieve_for_finding(
                model_finding_input(normalized),
                ml_predictions=ml_predictions,
                top_k=top_k,
            ) if registry.rag_bridge is not None else registry.rag.retrieve_for_finding(
                model_finding_input(normalized),
                top_k=top_k,
            )
    except Exception as exc:
        base.update({
            "status": "rag_failed",
            "rag_metadata": {
                "status": "degraded",
                "available": False,
                "error_code": "retrieval_failed",
                "notice": "RAG retrieval failed; no evidence-backed explanation was generated.",
                "results": [],
            },
            "limitations": base["limitations"] + ["RAG retrieval failed; retrieved evidence is unavailable."],
        })
        return base

    base["rag_metadata"] = retrieval

    if registry.llm_client is None or registry.rag_bridge is None:
        base.update({
            "status": "llm_unavailable",
            "llm_status": "not_configured",
            "limitations": base["limitations"] + ["Gemini is not configured; no LLM explanation was generated."],
        })
        return base

    try:
        prompt = registry.rag_bridge.build_prompt(
            user_message=question,
            finding=model_finding_input(normalized),
            ml_predictions={
                "classification": {
                    "status": predicted_status,
                    "predicted_category": classification.get("predicted_category"),
                },
                "risk_assessment": ml_result.get("risk_assessment"),
            },
            retrieval=retrieval,
            conversation_history=[],
            user_constraints={
                "human_approval_required": True,
                "execution_status": "not_executed",
                "compliant_finding": compliant,
            },
        )
        raw_text = registry.llm_client.generate(
            prompt["system_instruction"],
            prompt["user_prompt"],
        )
        from .handoff.spidy_prompt_engine import parse_json_response

        assistant_response = parse_json_response(raw_text)
    except Exception as exc:
        code, message, status_code = _classify_provider_error(exc)
        raise ExplanationServiceError(code, message, status_code) from None

    if registry.mark_llm_success:
        registry.mark_llm_success()

    base.update({
        "status": "completed",
        "llm_status": "available",
        "assistant_response": redact_sensitive(assistant_response),
        "prompt_metadata": {
            "prompt_version": prompt["prompt_version"],
            "context_characters": prompt["context_characters"],
            "rag_records_included": retrieval.get("result_count", len(retrieval.get("results", []))),
        },
        "finding_fingerprint": fingerprint,
    })
    base["finding_fingerprint"] = fingerprint

    db.add(MLPrediction(
        finding_id=finding.id,
        analysis_run_id=ml_result.get("analysis_run", {}).get("id"),
        model_name=MODEL_NAME,
        model_version=None,
        predicted_classification=None,
        predicted_category=None,
        probability=None,
        decision_threshold=None,
        metadata_json=redact_sensitive(base),
    ))
    db.flush()
    return base


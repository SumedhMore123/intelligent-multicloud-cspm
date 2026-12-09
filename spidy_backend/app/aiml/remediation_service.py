"""Build advisory remediation comparisons from actual model and retrieval output."""
from __future__ import annotations

from typing import Any, Mapping

from .handoff.spidy_constraint_engine import SpidyConstraintExtractor
from .handoff.spidy_remediation_comparison import (
    MODULE_NAME,
    MODULE_VERSION,
    build_part44_result,
    derive_comparison_constraints,
    generate_remediation_alternatives,
    prepare_comparison_context,
)
from .handoff.spidy_remediation_intent import SpidyRemediationIntentDetector


def compare_remediation_options(
    finding: Mapping[str, Any],
    analysis: Mapping[str, Any],
    retrieval: Mapping[str, Any],
    user_message: str = "",
) -> dict[str, Any]:
    """Compare handoff strategy templates without creating an executable plan."""
    classification = analysis.get("classification") or {}
    retrieved = retrieval.get("results") or []
    category = classification.get("predicted_category") or finding.get("finding_category") or "UNKNOWN"
    finding_context = {
        "finding_id": finding.get("finding_id"),
        "provider": finding.get("provider"),
        "category": category,
        "title": finding.get("finding_title"),
        "resource_id": finding.get("resource_id"),
        "resource_type": finding.get("resource_type"),
        "environment": finding.get("environment"),
    }
    classification_status = classification.get("status")
    if classification_status != "misconfigured":
        status = "not_needed" if classification_status == "compliant" else "unavailable"
        reason = (
            "The finding is classified as compliant; no remediation recommendation is needed."
            if classification_status == "compliant"
            else "Classification is unavailable; no remediation recommendation was generated."
        )
        return {
            "assistant": "Spidy",
            "module": MODULE_NAME,
            "module_version": MODULE_VERSION,
            "plan_id": finding.get("finding_id") or "unpersisted-proposal",
            "finding": finding_context,
            "status": status,
            "comparison": {
                "status": status,
                "recommended_alternative_id": None,
                "recommendation_reason": reason,
                "alternatives": [],
                "scoring_method": "not_applicable",
                "weights": {},
                "clarification_questions": [],
            },
            "constraints_applied": {},
            "source_plan_steps": [],
            "knowledge_evidence_count": 0,
            "scoring_caveat": "No remediation comparison was generated because classification was not actionable.",
            "human_approval_required": True,
            "execution_authorized": False,
            "cloud_changes_performed": False,
            "execution_status": "not_executed",
            "retrieval_status": retrieval.get("status", "not_run"),
            "retrieval_notice": retrieval.get("notice"),
            "recommendations_are_advisory": True,
        }

    plan = {
        "plan_id": finding.get("finding_id") or "unpersisted-proposal",
        "status": "proposal_only",
        "finding": finding_context,
        "steps": [
            item.get("recommended_remediation")
            for item in retrieved
            if isinstance(item, Mapping) and item.get("recommended_remediation")
        ],
        "knowledge_evidence": list(retrieved) if isinstance(retrieved, list) else [],
        "safety": {"execution_authorized": False, "cloud_changes_performed": False},
    }

    intent = None
    constraints = None
    if user_message.strip():
        intent = SpidyRemediationIntentDetector().detect(
            user_message,
            finding_available=True,
        ).to_dict()
        constraints = SpidyConstraintExtractor().extract(
            user_message,
            intent_decision=intent,
        )

    context = prepare_comparison_context(
        plan,
        user_message=user_message,
        constraint_result=constraints,
        intent_decision=intent,
        ml_predictions=dict(analysis),
    )
    comparison_constraints = derive_comparison_constraints(context)
    alternatives = generate_remediation_alternatives(context)
    result = build_part44_result(plan, context, comparison_constraints, alternatives)
    result["retrieval_status"] = retrieval.get("status", "available" if retrieved else "no_matches")
    result["retrieval_notice"] = retrieval.get("notice")
    result["recommendations_are_advisory"] = True
    return result

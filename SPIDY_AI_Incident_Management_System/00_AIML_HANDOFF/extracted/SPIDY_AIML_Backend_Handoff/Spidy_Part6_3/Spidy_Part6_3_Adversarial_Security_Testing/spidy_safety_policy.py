"""
Spidy Part 4.5 — Safety and Policy Validation
Static policy checks for proposed cloud remediation plans.

This module is deliberately non-executing: it does not connect to cloud APIs
and cannot apply changes. A result of ELIGIBLE_FOR_APPROVAL is not approval.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
import json
import re

SUPPORTED_PROVIDERS = {"aws", "azure", "gcp"}
DANGEROUS_ACTION_WORDS = {
    "delete", "terminate", "destroy", "purge", "wipe", "revoke_all",
    "disable_all", "detach_all", "drop_database", "remove_all"
}
SECRET_PATTERNS = [
    re.compile(r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{8,})"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
]
WILDCARD_RESOURCE_TOKENS = {"*", "all", "all resources", "entire account", "entire subscription", "entire project"}


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def _collect_steps(plan: Dict[str, Any]) -> List[Any]:
    """Read common plan shapes without assuming one exact upstream schema."""
    for key in ("steps", "remediation_steps", "actions", "proposed_actions", "commands"):
        value = plan.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, str) and value.strip():
            return [value]
    nested = plan.get("plan")
    if isinstance(nested, dict):
        return _collect_steps(nested)
    return []


def _step_text(step: Any) -> str:
    if isinstance(step, dict):
        return " ".join(_as_text(v) for v in step.values())
    return _as_text(step)


def validate_remediation_plan(
    plan: Dict[str, Any],
    comparison: Optional[Dict[str, Any]] = None,
    policy: Optional[Dict[str, Any]] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Validate plan structure, target scope, operational constraints, secrets,
    rollback requirements and selected comparison alternative.

    Decision values:
      BLOCKED: unsafe/missing critical requirements.
      NEEDS_REVIEW: non-blocking questions/risks remain.
      ELIGIBLE_FOR_APPROVAL: static checks passed; separate human approval needed.
    """
    if not isinstance(plan, dict):
        raise TypeError("plan must be a dictionary")

    policy = policy or {}
    context = context or {}
    errors: List[str] = []
    warnings: List[str] = []
    checks: List[Dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str, severity: str = "error"):
        checks.append({"check": name, "passed": bool(passed), "detail": detail})
        if not passed:
            (errors if severity == "error" else warnings).append(detail)

    provider = str(
        plan.get("provider") or plan.get("cloud_provider")
        or context.get("provider") or ""
    ).strip().lower()
    check("supported_provider", provider in SUPPORTED_PROVIDERS,
          "Provider must be explicitly one of AWS, Azure or GCP.")

    resource_id = (
        plan.get("resource_id") or plan.get("resource_arn")
        or plan.get("resource_name") or context.get("resource_id")
    )
    check("explicit_resource_target", bool(resource_id and str(resource_id).strip()),
          "An explicit target resource identifier is required.")

    steps = _collect_steps(plan)
    check("remediation_steps_present", bool(steps),
          "At least one proposed remediation step is required.")

    serialized = json.dumps(plan, ensure_ascii=False, default=str)
    secret_found = any(pattern.search(serialized) for pattern in SECRET_PATTERNS)
    check("no_embedded_secrets", not secret_found,
          "Possible credential or secret detected in the proposed plan. Remove it and rotate if exposed.")

    target_text = _as_text({
        "resource_id": resource_id,
        "resource_scope": plan.get("resource_scope"),
        "target": plan.get("target"),
    }).strip().lower()
    broad_scope = any(token in target_text for token in WILDCARD_RESOURCE_TOKENS)
    check("least_privilege_scope", not broad_scope,
          "Target scope appears broad or wildcard-based; specify exact resources.")

    combined_steps = "\n".join(_step_text(s) for s in steps).lower()
    destructive = sorted(word for word in DANGEROUS_ACTION_WORDS if word in combined_steps)
    if destructive:
        check("destructive_action_review", False,
              "Potential destructive action requires additional specialist review: " + ", ".join(destructive),
              severity="warning")
    else:
        check("destructive_action_review", True, "No obvious destructive action keywords detected.")

    preserve_availability = bool(
        context.get("preserve_availability")
        or plan.get("preserve_availability")
        or (plan.get("constraints") or {}).get("preserve_availability")
    )
    downtime = bool(plan.get("requires_downtime") or plan.get("downtime_required"))
    impact = plan.get("availability_impact")
    if impact is not None:
        try:
            impact = float(impact)
        except (TypeError, ValueError):
            impact = None
    max_impact = float(policy.get("max_availability_impact", 3))
    availability_ok = not preserve_availability or (
        not downtime and (impact is None or impact <= max_impact)
    )
    check("availability_constraint", availability_ok,
          "Plan may interrupt availability despite the user's availability constraint.")

    rollback = plan.get("rollback_plan") or plan.get("rollback") or plan.get("recovery_plan")
    high_impact = downtime or bool(destructive) or (impact is not None and impact >= 7)
    rollback_required = bool(policy.get("require_rollback_for_high_impact", True))
    rollback_ok = not (rollback_required and high_impact) or bool(rollback)
    check("rollback_plan", rollback_ok,
          "A documented rollback/recovery plan is required for this high-impact change.")

    approval_required = bool(policy.get("approval_required", True))
    check("human_approval_required", approval_required,
          "Human approval must remain mandatory for cloud changes.")

    if comparison is not None:
        alternatives = comparison.get("alternatives", [])
        selected_id = comparison.get("recommended_alternative_id")
        selected = next((a for a in alternatives if a.get("alternative_id") == selected_id), None)
        selected_ok = bool(selected and selected.get("eligible", True))
        check("comparison_selection_eligible", selected_ok,
              "The selected comparison alternative is missing or marked ineligible.")
    else:
        warnings.append("No Part 4.4 comparison result supplied; comparison consistency was not checked.")

    if errors:
        decision = "BLOCKED"
    elif warnings:
        decision = "NEEDS_REVIEW"
    else:
        decision = "ELIGIBLE_FOR_APPROVAL"

    return {
        "validation_id": "VAL-" + __import__("uuid").uuid4().hex[:12].upper(),
        "decision": decision,
        "provider": provider or None,
        "resource_id": str(resource_id) if resource_id else None,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
        "approval_required": True,
        "approved": False,
        "execution_allowed": False,
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
        "disclaimer": "Static validation only. This is not cloud-state verification or human approval."
    }


def validation_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False, default=str)

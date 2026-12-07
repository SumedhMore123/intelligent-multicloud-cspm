"""
Spidy Part 5.5 — Multi-cloud remediation orchestration (DRY-RUN ONLY).

This module routes a proposed plan through the registered Part 5.1 connector,
checks the Part 4.5 validation and Part 4.6 approval records, verifies that the
approved plan has not changed, re-reads the exact target resource, and creates
an auditable dry-run job.

It DOES NOT call cloud mutation APIs. An approval is not an instruction for
this module to perform a live change. `execute()` always raises PermissionError.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import hashlib
import json
import uuid

from .spidy_cloud_connector_architecture import (
    ConnectorPolicy,
    ConnectorRegistry,
    normalize_provider,
)


class OrchestrationError(RuntimeError):
    """A safety or workflow gate rejected orchestration."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utc_now().isoformat()


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str
    )


def plan_fingerprint(plan: Dict[str, Any]) -> str:
    if not isinstance(plan, dict) or not plan:
        raise ValueError("A non-empty plan dictionary is required.")
    return hashlib.sha256(_canonical(plan).encode("utf-8")).hexdigest()


def _provider_from_plan(plan: Dict[str, Any]) -> str:
    return normalize_provider(plan.get("provider") or plan.get("cloud_provider"))


def _resource_id_from_plan(plan: Dict[str, Any]) -> str:
    value = (
        plan.get("resource_id")
        or plan.get("resource_arn")
        or plan.get("target_resource")
    )
    if isinstance(value, dict):
        value = value.get("resource_id") or value.get("id")
    if not value or not str(value).strip():
        raise OrchestrationError("Plan must specify one exact resource identifier.")
    return str(value).strip()


def _steps_from_plan(plan: Dict[str, Any]) -> List[Any]:
    for key in ("steps", "remediation_steps", "actions", "proposed_actions"):
        value = plan.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, str) and value.strip():
            return [value]
    nested = plan.get("plan")
    if isinstance(nested, dict):
        return _steps_from_plan(nested)
    return []


def _step_summary(step: Any, index: int) -> Dict[str, Any]:
    if isinstance(step, dict):
        action = step.get("action") or step.get("title") or step.get("operation") or "Review proposed step"
        description = step.get("description") or step.get("details") or ""
    else:
        action, description = str(step), ""
    return {
        "step_number": index,
        "action_summary": str(action)[:500],
        "description": str(description)[:1000],
        "executed": False,
    }


class SpidyExecutionOrchestrator:
    """Prepare auditable dry-run jobs across registered providers."""

    def __init__(
        self,
        registry: ConnectorRegistry,
        policy: Optional[ConnectorPolicy] = None,
        require_approval: bool = True,
    ):
        self.registry = registry
        self.policy = policy or ConnectorPolicy(
            dry_run=True,
            allow_write_operations=False,
            approval_required=True,
        )
        if self.policy.dry_run is not True or self.policy.allow_write_operations is not False:
            raise ValueError("Part 5.5 requires dry_run=True and allow_write_operations=False.")
        self.require_approval = bool(require_approval)
        self.jobs: Dict[str, Dict[str, Any]] = {}
        self.events: List[Dict[str, Any]] = []

    def _event(self, event_type: str, job_id: str, details: Dict[str, Any]) -> None:
        previous = self.events[-1]["event_hash"] if self.events else "GENESIS"
        body = {
            "event_id": str(uuid.uuid4()),
            "timestamp": _iso_now(),
            "event_type": event_type,
            "job_id": job_id,
            "details": details,
            "previous_hash": previous,
        }
        body["event_hash"] = hashlib.sha256(
            (previous + _canonical(body)).encode("utf-8")
        ).hexdigest()
        self.events.append(body)

    def verify_audit_chain(self) -> bool:
        previous = "GENESIS"
        for event in self.events:
            body = {k: v for k, v in event.items() if k != "event_hash"}
            expected = hashlib.sha256(
                (previous + _canonical(body)).encode("utf-8")
            ).hexdigest()
            if event.get("previous_hash") != previous or event.get("event_hash") != expected:
                return False
            previous = event["event_hash"]
        return True

    @staticmethod
    def _check_approval(
        plan: Dict[str, Any],
        validation_result: Dict[str, Any],
        approval_request: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not isinstance(approval_request, dict):
            raise OrchestrationError("A Part 4.6 approval request is required.")
        if approval_request.get("status") != "APPROVED_FOR_EXECUTION":
            raise OrchestrationError("Part 4.6 status must be APPROVED_FOR_EXECUTION.")
        if approval_request.get("decision") != "approve":
            raise OrchestrationError("Part 4.6 decision must be approve.")
        if approval_request.get("validation_id") != validation_result.get("validation_id"):
            raise OrchestrationError("Approval references a different Part 4.5 validation.")
        if approval_request.get("execution_performed") is True:
            raise OrchestrationError("Approval record says execution was already performed.")
        if approval_request.get("execution_allowed") is not False:
            raise OrchestrationError("Approval record must not independently enable execution.")
        if not approval_request.get("request_id"):
            raise OrchestrationError("Approval request ID is missing.")
        if not approval_request.get("reviewed_by") or not approval_request.get("reviewer_role"):
            raise OrchestrationError("Reviewer identity/role metadata is incomplete.")
        reason = str(approval_request.get("review_reason") or "").strip()
        if len(reason) < 8:
            raise OrchestrationError("Approval decision reason is missing or too short.")

        expiry = approval_request.get("expires_at")
        if expiry:
            try:
                expires_at = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if _utc_now() >= expires_at:
                    raise OrchestrationError("Part 4.6 approval request has expired.")
            except ValueError as exc:
                raise OrchestrationError("Approval expiry timestamp is invalid.") from exc

        approved_plan = approval_request.get("plan")
        if not isinstance(approved_plan, dict) or plan_fingerprint(approved_plan) != plan_fingerprint(plan):
            raise OrchestrationError("Plan fingerprint does not match the exact approved Part 4.6 plan.")
        return {
            "request_id": approval_request["request_id"],
            "reviewed_by": approval_request["reviewed_by"],
            "reviewer_role": approval_request["reviewer_role"],
            "reviewed_at": approval_request.get("reviewed_at"),
        }

    def prepare_dry_run(
        self,
        plan: Dict[str, Any],
        validation_result: Dict[str, Any],
        approval_request: Optional[Dict[str, Any]],
        comparison_result: Optional[Dict[str, Any]] = None,
        requested_by: str = "spidy-system",
    ) -> Dict[str, Any]:
        if not isinstance(plan, dict) or not plan:
            raise OrchestrationError("A non-empty remediation plan is required.")
        if not isinstance(validation_result, dict):
            raise OrchestrationError("Part 4.5 validation result is required.")
        if validation_result.get("decision") != "ELIGIBLE_FOR_APPROVAL":
            raise OrchestrationError("Part 4.5 decision is not ELIGIBLE_FOR_APPROVAL.")
        validation_id = validation_result.get("validation_id")
        if not validation_id:
            raise OrchestrationError("Part 4.5 validation_id is missing.")
        if validation_result.get("execution_allowed") is True:
            raise OrchestrationError("Part 4.5 result must not directly enable execution.")
        if validation_result.get("approved") is True:
            raise OrchestrationError("Part 4.5 validation cannot substitute for human approval.")

        provider = _provider_from_plan(plan)
        resource_id = _resource_id_from_plan(plan)
        steps = _steps_from_plan(plan)
        if not steps:
            raise OrchestrationError("Plan contains no remediation steps.")

        # Verify optional validation scope, when the upstream validator supplied it.
        if validation_result.get("provider"):
            if normalize_provider(validation_result["provider"]) != provider:
                raise OrchestrationError("Plan provider does not match Part 4.5 validation provider.")
        if validation_result.get("resource_id"):
            if str(validation_result["resource_id"]) != resource_id:
                raise OrchestrationError("Plan resource does not match Part 4.5 validation resource.")

        approval_metadata = None
        if self.require_approval:
            approval_metadata = self._check_approval(plan, validation_result, approval_request)

        selected_alternative = None
        if comparison_result is not None:
            selected_id = comparison_result.get("recommended_alternative_id")
            alternatives = comparison_result.get("alternatives") or []
            selected = next(
                (item for item in alternatives if item.get("alternative_id") == selected_id),
                None
            )
            if not selected or selected.get("eligible") is False:
                raise OrchestrationError("Part 4.4 recommended alternative is missing or ineligible.")
            selected_alternative = {
                "alternative_id": selected_id,
                "title": selected.get("title"),
                "score": selected.get("score"),
            }

        # Verify target by read-only lookup; do not assume resource existence.
        connector = self.registry.get(provider)
        health = connector.connect()
        if not getattr(health, "connected", False):
            raise OrchestrationError(f"{provider} connector health check failed; cannot prepare dry-run.")
        resource = connector.get_resource(resource_id)
        if resource is None:
            raise OrchestrationError(
                f"Exact target resource was not found by the {provider} read-only connector."
            )
        if getattr(resource, "provider", provider) != provider:
            raise OrchestrationError("Connector returned a resource for a different provider.")
        if str(getattr(resource, "resource_id", "")) != resource_id:
            raise OrchestrationError("Connector returned a different resource ID.")

        job_id = "DRYRUN-" + uuid.uuid4().hex[:12].upper()
        fingerprint = plan_fingerprint(plan)
        job = {
            "job_id": job_id,
            "status": "DRY_RUN_READY",
            "created_at": _iso_now(),
            "requested_by": str(requested_by),
            "provider": provider,
            "resource_id": resource_id,
            "resource_type": getattr(resource, "resource_type", None),
            "resource_name": getattr(resource, "name", None),
            "plan_fingerprint_sha256": fingerprint,
            "validation_id": validation_id,
            "approval_request_id": approval_metadata["request_id"] if approval_metadata else None,
            "approval_reviewer": approval_metadata,
            "selected_alternative": selected_alternative,
            "steps": [_step_summary(item, index + 1) for index, item in enumerate(steps)],
            "preflight": {
                "provider_connector_health": "passed",
                "exact_target_resource_lookup": "passed",
                "part_4_5_validation": "passed",
                "part_4_6_approval": "passed" if self.require_approval else "not_required_by_configuration",
                "plan_fingerprint_match": "passed" if self.require_approval else "not_checked",
            },
            "dry_run": True,
            "execution_allowed": False,
            "execution_performed": False,
            "cloud_changes_performed": False,
            "message": "Dry-run prepared. No cloud operation was executed.",
        }
        self.jobs[job_id] = job
        self._event(
            "DRY_RUN_JOB_PREPARED",
            job_id,
            {
                "provider": provider,
                "resource_id": resource_id,
                "plan_fingerprint_sha256": fingerprint,
                "validation_id": validation_id,
                "approval_request_id": job["approval_request_id"],
            },
        )
        return json.loads(json.dumps(job))

    def get_job(self, job_id: str) -> Dict[str, Any]:
        if job_id not in self.jobs:
            raise KeyError(f"Unknown Spidy orchestration job: {job_id}")
        return json.loads(json.dumps(self.jobs[job_id]))

    def list_jobs(self) -> List[Dict[str, Any]]:
        return [self.get_job(job_id) for job_id in self.jobs]

    def execute(self, *_args, **_kwargs):
        raise PermissionError(
            "Live cloud execution is deliberately disabled in Part 5.5. "
            "This module prepares and audits dry-run jobs only."
        )

    def export_report(self) -> Dict[str, Any]:
        return {
            "generated_at": _iso_now(),
            "job_count": len(self.jobs),
            "jobs": self.list_jobs(),
            "audit_events": list(self.events),
            "audit_chain_valid": self.verify_audit_chain(),
            "live_cloud_changes_performed": False,
        }

"""Durable, offline-only remediation execution coordination.

This service never enables cloud writes.  A provider double may be injected by
tests through application state; production has no such provider.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Protocol

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db.models.domain import ExecutionJob, FindingHistory, ScannerRun, SecurityFinding


class OfflineProvider(Protocol):
    def execute(self, action_id: str, resource_id: str, parameters: dict[str, Any]) -> dict[str, Any]: ...


class OfflineRescan(Protocol):
    def rescan(self, *, provider: str, account_id: str, resource_id: str, finding: SecurityFinding) -> dict[str, Any]: ...


def _now() -> datetime:
    return datetime.now(timezone.utc)


def execute_approved_remediation(
    db: Session, *, finding: SecurityFinding, approval_id: str, remediation_id: str,
    action_id: str, actor_id: str, audit: Callable[..., None], provider: OfflineProvider | None = None,
    rescan: OfflineRescan | None = None,
) -> ExecutionJob:
    """Claim one database job, execute only an injected fake, and persist state."""
    canonical = "\n".join((finding.id, remediation_id, approval_id, action_id))
    key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    job = db.scalar(select(ExecutionJob).where(ExecutionJob.idempotency_key == key))
    if job is not None:
        return job
    payload = {
        "finding_id": finding.id, "remediation_id": remediation_id,
        "provider": finding.cloud_account.provider.code,
        "cloud_account_id": finding.cloud_account_id,
        "resource_id": finding.cloud_resource.external_resource_id if finding.cloud_resource else None,
        "approved_action_id": action_id, "actor_user_id": actor_id,
        "verification_status": "NOT_RUN", "rescan_status": "NOT_REQUESTED",
        "cloud_changes_performed": False,
    }
    job = ExecutionJob(approval_request_id=approval_id, idempotency_key=key, status="READY" if provider else "BLOCKED", dry_run=provider is None, job_payload_json=payload, claimed_at=_now(), claim_token=secrets.token_hex(16), attempt_count=1)
    try:
        # The unique database index is the cross-process claim.  A savepoint is
        # essential: a duplicate must not roll back unrelated approval/audit work
        # in the enclosing request transaction.
        with db.begin_nested():
            db.add(job)
            db.flush()
    except IntegrityError:
        db.expire_all()
        job = db.scalar(select(ExecutionJob).where(ExecutionJob.idempotency_key == key))
        if job is None:
            raise
        return job
    audit(db, None, "execution.claimed" if provider else "execution.blocked", job, metadata=_audit_metadata(job), correlation_id=key)
    if provider is None:
        job.job_payload_json = {**payload, "blocked_reason": "live_execution_disabled"}
        return job
    job.status, job.started_at = "EXECUTING", _now()
    audit(db, None, "execution.started", job, metadata=_audit_metadata(job), correlation_id=key)
    try:
        outcome = provider.execute(action_id, str(payload["resource_id"] or ""), {})
    except TimeoutError:
        job.status = "REQUIRES_MANUAL_REVIEW"; job.job_payload_json = {**payload, "failure_reason": "provider_timeout_uncertain"}
        audit(db, None, "execution.uncertain", job, metadata=_audit_metadata(job), correlation_id=key); return job
    except Exception:
        job.status = "FAILED"; job.completed_at = _now(); job.job_payload_json = {**payload, "failure_reason": "provider_execution_failed"}
        audit(db, None, "execution.failed", job, metadata=_audit_metadata(job), correlation_id=key); return job
    result = dict(outcome or {})
    outcome_status = str(result.get("outcome", "")).lower()
    job.status = {"succeeded": "SUCCEEDED", "partial": "PARTIALLY_SUCCEEDED", "failed": "FAILED"}.get(outcome_status, "REQUIRES_MANUAL_REVIEW")
    job.job_payload_json = {**payload, "provider_response_reference": result.get("safe_reference"), "provider_execution_id": result.get("execution_id")}
    if job.status != "SUCCEEDED":
        job.completed_at = _now(); audit(db, None, "execution.outcome", job, metadata=_audit_metadata(job), correlation_id=key); return job
    job.status = "VERIFICATION_PENDING"
    if rescan is None:
        job.job_payload_json = {**job.job_payload_json, "rescan_status": "VERIFICATION_PENDING"}
        audit(db, None, "execution.verification_pending", job, metadata=_audit_metadata(job), correlation_id=key); return job
    try:
        scan = dict(rescan.rescan(provider=payload["provider"], account_id=finding.cloud_account_id, resource_id=str(payload["resource_id"] or ""), finding=finding))
    except TimeoutError:
        job.status = "REQUIRES_MANUAL_REVIEW"; job.job_payload_json = {**job.job_payload_json, "rescan_status": "TIMEOUT"}
        audit(db, None, "execution.rescan_timeout", job, metadata=_audit_metadata(job), correlation_id=key); return job
    except Exception:
        job.status = "REQUIRES_MANUAL_REVIEW"; job.job_payload_json = {**job.job_payload_json, "rescan_status": "UNAVAILABLE"}
        audit(db, None, "execution.rescan_unavailable", job, metadata=_audit_metadata(job), correlation_id=key); return job
    scan_status = str(scan.get("status", "COMPLETED")).upper()
    if scan_status != "COMPLETED":
        job.status = "REQUIRES_MANUAL_REVIEW"; job.job_payload_json = {**job.job_payload_json, "rescan_status": scan_status}
        audit(db, None, "execution.rescan_pending", job, metadata=_audit_metadata(job), correlation_id=key); return job
    run = ScannerRun(cloud_account_id=finding.cloud_account_id, scanner_type="remediation_rescan", status=scan_status, completed_at=_now(), coverage_json={"resource_id": payload["resource_id"], "offline": True})
    db.add(run); db.flush()
    # A scanner result is evidence only when it is explicitly tied to this
    # finding/resource and confirms both provider state and absence of the rule.
    resolved = (scan.get("finding_present") is False and scan.get("evidence_confirmed") is True and scan.get("provider_state_verified") is True and scan.get("finding_id", finding.id) == finding.id and scan.get("resource_id", payload["resource_id"]) == payload["resource_id"])
    history = FindingHistory(finding_id=finding.id, scanner_run_id=run.id, status="RESOLVED" if resolved else "OPEN", evidence_json={"offline_rescan": True, "scan_reference": scan.get("reference")})
    db.add(history)
    if resolved:
        finding.status, job.status = "RESOLVED", "VERIFIED"
    else:
        job.status = "REQUIRES_MANUAL_REVIEW"
    job.completed_at = _now(); job.job_payload_json = {**job.job_payload_json, "rescan_status": "COMPLETED", "rescan_id": run.id, "finding_resolved_by_evidence": resolved}
    audit(db, None, "execution.rescan_completed", job, metadata=_audit_metadata(job), correlation_id=key)
    return job


def _audit_metadata(job: ExecutionJob) -> dict[str, Any]:
    """Persist safe execution context; no provider response bodies or secrets."""
    payload = job.job_payload_json or {}
    return {
        "execution_id": job.id, "finding_id": payload.get("finding_id"),
        "approval_id": job.approval_request_id, "user_reference": payload.get("actor_user_id"),
        "provider": payload.get("provider"), "resource_reference": payload.get("resource_id"),
        "action_reference": payload.get("approved_action_id"),
        "idempotency_key": job.idempotency_key, "execution_status": job.status,
        "verification_status": payload.get("rescan_status"),
        "rescan_reference": payload.get("rescan_id"),
        "recovery_status": payload.get("recovery_status"),
        "failure_reason": payload.get("failure_reason"),
    }


def recover_stale_execution_claims(
    db: Session, *, audit: Callable[..., None], older_than: timedelta = timedelta(minutes=15),
) -> int:
    """Conservatively recover interrupted claims after a process restart.

    A stale executing job is *not* retried: the provider outcome is unknown, so
    it is persisted as requiring human review.
    """
    cutoff = _now() - older_than
    jobs = db.scalars(select(ExecutionJob).where(
        ExecutionJob.status == "EXECUTING", ExecutionJob.claimed_at.is_not(None),
        ExecutionJob.claimed_at < cutoff,
    ).with_for_update()).all()
    for job in jobs:
        job.status = "REQUIRES_MANUAL_REVIEW"
        job.completed_at = _now()
        job.job_payload_json = {**(job.job_payload_json or {}), "failure_reason": "stale_execution_claim_uncertain"}
        audit(db, None, "execution.stale_claim_recovered", job, metadata=_audit_metadata(job), correlation_id=job.idempotency_key)
    return len(jobs)

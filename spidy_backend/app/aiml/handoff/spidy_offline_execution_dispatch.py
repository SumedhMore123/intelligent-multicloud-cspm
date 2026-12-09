"""Offline-only execution dispatch integration for SPIDY Part 2A.

This module is a test adapter between approved remediation plans and deterministic
fake provider clients. It never imports credentials and never calls provider
mutation APIs. Live execution is permanently disabled in this implementation.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Callable, Mapping
import hashlib
import json
import uuid


EXECUTION_LIFECYCLE = (
    "PENDING_APPROVAL",
    "APPROVED",
    "BLOCKED",
    "READY",
    "EXECUTING",
    "SUCCEEDED",
    "FAILED",
    "PARTIALLY_SUCCEEDED",
    "VERIFICATION_PENDING",
    "VERIFIED",
    "REQUIRES_MANUAL_REVIEW",
)


class OfflineDispatchError(RuntimeError):
    def __init__(self, code: str, message: str, status: str = "BLOCKED"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass(frozen=True)
class OfflineActionSpec:
    action_id: str
    provider: str
    resource_types: frozenset[str]
    rollback_supported: bool
    expected_state_key: str
    expected_state_value: Any


ACTION_SPECS = {
    "aws.restrict_security_group_ingress": OfflineActionSpec(
        "aws.restrict_security_group_ingress", "AWS",
        frozenset({"ec2_security_group", "security group"}),
        True, "public_ingress", False,
    ),
    "aws.disable_s3_public_access": OfflineActionSpec(
        "aws.disable_s3_public_access", "AWS",
        frozenset({"s3_bucket"}),
        True, "public_access", False,
    ),
    "aws.remove_wildcard_iam_trust": OfflineActionSpec(
        "aws.remove_wildcard_iam_trust", "AWS",
        frozenset({"iam_role"}),
        True, "wildcard_trust", False,
    ),
    "azure.restrict_nsg_inbound": OfflineActionSpec(
        "azure.restrict_nsg_inbound", "AZURE",
        frozenset({"network_security_group"}),
        True, "public_inbound", False,
    ),
    "azure.disable_storage_public_access": OfflineActionSpec(
        "azure.disable_storage_public_access", "AZURE",
        frozenset({"storage_account"}),
        True, "public_access", False,
    ),
    "gcp.restrict_firewall_ingress": OfflineActionSpec(
        "gcp.restrict_firewall_ingress", "GCP",
        frozenset({"firewall", "vpc_firewall", "compute_firewall"}),
        True, "public_ingress", False,
    ),
    "gcp.disable_storage_public_access": OfflineActionSpec(
        "gcp.disable_storage_public_access", "GCP",
        frozenset({"cloud_storage_bucket", "storage_bucket"}),
        True, "public_access", False,
    ),
}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def infer_action_id(provider: str, resource_type: str, rule_id: str = "") -> str | None:
    provider = str(provider or "").upper()
    resource = str(resource_type or "").strip().lower()
    rule = str(rule_id or "").upper()
    if provider == "AWS":
        if "s3" in resource or "bucket" in resource:
            return "aws.disable_s3_public_access"
        if "iam" in resource or "role" in resource:
            return "aws.remove_wildcard_iam_trust"
        if "security group" in resource or resource == "ec2_security_group":
            return "aws.restrict_security_group_ingress"
    if provider == "AZURE":
        if "network_security_group" in resource or "nsg" in resource:
            return "azure.restrict_nsg_inbound"
        if "storage" in resource:
            return "azure.disable_storage_public_access"
    if provider == "GCP":
        if "firewall" in resource:
            return "gcp.restrict_firewall_ingress"
        if "bucket" in resource or "storage" in resource:
            return "gcp.disable_storage_public_access"
    if "PUBLIC_SSH" in rule or "PUBLIC_INGRESS" in rule:
        if provider == "AWS":
            return "aws.restrict_security_group_ingress"
    return None


@dataclass
class ExecutionRecord:
    job_id: str
    request_id: str
    finding_id: str
    remediation_id: str
    provider: str
    resource_id: str
    approved_action_id: str
    idempotency_key: str
    status: str
    created_at: str
    updated_at: str
    actor_user_id: str
    cloud_account_id: str
    execution_id: str | None = None
    verification_status: str = "NOT_RUN"
    safe_provider_reference: str | None = None
    error_code: str | None = None
    audit_events: list[dict[str, Any]] = field(default_factory=list)
    snapshot: dict[str, Any] | None = None
    partial_steps: list[str] = field(default_factory=list)
    cloud_changes_performed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return deepcopy({
            "job_id": self.job_id,
            "request_id": self.request_id,
            "finding_id": self.finding_id,
            "remediation_id": self.remediation_id,
            "provider": self.provider,
            "resource_id": self.resource_id,
            "approved_action_id": self.approved_action_id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "actor_user_id": self.actor_user_id,
            "cloud_account_id": self.cloud_account_id,
            "execution_id": self.execution_id,
            "verification_status": self.verification_status,
            "safe_provider_reference": self.safe_provider_reference,
            "error_code": self.error_code,
            "audit_events": self.audit_events,
            "snapshot": self.snapshot,
            "partial_steps": self.partial_steps,
            "cloud_changes_performed": self.cloud_changes_performed,
            "live_execution_disabled": True,
        })


class FakeProviderClient:
    """Minimal provider fake contract used by deterministic offline tests."""

    def execute(self, action_id: str, resource_id: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def read_state(self, resource_id: str) -> dict[str, Any]:
        raise NotImplementedError


class OfflineExecutionDispatcher:
    """Server-side authorization, idempotency, verification and audit adapter."""

    # Deliberate constant: ordinary configuration and API input cannot enable live writes.
    LIVE_EXECUTION_ENABLED = False

    def __init__(self):
        self._lock = RLock()
        self._jobs: dict[str, ExecutionRecord] = {}
        self._audit: dict[str, list[dict[str, Any]]] = {}

    def _audit_event(self, record: ExecutionRecord, event_type: str, details: Mapping[str, Any]) -> None:
        previous = record.audit_events[-1]["event_hash"] if record.audit_events else "GENESIS"
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": utc_iso(),
            "event_type": event_type,
            "job_id": record.job_id,
            "details": dict(details),
            "previous_hash": previous,
        }
        event["event_hash"] = hashlib.sha256(
            (previous + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        record.audit_events.append(event)

    @staticmethod
    def _get(mapping: Mapping[str, Any], key: str, default: Any = None) -> Any:
        return mapping.get(key, default)

    def dispatch(
        self,
        *,
        finding: Mapping[str, Any],
        remediation: Mapping[str, Any],
        approval: Mapping[str, Any],
        safety: Mapping[str, Any],
        user: Mapping[str, Any],
        action_id: str,
        idempotency_key: str | None = None,
        parameters: Mapping[str, Any] | None = None,
        fake_client: FakeProviderClient | None = None,
        read_only_connector: Any = None,
    ) -> ExecutionRecord:
        finding_id = str(self._get(finding, "finding_id") or self._get(finding, "id") or "")
        remediation_id = str(self._get(remediation, "remediation_id") or "")
        approval_id = str(self._get(approval, "approval_request_id") or "")
        provider = str(self._get(finding, "provider") or "").upper()
        resource_id = str(self._get(finding, "resource_id") or "")
        resource_type = str(self._get(finding, "resource_type") or "")
        cloud_account_id = str(self._get(finding, "cloud_account_id") or "")
        actor_user_id = str(self._get(user, "user_id") or "")
        owner_user_id = str(self._get(finding, "owner_user_id") or "")
        owner_key = str(self._get(finding, "owner_key") or "")
        actor_owner_key = str(self._get(user, "owner_key") or "")

        classification_status = str(
            self._get(finding, "classification_status")
            or self._get(finding, "status")
            or ""
        ).lower()
        if classification_status == "compliant":
            raise OfflineDispatchError("compliant_finding", "Compliant findings cannot be dispatched.")

        if not all((finding_id, remediation_id, approval_id, provider, resource_id, resource_type, actor_user_id)):
            raise OfflineDispatchError("invalid_dispatch_context", "Dispatch context is incomplete.")
        if not action_id:
            raise OfflineDispatchError("missing_action", "An approved action ID is required.")
        spec = ACTION_SPECS.get(action_id)
        if spec is None:
            raise OfflineDispatchError("unsupported_action", f"Provider action '{action_id}' is not allowlisted.")
        if spec.provider != provider:
            raise OfflineDispatchError("provider_action_mismatch", "The action does not belong to the finding provider.")
        if resource_type.lower() not in spec.resource_types:
            raise OfflineDispatchError("unsupported_resource_action", "The action is not supported for this resource type.")
        if owner_user_id and actor_user_id != owner_user_id:
            raise OfflineDispatchError("incorrect_account_owner", "The authenticated user does not own this cloud account.")
        if owner_key and actor_owner_key and actor_owner_key != owner_key:
            raise OfflineDispatchError("incorrect_account_owner", "The authenticated user does not own this cloud account.")
        if self._get(user, "authorized") is not True:
            raise OfflineDispatchError("unauthorized_user", "The authenticated user is not authorized for dispatch.")

        approved_status = str(self._get(approval, "status") or "").upper()
        if approved_status != "APPROVED":
            raise OfflineDispatchError("approval_not_approved", "Approval is missing or has not been approved.", approved_status or "PENDING_APPROVAL")
        if self._get(approval, "revoked") is True:
            raise OfflineDispatchError("approval_revoked", "Approval has been revoked.", "BLOCKED")
        expires_at = self._get(approval, "expires_at")
        if expires_at:
            try:
                expiry = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= expiry:
                    raise OfflineDispatchError("approval_expired", "Approval has expired.", "BLOCKED")
            except ValueError as exc:
                raise OfflineDispatchError("invalid_approval_expiry", "Approval expiry is invalid.") from exc

        if str(self._get(approval, "remediation_id") or remediation_id) != remediation_id:
            raise OfflineDispatchError("remediation_mismatch", "Approval belongs to a different remediation.")
        if str(self._get(approval, "finding_id") or finding_id) != finding_id:
            raise OfflineDispatchError("finding_mismatch", "Approval belongs to a different finding.")
        if str(self._get(approval, "approved_action_id") or "") != action_id:
            raise OfflineDispatchError("approved_action_mismatch", "Requested action differs from the approved action.")
        if str(self._get(approval, "resource_id") or resource_id) != resource_id:
            raise OfflineDispatchError("approved_resource_mismatch", "Requested resource differs from the approved resource.")
        if str(self._get(approval, "plan_fingerprint") or "") != str(self._get(remediation, "plan_fingerprint") or ""):
            raise OfflineDispatchError("plan_fingerprint_mismatch", "The remediation plan changed after approval.")

        safety_decision = str(self._get(safety, "decision") or "").upper()
        if safety_decision != "ELIGIBLE_FOR_APPROVAL":
            raise OfflineDispatchError("safety_blocked", "Safety policy does not permit this operation.")

        key = idempotency_key or hashlib.sha256(
            canonical_json({
                "finding_id": finding_id,
                "remediation_id": remediation_id,
                "approval_request_id": approval_id,
                "approved_action_id": action_id,
                "resource_id": resource_id,
            }).encode("utf-8")
        ).hexdigest()

        with self._lock:
            existing = self._jobs.get(key)
            if existing is not None:
                return existing

            now = utc_iso()
            record = ExecutionRecord(
                job_id="EX-" + uuid.uuid4().hex[:12].upper(),
                request_id=approval_id,
                finding_id=finding_id,
                remediation_id=remediation_id,
                provider=provider,
                resource_id=resource_id,
                approved_action_id=action_id,
                idempotency_key=key,
                status="PENDING_APPROVAL",
                created_at=now,
                updated_at=now,
                actor_user_id=actor_user_id,
                cloud_account_id=cloud_account_id,
            )
            self._jobs[key] = record
            self._audit_event(record, "EXECUTION_REQUEST_RECEIVED", {
                "approval_request_id": approval_id,
                "finding_id": finding_id,
                "action_id": action_id,
            })

            if read_only_connector is not None:
                health = read_only_connector.connect()
                if not getattr(health, "connected", False):
                    record.status = "BLOCKED"
                    record.error_code = "connector_health_failed"
                    record.updated_at = utc_iso()
                    self._audit_event(record, "EXECUTION_BLOCKED", {"reason": record.error_code})
                    return record
                resource = read_only_connector.get_resource(resource_id)
                if resource is None or str(getattr(resource, "resource_id", "")) != resource_id:
                    record.status = "BLOCKED"
                    record.error_code = "exact_resource_not_found"
                    record.updated_at = utc_iso()
                    self._audit_event(record, "EXECUTION_BLOCKED", {"reason": record.error_code})
                    return record
                record.snapshot = {
                    "provider": getattr(resource, "provider", provider),
                    "resource_id": str(getattr(resource, "resource_id", resource_id)),
                    "resource_type": str(getattr(resource, "resource_type", resource_type)),
                    "properties": deepcopy(getattr(resource, "properties", {})),
                    "cloud_changes_performed": False,
                }

            if self.LIVE_EXECUTION_ENABLED:
                record.status = "BLOCKED"
                record.error_code = "live_execution_not_allowed"
                record.updated_at = utc_iso()
                self._audit_event(record, "EXECUTION_BLOCKED", {"reason": record.error_code})
                return record
            if fake_client is None:
                record.status = "BLOCKED"
                record.error_code = "live_execution_disabled"
                record.updated_at = utc_iso()
                self._audit_event(record, "EXECUTION_BLOCKED", {"reason": record.error_code})
                return record

            record.status = "READY"
            record.updated_at = utc_iso()
            self._audit_event(record, "EXECUTION_READY", {"fake_client": True})
            record.status = "EXECUTING"
            record.updated_at = utc_iso()
            self._audit_event(record, "EXECUTION_STARTED", {"fake_client": True})

            try:
                provider_result = fake_client.execute(action_id, resource_id, parameters or {})
            except TimeoutError as exc:
                record.status = "REQUIRES_MANUAL_REVIEW"
                record.error_code = "provider_timeout_uncertain"
                record.updated_at = utc_iso()
                self._audit_event(record, "EXECUTION_UNCERTAIN", {"reason": str(exc)})
                return record
            except Exception as exc:
                record.status = "FAILED"
                record.error_code = "provider_execution_failed"
                record.updated_at = utc_iso()
                self._audit_event(record, "EXECUTION_FAILED", {"reason": type(exc).__name__})
                return record

            if not isinstance(provider_result, Mapping):
                record.status = "REQUIRES_MANUAL_REVIEW"
                record.error_code = "invalid_provider_result"
                record.updated_at = utc_iso()
                self._audit_event(record, "EXECUTION_UNCERTAIN", {})
                return record

            record.execution_id = str(provider_result.get("execution_id") or "") or None
            record.safe_provider_reference = str(provider_result.get("safe_reference") or "") or None
            partial = provider_result.get("partial_steps")
            if isinstance(partial, list):
                record.partial_steps = [str(item) for item in partial]

            outcome = str(provider_result.get("outcome") or "").lower()
            if outcome == "partial":
                record.status = "PARTIALLY_SUCCEEDED"
            elif outcome == "failed":
                record.status = "FAILED"
                record.error_code = str(provider_result.get("error_code") or "provider_execution_failed")
            elif outcome == "succeeded":
                record.status = "SUCCEEDED"
            else:
                record.status = "REQUIRES_MANUAL_REVIEW"
                record.error_code = "unknown_provider_outcome"

            record.updated_at = utc_iso()
            self._audit_event(record, "FAKE_PROVIDER_OUTCOME_RECORDED", {
                "outcome": outcome,
                "execution_id_present": bool(record.execution_id),
            })

            if record.status in {"FAILED", "REQUIRES_MANUAL_REVIEW", "PARTIALLY_SUCCEEDED"}:
                return record

            record.status = "VERIFICATION_PENDING"
            record.verification_status = "PENDING"
            record.updated_at = utc_iso()
            self._audit_event(record, "VERIFICATION_STARTED", {"fake_state_query": True})
            try:
                state = fake_client.read_state(resource_id)
            except Exception as exc:
                record.status = "REQUIRES_MANUAL_REVIEW"
                record.verification_status = "UNAVAILABLE"
                record.error_code = "verification_unavailable"
                record.updated_at = utc_iso()
                self._audit_event(record, "VERIFICATION_FAILED", {"reason": type(exc).__name__})
                return record

            actual = state.get(spec.expected_state_key)
            if actual == spec.expected_state_value:
                record.status = "VERIFIED"
                record.verification_status = "VERIFIED"
            else:
                record.status = "REQUIRES_MANUAL_REVIEW"
                record.verification_status = "FAILED"
                record.error_code = "expected_state_not_observed"
            record.updated_at = utc_iso()
            self._audit_event(record, "VERIFICATION_COMPLETED", {
                "verification_status": record.verification_status,
            })
            return record

    def get_job(self, idempotency_key: str) -> ExecutionRecord | None:
        with self._lock:
            return self._jobs.get(idempotency_key)

    def retry(self, idempotency_key: str) -> ExecutionRecord:
        with self._lock:
            record = self._jobs.get(idempotency_key)
            if record is None:
                raise KeyError("Unknown execution job.")
            if record.status == "FAILED":
                record.status = "READY"
                record.error_code = None
                record.updated_at = utc_iso()
                self._audit_event(record, "SAFE_RETRY_MARKED_READY", {})
                return record
            if record.status == "REQUIRES_MANUAL_REVIEW":
                raise OfflineDispatchError(
                    "uncertain_outcome_manual_review",
                    "An uncertain provider outcome or verification failure requires manual review.",
                    "REQUIRES_MANUAL_REVIEW",
                )
            raise OfflineDispatchError(
                "duplicate_execution",
                "This idempotency key already represents a completed or active execution.",
                record.status,
            )

"""
Spidy Part 5.6 — Pre-change snapshots, recovery records and tamper-evident audit.

This module is an audit/recovery preparation layer. It:
- Captures and stores a sanitized pre-change snapshot from a read-only connector.
- Associates the snapshot with a Part 5.5 DRY_RUN_READY job and plan fingerprint.
- Tracks external execution outcomes and failure states as records only.
- Prepares a rollback review package from the captured snapshot and explicit rollback plan.
- Writes hash-linked JSONL audit events and verifies the chain.

SAFETY:
- No cloud mutation API is called.
- No rollback operation is executed.
- External execution/rollback outcomes are only recorded as claims supplied by a
  separately authorized system; the caller must verify its identity and evidence.
- Hash chaining is tamper-evident, not immutable storage or a substitute for WORM storage.
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import hashlib
import json
import re
import uuid


_SECRET_KEY_PATTERN = re.compile(
    r"(secret|password|token|private.?key|client.?secret|access.?key.?id|"
    r"secret.?access.?key|authorization|credential.?value|service.?account.?key)",
    re.IGNORECASE,
)


class RecoveryAuditError(RuntimeError):
    """Raised when a recovery or audit safety gate rejects an operation."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def plan_fingerprint(plan: Dict[str, Any]) -> str:
    if not isinstance(plan, dict) or not plan:
        raise ValueError("A non-empty plan dictionary is required.")
    return sha256_json(plan)


def _to_plain(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "model_dump") and callable(value.model_dump):
        return value.model_dump()
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if isinstance(value, dict):
        return {str(k): _to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_to_plain(v) for v in value]
    if hasattr(value, "__dict__"):
        return {str(k): _to_plain(v) for k, v in vars(value).items() if not str(k).startswith("_")}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def redact_secrets(value: Any) -> Any:
    """Recursively redact fields that are likely to hold credentials or secrets."""
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if _SECRET_KEY_PATTERN.search(str(key)):
                clean[str(key)] = "[REDACTED]"
            else:
                clean[str(key)] = redact_secrets(item)
        return clean
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


class AuditJournal:
    """Append-only JSONL journal with a SHA-256 hash chain.

    Hash chaining detects accidental/tamper edits to existing entries. It does
    not prevent a privileged actor from rewriting the entire file; production
    deployment should export events to a separately controlled immutable store.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.events: List[Dict[str, Any]] = []
        if self.path.exists():
            self._load()
        if not self.verify():
            raise RecoveryAuditError("Existing audit journal failed hash-chain verification.")

    def _load(self) -> None:
        self.events = []
        for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RecoveryAuditError(f"Audit journal contains invalid JSON at line {line_number}.") from exc
            self.events.append(event)

    def append(self, event_type: str, recovery_id: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if not self.verify():
            raise RecoveryAuditError("Cannot append to an invalid audit journal.")
        previous = self.events[-1]["event_hash"] if self.events else "GENESIS"
        body = {
            "event_id": str(uuid.uuid4()),
            "timestamp": utc_now(),
            "event_type": str(event_type),
            "recovery_id": str(recovery_id),
            "details": redact_secrets(_to_plain(details)),
            "previous_hash": previous,
        }
        event_hash = hashlib.sha256((previous + canonical_json(body)).encode("utf-8")).hexdigest()
        event = dict(body, event_hash=event_hash)

        # Append a complete line and flush it to disk before updating memory.
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
            handle.flush()
        self.events.append(event)
        return copy_json(event)

    def verify(self) -> bool:
        previous = "GENESIS"
        for event in self.events:
            body = {k: v for k, v in event.items() if k != "event_hash"}
            expected = hashlib.sha256((previous + canonical_json(body)).encode("utf-8")).hexdigest()
            if event.get("previous_hash") != previous or event.get("event_hash") != expected:
                return False
            previous = event["event_hash"]
        return True

    def export(self) -> List[Dict[str, Any]]:
        return copy_json(self.events)


def copy_json(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


class SpidyRecoveryAuditManager:
    """Capture snapshots and track recovery lifecycle without applying changes."""

    def __init__(self, base_dir: str | Path = "/content/spidy_part5_6_state"):
        self.base_dir = Path(base_dir)
        self.snapshot_dir = self.base_dir / "snapshots"
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditJournal(self.base_dir / "audit_events.jsonl")
        self.state_path = self.base_dir / "recovery_records.json"
        self.records: Dict[str, Dict[str, Any]] = {}
        if self.state_path.exists():
            self.records = json.loads(self.state_path.read_text(encoding="utf-8"))

    def _save_state(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        temp_path = self.state_path.with_suffix(".json.tmp")
        temp_path.write_text(json.dumps(self.records, indent=2, ensure_ascii=False), encoding="utf-8")
        temp_path.replace(self.state_path)

    def _save_snapshot(self, snapshot: Dict[str, Any]) -> str:
        snapshot_id = snapshot["snapshot_id"]
        path = self.snapshot_dir / f"{snapshot_id}.json"
        temp_path = path.with_suffix(".json.tmp")
        temp_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
        temp_path.replace(path)
        return str(path)

    def capture_pre_change_snapshot(
        self,
        provider: str,
        resource_id: str,
        resource: Any,
        job_id: str,
        plan: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not provider or not resource_id or not job_id:
            raise ValueError("provider, resource_id and job_id are required.")
        plain_resource = redact_secrets(_to_plain(resource))
        if not isinstance(plain_resource, dict):
            raise RecoveryAuditError("Connector resource could not be normalized to a dictionary.")
        observed_id = plain_resource.get("resource_id") or plain_resource.get("id")
        observed_provider = plain_resource.get("provider")
        if observed_id != resource_id:
            raise RecoveryAuditError("Snapshot resource ID does not match the exact requested target.")
        if observed_provider and str(observed_provider).upper() != str(provider).upper():
            raise RecoveryAuditError("Snapshot provider does not match the requested provider.")

        snapshot = {
            "snapshot_id": "SNP-" + uuid.uuid4().hex[:12].upper(),
            "captured_at": utc_now(),
            "provider": str(provider).upper(),
            "resource_id": resource_id,
            "job_id": job_id,
            "plan_fingerprint_sha256": plan_fingerprint(plan),
            "snapshot_scope": "normalized connector resource response",
            "resource": plain_resource,
            "snapshot_sha256": sha256_json(plain_resource),
            "secrets_redacted": True,
            "is_full_provider_backup": False,
            "cloud_changes_performed": False,
        }
        self._save_snapshot(snapshot)
        self.audit.append("PRE_CHANGE_SNAPSHOT_CAPTURED", job_id, {
            "snapshot_id": snapshot["snapshot_id"],
            "provider": snapshot["provider"],
            "resource_id": resource_id,
            "snapshot_sha256": snapshot["snapshot_sha256"],
        })
        return copy_json(snapshot)

    def load_snapshot(self, snapshot_id: str) -> Dict[str, Any]:
        path = self.snapshot_dir / f"{snapshot_id}.json"
        if not path.is_file():
            raise KeyError(f"Snapshot not found: {snapshot_id}")
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        if sha256_json(snapshot["resource"]) != snapshot.get("snapshot_sha256"):
            raise RecoveryAuditError("Snapshot content hash verification failed.")
        return snapshot

    def prepare_recovery_record(
        self,
        dry_run_job: Dict[str, Any],
        plan: Dict[str, Any],
        connector: Any,
        requested_by: str = "spidy-system",
    ) -> Dict[str, Any]:
        if not isinstance(dry_run_job, dict):
            raise RecoveryAuditError("Part 5.5 dry-run job is required.")
        if dry_run_job.get("status") != "DRY_RUN_READY" or dry_run_job.get("dry_run") is not True:
            raise RecoveryAuditError("Only a DRY_RUN_READY Part 5.5 job can be registered.")
        if dry_run_job.get("execution_allowed") is not False:
            raise RecoveryAuditError("Part 5.5 job must keep execution_allowed=False.")
        if dry_run_job.get("execution_performed") is not False:
            raise RecoveryAuditError("Part 5.5 job must keep execution_performed=False.")
        if dry_run_job.get("cloud_changes_performed") is not False:
            raise RecoveryAuditError("Part 5.5 job indicates cloud changes were performed.")
        if plan_fingerprint(plan) != dry_run_job.get("plan_fingerprint_sha256"):
            raise RecoveryAuditError("Plan fingerprint does not match the Part 5.5 dry-run job.")

        provider = str(dry_run_job.get("provider") or "").upper()
        resource_id = str(dry_run_job.get("resource_id") or "")
        if not provider or not resource_id:
            raise RecoveryAuditError("Dry-run job is missing provider or exact resource ID.")
        connector_provider = str(getattr(connector, "provider", "")).upper()
        if connector_provider != provider:
            raise RecoveryAuditError("Registered connector provider does not match dry-run job provider.")

        # Read-only pre-change re-check.
        health = connector.connect()
        if not getattr(health, "connected", False):
            raise RecoveryAuditError("Provider connector health check failed; snapshot was not captured.")
        resource = connector.get_resource(resource_id)
        if resource is None:
            raise RecoveryAuditError("Exact target resource was not found; snapshot was not captured.")

        snapshot = self.capture_pre_change_snapshot(
            provider=provider,
            resource_id=resource_id,
            resource=resource,
            job_id=dry_run_job["job_id"],
            plan=plan,
        )
        rollback_plan = plan.get("rollback_plan") or plan.get("rollback") or plan.get("recovery_plan")
        if rollback_plan:
            rollback_status = "DOCUMENTED_REQUIRES_REVIEW"
            rollback_guidance = redact_secrets(_to_plain(rollback_plan))
        else:
            rollback_status = "MISSING_MANUAL_PLAN_REQUIRED"
            rollback_guidance = None

        recovery_id = "REC-" + uuid.uuid4().hex[:12].upper()
        record = {
            "recovery_id": recovery_id,
            "job_id": dry_run_job["job_id"],
            "provider": provider,
            "resource_id": resource_id,
            "resource_type": dry_run_job.get("resource_type"),
            "plan_fingerprint_sha256": dry_run_job["plan_fingerprint_sha256"],
            "snapshot_id": snapshot["snapshot_id"],
            "snapshot_sha256": snapshot["snapshot_sha256"],
            "state": "PRE_CHANGE_SNAPSHOT_CAPTURED",
            "execution_status": "NOT_EXECUTED",
            "rollback_status": rollback_status,
            "rollback_guidance": rollback_guidance,
            "requested_by": str(requested_by),
            "created_at": utc_now(),
            "external_execution_id": None,
            "external_rollback_id": None,
            "last_error_summary": None,
            "evidence_references": [],
            "cloud_changes_performed_by_spidy": False,
        }
        self.records[recovery_id] = record
        self.audit.append("RECOVERY_RECORD_CREATED", recovery_id, {
            "job_id": record["job_id"],
            "snapshot_id": record["snapshot_id"],
            "state": record["state"],
            "rollback_status": rollback_status,
        })
        self._save_state()
        return copy_json(record)

    def record_external_execution_result(
        self,
        recovery_id: str,
        external_execution_id: str,
        outcome: str,
        actor_id: str,
        evidence_reference: str,
        error_summary: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record the result from another authorized executor; does not execute."""
        record = self._get_record(recovery_id)
        if record["state"] != "PRE_CHANGE_SNAPSHOT_CAPTURED":
            raise RecoveryAuditError("Execution outcome can only be recorded once for a prepared recovery record.")
        if not external_execution_id or not actor_id or not evidence_reference:
            raise ValueError("External execution ID, actor ID and evidence reference are required.")
        if outcome not in {"succeeded", "failed"}:
            raise ValueError("outcome must be 'succeeded' or 'failed'.")

        record["external_execution_id"] = str(external_execution_id)
        record["execution_status"] = "SUCCEEDED" if outcome == "succeeded" else "FAILED"
        record["state"] = "CHANGE_SUCCEEDED" if outcome == "succeeded" else "CHANGE_FAILED"
        record["last_error_summary"] = str(error_summary)[:1000] if outcome == "failed" and error_summary else None
        record["evidence_references"].append(str(evidence_reference))
        self.audit.append("EXTERNAL_EXECUTION_RESULT_RECORDED", recovery_id, {
            "external_execution_id": external_execution_id,
            "outcome": outcome,
            "actor_id": actor_id,
            "evidence_reference": evidence_reference,
            "error_summary": error_summary,
        })
        self._save_state()
        return copy_json(record)

    def prepare_rollback_review(self, recovery_id: str, requested_by: str) -> Dict[str, Any]:
        record = self._get_record(recovery_id)
        if record["state"] not in {"CHANGE_FAILED", "CHANGE_SUCCEEDED"}:
            raise RecoveryAuditError("Rollback review requires a recorded external execution outcome.")
        if not record.get("rollback_guidance"):
            raise RecoveryAuditError("No rollback plan is documented. A qualified operator must author one first.")
        snapshot = self.load_snapshot(record["snapshot_id"])
        review = {
            "rollback_review_id": "RBK-" + uuid.uuid4().hex[:12].upper(),
            "recovery_id": recovery_id,
            "provider": record["provider"],
            "resource_id": record["resource_id"],
            "snapshot_id": snapshot["snapshot_id"],
            "snapshot_sha256": snapshot["snapshot_sha256"],
            "rollback_guidance": record["rollback_guidance"],
            "review_status": "HUMAN_REVIEW_REQUIRED",
            "execution_status": "NOT_EXECUTED",
            "execution_allowed": False,
            "requested_by": str(requested_by),
            "created_at": utc_now(),
        }
        record["state"] = "ROLLBACK_REVIEW_REQUIRED"
        record["rollback_status"] = "HUMAN_REVIEW_REQUIRED"
        record["rollback_review_id"] = review["rollback_review_id"]
        self.audit.append("ROLLBACK_REVIEW_PACKAGE_PREPARED", recovery_id, {
            "rollback_review_id": review["rollback_review_id"],
            "snapshot_id": snapshot["snapshot_id"],
            "requested_by": requested_by,
        })
        self._save_state()
        return copy_json(review)

    def record_external_rollback_result(
        self,
        recovery_id: str,
        external_rollback_id: str,
        outcome: str,
        actor_id: str,
        evidence_reference: str,
        error_summary: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record external rollback result from a separately authorized operator."""
        record = self._get_record(recovery_id)
        if record["state"] != "ROLLBACK_REVIEW_REQUIRED":
            raise RecoveryAuditError("A human-reviewed rollback package must exist before recording a rollback outcome.")
        if not external_rollback_id or not actor_id or not evidence_reference:
            raise ValueError("External rollback ID, actor ID and evidence reference are required.")
        if outcome not in {"succeeded", "failed"}:
            raise ValueError("outcome must be 'succeeded' or 'failed'.")
        record["external_rollback_id"] = str(external_rollback_id)
        record["rollback_status"] = "SUCCEEDED" if outcome == "succeeded" else "FAILED"
        record["state"] = "ROLLBACK_SUCCEEDED" if outcome == "succeeded" else "ROLLBACK_FAILED"
        if outcome == "failed" and error_summary:
            record["last_error_summary"] = str(error_summary)[:1000]
        record["evidence_references"].append(str(evidence_reference))
        self.audit.append("EXTERNAL_ROLLBACK_RESULT_RECORDED", recovery_id, {
            "external_rollback_id": external_rollback_id,
            "outcome": outcome,
            "actor_id": actor_id,
            "evidence_reference": evidence_reference,
            "error_summary": error_summary,
        })
        self._save_state()
        return copy_json(record)

    def _get_record(self, recovery_id: str) -> Dict[str, Any]:
        if recovery_id not in self.records:
            raise KeyError(f"Unknown recovery record: {recovery_id}")
        return self.records[recovery_id]

    def get_record(self, recovery_id: str) -> Dict[str, Any]:
        return copy_json(self._get_record(recovery_id))

    def list_records(self) -> List[Dict[str, Any]]:
        return [copy_json(value) for value in self.records.values()]

    def export_report(self) -> Dict[str, Any]:
        return {
            "generated_at": utc_now(),
            "record_count": len(self.records),
            "records": self.list_records(),
            "audit_event_count": len(self.audit.events),
            "audit_chain_valid": self.audit.verify(),
            "snapshots_directory": str(self.snapshot_dir),
            "spidy_performed_cloud_changes": False,
            "spidy_executed_rollbacks": False,
            "integrity_note": "Hash chain is tamper-evident; use an independently controlled immutable store for production."
        }

    def execute_rollback(self, *_args, **_kwargs):
        raise PermissionError(
            "Spidy rollback execution is disabled in Part 5.6. "
            "This module prepares recovery evidence and records external outcomes only."
        )

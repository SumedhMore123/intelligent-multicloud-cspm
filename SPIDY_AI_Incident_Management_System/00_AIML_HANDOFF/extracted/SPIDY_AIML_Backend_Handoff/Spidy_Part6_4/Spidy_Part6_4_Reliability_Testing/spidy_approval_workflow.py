"""
Spidy Part 4.6 — Human Approval Workflow
Persistent, auditable approval requests. This module never executes cloud changes.
Production identity/authentication must be supplied by the application.
"""
from __future__ import annotations

from typing import Any, Dict, Optional
from pathlib import Path
from datetime import datetime, timezone, timedelta
import hashlib
import json
import secrets
import uuid


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def _hash_event(previous_hash: str, event_without_hash: Dict[str, Any]) -> str:
    raw = previous_hash + json.dumps(event_without_hash, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class SpidyApprovalWorkflow:
    """
    Minimal approval lifecycle:
      PENDING -> APPROVED_FOR_EXECUTION / REJECTED / EXPIRED / CANCELLED

    APPROVED_FOR_EXECUTION means a human decision was recorded. It does not
    authorize this module to execute anything; Part 5 must perform its own
    identity, permission, plan-integrity and pre-execution validation.
    """
    def __init__(self, store_path: str = "/content/spidy_approval_store.json",
                 approver_roles=None):
        self.store_path = Path(store_path)
        self.approver_roles = set(approver_roles or {"security_admin", "cloud_owner", "project_supervisor"})
        self.data = {"requests": {}, "events": []}
        self._load()

    def _load(self):
        if self.store_path.exists():
            self.data = json.loads(self.store_path.read_text(encoding="utf-8"))
            self.data.setdefault("requests", {})
            self.data.setdefault("events", [])
        else:
            self._save()

    def _save(self):
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.store_path.with_suffix(self.store_path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.store_path)

    def _event(self, event_type: str, request_id: str, actor: str, details: Dict[str, Any]):
        previous = self.data["events"][-1]["event_hash"] if self.data["events"] else "GENESIS"
        event = {
            "event_id": uuid.uuid4().hex,
            "timestamp": _iso(_now()),
            "event_type": event_type,
            "request_id": request_id,
            "actor": actor,
            "details": details,
            "previous_hash": previous,
        }
        event["event_hash"] = _hash_event(previous, event)
        self.data["events"].append(event)

    def create_request(self, validation_result: Dict[str, Any], plan: Dict[str, Any],
                       comparison_result: Optional[Dict[str, Any]] = None,
                       requested_by: str = "system", ttl_hours: int = 24) -> Dict[str, Any]:
        if validation_result.get("decision") != "ELIGIBLE_FOR_APPROVAL":
            raise ValueError("Only ELIGIBLE_FOR_APPROVAL plans can enter the approval workflow.")
        if validation_result.get("execution_allowed") is not False:
            raise ValueError("Validation result must explicitly keep execution disabled.")
        if not isinstance(plan, dict) or not plan:
            raise ValueError("A non-empty remediation plan is required.")
        if ttl_hours < 1 or ttl_hours > 168:
            raise ValueError("ttl_hours must be between 1 and 168.")
        request_id = "APR-" + uuid.uuid4().hex[:12].upper()
        created = _now()
        record = {
            "request_id": request_id,
            "status": "PENDING",
            "requested_by": str(requested_by),
            "created_at": _iso(created),
            "expires_at": _iso(created + timedelta(hours=ttl_hours)),
            "validation_id": validation_result.get("validation_id"),
            "provider": validation_result.get("provider"),
            "resource_id": validation_result.get("resource_id"),
            "plan": plan,
            "comparison_result": comparison_result,
            "decision": None,
            "reviewed_by": None,
            "reviewer_role": None,
            "reviewed_at": None,
            "review_reason": None,
            "execution_performed": False,
            "execution_allowed": False,
        }
        self.data["requests"][request_id] = record
        self._event("REQUEST_CREATED", request_id, str(requested_by),
                    {"validation_id": record["validation_id"], "expires_at": record["expires_at"]})
        self._save()
        return record.copy()

    def decide(self, request_id: str, decision: str, reviewer_id: str,
               reviewer_role: str, reason: str) -> Dict[str, Any]:
        if not reviewer_id or not reviewer_role or not reason or len(reason.strip()) < 8:
            raise ValueError("Reviewer identity, authorized role, and a reason of at least 8 characters are required.")
        if reviewer_role not in self.approver_roles:
            raise PermissionError("Reviewer role is not authorized to approve remediation.")
        if decision not in {"approve", "reject"}:
            raise ValueError("decision must be 'approve' or 'reject'.")
        record = self.data["requests"].get(request_id)
        if record is None:
            raise KeyError(f"Approval request not found: {request_id}")
        if record["status"] != "PENDING":
            raise ValueError(f"Request is not pending; current status is {record['status']}.")
        if _now() >= datetime.fromisoformat(record["expires_at"]):
            record["status"] = "EXPIRED"
            self._event("REQUEST_EXPIRED", request_id, "system", {})
            self._save()
            raise TimeoutError("Approval request has expired.")
        record["status"] = "APPROVED_FOR_EXECUTION" if decision == "approve" else "REJECTED"
        record["decision"] = decision
        record["reviewed_by"] = reviewer_id
        record["reviewer_role"] = reviewer_role
        record["reviewed_at"] = _iso(_now())
        record["review_reason"] = reason.strip()
        # Approval is recorded only. Part 5 must independently authorize execution.
        record["execution_performed"] = False
        record["execution_allowed"] = False
        self._event("REQUEST_" + decision.upper(), request_id, reviewer_id,
                    {"reviewer_role": reviewer_role, "reason": reason.strip()})
        self._save()
        return record.copy()

    def cancel(self, request_id: str, actor: str, reason: str) -> Dict[str, Any]:
        record = self.data["requests"].get(request_id)
        if record is None:
            raise KeyError(f"Approval request not found: {request_id}")
        if record["status"] != "PENDING":
            raise ValueError("Only pending requests can be cancelled.")
        if not actor or len((reason or "").strip()) < 5:
            raise ValueError("Actor and cancellation reason are required.")
        record["status"] = "CANCELLED"
        record["review_reason"] = reason.strip()
        self._event("REQUEST_CANCELLED", request_id, actor, {"reason": reason.strip()})
        self._save()
        return record.copy()

    def get_request(self, request_id: str) -> Dict[str, Any]:
        if request_id not in self.data["requests"]:
            raise KeyError(f"Approval request not found: {request_id}")
        return self.data["requests"][request_id].copy()

    def verify_audit_chain(self) -> bool:
        previous = "GENESIS"
        for event in self.data["events"]:
            supplied = event.get("event_hash")
            body = {k: v for k, v in event.items() if k != "event_hash"}
            expected = _hash_event(previous, body)
            if event.get("previous_hash") != previous or supplied != expected:
                return False
            previous = supplied
        return True

    def list_requests(self):
        return list(self.data["requests"].values())

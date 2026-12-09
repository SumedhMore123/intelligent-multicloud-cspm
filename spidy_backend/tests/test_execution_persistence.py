from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from spidy_backend.app.aiml.execution_service import recover_stale_execution_claims
from spidy_backend.app.api.v1.business import _verify_audit_chain, event
from spidy_backend.app.db.models.domain import AuditEvent, ExecutionJob
from spidy_backend.app.aiml.scanner_rescan_adapter import CanonicalScannerRescanAdapter
from spidy_backend.app.core.config import Settings
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.session import DatabaseManager

from .test_remediation_workflow_api import _auth, _workflow_client


def test_blocked_dispatch_persists_idempotency_and_execution_audit(monkeypatch):
    with _workflow_client(monkeypatch) as (app, client, _, finding_id, owner_email, reviewer_email):
        owner = _auth(client, owner_email, "analyst secure password")
        reviewer = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/preview", json={}, headers=owner).json()
        approval = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request", json={"remediation_id": preview["recommendation"]["remediation_id"]}, headers=owner).json()
        client.post(f"/api/v1/aiml/approval-requests/{approval['id']}/approve", json={}, headers=reviewer)
        endpoint = f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch"
        first = client.post(endpoint, json={"approval_request_id": approval["id"], "action_id": "aws.restrict_security_group_ingress"}, headers=owner)
        second = client.post(endpoint, json={"approval_request_id": approval["id"], "action_id": "aws.restrict_security_group_ingress"}, headers=owner)
        assert first.status_code == second.status_code == 202
        assert first.json()["job_id"] == second.json()["job_id"]
        with app.state.database.session() as db:
            job = db.query(ExecutionJob).one()
            assert job.status == "BLOCKED" and job.attempt_count == 1 and job.claim_token
            records = db.query(AuditEvent).filter(AuditEvent.correlation_id == job.idempotency_key).all()
            assert records and records[0].metadata_json["execution_id"] == job.id
            assert _verify_audit_chain(db), [
                (record.action, record.previous_hash, record.event_hash, record.metadata_json)
                for record in db.query(AuditEvent).order_by(AuditEvent.event_at, AuditEvent.id).all()
            ]


def test_stale_claim_is_not_retried_and_is_audited(monkeypatch):
    with _workflow_client(monkeypatch) as (app, _, _, _, _, _):
        with app.state.database.session() as db:
            # Reuse a real approval created by the fixture's normal API path is
            # unnecessary for this recovery-only database invariant.
            from spidy_backend.app.db.models.domain import ApprovalRequest, RemediationAlternative, RemediationRecommendation, SecurityFinding
            finding = db.query(SecurityFinding).one()
            recommendation = RemediationRecommendation(finding_id=finding.id, status="PROPOSED")
            db.add(recommendation); db.flush()
            alternative = RemediationAlternative(recommendation_id=recommendation.id, alternative_key="recovery", plan_json={})
            db.add(alternative); db.flush()
            from datetime import datetime, timezone
            approval = ApprovalRequest(alternative_id=alternative.id, status="APPROVED", plan_fingerprint="recovery", expires_at=datetime.now(timezone.utc))
            db.add(approval); db.flush()
            job = ExecutionJob(approval_request_id=approval.id, idempotency_key="stale-claim-key", status="EXECUTING", dry_run=True, job_payload_json={}, claimed_at=datetime.now(timezone.utc) - timedelta(hours=1), attempt_count=1)
            db.add(job); db.flush()
            assert recover_stale_execution_claims(db, audit=event, older_than=timedelta(minutes=1)) == 1
            assert job.status == "REQUIRES_MANUAL_REVIEW"
            assert job.job_payload_json["failure_reason"] == "stale_execution_claim_uncertain"
            assert _verify_audit_chain(db)


def test_canonical_s3_rescan_invokes_existing_scanner(monkeypatch):
    calls = []

    def fake_scan(client):
        calls.append(client)
        return []

    finding = SimpleNamespace(id="finding-s3", rule_id="DATA-001")
    result = CanonicalScannerRescanAdapter(s3_client=object(), scan_buckets_fn=fake_scan).rescan(
        provider="AWS", account_id="account", resource_id="arn:aws:s3:::safe-bucket", finding=finding,
    )
    assert calls and result["status"] == "COMPLETED"
    assert result["finding_present"] is False and result["provider_state_verified"] is True


def test_unsupported_or_unconfigured_rescan_never_fabricates_resolution():
    finding = SimpleNamespace(id="finding-network", rule_id="NETWORK-001")
    result = CanonicalScannerRescanAdapter().rescan(
        provider="AWS", account_id="account", resource_id="sg-123", finding=finding,
    )
    assert result == {"status": "VERIFICATION_PENDING", "reference": None}


def test_scanner_failure_and_timeout_are_manual_review_states(monkeypatch):
    class FakeProvider:
        def execute(self, *args):
            return {"outcome": "succeeded", "execution_id": "fake", "safe_reference": "fake://provider"}

    class BrokenRescan:
        def __init__(self, error): self.error = error
        def rescan(self, **kwargs): raise self.error

    for error, expected in ((TimeoutError(), "TIMEOUT"), (RuntimeError(), "UNAVAILABLE")):
        with _workflow_client(monkeypatch) as (app, client, _, finding_id, owner_email, reviewer_email):
            owner = _auth(client, owner_email, "analyst secure password")
            reviewer = _auth(client, reviewer_email, "reviewer secure password")
            preview = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/preview", json={}, headers=owner).json()
            approval = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request", json={"remediation_id": preview["recommendation"]["remediation_id"]}, headers=owner).json()
            client.post(f"/api/v1/aiml/approval-requests/{approval['id']}/approve", json={}, headers=reviewer)
            app.state.offline_execution_provider = FakeProvider()
            app.state.offline_rescan_adapter = BrokenRescan(error)
            response = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch", json={"approval_request_id": approval["id"], "action_id": "aws.restrict_security_group_ingress"}, headers=owner)
            assert response.status_code == 202
            assert response.json()["status"] == "REQUIRES_MANUAL_REVIEW"
            with app.state.database.session() as db:
                assert db.query(ExecutionJob).one().job_payload_json["rescan_status"] == expected


def test_rescan_evidence_that_finding_remains_open_never_resolves_it(monkeypatch):
    class FakeProvider:
        def execute(self, *args): return {"outcome": "succeeded", "execution_id": "fake"}
    class FindingStillPresent:
        def rescan(self, **kwargs):
            return {"status": "COMPLETED", "finding_id": kwargs["finding"].id, "resource_id": kwargs["resource_id"], "finding_present": True, "evidence_confirmed": True, "provider_state_verified": True}

    with _workflow_client(monkeypatch) as (app, client, _, finding_id, owner_email, reviewer_email):
        owner = _auth(client, owner_email, "analyst secure password")
        reviewer = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/preview", json={}, headers=owner).json()
        approval = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request", json={"remediation_id": preview["recommendation"]["remediation_id"]}, headers=owner).json()
        client.post(f"/api/v1/aiml/approval-requests/{approval['id']}/approve", json={}, headers=reviewer)
        app.state.offline_execution_provider = FakeProvider()
        app.state.offline_rescan_adapter = FindingStillPresent()
        response = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch", json={"approval_request_id": approval["id"], "action_id": "aws.restrict_security_group_ingress"}, headers=owner)
        assert response.json()["status"] == "REQUIRES_MANUAL_REVIEW"
        with app.state.database.session() as db:
            from spidy_backend.app.db.models.domain import SecurityFinding
            assert db.get(SecurityFinding, finding_id).status == "OPEN"


def test_blocked_execution_and_audit_survive_database_manager_recreation(tmp_path):
    """SQLite-only proof of repository recreation; not MySQL verification."""
    database_url = f"sqlite+pysqlite:///{(tmp_path / 'execution-persistence.db').as_posix()}"
    settings = Settings(environment="test", database_url=database_url, secret_key="x" * 32, gemini_api_key=None)
    first = DatabaseManager(settings); first.initialize()
    Base.metadata.create_all(first.engine)
    with first.session() as db:
        from spidy_backend.app.db.models.domain import (
            ApprovalRequest, CloudAccount, CloudProvider, CloudResource,
            RemediationAlternative, RemediationRecommendation, SecurityFinding,
        )
        provider = CloudProvider(code="AWS", display_name="AWS")
        account = CloudAccount(provider=provider, external_account_id="persist-account", display_name="Persistence test", metadata_json={})
        resource = CloudResource(cloud_account=account, external_resource_id="persist-resource", resource_type="Security Group")
        finding = SecurityFinding(cloud_account=account, cloud_resource=resource, source_scanner="test", source_finding_id="persist-finding", rule_id="PERSIST-001", category="NETWORK", severity="HIGH", description="test", status="OPEN", detected_at=datetime.now(timezone.utc), evidence_json={})
        db.add_all([provider, account, resource, finding]); db.flush()
        recommendation = RemediationRecommendation(finding_id=finding.id, status="PROPOSED")
        db.add(recommendation); db.flush()
        alternative = RemediationAlternative(recommendation_id=recommendation.id, alternative_key="persist", plan_json={})
        db.add(alternative); db.flush()
        approval = ApprovalRequest(alternative_id=alternative.id, status="APPROVED", plan_fingerprint="persist", expires_at=datetime.now(timezone.utc) + timedelta(hours=1))
        db.add(approval); db.flush()
        from spidy_backend.app.aiml.execution_service import execute_approved_remediation
        job = execute_approved_remediation(db, finding=finding, approval_id=approval.id, remediation_id=recommendation.id, action_id="aws.restrict_security_group_ingress", actor_id="offline-test", audit=event)
        job_id, key = job.id, job.idempotency_key
        db.commit()
    first.dispose()

    second = DatabaseManager(settings); second.initialize()
    with second.session() as db:
        job = db.get(ExecutionJob, job_id)
        assert job and job.idempotency_key == key and job.status == "BLOCKED"
        assert db.query(AuditEvent).filter(AuditEvent.correlation_id == key).count() == 1
        assert _verify_audit_chain(db)
    second.dispose()

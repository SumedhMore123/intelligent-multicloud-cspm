from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from spidy_backend.app.api.v1 import aiml as aiml_api
from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.security import hash_password
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import (
    ApprovalDecision,
    ApprovalRequest,
    AuditEvent,
    CloudAccount,
    CloudProvider,
    CloudResource,
    ExecutionJob,
    Role,
    SecurityFinding,
    User,
)
from spidy_backend.app.main import create_app


@contextmanager
def _workflow_client(
    monkeypatch,
    classification="misconfigured",
    policy_decision="ELIGIBLE_FOR_APPROVAL",
    records_override=None,
):
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key=None,
    ))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            analyst_role = Role(name="Security Analyst")
            admin_role = Role(name="Admin")
            owner = User(
                issuer="local",
                subject="local:analyst",
                email="analyst@example.test",
                password_hash=hash_password("analyst secure password"),
                roles=[analyst_role],
            )
            reviewer = User(
                issuer="local",
                subject="local:reviewer",
                email="reviewer@example.test",
                password_hash=hash_password("reviewer secure password"),
                roles=[admin_role],
            )
            provider = CloudProvider(code="AWS", display_name="AWS")
            db.add_all([owner, reviewer, provider])
            db.flush()
            account = CloudAccount(
                provider=provider,
                external_account_id="synthetic-account",
                display_name="Synthetic test account",
                environment="test",
                metadata_json={"_owner_key": f"user:{owner.id}"},
            )
            resource = CloudResource(
                cloud_account=account,
                external_resource_id="synthetic-resource-123",
                resource_type="Security Group",
                resource_name="synthetic-public-ssh",
            )
            finding = SecurityFinding(
                cloud_account=account,
                cloud_resource=resource,
                source_scanner="synthetic-test",
                source_finding_id="synthetic-finding-001",
                rule_id="SYNTHETIC_PUBLIC_SSH",
                service="EC2",
                resource_type="Security Group",
                category="NETWORK",
                severity="HIGH",
                description="Synthetic inbound SSH exposure.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"synthetic": True},
            )
            db.add_all([account, resource, finding])
            db.commit()
            finding_id, owner_email, reviewer_email = finding.id, owner.email, reviewer.email

        retrieval_calls = []
        records = records_override if records_override is not None else [{
            "provider": "AWS",
            "kb_id": "SYNTHETIC-KB-AWS-001",
            "source_type": "synthetic_fixture",
            "recommended_remediation": "Restrict the synthetic security-group rule to approved source ranges.",
            "safety_checks": ["Confirm the permitted source ranges with the service owner."],
            "preconditions": ["Confirm no dependent workload requires public SSH."],
            "verification_steps": ["Verify the inbound rule no longer allows public SSH."],
            "rollback_strategy": "Restore the prior rule only after independent review.",
        }]
        registry = app.state.aiml

        def retrieve(finding, top_k=5):
            retrieval_calls.append(dict(finding))
            return {"results": records, "notice": "Synthetic offline knowledge result."}

        registry.rag.retrieve_for_finding = retrieve
        monkeypatch.setattr(
            aiml_api,
            "run_finding_analysis",
            lambda *args, **kwargs: {
                "classification": {
                    "predicted_classification": classification,
                    "model_notice": "Synthetic classifier fixture.",
                },
                "category": "NETWORK_MISCONFIGURATION",
                "risk_assessment": {"synthetic_risk_score": 72, "scale": "synthetic"},
            },
        )
        monkeypatch.setattr(
            aiml_api,
            "compare_remediation_options",
            lambda *args, **kwargs: {
                "comparison": {
                    "recommended_alternative_id": "synthetic-option",
                    "alternatives": [{
                        "alternative_id": "synthetic-option",
                        "eligible": True,
                        "availability_impact": 4,
                        "requires_downtime": False,
                        "reversibility": 8,
                        "preconditions": ["Synthetic dependency check."],
                        "risks": ["Synthetic service impact risk."],
                    }],
                },
            },
        )
        monkeypatch.setattr(
            aiml_api,
            "validate_remediation_plan",
            lambda *args, **kwargs: {
                "decision": policy_decision,
                "errors": [] if policy_decision == "ELIGIBLE_FOR_APPROVAL" else ["Synthetic safety rejection."],
                "warnings": [],
            },
        )
        yield app, client, retrieval_calls, finding_id, owner_email, reviewer_email


def _auth(client, email, password):
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_execution_route_uses_only_injected_fake_and_persists_rescan_evidence(monkeypatch):
    class FakeProvider:
        def execute(self, action_id, resource_id, parameters):
            return {"outcome": "succeeded", "execution_id": "fake-exec", "safe_reference": "fake://execution"}

    class FakeRescan:
        def rescan(self, **kwargs):
            return {"finding_present": False, "evidence_confirmed": True, "provider_state_verified": True, "finding_id": kwargs["finding"].id, "resource_id": kwargs["resource_id"], "reference": "fake://scan"}

    with _workflow_client(monkeypatch) as (app, client, _, finding_id, owner_email, reviewer_email):
        owner = _auth(client, owner_email, "analyst secure password")
        reviewer = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(f"/api/v1/aiml/findings/{finding_id}/remediation/preview", json={}, headers=owner).json()
        requested = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request",
            json={"remediation_id": preview["recommendation"]["remediation_id"]}, headers=owner,
        ).json()
        client.post(f"/api/v1/aiml/approval-requests/{requested['id']}/approve", json={}, headers=reviewer)
        app.state.offline_execution_provider = FakeProvider()
        app.state.offline_rescan_adapter = FakeRescan()
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch",
            json={"approval_request_id": requested["id"], "action_id": "aws.restrict_security_group_ingress"},
            headers=owner,
        )
        assert response.status_code == 202
        assert response.json()["status"] == "VERIFIED"
        assert response.json()["live_execution_disabled"] is False
        repeated = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch",
            json={"approval_request_id": requested["id"], "action_id": "aws.restrict_security_group_ingress"}, headers=owner,
        )
        assert repeated.json()["job_id"] == response.json()["job_id"]


def test_preview_is_evidence_grounded_and_execution_stays_disabled(monkeypatch):
    with _workflow_client(monkeypatch) as (app, client, calls, finding_id, email, _):
        headers = _auth(client, email, "analyst secure password")
        listed = client.get("/api/v1/aiml/findings", headers=headers)
        assert listed.status_code == 200
        assert listed.json()["items"][0]["database_finding_id"] == finding_id
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=headers,
        )
        assert response.status_code == 200
        payload = response.json()
        assert calls[0]["status"] == "misconfigured"
        assert payload["classification"]["status"] == "misconfigured"
        assert payload["retrieval"]["retrieved_kb_ids"] == ["SYNTHETIC-KB-AWS-001"]
        assert payload["recommendation"]["references"][0]["kb_id"] == "SYNTHETIC-KB-AWS-001"
        assert payload["impact_assessment"]["security_risk_reduction"]["category"] == "UNKNOWN"
        assert payload["execution_status"] == "not_executed"
        assert payload["execution_readiness"]["cloud_changes_performed"] is False
        with app.state.database.session() as db:
            assert db.query(ExecutionJob).count() == 0


@pytest.mark.parametrize(
    ("classification", "expected_status", "retrieval_count"),
    [
        ("compliant", "NOT_REQUIRED", 0),
        ("unknown", "RECOMMENDATION_UNAVAILABLE", 0),
        (None, "RECOMMENDATION_UNAVAILABLE", 0),
        ("unexpected-status", "RECOMMENDATION_UNAVAILABLE", 0),
    ],
)
def test_compliant_and_unknown_classifications_never_offer_actions(
    monkeypatch, classification, expected_status, retrieval_count,
):
    with _workflow_client(monkeypatch, classification=classification) as (_, client, calls, finding_id, email, _):
        headers = _auth(client, email, "analyst secure password")
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=headers,
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["workflow_status"] == expected_status
        assert payload["recommendation"] is None
        assert payload["retrieval"]["results"] == []
        assert payload["approval_request_allowed"] is False
        assert len(calls) == retrieval_count
        assert payload["cloud_changes_performed"] is False


def test_missing_provider_matched_recommendation_is_unavailable(monkeypatch):
    with _workflow_client(monkeypatch, records_override=[]) as (_, client, _, finding_id, email, _):
        headers = _auth(client, email, "analyst secure password")
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=headers,
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["workflow_status"] == "RECOMMENDATION_UNAVAILABLE"
        assert payload["recommendation"] is None
        assert payload["retrieval"]["results"] == []
        assert payload["approval_request_allowed"] is False
        assert payload["execution_status"] == "not_executed"


def test_approval_request_decision_ownership_and_no_execution(monkeypatch):
    with _workflow_client(monkeypatch) as (app, client, _, finding_id, owner_email, reviewer_email):
        owner_headers = _auth(client, owner_email, "analyst secure password")
        reviewer_headers = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=owner_headers,
        ).json()
        request_url = f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request"
        created = client.post(request_url, json={
            "remediation_id": preview["recommendation"]["remediation_id"],
        }, headers=owner_headers)
        assert created.status_code == 201
        request_id = created.json()["id"]
        approval_preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=reviewer_headers,
        )
        assert approval_preview.json()["approval_request"]["can_decide"] is True
        duplicate = client.post(request_url, json={
            "remediation_id": preview["recommendation"]["remediation_id"],
        }, headers=owner_headers)
        assert duplicate.status_code == 409
        assert client.get(
            f"/api/v1/aiml/approval-requests/{request_id}",
            headers=reviewer_headers,
        ).status_code == 200
        denied = client.post(
            f"/api/v1/aiml/approval-requests/{request_id}/approve",
            json={"reason": "Not authorized"},
            headers=owner_headers,
        )
        assert denied.status_code == 403
        approved = client.post(
            f"/api/v1/aiml/approval-requests/{request_id}/approve",
            json={"reason": "Synthetic independent review."},
            headers=reviewer_headers,
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "APPROVED"
        assert approved.json()["execution_status"] == "not_executed"
        assert approved.json()["cloud_changes_performed"] is False
        assert "Ready for execution in the next remediation stage" in approved.json()["execution_readiness"]
        second_request = client.post(request_url, json={
            "remediation_id": preview["recommendation"]["remediation_id"],
        }, headers=owner_headers)
        assert second_request.status_code == 201
        reject_url = f"/api/v1/aiml/approval-requests/{second_request.json()['id']}/reject"
        assert client.post(reject_url, json={}, headers=reviewer_headers).status_code == 422
        rejected = client.post(
            reject_url,
            json={"reason": "Synthetic review found an unresolved dependency."},
            headers=reviewer_headers,
        )
        assert rejected.status_code == 200
        assert rejected.json()["status"] == "REJECTED"
        assert rejected.json()["decisions"][0]["reason"] == "Synthetic review found an unresolved dependency."
        third_request = client.post(request_url, json={
            "remediation_id": preview["recommendation"]["remediation_id"],
        }, headers=owner_headers)
        assert third_request.status_code == 201
        cancelled = client.post(
            f"/api/v1/aiml/approval-requests/{third_request.json()['id']}/cancel",
            json={},
            headers=owner_headers,
        )
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "CANCELLED"
        fourth_request = client.post(request_url, json={
            "remediation_id": preview["recommendation"]["remediation_id"],
        }, headers=owner_headers)
        assert fourth_request.status_code == 201
        with app.state.database.session() as db:
            row = db.get(ApprovalRequest, fourth_request.json()["id"])
            row.expires_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
            db.commit()
        expired = client.get(
            f"/api/v1/aiml/approval-requests/{fourth_request.json()['id']}",
            headers=owner_headers,
        )
        assert expired.status_code == 200
        assert expired.json()["status"] == "EXPIRED"
        with app.state.database.session() as db:
            assert {row.status for row in db.query(ApprovalRequest).all()} == {
                "APPROVED", "REJECTED", "CANCELLED", "EXPIRED",
            }
            assert {row.decision for row in db.query(ApprovalDecision).all()} == {"APPROVED", "REJECTED"}
            assert db.query(ExecutionJob).count() == 0
            assert db.query(AuditEvent).count() >= 9


def test_safety_rejection_blocks_approval_and_resource_isolation(monkeypatch):
    with _workflow_client(monkeypatch, policy_decision="BLOCKED") as (app, client, _, finding_id, email, _):
        owner_headers = _auth(client, email, "analyst secure password")
        with app.state.database.session() as db:
            analyst_role = db.query(Role).filter_by(name="Security Analyst").one()
            outsider = User(
                issuer="local",
                subject="local:outsider",
                email="outsider@example.test",
                password_hash=hash_password("outsider secure password"),
                roles=[analyst_role],
            )
            db.add(outsider)
            db.commit()
        outsider_headers = _auth(client, "outsider@example.test", "outsider secure password")
        outsider_response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=outsider_headers,
        )
        assert outsider_response.status_code == 404
        preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={},
            headers=owner_headers,
        )
        assert preview.status_code == 200
        assert preview.json()["workflow_status"] == "SAFETY_REVIEW_REQUIRED"
        assert preview.json()["approval_request_allowed"] is False
        request = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request",
            json={"remediation_id": preview.json()["recommendation"]["remediation_id"]},
            headers=owner_headers,
        )
        assert request.status_code == 409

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
    CloudAccount,
    CloudProvider,
    CloudResource,
    ExecutionJob,
    RemediationAlternative,
    RemediationRecommendation,
    Role,
    SecurityFinding,
    User,
)
from spidy_backend.app.main import create_app


class FakeProvider:
    def execute(self, action_id, resource_id, parameters):
        return {"outcome": "succeeded", "execution_id": "fake-exec", "safe_reference": "fake://execution"}


class FakeRescan:
    def rescan(self, **kwargs):
        return {
            "finding_present": False,
            "evidence_confirmed": True,
            "provider_state_verified": True,
            "finding_id": kwargs["finding"].id,
            "resource_id": kwargs["resource_id"],
            "reference": "fake://scan",
        }


@contextmanager
def _completion_client(monkeypatch, provider_code="AWS", resource_type="Security Group"):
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
                issuer="local", subject="local:owner",
                email="owner@example.test",
                password_hash=hash_password("owner secure password"),
                roles=[analyst_role],
            )
            reviewer = User(
                issuer="local", subject="local:reviewer",
                email="reviewer@example.test",
                password_hash=hash_password("reviewer secure password"),
                roles=[admin_role],
            )
            provider = CloudProvider(code=provider_code, display_name=provider_code)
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
                resource_type=resource_type,
                resource_name="synthetic-public-ssh",
            )
            finding = SecurityFinding(
                cloud_account=account,
                cloud_resource=resource,
                source_scanner="synthetic-test",
                source_finding_id="synthetic-finding-001",
                rule_id="SYNTHETIC_PUBLIC_SSH",
                service="EC2",
                resource_type=resource_type,
                category="NETWORK",
                severity="HIGH",
                description="Synthetic inbound SSH exposure.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"synthetic": True},
            )
            db.add_all([account, resource, finding])
            db.commit()
            finding_id = finding.id

        retrieval_calls = []
        records = [{
            "provider": provider_code,
            "kb_id": f"SYNTHETIC-KB-{provider_code}-001",
            "source_type": "synthetic_fixture",
            "recommended_remediation": f"Restrict the synthetic {provider_code} rule.",
            "safety_checks": ["Confirm with service owner."],
            "preconditions": ["Confirm no dependent workload."],
            "verification_steps": ["Verify the rule is restricted."],
            "rollback_strategy": "Restore the prior rule after review.",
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
                    "predicted_classification": "misconfigured",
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
                "decision": "ELIGIBLE_FOR_APPROVAL",
                "errors": [],
                "warnings": [],
            },
        )
        yield app, client, finding_id, owner.email, reviewer.email


def _auth(client, email, password):
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_execution_without_approval_is_rejected(monkeypatch):
    """Dispatch with a PENDING (not APPROVED) approval request must be rejected."""
    with _completion_client(monkeypatch) as (app, client, finding_id, owner_email, _):
        owner = _auth(client, owner_email, "owner secure password")
        preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={}, headers=owner,
        ).json()
        remediation_id = preview["recommendation"]["remediation_id"]
        # Request approval but do NOT approve it -> status stays PENDING
        approval = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request",
            json={"remediation_id": remediation_id}, headers=owner,
        ).json()
        assert approval["status"] == "PENDING"
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch",
            json={"approval_request_id": approval["id"], "action_id": "aws.restrict_security_group_ingress"},
            headers=owner,
        )
        assert response.status_code == 409
        assert "not approved" in response.json()["detail"].lower()


def test_modified_parameters_after_approval_are_rejected(monkeypatch):
    """Dispatch after the remediation plan has been tampered with must be rejected."""
    with _completion_client(monkeypatch) as (app, client, finding_id, owner_email, reviewer_email):
        owner = _auth(client, owner_email, "owner secure password")
        reviewer = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={}, headers=owner,
        ).json()
        remediation_id = preview["recommendation"]["remediation_id"]
        approval = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request",
            json={"remediation_id": remediation_id}, headers=owner,
        ).json()
        request_id = approval["id"]
        # Approve first
        client.post(
            f"/api/v1/aiml/approval-requests/{request_id}/approve",
            json={"reason": "Independent review completed."}, headers=reviewer,
        )
        # Tamper with the plan after approval
        with app.state.database.session() as db:
            alternative = db.query(RemediationAlternative).one()
            alternative.plan_json = {**alternative.plan_json, "action_id": "aws.disable_s3_public_access"}
            db.commit()
        # Dispatch should reject due to fingerprint mismatch
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch",
            json={"approval_request_id": request_id, "action_id": "aws.restrict_security_group_ingress"},
            headers=owner,
        )
        assert response.status_code == 409
        assert "changed" in response.json()["detail"].lower() or "fingerprint" in response.json()["detail"].lower()


def test_invalid_resource_identifier_is_rejected_at_preview(monkeypatch):
    """A finding without a valid resource identity cannot enter remediation preview."""
    app = create_app(Settings(
        environment="test", database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32, gemini_api_key=None,
    ))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            analyst_role = Role(name="Security Analyst")
            owner = User(
                issuer="local", subject="local:owner",
                email="owner@example.test",
                password_hash=hash_password("owner secure password"),
                roles=[analyst_role],
            )
            provider = CloudProvider(code="AWS", display_name="AWS")
            db.add_all([owner, provider])
            db.flush()
            account = CloudAccount(
                provider=provider, external_account_id="synthetic-account",
                display_name="Test", environment="test",
                metadata_json={"_owner_key": f"user:{owner.id}"},
            )
            # Finding with NO cloud resource -> invalid resource identifier
            finding = SecurityFinding(
                cloud_account=account,
                cloud_resource=None,
                source_scanner="synthetic-test",
                source_finding_id="synthetic-finding-002",
                rule_id="SYNTHETIC_NO_RESOURCE",
                service="EC2",
                resource_type=None,
                category="NETWORK",
                severity="HIGH",
                description="Finding with no resource.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"synthetic": True},
            )
            db.add(account)
            db.add(finding)
            db.commit()
            finding_id = finding.id
            owner_email = owner.email
        owner = _auth(client, owner_email, "owner secure password")
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={}, headers=owner,
        )
        assert response.status_code == 409
        assert "resource_identity_missing" in response.json()["detail"]["code"]


def test_execution_status_retrieval(monkeypatch):
    """Execution status can be retrieved after a dispatch with an injected fake provider."""
    with _completion_client(monkeypatch) as (app, client, finding_id, owner_email, reviewer_email):
        owner = _auth(client, owner_email, "owner secure password")
        reviewer = _auth(client, reviewer_email, "reviewer secure password")
        preview = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/preview",
            json={}, headers=owner,
        ).json()
        remediation_id = preview["recommendation"]["remediation_id"]
        approval = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/approval-request",
            json={"remediation_id": remediation_id}, headers=owner,
        ).json()
        request_id = approval["id"]
        client.post(
            f"/api/v1/aiml/approval-requests/{request_id}/approve",
            json={"reason": "Independent review completed."}, headers=reviewer,
        )
        app.state.offline_execution_provider = FakeProvider()
        app.state.offline_rescan_adapter = FakeRescan()
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/remediation/dispatch",
            json={"approval_request_id": request_id, "action_id": "aws.restrict_security_group_ingress"},
            headers=owner,
        )
        assert response.status_code == 202
        job_id = response.json()["job_id"]
        # Retrieve execution status through the database
        with app.state.database.session() as db:
            job = db.get(ExecutionJob, job_id)
            assert job is not None
            assert job.status in {"SUCCEEDED", "VERIFIED", "VERIFICATION_PENDING", "REQUIRES_MANUAL_REVIEW"}
            assert job.idempotency_key is not None
            assert job.attempt_count >= 1


def test_unauthorized_remediation_request_without_auth():
    """A remediation request without authentication is rejected."""
    app = create_app(Settings(
        environment="test", database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32, gemini_api_key=None,
    ))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        response = client.post(
            "/api/v1/aiml/findings/some-finding-id/remediation/preview",
            json={},
        )
        assert response.status_code == 401
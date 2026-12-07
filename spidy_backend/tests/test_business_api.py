from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.security import hash_password
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import (
    AuditEvent,
    CloudAccount,
    CloudProvider,
    ExecutionJob,
    RemediationAlternative,
    Role,
    SecurityFinding,
    User,
)
from spidy_backend.app.main import create_app
from spidy_backend.app.api.v1.business import _verify_audit_chain


def test_auth_and_empty_dashboard_business_routes():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            admin_role = Role(name="Admin")
            admin = User(issuer="local", subject="local:admin@example.test", email="admin@example.test", password_hash=hash_password("a secure password"), roles=[admin_role])
            db.add(admin); db.commit()
        assert client.post("/api/v1/auth/login", json={"email":"admin@example.test","password":"wrong password"}).status_code == 401
        token = client.post("/api/v1/auth/login", json={"email":"admin@example.test","password":"a secure password"}).json()["access_token"]
        headers={"Authorization":"Bearer " + token}
        assert client.get("/api/v1/auth/me",headers=headers).status_code == 200
        assert client.get("/api/v1/dashboard/overview",headers=headers).json()["findings_total"] == 0
        assert client.get("/api/v1/audit-logs",headers=headers).status_code == 200


def test_unauthenticated_business_route_is_rejected():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        assert client.get("/api/v1/findings").status_code == 401


def test_new_dashboard_empty_states_are_database_derived():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            role=Role(name="Admin"); user=User(issuer="local",subject="local:a",email="a@test",password_hash=hash_password("a secure password"),roles=[role]); db.add(user); db.commit()
        token=client.post("/api/v1/auth/login",json={"email":"a@test","password":"a secure password"}).json()["access_token"]
        h={"Authorization":"Bearer "+token}
        assert client.get("/api/v1/dashboard/findings-trend",headers=h).json()==[]
        assert client.get("/api/v1/dashboard/provider-summary",headers=h).json()==[]


def test_public_registration_is_disabled_by_default():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        response = client.post("/api/v1/auth/register", json={
            "email": "new-user@example.test",
            "password": "a long secure password",
            "display_name": "New User",
        })
        assert response.status_code == 403


def test_expired_or_malformed_tokens_are_rejected():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        response = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer expired.invalid.token"})
        assert response.status_code == 401


def test_security_headers_are_present():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        response = client.get("/")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_remediation_validation_approval_and_audit_chain_are_fail_closed():
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        aiml_enabled=False,
    ))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            admin_role = Role(name="Admin")
            requester = User(
                issuer="local", subject="local:requester",
                email="requester@example.test",
                password_hash=hash_password("requester secure password"),
                roles=[admin_role],
            )
            reviewer = User(
                issuer="local", subject="local:reviewer",
                email="reviewer@example.test",
                password_hash=hash_password("reviewer secure password"),
                roles=[admin_role],
            )
            provider = CloudProvider(code="AWS", display_name="Amazon Web Services")
            account = CloudAccount(
                provider=provider,
                external_account_id="123456789012",
                display_name="Test account",
                environment="development",
            )
            finding = SecurityFinding(
                cloud_account=account,
                source_scanner="test",
                source_finding_id="test-finding-1",
                rule_id="S3_PUBLIC_ACCESS",
                service="S3",
                resource_type="Bucket",
                category="STORAGE",
                severity="HIGH",
                description="Public bucket access detected.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={},
            )
            db.add_all([requester, reviewer, provider, account, finding])
            db.commit()
            finding_id = finding.id
        requester_token = client.post("/api/v1/auth/login", json={
            "email": "requester@example.test", "password": "requester secure password",
        }).json()["access_token"]
        reviewer_token = client.post("/api/v1/auth/login", json={
            "email": "reviewer@example.test", "password": "reviewer secure password",
        }).json()["access_token"]
        requester_headers = {"Authorization": f"Bearer {requester_token}"}
        reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
        plan = {
            "provider": "AWS",
            "resource_id": "arn:aws:s3:::test-bucket",
            "steps": ["Review access policy and prepare a scoped change for human review."],
            "comparison": {
                "recommended_alternative_id": "option-1",
                "alternatives": [{"alternative_id": "option-1", "eligible": True}],
            },
        }
        created = client.post("/api/v1/remediations", json={
            "finding_id": finding_id,
            "recommendation_text": "Review and restrict access after owner confirmation.",
            "plan": plan,
        }, headers=requester_headers)
        assert created.status_code == 201
        remediation_id = created.json()["id"]

        validation = client.post(
            f"/api/v1/remediations/{remediation_id}/validate",
            headers=requester_headers,
        )
        assert validation.status_code == 200
        assert validation.json()["decision"] == "ELIGIBLE_FOR_APPROVAL"
        assert len(validation.json()["plan_fingerprint"]) == 64
        assert validation.json()["execution_allowed"] is False

        approval = client.post("/api/v1/approval-requests", json={
            "remediation_id": remediation_id,
        }, headers=requester_headers)
        assert approval.status_code == 201
        request_id = approval.json()["id"]
        assert approval.json()["plan_fingerprint"] == validation.json()["plan_fingerprint"]

        self_decision = client.post(
            f"/api/v1/approval-requests/{request_id}/approve",
            json={"reason": "reviewed"},
            headers=requester_headers,
        )
        assert self_decision.status_code == 403
        with app.state.database.session() as db:
            alternative = db.query(RemediationAlternative).one()
            alternative.plan_json = {**alternative.plan_json, "steps": ["tampered after approval request"]}
            db.commit()
        stale_decision = client.post(
            f"/api/v1/approval-requests/{request_id}/approve",
            json={"reason": "independent review"},
            headers=reviewer_headers,
        )
        assert stale_decision.status_code == 409
        with app.state.database.session() as db:
            alternative = db.query(RemediationAlternative).one()
            alternative.plan_json = plan
            db.commit()
        approved = client.post(
            f"/api/v1/approval-requests/{request_id}/approve",
            json={"reason": "Independent review completed."},
            headers=reviewer_headers,
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "APPROVED"

        dry_run = client.post(
            f"/api/v1/remediations/{remediation_id}/dry-run",
            headers=requester_headers,
        )
        assert dry_run.status_code == 202
        assert dry_run.json()["status"] == "DISABLED"
        assert dry_run.json()["cloud_changes_performed"] is False
        with app.state.database.session() as db:
            assert db.query(ExecutionJob).count() == 0
            assert _verify_audit_chain(db) is True
            assert db.query(AuditEvent).count() >= 4


def test_approval_is_rejected_without_current_policy_validation():
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        aiml_enabled=False,
    ))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            role = Role(name="Admin")
            user = User(
                issuer="local", subject="local:approver",
                email="approver@example.test",
                password_hash=hash_password("approver secure password"),
                roles=[role],
            )
            provider = CloudProvider(code="AWS", display_name="AWS")
            account = CloudAccount(provider=provider, external_account_id="123", display_name="Test")
            finding = SecurityFinding(
                cloud_account=account,
                source_scanner="test",
                source_finding_id="unvalidated-finding",
                rule_id="TEST",
                category="IAM",
                severity="HIGH",
                description="Test finding.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={},
            )
            db.add_all([user, provider, account, finding])
            db.commit()
            finding_id = finding.id
        token = client.post("/api/v1/auth/login", json={
            "email": "approver@example.test", "password": "approver secure password",
        }).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        created = client.post("/api/v1/remediations", json={
            "finding_id": finding_id,
            "plan": {"provider": "AWS", "resource_id": "resource-1", "steps": ["review"]},
        }, headers=headers)
        assert created.status_code == 201
        response = client.post("/api/v1/approval-requests", json={
            "remediation_id": created.json()["id"],
        }, headers=headers)
        assert response.status_code == 409

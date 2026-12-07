import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy import select

from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.security import hash_password
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import (
    AnalysisRun,
    CloudAccount,
    CloudProvider,
    Role,
    SecurityFinding,
    User,
)
from spidy_backend.app.main import create_app
from spidy_backend.app.aiml.finding_adapter import (
    FindingAdapterError,
    normalize_scanner_finding,
    redact_sensitive,
)
from spidy_backend.app.aiml.finding_analysis_service import (
    model_finding_input,
)


def _app():
    return create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
    ))


def _login(client, app, email):
    Base.metadata.create_all(app.state.database.engine)
    with app.state.database.session() as db:
        role = db.scalar(select(Role).where(Role.name == "Security Analyst"))
        if role is None:
            role = Role(name="Security Analyst")
        user = User(
            issuer="local",
            subject=f"local:{email}",
            email=email,
            password_hash=hash_password("a secure password"),
            roles=[role],
        )
        db.add(user)
        db.commit()
        user_id = user.id
    token = client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "a secure password",
    }).json()["access_token"]
    return user_id, {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize(
    ("cloud", "resource_type"),
    [
        ("AWS", "SecurityGroup"),
        ("AZURE", "NetworkSecurityGroup"),
        ("GCP", "Firewall"),
    ],
)
def test_normalizes_aws_azure_gcp_findings(cloud, resource_type):
    normalized = normalize_scanner_finding({
        "finding_id": f"{cloud}-finding-1",
        "cloud": cloud,
        "resource_id": "resource-1",
        "resource_type": resource_type,
        "title": "Public network exposure",
        "description": "An external rule allows access.",
        "severity": "high",
        "evidence": {"source_cidr": "0.0.0.0/0"},
    })
    assert normalized["cloud_provider"] == cloud
    assert normalized["severity"] == "HIGH"
    assert normalized["resource_type"] == resource_type
    assert normalized["configuration_evidence"]["source_cidr"] == "0.0.0.0/0"


def test_normalizer_handles_missing_optional_fields_and_invalid_input():
    normalized = normalize_scanner_finding({
        "finding_id": "missing-options",
        "provider": "AWS",
        "resource_id": "bucket-1",
        "resource_type": "S3Bucket",
        "finding": "Bucket is public",
    })
    assert normalized["account_id"] == ""
    assert normalized["current_value"] == ""
    assert normalized["configuration_evidence"] == {}
    with pytest.raises(FindingAdapterError):
        normalize_scanner_finding({"provider": "AWS"})
    with pytest.raises(FindingAdapterError):
        normalize_scanner_finding([])


def test_secret_redaction_is_recursive_and_preserves_structure():
    evidence = redact_sensitive({
        "password": "hunter2",
        "authorization": "Bearer abc123",
        "nested": {
            "api_key": "sk-secret",
            "cidr": "0.0.0.0/0",
        },
    })
    assert evidence["password"] == "[REDACTED]"
    assert evidence["authorization"] == "[REDACTED]"
    assert evidence["nested"]["api_key"] == "[REDACTED]"
    assert evidence["nested"]["cidr"] == "0.0.0.0/0"


def test_model_finding_input_is_supported_without_scanner_text_execution():
    normalized = normalize_scanner_finding({
        "finding_id": "network-1",
        "cloud": "AZURE",
        "resource_id": "nsg-1",
        "resource_type": "NetworkSecurityGroup",
        "finding": "Public SSH exposure",
        "description": "Ingress allows 0.0.0.0/0",
        "severity": "HIGH",
        "evidence": {"port": 22},
        "finding_type": "NETWORK",
    })
    model_input = model_finding_input(normalized)
    assert model_input["provider"] == "AZURE"
    assert model_input["service"] == "NETWORK"
    assert model_input["resource_type"] == "NetworkSecurityGroup"
    assert model_input["public_access"] is True
    assert model_input["internet_facing"] is True


def test_persisted_analysis_api_is_owner_scoped_and_deduplicated():
    app = _app()
    with TestClient(app) as client:
        owner_id, owner_headers = _login(client, app, "owner@example.test")
        other_id, other_headers = _login(client, app, "other@example.test")

        with app.state.database.session() as db:
            aws = CloudProvider(code="AWS", display_name="Amazon Web Services")
            owner_account = CloudAccount(
                provider=aws,
                external_account_id="123456789012",
                display_name="Owner account",
                metadata_json={"_owner_key": f"user:{owner_id}"},
            )
            finding = SecurityFinding(
                cloud_account=owner_account,
                source_scanner="network",
                source_finding_id="NET-001:sg-owner",
                rule_id="NET-001",
                service="EC2",
                resource_type="SecurityGroup",
                category="NETWORK",
                severity="HIGH",
                description="Security group allows public SSH.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"source_cidr": "0.0.0.0/0", "port": 22},
            )
            db.add_all([aws, owner_account, finding])
            db.commit()
            finding_id = finding.id

        hidden = client.post(
            f"/api/v1/aiml/findings/{finding_id}/analyze",
            headers=other_headers,
        )
        assert hidden.status_code == 404

        first = client.post(
            f"/api/v1/aiml/findings/{finding_id}/analyze",
            headers=owner_headers,
        )
        assert first.status_code == 202, first.text
        assert first.json()["execution_status"] == "not_executed"
        assert first.json()["classification"] is not None
        assert first.json()["risk_assessment"]["synthetic_risk_score"] >= 0

        second = client.post(
            f"/api/v1/aiml/findings/{finding_id}/analyze",
            headers=owner_headers,
        )
        assert second.status_code == 202

        with app.state.database.session() as db:
            runs = list(db.scalars(
                select(AnalysisRun).where(AnalysisRun.finding_id == finding_id)
            ))
            assert len(runs) == 1
            assert runs[0].status == "COMPLETED"

        latest = client.get(
            f"/api/v1/aiml/findings/{finding_id}/analysis",
            headers=owner_headers,
        )
        assert latest.status_code == 200
        assert latest.json()["classification"] is not None
        status = client.get(
            f"/api/v1/aiml/findings/{finding_id}/analysis/status",
            headers=owner_headers,
        )
        assert status.status_code == 200
        assert status.json()["status"] == "COMPLETED"
        assert status.json()["execution_status"] == "not_executed"


def test_missing_iam_engineered_profile_skips_iam_prediction():
    app = _app()
    with TestClient(app) as client:
        owner_id, headers = _login(client, app, "iam-owner@example.test")
        with app.state.database.session() as db:
            provider = CloudProvider(code="AWS", display_name="Amazon Web Services")
            account = CloudAccount(
                provider=provider,
                external_account_id="111111111111",
                display_name="IAM account",
                metadata_json={"_owner_key": f"user:{owner_id}"},
            )
            finding = SecurityFinding(
                cloud_account=account,
                source_scanner="iam",
                source_finding_id="IAM-004:iam-user/admin",
                rule_id="IAM-004",
                service="IAM",
                resource_type="IAMUser",
                category="IAM Security",
                severity="CRITICAL",
                description="AdministratorAccess is directly attached.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"policy": "AdministratorAccess"},
            )
            db.add_all([provider, account, finding])
            db.commit()
            finding_id = finding.id

        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/analyze",
            headers=headers,
        )
        assert response.status_code == 202, response.text
        assert response.json()["iam_prediction"] is None
        assert any(
            "engineered IAM feature" in warning
            for warning in response.json()["warnings"]
        )


def test_valid_engineered_iam_profile_runs_iam_prediction():
    app = _app()
    with TestClient(app) as client:
        owner_id, headers = _login(client, app, "iam-valid@example.test")
        with app.state.database.session() as db:
            provider = CloudProvider(code="AWS", display_name="Amazon Web Services")
            account = CloudAccount(
                provider=provider,
                external_account_id="222222222222",
                display_name="IAM account",
                metadata_json={"_owner_key": f"user:{owner_id}"},
            )
            finding = SecurityFinding(
                cloud_account=account,
                source_scanner="iam",
                source_finding_id="IAM-004:valid-profile",
                rule_id="IAM-004",
                service="IAM",
                resource_type="IAMRole",
                category="IAM Security",
                severity="CRITICAL",
                description="An IAM role has broad administrative permissions.",
                status="OPEN",
                detected_at=datetime.now(timezone.utc),
                evidence_json={"administrator_access": True},
            )
            db.add_all([provider, account, finding])
            db.commit()
            finding_id = finding.id

        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/analyze",
            headers=headers,
            json={
                "iam_profile": {
                    "entity_type": "role",
                    "environment": "prod",
                    "profile": {
                        "num_statements": 2,
                        "num_allow": 2,
                        "num_deny": 0,
                        "has_wildcard_action": True,
                        "has_wildcard_resource": True,
                        "has_full_admin": True,
                        "has_public_principal": False,
                        "has_passrole_wildcard": True,
                        "priv_esc_action_count": 2,
                        "has_mfa_condition": False,
                        "has_ip_condition": False,
                        "has_encryption_condition": False,
                        "num_conditions": 0,
                        "uses_notaction": False,
                        "total_action_count": 100,
                        "cross_account_trust": False,
                        "mfa_enabled": True,
                        "access_key_age_days": 30,
                        "is_prod": True,
                    },
                }
            },
        )
        assert response.status_code == 202, response.text
        assert response.json()["iam_prediction"] is not None
        assert response.json()["iam_prediction"]["predicted_classification"] in {
            "misconfigured",
            "compliant",
        }

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from fastapi import Depends
from fastapi.testclient import TestClient

from spidy_backend.app.core.config import Settings
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import ApprovalRequest, AuditEvent, CloudAccount, CloudProvider, Incident, RemediationAlternative, RemediationRecommendation, SecurityFinding
from spidy_backend.app.db.repositories import ApprovalRepository, AuditRepository, FindingRepository, IncidentRepository
from spidy_backend.app.db.session import DatabaseManager
from spidy_backend.app.api.deps import get_db
from spidy_backend.app.main import create_app


@pytest.fixture
def database():
    manager = DatabaseManager(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:"))
    manager.initialize()
    Base.metadata.create_all(manager.engine)
    yield manager
    Base.metadata.drop_all(manager.engine)
    manager.dispose()


def seed_finding(session):
    provider = CloudProvider(code="AWS", display_name="Amazon Web Services")
    session.add(provider); session.flush()
    account = CloudAccount(provider_id=provider.id, external_account_id="123456789012", display_name="test")
    session.add(account); session.flush()
    finding = SecurityFinding(cloud_account_id=account.id, source_scanner="iam", source_finding_id="IAM-001:user", rule_id="IAM-001", category="IAM", severity="HIGH", description="MFA missing", detected_at=datetime.now(timezone.utc))
    session.add(finding); session.flush()
    return finding


def test_engine_session_and_connection(database):
    assert database.check_connection() is True
    with database.session() as session:
        assert session is not None


def test_test_database_url_is_isolated_from_runtime_database_url():
    settings = Settings(
        environment="test",
        database_url="sqlite+pysqlite:///runtime.db",
        test_database_url="sqlite+pysqlite:///:memory:",
    )
    assert settings.database_dsn == "sqlite+pysqlite:///:memory:"


def test_invalid_engine_configuration_is_reported_without_secret_leakage():
    manager = DatabaseManager(Settings(environment="test", database_url="unknown-driver://user:secret@host/db"))
    manager.initialize()
    assert manager.engine is None
    assert manager.check_connection() is False
    assert manager.last_error == "Database initialization failed."


def test_relationship_mappings_link_the_primary_persistence_path(database):
    with database.session() as session:
        finding = seed_finding(session)
        recommendation = RemediationRecommendation(finding_id=finding.id, recommendation_text="Review")
        session.add(recommendation)
        session.flush()
        alternative = RemediationAlternative(recommendation_id=recommendation.id, alternative_key="A", plan_json={})
        session.add(alternative)
        session.flush()
        request = ApprovalRequest(alternative_id=alternative.id, status="PENDING", plan_fingerprint="abc", expires_at=datetime.now(timezone.utc))
        session.add(request)
        session.commit()
        assert finding.recommendations == [recommendation]
        assert recommendation.alternatives == [alternative]
        assert alternative.approvals == [request]


def test_request_scoped_session_dependency_closes_cleanly():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:"))

    @app.get("/database-dependency-probe")
    def database_dependency_probe(session=Depends(get_db)):
        assert session.execute(text("SELECT 1")).scalar() == 1
        return {"ok": True}

    with TestClient(app) as client:
        assert client.get("/database-dependency-probe").json() == {"ok": True}


def test_readiness_checks_a_real_configured_database_connection():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:"))
    with TestClient(app) as client:
        response = client.get("/api/v1/health/ready")
    assert response.status_code == 200
    assert response.json()["components"]["database"]["status"] == "ready"


def test_finding_repository_filter_pagination_and_unique_constraint(database):
    with database.session() as session:
        finding = seed_finding(session)
        session.commit()
        page = FindingRepository(session).page(status="OPEN", severity="HIGH", limit=1)
        assert [item.id for item in page] == [finding.id]
        duplicate = SecurityFinding(cloud_account_id=finding.cloud_account_id, source_scanner="iam", source_finding_id="IAM-001:user", rule_id="IAM-001", category="IAM", severity="HIGH", description="duplicate", detected_at=datetime.now(timezone.utc))
        session.add(duplicate)
        with pytest.raises(IntegrityError): session.commit()
        session.rollback()


def test_incident_approval_audit_and_transaction_rollback(database):
    with database.session() as session:
        finding = seed_finding(session)
        incident = IncidentRepository(session).create(Incident(incident_number="INC-0001", title="Investigate", priority="P1", severity="HIGH", status="OPEN"))
        recommendation = RemediationRecommendation(finding_id=finding.id, recommendation_text="Review", retrieval_metadata_json={})
        session.add(recommendation); session.flush()
        alternative = RemediationAlternative(recommendation_id=recommendation.id, alternative_key="A", plan_json={})
        session.add(alternative); session.flush()
        request = ApprovalRepository(session).add(ApprovalRequest(alternative_id=alternative.id, status="PENDING", plan_fingerprint="abc", expires_at=datetime.now(timezone.utc)))
        event = AuditRepository(session).add(AuditEvent(action="incident.created", entity_type="incident", entity_id=incident.id, correlation_id="test-request"))
        session.commit()
        assert request.id and event.id
        IncidentRepository(session).update_status(incident, "RESOLVED", "done")
        session.rollback()
        session.refresh(incident)
        assert incident.status == "OPEN"

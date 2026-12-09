from __future__ import annotations

import hmac
import logging
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from spidy_backend.app.core import config as config_module
from spidy_backend.app.core.config import Settings, get_settings
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import ApprovalRequest, AuditEvent, CloudAccount, CloudProvider, Incident, RemediationAlternative, RemediationRecommendation, SecurityFinding
from spidy_backend.app.db.repositories import ApprovalRepository, AuditRepository, FindingRepository, IncidentRepository
from spidy_backend.app.db.session import DatabaseManager
from spidy_backend.app.api.deps import get_db
from spidy_backend.app.main import create_app


def test_backend_env_file_path_is_independent_of_working_directory():
    expected = Path(config_module.__file__).resolve().parents[2] / ".env"
    assert config_module.BACKEND_ENV_FILE == expected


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


def test_get_settings_loads_backend_env_file_without_exposing_credentials(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    synthetic_password = "test:password@with/special#characters"
    env_file.write_text(
        "\n".join((
            "SPIDY_DB_HOST=127.0.0.1",
            "SPIDY_DB_PORT=3307",
            "SPIDY_DB_NAME=spidy_test",
            "SPIDY_DB_USER=test_user",
            f'SPIDY_DB_PASSWORD="{synthetic_password}"',
        )),
        encoding="utf-8",
    )
    for name in (
        "SPIDY_DATABASE_URL", "SPIDY_DB_HOST", "SPIDY_DB_PORT",
        "SPIDY_DB_NAME", "SPIDY_DB_USER", "SPIDY_DB_PASSWORD",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SPIDY_DB_PORT", "3308")
    monkeypatch.setattr(config_module, "BACKEND_ENV_FILE", env_file)
    get_settings.cache_clear()
    try:
        settings = get_settings()
    finally:
        get_settings.cache_clear()

    parsed = make_url(settings.database_dsn)
    assert settings.database_configured is True
    assert parsed.drivername == "mysql+pymysql"
    assert parsed.host == "127.0.0.1"
    assert parsed.port == 3308
    assert parsed.database == "spidy_test"
    assert parsed.username == "test_user"
    assert hmac.compare_digest(parsed.password or "", synthetic_password)


def test_missing_and_partial_database_configuration_are_distinguished():
    missing = Settings(_env_file=None)
    assert missing.database_configured is False
    assert missing.database_configuration_status == "not_configured"
    assert missing.database_dsn is None

    partial = Settings(_env_file=None, db_host="127.0.0.1")
    assert partial.database_configured is False
    assert partial.database_configuration_status == "misconfigured"
    with pytest.raises(ValueError, match="must be configured together"):
        _ = partial.database_dsn


def test_invalid_engine_configuration_is_reported_without_secret_leakage():
    manager = DatabaseManager(Settings(environment="test", database_url="unknown-driver://user:secret@host/db"))
    manager.initialize()
    assert manager.engine is None
    assert manager.check_connection() is False
    assert manager.last_error == "Database initialization failed."


def test_partial_database_configuration_does_not_crash_startup():
    manager = DatabaseManager(Settings(_env_file=None, db_host="127.0.0.1"))
    manager.initialize()
    assert manager.engine is None
    assert manager.session_factory is None
    assert manager.last_error == "Database configuration is incomplete."
    assert manager.check_connection() is False


def test_connection_failure_logs_are_sanitized(caplog):
    class FailedEngine:
        def connect(self):
            connection = MagicMock()
            connection.__enter__.side_effect = OperationalError(
                "SELECT 1", {}, RuntimeError("synthetic-password-value")
            )
            return connection

    manager = DatabaseManager(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        _env_file=None,
    ))
    manager.initialize()
    manager.engine = FailedEngine()
    with caplog.at_level(logging.WARNING, logger="spidy_backend.database"):
        assert manager.check_connection() is False
    assert manager.last_error == "Database connectivity check failed."
    assert "synthetic-password-value" not in caplog.text


def test_health_reports_configured_but_unavailable_database_without_secrets(monkeypatch):
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        _env_file=None,
    ))
    with TestClient(app) as client:
        monkeypatch.setattr(app.state.database, "check_connection", lambda: False)
        health = client.get("/api/v1/health")
        readiness = client.get("/api/v1/health/ready")
    assert health.status_code == 200
    assert health.json()["components"]["database"]["status"] == "unavailable"
    assert readiness.status_code == 503
    assert readiness.json()["components"]["database"]["status"] == "unavailable"
    assert "password" not in health.text.lower()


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


def test_request_scoped_session_dependency_closes_cleanly(monkeypatch):
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:"))
    closed_sessions = set()
    request_sessions = []
    original_close = Session.close

    def track_close(session, *args, **kwargs):
        closed_sessions.add(id(session))
        return original_close(session, *args, **kwargs)

    monkeypatch.setattr(Session, "close", track_close)

    @app.get("/database-dependency-probe")
    def database_dependency_probe(session=Depends(get_db)):
        request_sessions.append(session)
        assert session.execute(text("SELECT 1")).scalar() == 1
        return {"ok": True}

    with TestClient(app) as client:
        assert client.get("/database-dependency-probe").json() == {"ok": True}
    assert len(request_sessions) == 1
    assert id(request_sessions[0]) in closed_sessions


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

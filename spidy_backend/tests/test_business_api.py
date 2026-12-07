from __future__ import annotations

from fastapi.testclient import TestClient

from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.security import hash_password
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import Role, User
from spidy_backend.app.main import create_app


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

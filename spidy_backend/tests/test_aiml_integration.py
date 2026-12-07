from fastapi.testclient import TestClient
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import Role, User
from spidy_backend.app.core.security import hash_password

from spidy_backend.app.core.config import Settings
from spidy_backend.app.main import create_app


FINDING = {
    "provider": "AWS", "service": "EC2", "resource_type": "Security Group",
    "finding_title": "Public SSH", "finding_description": "Ingress allows 0.0.0.0/0",
    "observed_pattern": "TCP 22", "evidence": {}, "public_access": True,
    "internet_accessible": True, "encryption_enabled": True, "logging_enabled": True,
    "mfa_enforced": True, "least_privilege_enforced": True, "sensitive_data_present": False,
    "production_environment": False, "exploitability_1_to_5": 4,
    "asset_criticality_1_to_5": 3, "attack_path_reachable": True,
    "finding_category": "NETWORK", "internet_facing": True, "privilege_level": "low",
    "data_sensitivity_1_to_5": 2, "backup_enabled": True,
}


def test_registry_and_advisory_aiml_endpoints():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            role = Role(name="Admin")
            user = User(issuer="local", subject="local:aiml-admin", email="aiml-admin@example.test", password_hash=hash_password("a secure password"), roles=[role])
            db.add(user); db.commit()
        token = client.post("/api/v1/auth/login", json={"email":"aiml-admin@example.test","password":"a secure password"}).json()["access_token"]
        headers = {"Authorization":"Bearer "+token}
        status = client.get("/api/v1/aiml/status", headers=headers).json()
        assert status["available"] is True
        cspm = client.post("/api/v1/aiml/predict/cspm", json=FINDING, headers=headers)
        assert cspm.status_code == 200
        assert cspm.json()["execution_status"] == "not_executed"
        risk = client.post("/api/v1/aiml/assess-risk", json=FINDING, headers=headers)
        assert risk.status_code == 200
        iam = client.post("/api/v1/aiml/predict/iam", json={
            "entity_type": "role", "environment": "prod", "profile": {
                "num_statements": 2, "num_allow": 2, "num_deny": 0,
                "has_wildcard_action": False, "has_wildcard_resource": False,
                "has_full_admin": False, "has_public_principal": False,
                "has_passrole_wildcard": False, "priv_esc_action_count": 0,
                "has_mfa_condition": True, "has_ip_condition": True,
                "has_encryption_condition": True, "num_conditions": 3,
                "uses_notaction": False, "total_action_count": 4,
                "cross_account_trust": False, "mfa_enabled": True,
                "access_key_age_days": 0, "is_prod": True,
            },
        }, headers=headers)
        assert iam.status_code == 200
        analysis = client.post("/api/v1/aiml/analyze", json=FINDING, headers=headers)
        assert analysis.status_code == 200
        assert "retrieval" in analysis.json()["result"]
        retrieval = client.post("/api/v1/aiml/retrieve-remediation", json=FINDING, headers=headers)
        assert retrieval.status_code == 200


def test_unavailable_registry_never_fabricates_prediction():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_model_dir="missing-models"))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        with app.state.database.session() as db:
            role = Role(name="Admin")
            user = User(issuer="local", subject="local:aiml-admin", email="aiml-admin@example.test", password_hash=hash_password("a secure password"), roles=[role])
            db.add(user); db.commit()
        token = client.post("/api/v1/auth/login", json={"email":"aiml-admin@example.test","password":"a secure password"}).json()["access_token"]
        headers = {"Authorization":"Bearer "+token}
        assert client.get("/api/v1/aiml/status", headers=headers).json()["available"] is False
        assert client.post("/api/v1/aiml/predict/cspm", json=FINDING, headers=headers).status_code == 503


def test_aiml_routes_require_authentication():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        assert client.get("/api/v1/aiml/status").status_code == 401
        assert client.post("/api/v1/aiml/predict/cspm", json=FINDING).status_code == 401

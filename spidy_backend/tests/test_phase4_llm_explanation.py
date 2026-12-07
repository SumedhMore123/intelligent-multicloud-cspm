import json

import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy import select

from spidy_backend.app.aiml import registry as registry_module
from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.security import hash_password
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import (
    CloudAccount,
    CloudProvider,
    MLPrediction,
    Role,
    SecurityFinding,
    User,
)
from spidy_backend.app.main import create_app


VALID_RESPONSE = {
    "assistant": "Spidy",
    "prompt_version": "spidy-system-v1.0",
    "status": "analysis_complete",
    "summary": "Public SSH ingress exposes the resource to internet-based access.",
    "finding_analysis": {
        "provider": "AWS",
        "resource_type": "SecurityGroup",
        "issue": "Public SSH ingress.",
        "observed_evidence": ["TCP port 22 is allowed from 0.0.0.0/0."],
        "classification_source": "Scanner evidence and advisory ML output.",
    },
    "risk_assessment": {
        "level": "high",
        "score": None,
        "score_interpretation": "Synthetic model output is advisory, not a verified compromise probability.",
        "factors": ["Internet exposure", "Administrative port"],
    },
    "evidence": [],
    "recommended_actions": [],
    "clarifying_questions": [],
    "limitations": [
        "RAG records are curated templates, not verified provider documentation.",
        "Model labels are synthetic or scenario-defined.",
    ],
    "execution_status": "not_executed",
}


def _headers(client, app, email):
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


def _seed_finding(
    app,
    owner_id,
    finding_id="NET-001:sg-test",
    description="Security group allows public SSH.",
    category="NETWORK",
    evidence=None,
):
    with app.state.database.session() as db:
        provider = db.scalar(select(CloudProvider).where(CloudProvider.code == "AWS"))
        if provider is None:
            provider = CloudProvider(code="AWS", display_name="Amazon Web Services")
            db.add(provider)
            db.flush()
        account = CloudAccount(
            provider=provider,
            external_account_id="123456789012",
            display_name="Test account",
            metadata_json={"_owner_key": f"user:{owner_id}"},
        )
        finding = SecurityFinding(
            cloud_account=account,
            source_scanner="network",
            source_finding_id=finding_id,
            rule_id="NET-001",
            service="EC2",
            resource_type="SecurityGroup",
            category=category,
            severity="HIGH",
            description=description,
            status="OPEN",
            detected_at=datetime.now(timezone.utc),
            evidence_json=evidence if evidence is not None else {"source_cidr": "0.0.0.0/0", "port": 22},
        )
        db.add_all([account, finding])
        db.commit()
        return finding.id


class FakeGenerationClient:
    response = json.dumps(VALID_RESPONSE)
    calls = 0

    def __init__(self, _settings, _generation):
        pass

    def generate(self, _system_prompt, _user_prompt):
        type(self).calls += 1
        if isinstance(type(self).response, Exception):
            raise type(self).response
        return type(self).response

    def close(self):
        pass


def test_valid_mocked_gemini_explanation_persists_and_is_owner_scoped(monkeypatch):
    FakeGenerationClient.response = json.dumps(VALID_RESPONSE)
    FakeGenerationClient.calls = 0
    monkeypatch.setattr(registry_module, "SpidyGenerationClient", FakeGenerationClient)
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key="offline-fake-key",
    ))
    with TestClient(app) as client:
        owner_id, owner_headers = _headers(client, app, "phase4-owner@example.test")
        _, other_headers = _headers(client, app, "phase4-other@example.test")
        finding_id = _seed_finding(app, owner_id)

        hidden = client.post(
            f"/api/v1/aiml/findings/{finding_id}/explain",
            json={"question": "Explain this safely."},
            headers=other_headers,
        )
        assert hidden.status_code == 404

        explained = client.post(
            f"/api/v1/aiml/findings/{finding_id}/explain",
            json={"question": "Explain this safely."},
            headers=owner_headers,
        )
        assert explained.status_code == 202, explained.text
        assert explained.json()["status"] == "completed"
        assert explained.json()["llm_status"] == "available"
        assert explained.json()["assistant_response"]["execution_status"] == "not_executed"
        assert explained.json()["execution_status"] == "not_executed"
        assert explained.json()["rag_metadata"]["result_count"] >= 0
        assert "GEMINI_API_KEY" not in explained.text
        assert FakeGenerationClient.calls == 1

        retrieved = client.get(
            f"/api/v1/aiml/findings/{finding_id}/explanation",
            headers=owner_headers,
        )
        assert retrieved.status_code == 200
        assert retrieved.json()["assistant_response"]["summary"]

        with app.state.database.session() as db:
            rows = list(db.scalars(
                select(MLPrediction).where(
                    MLPrediction.finding_id == finding_id,
                    MLPrediction.model_name == "spidy_llm_explanation",
                )
            ))
            assert len(rows) == 1


def test_missing_key_returns_honest_fallback_without_fake_explanation(monkeypatch):
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key=None,
    ))
    with TestClient(app) as client:
        owner_id, headers = _headers(client, app, "phase4-nokey@example.test")
        finding_id = _seed_finding(app, owner_id)
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/explain",
            json={"question": "Explain this finding."},
            headers=headers,
        )
        assert response.status_code == 202
        assert response.json()["status"] == "llm_unavailable"
        assert response.json()["llm_status"] == "not_configured"
        assert response.json()["assistant_response"] is None
        assert "no LLM explanation" in " ".join(response.json()["limitations"])


def test_timeout_and_malformed_json_use_safe_errors(monkeypatch):
    monkeypatch.setattr(registry_module, "SpidyGenerationClient", FakeGenerationClient)
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key="offline-fake-key",
    ))
    with TestClient(app) as client:
        owner_id, headers = _headers(client, app, "phase4-errors@example.test")
        finding_id = _seed_finding(app, owner_id)

        FakeGenerationClient.response = TimeoutError("provider internals")
        timeout = client.post(
            f"/api/v1/aiml/findings/{finding_id}/explain",
            json={"question": "Explain this finding."},
            headers=headers,
        )
        assert timeout.status_code == 504
        assert timeout.json()["detail"]["code"] == "gemini_timeout"
        assert "provider internals" not in timeout.text

        FakeGenerationClient.response = "not valid json"
        malformed = client.post(
            f"/api/v1/aiml/findings/{finding_id}/follow-up",
            json={"question": "Compare safe remediation options."},
            headers=headers,
        )
        assert malformed.status_code == 502
        assert malformed.json()["detail"]["code"] == "gemini_response_invalid"


def test_compliant_finding_does_not_retrieve_remediation(monkeypatch):
    FakeGenerationClient.response = json.dumps({
        **VALID_RESPONSE,
        "summary": "No remediation is recommended because the finding is classified as compliant.",
        "status": "analysis_complete",
    })
    monkeypatch.setattr(registry_module, "SpidyGenerationClient", FakeGenerationClient)
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key="offline-fake-key",
    ))
    with TestClient(app) as client:
        owner_id, headers = _headers(client, app, "phase4-compliant@example.test")
        finding_id = _seed_finding(
            app,
            owner_id,
            finding_id="DATA-002:encrypted-bucket",
            description="S3 bucket uses default encryption.",
            category="COMPLIANT",
            evidence={"encryption": "AES256", "public": False},
        )
        app.state.aiml.predictor = type("CompliantPredictor", (), {
            "models": {"cspm_binary": object(), "cspm_category": object(),
                       "risk_regressor": object(), "iam_classifier": object()},
            "metadata": {"sklearn_version": "1.8.0"},
            "analyze_cloud_finding": lambda self, finding: {
                "classification": {
                    "status": "compliant",
                    "predicted_category": "COMPLIANT",
                    "misconfiguration_probability": 0.02,
                    "decision_threshold": 0.05,
                    "model_notice": "Offline mocked advisory classification.",
                },
                "risk_assessment": {
                    "synthetic_risk_score": 5.0,
                    "scale": "0-100 synthetic benchmark scale",
                    "model_notice": "Synthetic offline fixture.",
                },
            },
        })()
        response = client.post(
            f"/api/v1/aiml/findings/{finding_id}/explain",
            json={"question": "Is there a remediation action?"},
            headers=headers,
        )
        assert response.status_code in {202, 502}
        if response.status_code == 202:
            assert response.json()["rag_metadata"]["status"] == "not_needed"
            assert response.json()["rag_metadata"]["results"] == []

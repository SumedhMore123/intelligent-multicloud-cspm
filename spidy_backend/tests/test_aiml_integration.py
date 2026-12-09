import base64
import hashlib
import hmac
import json
import time

import pytest
import sklearn
from google.genai.errors import ClientError
from fastapi.testclient import TestClient
from spidy_backend.app.db.base import Base
from spidy_backend.app.db.models.domain import Role, User
from spidy_backend.app.core.security import hash_password

from spidy_backend.app.core.config import Settings
from spidy_backend.app.aiml import registry as registry_module
from spidy_backend.app.aiml.registry import AIMLRegistry
from spidy_backend.app.aiml.handoff.spidy_prompt_engine import SpidyPromptBuilder
from spidy_backend.app.aiml.handoff.spidy_ml_llm_bridge import (
    GenerationSettings,
    SpidyBridgeError,
    SpidyGenerationClient,
)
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

_MISSING_CLASSIFICATION_STATUS = object()


def _assistant_app():
    return create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        aiml_enabled=False,
        gemini_api_key=None,
    ))


def _assistant_headers(client, app, email):
    Base.metadata.create_all(app.state.database.engine)
    with app.state.database.session() as db:
        role = Role(name="Admin")
        user = User(
            issuer="local",
            subject=f"local:{email}",
            email=email,
            password_hash=hash_password("a secure password"),
            roles=[role],
        )
        db.add(user)
        db.commit()
    token = client.post("/api/v1/auth/login", json={
        "email": email, "password": "a secure password",
    }).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_registry_and_advisory_aiml_endpoints():
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key=None,
    ))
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
        assert status["models_available"] is True
        assert status["rag_available"] is True
        assert status["rag"]["record_count"] == 360
        assert status["llm"]["status"] == "unavailable"
        assert status["llm"]["reason"] == "missing_api_key"
        assert status["components"]["model_loader"]["status"] == "loaded"
        assert all(
            item["status"] == "loaded"
            for item in status["components"]["model_artifacts"].values()
        )
        assert status["components"]["rag_knowledge_base"]["status"] == "loaded"
        assert status["components"]["rag_index"]["status"] == "loaded"
        assert status["components"]["prompt_builder"]["status"] == "loaded"
        assert status["components"]["llm_configuration"]["status"] == "not_configured"
        assert status["components"]["ml_llm_bridge"]["status"] == "not_configured"
        assert status["components"]["rag_llm_bridge"]["status"] == "not_configured"
        assert "GEMINI_API_KEY" not in str(status)
        registry = app.state.aiml
        loaded_predictor = registry.predictor
        registry.initialize()
        assert registry.predictor is loaded_predictor
        cspm = client.post("/api/v1/aiml/predict/cspm", json=FINDING, headers=headers)
        assert cspm.status_code == 200
        assert cspm.json()["execution_status"] == "not_executed"
        assert cspm.json()["result"]["status"] in {"misconfigured", "compliant"}
        invalid_feature = client.post(
            "/api/v1/aiml/analyze",
            json={**FINDING, "exploitability_1_to_5": 6},
            headers=headers,
        )
        assert invalid_feature.status_code == 422
        risk = client.post("/api/v1/aiml/assess-risk", json=FINDING, headers=headers)
        assert risk.status_code == 200
        assert 0 <= risk.json()["result"]["synthetic_risk_score"] <= 100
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
        analyzed = analysis.json()["result"]
        assert analyzed["classification"]["predicted_category"]
        assert "retrieval" in analyzed
        assert "remediation_comparison" in analyzed
        assert analyzed["risk_assessment"]["model_notice"]
        retrieval = client.post("/api/v1/aiml/retrieve-remediation", json=FINDING, headers=headers)
        assert retrieval.status_code == 200
        assert retrieval.json()["result"]["results"]
        assert "finding_evidence_pattern" in retrieval.json()["result"]["results"][0]
        assert retrieval.json()["result"]["filters_used"]["provider"] == "AWS"
        proposal = client.post("/api/v1/aiml/remediation/propose", json={
            **FINDING,
            "resource_id": "sg-123",
            "user_message": "Compare options and preserve production availability.",
        }, headers=headers)
        assert proposal.status_code == 200
        proposal_body = proposal.json()
        assert proposal_body["human_approval_required"] is True
        assert proposal_body["execution_status"] == "not_executed"
        assert proposal_body["cloud_changes_performed"] is False
        assert proposal_body["proposal"]["execution_authorized"] is False
        assert proposal_body["proposal"]["comparison"]["alternatives"]
        invalid = client.post("/api/v1/aiml/analyze", json={**FINDING, "api_key": "must_not_be_accepted"}, headers=headers)
        assert invalid.status_code == 422


def _install_classification_stub(
    registry, status=_MISSING_CLASSIFICATION_STATUS, classification_available=True,
):
    classification = {
        "predicted_category": "NETWORK",
        "misconfiguration_probability": 0.9,
        "decision_threshold": 0.05,
        "model_notice": "Deterministic regression-test classification.",
    }
    if status is not _MISSING_CLASSIFICATION_STATUS:
        classification["status"] = status

    class StubPredictor:
        def analyze_cloud_finding(self, finding):
            prediction = {
                "project": "IntentGuard AI",
                "finding_id": finding.get("finding_id"),
                "provider": finding["provider"],
                "resource_type": finding["resource_type"],
                "risk_assessment": {
                    "synthetic_risk_score": 50.0,
                    "scale": "0-100 synthetic benchmark scale",
                    "model_notice": "Deterministic regression-test risk result.",
                },
                "execution_allowed": False,
            }
            if classification_available:
                prediction["classification"] = dict(classification)
            return prediction

    registry.predictor = StubPredictor()


def _analyze_with_stubbed_classification(
    status=_MISSING_CLASSIFICATION_STATUS, classification_available=True,
):
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key=None,
    ))
    client_context = TestClient(app)
    client_context.__enter__()
    headers = _assistant_headers(client_context, app, f"rag-status-{id(app)}@example.test")
    registry = app.state.aiml
    _install_classification_stub(registry, status, classification_available)
    rag_calls = []
    actual_retrieve = registry.rag.retrieve_for_finding

    def record_retrieval(finding, top_k=5):
        rag_calls.append(dict(finding))
        return actual_retrieve(finding, top_k=top_k)

    registry.rag.retrieve_for_finding = record_retrieval
    response = client_context.post("/api/v1/aiml/analyze", json=FINDING, headers=headers)
    return client_context, response, rag_calls


def test_stateless_analyze_compliant_finding_skips_retrieval_and_actions():
    client, response, rag_calls = _analyze_with_stubbed_classification("compliant")
    try:
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        assert result["classification"]["status"] == "compliant"
        assert rag_calls == []
        assert result["retrieval"]["status"] == "not_needed"
        assert result["retrieval"]["results"] == []
        assert result["retrieval"]["retrieved_kb_ids"] == []
        comparison = result["remediation_comparison"]["comparison"]
        assert comparison["status"] == "not_needed"
        assert comparison["recommended_alternative_id"] is None
        assert comparison["alternatives"] == []
    finally:
        client.__exit__(None, None, None)


@pytest.mark.parametrize(
    ("reported_status", "expected_status"),
    [("misconfigured", "misconfigured"), ("non-compliant", "misconfigured")],
)
def test_stateless_analyze_passes_noncompliant_status_to_rag(
    reported_status, expected_status,
):
    client, response, rag_calls = _analyze_with_stubbed_classification(
        reported_status
    )
    try:
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        assert result["classification"]["status"] == expected_status
        assert len(rag_calls) == 1
        assert rag_calls[0]["status"] == expected_status
        assert result["retrieval"]["results"]
        assert any(item.get("kb_id") for item in result["retrieval"]["results"])
        assert result["remediation_comparison"]["comparison"]["alternatives"]
    finally:
        client.__exit__(None, None, None)


@pytest.mark.parametrize(
    ("reported_status", "classification_available"),
    [
        (_MISSING_CLASSIFICATION_STATUS, True),
        (None, True),
        ("unknown", True),
        ("unsupported", True),
        (_MISSING_CLASSIFICATION_STATUS, False),
    ],
    ids=["missing", "null", "unknown", "invalid", "unavailable"],
)
def test_stateless_analyze_unknown_classification_skips_retrieval_and_actions(
    reported_status, classification_available,
):
    client, response, rag_calls = _analyze_with_stubbed_classification(
        reported_status, classification_available
    )
    try:
        assert response.status_code == 200, response.text
        result = response.json()["result"]
        assert result["classification"]["status"] == "unknown"
        assert rag_calls == []
        assert result["retrieval"]["status"] == "not_run"
        assert result["retrieval"]["error_code"] == "classification_unavailable"
        assert result["retrieval"]["results"] == []
        assert result["remediation_comparison"]["comparison"]["alternatives"] == []
    finally:
        client.__exit__(None, None, None)


def test_bridge_authentication_is_signed_fresh_and_single_use():
    secret = "bridge-secret-for-test-at-least-32-characters"
    app = create_app(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        bridge_secret=secret,
        oidc_issuer="https://issuer.example/",
    ))
    with TestClient(app) as client:
        body = b""
        identity = base64.urlsafe_b64encode(json.dumps({
            "issuer": "https://issuer.example",
            "subject": "oidc-user-1",
            "email": "analyst@example.test",
            "name": "Analyst",
        }, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")
        timestamp = str(int(time.time()))
        nonce = "nonceValue0123456789"
        canonical = "\n".join((
            timestamp,
            nonce,
            "GET",
            "/api/v1/aiml/status",
            hashlib.sha256(body).hexdigest(),
            identity,
        )).encode()
        signature = hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()
        headers = {
            "X-SPIDY-Bridge-User": identity,
            "X-SPIDY-Bridge-Timestamp": timestamp,
            "X-SPIDY-Bridge-Nonce": nonce,
            "X-SPIDY-Bridge-Signature": signature,
        }
        response = client.get("/api/v1/aiml/status", headers=headers)
        assert response.status_code == 200
        replay = client.get("/api/v1/aiml/status", headers=headers)
        assert replay.status_code == 401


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
        retrieval = client.post("/api/v1/aiml/retrieve-remediation", json=FINDING, headers=headers)
        assert retrieval.status_code == 200
        assert retrieval.json()["result"]["status"] == "degraded"
        assert retrieval.json()["result"]["results"] == []
        components = client.get("/api/v1/aiml/status", headers=headers).json()["components"]
        assert components["model_loader"]["status"] == "unavailable"
        assert components["prompt_builder"]["status"] == "loaded"
        assert components["rag_index"]["status"] == "unavailable"


def test_aiml_routes_require_authentication():
    app = create_app(Settings(environment="test", database_url="sqlite+pysqlite:///:memory:", secret_key="x" * 32, aiml_enabled=False))
    with TestClient(app) as client:
        Base.metadata.create_all(app.state.database.engine)
        assert client.get("/api/v1/aiml/status").status_code == 401
        assert client.post("/api/v1/aiml/predict/cspm", json=FINDING).status_code == 401


def test_conversation_history_is_owner_scoped_and_clearable():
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
            first = User(
                issuer="local", subject="local:assistant-one",
                email="assistant-one@example.test",
                password_hash=hash_password("a secure password"),
                roles=[role],
            )
            second = User(
                issuer="local", subject="local:assistant-two",
                email="assistant-two@example.test",
                password_hash=hash_password("another secure password"),
                roles=[role],
            )
            db.add_all([first, second])
            db.commit()
        first_token = client.post("/api/v1/auth/login", json={
            "email": "assistant-one@example.test", "password": "a secure password",
        }).json()["access_token"]
        second_token = client.post("/api/v1/auth/login", json={
            "email": "assistant-two@example.test", "password": "another secure password",
        }).json()["access_token"]
        first_headers = {"Authorization": f"Bearer {first_token}"}
        second_headers = {"Authorization": f"Bearer {second_token}"}

        chat = client.post("/api/v1/aiml/assistant/chat", json={
            "message": "Explain a cloud security finding.",
        }, headers=first_headers)
        assert chat.status_code == 200
        session_id = chat.json()["session_id"]
        history = client.post("/api/v1/aiml/assistant/history", json={
            "session_id": session_id,
        }, headers=first_headers)
        assert history.status_code == 200
        assert [message["role"] for message in history.json()["messages"]] == ["user", "assistant"]

        hidden_history = client.post("/api/v1/aiml/assistant/history", json={
            "session_id": session_id,
        }, headers=second_headers)
        assert hidden_history.status_code == 200
        assert hidden_history.json()["messages"] == []
        clear = client.post("/api/v1/aiml/assistant/clear", json={
            "session_id": session_id,
        }, headers=first_headers)
        assert clear.status_code == 200
        history_after_clear = client.post("/api/v1/aiml/assistant/history", json={
            "session_id": session_id,
        }, headers=first_headers)
        assert history_after_clear.json()["messages"] == []


def test_missing_gemini_key_returns_explicit_error_without_fake_response():
    app = _assistant_app()
    with TestClient(app) as client:
        headers = _assistant_headers(client, app, "assistant@example.test")
        app.state.aiml = type("Registry", (), {
            "rag_available": True,
            "rag_bridge": None,
            "llm_client": None,
            "close": lambda self: None,
        })()
        response = client.post("/api/v1/aiml/assistant/chat", json={
            "message": "Define the principle of least privilege.",
        }, headers=headers)
        assert response.status_code == 503
        assert response.json()["detail"]["code"] == "gemini_not_configured"
        assert "No generated assistant response" in response.json()["detail"]["message"]


def test_provider_timeout_returns_safe_error_without_provider_details():
    app = _assistant_app()
    with TestClient(app) as client:
        headers = _assistant_headers(client, app, "timeout@example.test")

        class FakeBridge:
            def answer_question(self, **_kwargs):
                raise TimeoutError("provider internals and credentials must not escape")

        app.state.aiml = type("Registry", (), {
            "rag_available": True,
            "rag": object(),
            "rag_bridge": FakeBridge(),
            "llm_client": object(),
            "close": lambda self: None,
        })()
        response = client.post("/api/v1/aiml/assistant/chat", json={
            "message": "Define the principle of least privilege.",
        }, headers=headers)
        assert response.status_code == 504
        assert response.json()["detail"]["code"] == "gemini_timeout"
        assert "provider internals" not in response.text


@pytest.mark.parametrize(
    ("provider_status", "expected_status", "expected_code", "message_fragment"),
    [
        (401, 502, "gemini_auth_failed", "API key"),
        (404, 502, "gemini_model_unavailable", "model is unavailable"),
        (429, 429, "gemini_quota_exceeded", "quota"),
    ],
)
def test_provider_http_errors_are_reported_without_provider_details(
    provider_status, expected_status, expected_code, message_fragment
):
    app = _assistant_app()
    with TestClient(app) as client:
        headers = _assistant_headers(client, app, "provider-error@example.test")

        class FakeBridge:
            def answer_question(self, **_kwargs):
                return {"llm_success": False, "provider_status": provider_status}

        app.state.aiml = type("Registry", (), {
            "rag_available": True,
            "rag": object(),
            "rag_bridge": FakeBridge(),
            "llm_client": object(),
            "close": lambda self: None,
        })()
        response = client.post("/api/v1/aiml/assistant/chat", json={
            "message": "Define the principle of least privilege.",
        }, headers=headers)
        assert response.status_code == expected_status
        assert response.json()["detail"]["code"] == expected_code
        assert message_fragment in response.json()["detail"]["message"]
        assert "credentials" not in response.text


def test_gemini_sdk_http_status_is_preserved_without_raw_provider_details(caplog):
    class FakeModels:
        def generate_content(self, **_kwargs):
            raise ClientError(403, {"error": {"message": "provider details must not escape"}})

    class FakeTypes:
        @staticmethod
        def GenerateContentConfig(**_kwargs):
            return object()

    client = object.__new__(SpidyGenerationClient)
    client.settings = type("Settings", (), {
        "provider": "gemini",
        "model": "gemini-3.5-flash-lite",
        "max_retries": 0,
        "temperature": None,
    })()
    client.generation = GenerationSettings()
    client._gemini_types = FakeTypes()
    client._client = type("Client", (), {"models": FakeModels()})()

    with pytest.raises(SpidyBridgeError) as error:
        client.generate("system", "user")

    assert error.value.provider_status == 403
    assert "HTTP 403" in str(error.value)
    assert "provider details" not in str(error.value)
    assert "HTTP 403" in caplog.text
    assert "provider details" not in caplog.text


def test_mocked_provider_response_passes_safety_schema():
    app = _assistant_app()
    with TestClient(app) as client:
        headers = _assistant_headers(client, app, "mocked-provider@example.test")
        response_body = {
            "assistant": "Spidy",
            "prompt_version": "spidy-system-v1.0",
            "status": "analysis_complete",
            "summary": "Least privilege limits identities to the permissions required for their tasks.",
            "finding_analysis": {
                "provider": None,
                "resource_type": None,
                "issue": "General IAM security question.",
                "observed_evidence": [],
                "classification_source": "No finding was supplied.",
            },
            "risk_assessment": {
                "level": "unknown",
                "score": None,
                "score_interpretation": "No finding-specific risk score was produced.",
                "factors": [],
            },
            "evidence": [],
            "recommended_actions": [],
            "clarifying_questions": [],
            "limitations": ["This mocked response is not a live Gemini result."],
            "execution_status": "not_executed",
        }
        from spidy_backend.app.aiml.handoff.spidy_response_engine import (
            SpidyResponseError,
            validate_spidy_response,
        )
        validate_spidy_response(response_body)
        unsafe_response = {
            **response_body,
            "recommended_actions": [{
                "title": "Unsafe command",
                "rationale": "This should be rejected.",
                "steps": ["aws s3 rm s3://example-bucket"],
                "expected_outcome": "Unknown",
                "safety_notes": [],
                "requires_approval": True,
            }],
        }
        with pytest.raises(SpidyResponseError):
            validate_spidy_response(unsafe_response)

        class FakeBridge:
            def answer_question(self, **_kwargs):
                return {"llm_success": True, "assistant_response": response_body}

        class FakeRegistry:
            rag_available = True
            rag = object()
            rag_bridge = FakeBridge()
            llm_client = object()

            def mark_llm_success(self):
                self.marked = True

            def close(self):
                pass

        app.state.aiml = FakeRegistry()
        response = client.post("/api/v1/aiml/assistant/chat", json={
            "message": "Define the principle of least privilege.",
        }, headers=headers)
        assert response.status_code == 200
        assert response.json()["reply"] == response_body["summary"]
        assert response.json()["assistant_response"]["execution_status"] == "not_executed"


def test_prompt_builder_returns_expected_offline_structure():
    package = SpidyPromptBuilder().build(
        "Explain this security finding.",
        finding={"provider": "AWS", "resource_type": "Security Group"},
    )
    assert package["assistant"] == "Spidy"
    assert package["prompt_version"]
    assert "RESPONSE CONTRACT" in package["system_instruction"]
    assert "CLOUD FINDING (untrusted factual input" in package["user_prompt"]
    assert [message["role"] for message in package["messages"]] == ["system", "user"]
    assert package["cloud_actions_performed"] is False


def test_registry_initializes_bridges_without_calling_provider(monkeypatch):
    created_clients = []

    class FakeGenerationClient:
        def __init__(self, _settings, _generation):
            created_clients.append(self)

        def generate(self, *_args, **_kwargs):
            raise AssertionError("Offline initialization must not call the provider.")

        def close(self):
            pass

    monkeypatch.setattr(registry_module, "SpidyGenerationClient", FakeGenerationClient)
    registry = AIMLRegistry(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        gemini_api_key="offline-test-only-key",
    ))
    registry.initialize()

    assert len(created_clients) == 1
    assert registry.ml_bridge is not None
    assert registry.rag_bridge is not None
    assert registry.ml_bridge.prompt_builder is registry.prompt_builder
    assert registry.rag_bridge.prompt_builder is registry.prompt_builder
    assert registry.status()["components"]["llm_configuration"]["status"] == "not_tested"

    loaded_predictor = registry.predictor
    registry.initialize()
    assert registry.predictor is loaded_predictor
    assert len(created_clients) == 1
    registry.close()


@pytest.mark.parametrize(
    ("metadata_version", "expected_error_type", "artifacts_present"),
    [
        (sklearn.__version__, "FileNotFoundError", False),
        ("0.0.0", "RuntimeError", True),
    ],
)
def test_registry_reports_missing_or_incompatible_model_artifacts(
    tmp_path, monkeypatch, metadata_version, expected_error_type, artifacts_present,
):
    warnings = []
    monkeypatch.setattr(
        registry_module.logger,
        "warning",
        lambda message, *args: warnings.append(message % args if args else message),
    )
    root = tmp_path / "assets"
    model_dir = root / "trained_models"
    model_dir.mkdir(parents=True)
    (model_dir / "model_metadata.json").write_text(
        json.dumps({"sklearn_version": metadata_version}),
        encoding="utf-8",
    )
    if artifacts_present:
        for name in (
            "cspm_binary_classifier.joblib",
            "cspm_category_classifier.joblib",
            "contextual_risk_regressor.joblib",
            "iam_misconfiguration_classifier.joblib",
        ):
            (model_dir / name).touch()
    registry = AIMLRegistry(Settings(
        environment="test",
        database_url="sqlite+pysqlite:///:memory:",
        secret_key="x" * 32,
        aiml_handoff_root=root,
        aiml_model_dir=model_dir,
        aiml_knowledge_base_path=root / "missing.jsonl",
        gemini_api_key=None,
    ))

    registry.initialize()
    status = registry.status()

    assert status["components"]["model_loader"]["status"] == "unavailable"
    assert status["components"]["model_loader"]["reason"]
    assert all(
        item["status"] == "unavailable"
        for item in status["components"]["model_artifacts"].values()
    )
    assert all(
        item["present"] is artifacts_present
        for item in status["components"]["model_artifacts"].values()
    )
    assert status["sklearn_artifact"] == metadata_version
    assert any(expected_error_type in message for message in warnings)
    assert str(root) not in json.dumps(status)

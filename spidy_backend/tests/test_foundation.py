from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from spidy_backend.app.core.config import Settings
from spidy_backend.app.core.logging import redact
from spidy_backend.app.main import create_app


def settings(**overrides):
    return Settings(environment="test", cors_origins=("http://frontend.example",), **overrides)


@pytest.fixture
def client():
    with TestClient(create_app(settings())) as test_client:
        yield test_client


def test_application_initializes_and_exposes_openapi(client):
    assert client.get("/").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200


def test_liveness_health_and_readiness_are_truthful(client):
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["components"]["database"]["status"] == "not_configured"
    assert health.json()["components"]["aiml"]["status"] == "ready"
    assert client.get("/api/v1/health/live").json()["components"]["application"]["status"] == "ok"
    ready = client.get("/api/v1/health/ready")
    assert ready.status_code == 503
    assert ready.json()["components"]["database"]["status"] == "not_configured"
    assert ready.json()["components"]["aiml"]["status"] == "ready"


def test_request_id_is_generated_and_valid_value_is_preserved(client):
    generated = client.get("/api/v1/health")
    assert len(generated.headers["X-Request-ID"]) == 32
    supplied = "client_trace_12345"
    response = client.get("/api/v1/health", headers={"X-Request-ID": supplied})
    assert response.headers["X-Request-ID"] == supplied
    assert response.json()["request_id"] == supplied


def test_invalid_request_id_is_replaced(client):
    response = client.get("/api/v1/health", headers={"X-Request-ID": "<invalid>"})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] != "<invalid>"


def test_cors_is_strictly_allowlisted(client):
    allowed = client.options(
        "/api/v1/health",
        headers={"Origin": "http://frontend.example", "Access-Control-Request-Method": "GET"},
    )
    assert allowed.headers["access-control-allow-origin"] == "http://frontend.example"
    denied = client.options(
        "/api/v1/health",
        headers={"Origin": "https://untrusted.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in denied.headers


def test_production_configuration_is_validated():
    with pytest.raises(ValidationError):
        Settings(environment="production", cors_origins=("https://app.example",))
    with pytest.raises(ValidationError):
        Settings(
            environment="production", debug=True,
            cors_origins=("https://app.example",), secret_key="a" * 32,
        )
    config = Settings(
        environment="production", cors_origins=("https://app.example",), secret_key="a" * 32,
        database_url="sqlite+pysqlite:///:memory:",
    )
    assert config.documentation_enabled is False


def test_production_disables_openapi_docs():
    config = Settings(
        environment="production", cors_origins=("https://app.example",), secret_key="a" * 32,
        database_url="sqlite+pysqlite:///:memory:",
    )
    with TestClient(create_app(config)) as production_client:
        assert production_client.get("/docs").status_code == 404
        assert production_client.get("/openapi.json").status_code == 404


def test_unknown_path_has_safe_error_and_request_id(client):
    response = client.get("/api/v1/not-real")
    assert response.status_code == 404
    assert response.headers["X-Request-ID"]
    assert "Traceback" not in response.text


def test_validation_errors_have_the_standard_safe_shape():
    app = create_app(settings())

    @app.get("/validation-probe")
    async def validation_probe(limit: int):
        return {"limit": limit}

    with TestClient(app) as probe_client:
        response = probe_client.get("/validation-probe", params={"limit": "not-an-integer"})
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["request_id"] == response.headers["X-Request-ID"]
    assert error["details"][0]["location"] == ["query", "limit"]


def test_unhandled_errors_do_not_leak_exception_text():
    app = create_app(settings())

    @app.get("/error-probe")
    async def error_probe():
        raise RuntimeError("database password=very-secret")

    with TestClient(app, raise_server_exceptions=False) as probe_client:
        response = probe_client.get("/error-probe")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "very-secret" not in response.text


def test_log_redaction_hides_sensitive_values():
    payload = {"api_key": "very-secret", "nested": {"password": "nope"}, "safe": "ok"}
    assert redact(payload) == {"api_key": "[REDACTED]", "nested": {"password": "[REDACTED]"}, "safe": "ok"}
    assert "very-secret" not in str(redact("Authorization: Bearer very-secret"))

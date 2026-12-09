import json
import http.client
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import pytest
from joserfc import jwk, jwt

from backend import auth, aws_credential_store, server


ISSUER = "https://idp.example"
CLIENT_ID = "cspm-client"


def configured_authenticator(tmp_path):
    return auth.OIDCAuthenticator(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret="test-secret",
        data_root=tmp_path,
    )


def test_login_uses_pkce_and_rejects_external_next_path(tmp_path, monkeypatch):
    authenticator = configured_authenticator(tmp_path)
    monkeypatch.setattr(authenticator, "_get_metadata", lambda: {
        "authorization_endpoint": "https://idp.example/authorize?prompt=login",
    })

    location, state = authenticator.begin_login("//attacker.example")

    parsed = urlsplit(location)
    query = parse_qs(parsed.query)
    transaction = authenticator._pending[state]
    assert parsed.netloc == "idp.example"
    assert query["state"] == [state]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    assert transaction["next"] == "/code/login.html?setup=1"
    with pytest.raises(auth.AuthenticationError, match="could not be verified"):
        authenticator.complete_login({"state": [state], "code": ["code"]}, "wrong-state")
    assert state in authenticator._pending


def test_public_https_oidc_urls_are_supported(tmp_path):
    authenticator = auth.OIDCAuthenticator(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret="test-secret",
        redirect_uri="https://api.imcspm.spidy/auth/callback",
        dashboard_url="https://imcspm.spidy",
        data_root=tmp_path,
    )

    assert authenticator._safe_public_url(
        authenticator.redirect_uri, {"/auth/callback"}
    )
    assert authenticator._safe_public_url(
        authenticator.dashboard_url, {"", "/"}
    )


def test_oidc_callback_verifies_signed_id_token_and_nonce(tmp_path, monkeypatch):
    authenticator = configured_authenticator(tmp_path)
    key = jwk.generate_key(
        "RSA", 2048, parameters={"kid": "idp-key", "use": "sig", "alg": "RS256"}
    )
    metadata = {
        "authorization_endpoint": "https://idp.example/authorize",
        "token_endpoint": "https://idp.example/token",
        "jwks_uri": "https://idp.example/jwks",
    }
    monkeypatch.setattr(authenticator, "_get_metadata", lambda: metadata)
    public_jwks = {"keys": [key.as_dict(private=False)]}
    monkeypatch.setattr(authenticator, "_fetch_json", lambda *_args, **_kwargs: public_jwks)

    login_url, state = authenticator.begin_login("/code/login.html?setup=1")
    nonce = authenticator._pending[state]["nonce"]
    now = int(time.time())
    token = jwt.encode(
        {"alg": "RS256", "kid": "idp-key"},
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-123",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
            "name": "Cloud Operator",
            "email": "operator@example.test",
        },
        key,
    )
    monkeypatch.setattr(
        authenticator,
        "_exchange_code",
        lambda _code, _verifier, _metadata: {"id_token": token},
    )

    session_id, user, next_path = authenticator.complete_login(
        {"state": [state], "code": ["authorization-code"]}, state
    )

    assert session_id
    assert user["sub"] == "user-123"
    assert next_path == "/code/login.html?setup=1"
    assert authenticator.get_session(session_id)["email"] == "operator@example.test"
    with pytest.raises(auth.AuthenticationError, match="invalid ID token"):
        authenticator._verify_id_token(token, "incorrect-nonce", metadata)
    parts = token.split(".")
    changed_signature = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    with pytest.raises(auth.AuthenticationError, match="invalid ID token"):
        authenticator._verify_id_token(
            ".".join((parts[0], parts[1], changed_signature)), nonce, metadata
        )
    authenticator.logout(session_id)
    assert authenticator.get_session(session_id) is None


def test_cloud_configuration_and_result_directories_are_per_user(tmp_path):
    authenticator = configured_authenticator(tmp_path)
    aws_config = {
        "provider": "aws",
        "environment": "Production",
        "region_name": "us-east-1",
        "profile_name": "prod-readonly",
        "role_arn": "arn:aws:iam::123456789012:role/ReadOnly",
    }
    azure_config = {
        "provider": "azure",
        "environment": "Staging",
        "subscription_id": "12345678-1234-1234-1234-123456789abc",
    }
    gcp_config = {
        "provider": "gcp",
        "environment": "Development",
        "project_id": "sample-project-123",
    }

    assert authenticator.save_cloud_config("user-a", aws_config) == aws_config
    assert authenticator.save_cloud_config("user-a", azure_config) == azure_config
    assert authenticator.save_cloud_config("user-a", gcp_config) == gcp_config
    assert authenticator.load_cloud_configs("user-a") == {
        "aws": aws_config,
        "azure": azure_config,
        "gcp": gcp_config,
    }
    assert authenticator.load_cloud_config("user-a") == aws_config
    assert authenticator.load_cloud_config("user-b") == {}
    assert authenticator.user_directory("user-a") != authenticator.user_directory("user-b")
    other_issuer = configured_authenticator(tmp_path)
    other_issuer.issuer = "https://another-idp.example"
    assert authenticator.user_directory("user-a") != other_issuer.user_directory("user-a")
    with pytest.raises(auth.AuthenticationError, match="unsupported fields"):
        authenticator.save_cloud_config(
            "user-a", {**aws_config, "client_secret": "must-not-be-saved"}
        )


def test_active_subjects_excludes_expired_sessions(tmp_path):
    authenticator = configured_authenticator(tmp_path)
    authenticator._sessions = {
        "active": {"user": {"sub": "user-a"}, "expires": time.time() + 60},
        "expired": {"user": {"sub": "user-b"}, "expires": time.time() - 1},
    }

    assert authenticator.active_subjects() == ["user-a"]
    assert "expired" not in authenticator._sessions


@pytest.mark.parametrize(
    "queue_url",
    [
        "https://sqs.us-east-1.amazonaws.com/123456789012/cspm-events",
        "https://sqs.us-gov-west-1.amazonaws.com/123456789012/cspm-events.fifo",
        "https://sqs.cn-north-1.amazonaws.com.cn/123456789012/cspm_events",
    ],
)
def test_aws_cloud_configuration_accepts_sqs_queue_urls(tmp_path, queue_url):
    authenticator = configured_authenticator(tmp_path)
    configuration = authenticator.validate_cloud_config({
        "provider": "aws",
        "environment": "Production",
        "event_queue_url": queue_url,
    })

    assert configuration["event_queue_url"] == queue_url


def test_aws_cloud_configuration_rejects_non_aws_queue_urls(tmp_path):
    authenticator = configured_authenticator(tmp_path)
    with pytest.raises(auth.AuthenticationError, match="AWS SQS queue URL"):
        authenticator.validate_cloud_config({
            "provider": "aws",
            "environment": "Production",
            "event_queue_url": "https://example.com/123456789012/events",
        })


def test_scanner_services_use_separate_result_paths_per_user(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "authenticator", configured_authenticator(tmp_path))
    monkeypatch.setattr(server, "_services", {})

    user_a = server.services_for_user("user-a")
    user_b = server.services_for_user("user-b")

    assert user_a["network"].results_path != user_b["network"].results_path
    assert user_a["iam"].results_path != user_b["iam"].results_path
    assert user_a["data"].results_path != user_b["data"].results_path


def test_scheduled_scan_loop_runs_for_active_users_every_five_minutes(monkeypatch):
    subjects = []
    intervals = []

    class StopAfterOneScan:
        def wait(self, interval):
            intervals.append(interval)
            return len(intervals) > 1

    class ActiveSessions:
        @staticmethod
        def active_subjects():
            return ["user-a", "user-b"]

    monkeypatch.setattr(server, "authenticator", ActiveSessions())
    monkeypatch.setattr(server, "schedule_scans_for_user", subjects.append)

    server.scheduled_scan_loop(StopAfterOneScan())

    assert intervals == [300, 300]
    assert subjects == ["user-a", "user-b"]


def test_login_routes_unconfigured_users_to_cloud_onboarding(monkeypatch):
    class FakeAuthenticator:
        configurations = {}

        def load_cloud_configs(self, _subject):
            return self.configurations

    fake_authenticator = FakeAuthenticator()
    monkeypatch.setattr(server, "authenticator", fake_authenticator)

    assert server.login_landing_path("new-user", "/code/index.html") == (
        "/code/settings.html?onboarding=1#cloud-connections"
    )
    fake_authenticator.configurations = {"aws": {"provider": "aws"}}
    assert server.login_landing_path("existing-user", "/code/index.html") == "/code/index.html"
    assert server.login_landing_path("existing-user", "/code/network.html") == "/code/network.html"


def test_api_results_are_protected_without_a_session(monkeypatch):
    class Unauthenticated:
        def session_id_from_cookie(self, _cookie):
            return ""

        def get_session(self, _session_id):
            return None

    monkeypatch.setattr(server, "authenticator", Unauthenticated())
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(f"http://127.0.0.1:{http_server.server_port}/api/iam/results")
        assert error.value.code == 401
        assert json.loads(error.value.read())["error"] == "Authentication required"
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_api_health_advertises_cloud_discovery(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "authenticator", configured_authenticator(tmp_path))
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        with urlopen(f"http://127.0.0.1:{http_server.server_port}/api/health") as response:
            payload = json.loads(response.read())
        assert payload["auth_enabled"] is True
        assert payload["cloud_discovery"] is True
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_logout_endpoint_invalidates_session_and_clears_cookie(monkeypatch):
    class FakeAuthenticator:
        logged_out = []

        def session_id_from_cookie(self, cookie):
            return "valid-session" if cookie == "cspm_session=valid-session" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid-session" else None

        def logout(self, session_id):
            self.logged_out.append(session_id)

    fake_authenticator = FakeAuthenticator()
    aws_credential_store.store("user-123", {
        "access_key_id": "test-access-key",
        "secret_access_key": "test-secret-key",
    })
    monkeypatch.setattr(server, "authenticator", fake_authenticator)
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/auth/logout",
            headers={"Cookie": "cspm_session=valid-session"},
        )
        response = request.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload == {"status": "signed_out"}
        assert "cspm_session=; Path=/; Max-Age=0" in response.getheader("Set-Cookie")
        assert fake_authenticator.logged_out == ["valid-session"]
        assert aws_credential_store.get("user-123") is None
        request.close()
    finally:
        aws_credential_store.clear("user-123")
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_cloud_configuration_is_saved_only_after_provider_check(monkeypatch):
    class FakeAuthenticator:
        def __init__(self):
            self.saved = {}

        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

        def validate_cloud_config(self, configuration):
            return configuration

        def save_cloud_config(self, subject, configuration):
            self.saved[subject] = configuration
            return configuration

    fake_authenticator = FakeAuthenticator()
    monkeypatch.setattr(server, "authenticator", fake_authenticator)

    def reject_provider(_configuration):
        raise server.CloudConnectionError("Provider access denied")

    monkeypatch.setattr(server, "verify_cloud_connection", reject_provider)
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    config = {"provider": "aws", "environment": "Production"}
    url = f"http://127.0.0.1:{http_server.server_port}/api/auth/cloud-config"
    try:
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/api/auth/cloud-config",
            body=json.dumps(config),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        assert response.status == 502
        assert json.loads(response.read())["error"] == "Provider access denied"
        assert fake_authenticator.saved == {}

        monkeypatch.setattr(
            server,
            "verify_cloud_connection",
            lambda _configuration: {"provider": "aws", "account_id": "123456789012"},
        )
        request.request(
            "POST",
            "/api/auth/cloud-config",
            body=json.dumps(config),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload["configuration"] == config
        assert payload["connection"]["account_id"] == "123456789012"
        assert fake_authenticator.saved == {"user-123": config}
        request.close()
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_direct_aws_credentials_are_verified_and_saved_only_in_memory(tmp_path, monkeypatch):
    real_authenticator = configured_authenticator(tmp_path)

    class FakeAuthenticator:
        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

        def validate_cloud_config(self, configuration):
            return real_authenticator.validate_cloud_config(configuration)

        def save_cloud_config(self, subject, configuration):
            return real_authenticator.save_cloud_config(subject, configuration)

    credentials = {
        "access_key_id": "AKIATEST000000000000",
        "secret_access_key": "test-secret-value-not-real",
    }
    verification_calls = []

    def fake_verify(configuration, aws_credentials=None):
        verification_calls.append((configuration, aws_credentials))
        return {"provider": "aws", "account_id": "123456789012"}

    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    monkeypatch.setattr(server, "verify_cloud_connection", fake_verify)
    aws_credential_store.clear("user-123")
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    request_body = {
        "provider": "aws",
        "environment": "Development",
        "credential_mode": "direct",
        "region_name": "us-east-1",
        "aws_access_key_id": credentials["access_key_id"],
        "aws_secret_access_key": credentials["secret_access_key"],
    }
    try:
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/api/auth/cloud-config",
            body=json.dumps(request_body),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload["configuration"] == {
            "provider": "aws",
            "environment": "Development",
            "credential_mode": "direct",
            "region_name": "us-east-1",
        }
        assert credentials["secret_access_key"] not in json.dumps(payload)
        assert verification_calls == [(payload["configuration"], credentials)]
        assert aws_credential_store.get("user-123") == credentials

        saved_path = real_authenticator.user_directory("user-123") / "cloud_connections.json"
        assert credentials["access_key_id"] not in saved_path.read_text(encoding="utf-8")
        assert credentials["secret_access_key"] not in saved_path.read_text(encoding="utf-8")
        request.close()
    finally:
        aws_credential_store.clear("user-123")
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("provider", [[], {}])
def test_cloud_discovery_rejects_non_string_provider(monkeypatch, provider):
    class FakeAuthenticator:
        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/api/auth/cloud-config/discover",
            body=json.dumps({"provider": provider}),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error"] == "provider must be aws, azure, or gcp"
        request.close()
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_cloud_discovery_uses_authenticated_request_without_saving(monkeypatch):
    class FakeAuthenticator:
        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

        def validate_cloud_config(self, configuration):
            return configuration

    calls = []

    def fake_discover(provider, options):
        calls.append((provider, options))
        return {"provider": provider, "account_id": "123456789012"}

    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    monkeypatch.setattr(server, "discover_cloud_connection", fake_discover)
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/api/auth/cloud-config/discover",
            body=json.dumps({"provider": "aws", "profile_name": "work"}),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == {
            "provider": "aws",
            "account_id": "123456789012",
        }
        assert calls == [("aws", {
            "provider": "aws",
            "environment": "CLI discovery",
            "profile_name": "work",
        })]
        request.close()
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_network_scans_require_and_use_saved_provider_configs(monkeypatch):
    class FakeAuthenticator:
        cloud_configs = {}

        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

        def load_cloud_configs(self, _subject):
            return self.cloud_configs

    class FakeNetworkService:
        def __init__(self):
            self.starts = []

        def start(self, **kwargs):
            self.starts.append(kwargs)
            return {"state": "RUNNING", "job_id": "job-1"}

    fake_authenticator = FakeAuthenticator()
    network_service = FakeNetworkService()
    monkeypatch.setattr(server, "authenticator", fake_authenticator)
    monkeypatch.setattr(server, "services_for_user", lambda _subject: {"network": network_service})
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()

    def post_scan(provider):
        request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        request.request(
            "POST",
            "/api/network/scans",
            body=json.dumps({"provider": provider}),
            headers={"Cookie": "cspm_session=valid", "Content-Type": "application/json"},
        )
        response = request.getresponse()
        result = response.status, json.loads(response.read())
        request.close()
        return result

    try:
        status, payload = post_scan("aws")
        assert status == 409
        assert "Connect and verify AWS" in payload["error"]

        fake_authenticator.cloud_configs = {
            "aws": {"provider": "aws", "profile_name": "prod"},
            "gcp": {"provider": "gcp", "project_id": "sample-project-123"},
        }
        status, _ = post_scan("all")
        assert status == 202
        assert network_service.starts[-1]["providers"] == fake_authenticator.cloud_configs

        status, _ = post_scan("gcp")
        assert status == 202
        assert network_service.starts[-1] == {
            "provider": "gcp",
            "providers": {"gcp": fake_authenticator.cloud_configs["gcp"]},
        }

        fake_authenticator.cloud_configs["azure"] = {
            "provider": "azure",
            "subscription_id": "12345678-1234-1234-1234-123456789abc",
        }
        status, _ = post_scan("all")
        assert status == 202
        assert network_service.starts[-1]["providers"] == fake_authenticator.cloud_configs

        direct_credentials = {
            "access_key_id": "test-access-key",
            "secret_access_key": "test-secret-key",
        }
        fake_authenticator.cloud_configs["aws"] = {
            "provider": "aws",
            "credential_mode": "direct",
        }
        aws_credential_store.store("user-123", direct_credentials)
        status, _ = post_scan("aws")
        assert status == 202
        assert network_service.starts[-1]["aws_credentials"] == direct_credentials
        assert "aws_credentials" not in network_service.starts[-1]["providers"]["aws"]

        aws_credential_store.clear("user-123")
        status, payload = post_scan("aws")
        assert status == 409
        assert "Re-enter them in Settings" in payload["error"]
    finally:
        aws_credential_store.clear("user-123")
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_dashboard_html_redirects_when_not_authenticated(tmp_path, monkeypatch):
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "login.html").write_text("Sign in", encoding="utf-8")
    (tmp_path / "code" / "index.html").write_text("Dashboard", encoding="utf-8")

    class FakeAuthenticator:
        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

    monkeypatch.setattr(server, "DASHBOARD_ROOT", tmp_path)
    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.DashboardHandler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        connection.request("GET", "/code/login.html")
        response = connection.getresponse()
        assert response.status == 200
        response.read()

        connection.request("GET", "/code/index.html")
        response = connection.getresponse()
        assert response.status == 302
        assert response.getheader("Location") == "/code/login.html"
        response.read()

        connection.request("GET", "/code/data.js")
        response = connection.getresponse()
        assert response.status == 302
        response.read()

        connection.request("GET", "/code/index.html", headers={"Cookie": "cspm_session=valid"})
        response = connection.getresponse()
        assert response.status == 200
        assert response.read() == b"Dashboard"
        connection.close()
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_notification_routes_return_and_mark_authenticated_user_state(tmp_path, monkeypatch):
    class AuthenticatedUser:
        def session_id_from_cookie(self, cookie):
            return "valid" if cookie == "cspm_session=valid" else ""

        def get_session(self, session_id):
            return {"sub": "user-123"} if session_id == "valid" else None

        def load_cloud_configs(self, _subject):
            return {}

        def user_directory(self, _subject):
            return tmp_path

    monkeypatch.setattr(server, "authenticator", AuthenticatedUser())
    monkeypatch.setattr(server, "notification_service", server.NotificationService())
    monkeypatch.setattr(server, "_services", {})
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
        headers = {"Cookie": "cspm_session=valid"}
        connection.request("GET", "/api/notifications", headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload["notifications"] == []
        assert payload["unread_count"] == 0
        assert payload["live_findings"] == []

        connection.request(
            "POST",
            "/api/notifications/read",
            body="{}",
            headers={**headers, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == {"unread_count": 0}
        connection.close()
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)

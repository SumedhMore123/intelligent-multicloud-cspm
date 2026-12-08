import base64
import hashlib
import hmac
import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from io import BytesIO
from urllib.parse import urlsplit

from backend import server


class FakeAuthenticator:
    issuer = "https://issuer.example/"
    configured = True

    def session_id_from_cookie(self, cookie):
        return "valid-session" if cookie == "cspm_session=valid" else ""

    def get_session(self, session_id):
        if session_id == "valid-session":
            return {"sub": "assistant-test-user", "email": "analyst@example.test", "name": "Analyst"}
        return None


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, _limit):
        return self.payload


def test_authenticated_chat_is_forwarded_to_fastapi_with_signed_identity(monkeypatch):
    seen = {}
    secret = "test-bridge-secret-long-enough-for-signing"
    response_payload = {
        "reply": "Review the evidence and obtain human approval before changes.",
        "status": "completed",
        "session_id": "session-123",
    }

    def fake_urlopen(request, timeout):
        seen["url"] = request.full_url
        seen["method"] = request.method
        seen["body"] = request.data
        seen["headers"] = {key.lower(): value for key, value in request.header_items()}
        seen["timeout"] = timeout
        return FakeResponse(json.dumps(response_payload).encode("utf-8"))

    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    monkeypatch.setattr(server, "urlopen", fake_urlopen)
    monkeypatch.setenv("SPIDY_BRIDGE_SECRET", secret)
    monkeypatch.setenv("SPIDY_AIML_API_URL", "http://127.0.0.1:8080/api/v1")
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
    body = {"message": "Explain this IAM finding.", "session_id": "session-123"}
    try:
        request.request(
            "POST",
            "/api/assistant/chat",
            body=json.dumps(body),
            headers={
                "Cookie": "cspm_session=valid",
                "Content-Type": "application/json",
                "Origin": "http://127.0.0.1:8000",
            },
        )
        response = request.getresponse()
        payload = json.loads(response.read())

        assert response.status == 200
        assert payload == response_payload
        assert seen["url"] == "http://127.0.0.1:8080/api/v1/aiml/assistant/chat"
        assert seen["method"] == "POST"
        assert json.loads(seen["body"]) == body
        assert seen["timeout"] == 35

        headers = seen["headers"]
        identity = headers["x-spidy-bridge-user"]
        identity_json = base64.urlsafe_b64decode(identity + "=" * (-len(identity) % 4))
        assert json.loads(identity_json) == {
            "email": "analyst@example.test",
            "issuer": "https://issuer.example",
            "name": "Analyst",
            "subject": "assistant-test-user",
        }
        target = urlsplit(seen["url"])
        canonical = "\n".join((
            headers["x-spidy-bridge-timestamp"],
            headers["x-spidy-bridge-nonce"],
            "POST",
            target.path,
            hashlib.sha256(seen["body"]).hexdigest(),
            identity,
        )).encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        assert hmac.compare_digest(headers["x-spidy-bridge-signature"], expected)
    finally:
        request.close()
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_chat_proxy_requires_existing_oidc_session(monkeypatch):
    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
    try:
        request.request(
            "POST",
            "/api/assistant/chat",
            body=json.dumps({"message": "Explain a finding."}),
            headers={"Content-Type": "application/json"},
        )
        response = request.getresponse()
        assert response.status == 401
        assert json.loads(response.read()) == {"error": "Authentication required"}
    finally:
        request.close()
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_dashboard_health_reports_ai_bridge_configuration(monkeypatch):
    monkeypatch.setattr(server, "authenticator", FakeAuthenticator())
    monkeypatch.delenv("SPIDY_BRIDGE_SECRET", raising=False)
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    request = http.client.HTTPConnection("127.0.0.1", http_server.server_port)
    try:
        request.request("GET", "/api/health")
        response = request.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload["ai_bridge_configured"] is False
    finally:
        request.close()
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)


def test_assistant_page_is_in_existing_navigation():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    html = (root / "Dashboard" / "code" / "assistant.html").read_text(encoding="utf-8")
    script = (root / "Dashboard" / "code" / "ai-assistant.js").read_text(encoding="utf-8")
    nav = (root / "Dashboard" / "code" / "nav.js").read_text(encoding="utf-8")
    assert 'id="assistantForm"' in html
    assert 'id="assistantMessages"' in html
    assert 'href="assistant.html"' in nav
    assert '"/api/assistant/chat"' in script
    assert "session_id: sessionId" in script
    assert 'id="assistantFindingsList"' in html
    assert 'id="assistantAnalyze"' in html
    assert 'id="assistantRagSources"' in html
    assert 'id="assistantRemediation"' in html
    assert '"/api/aiml/analyze"' in script
    assert '"/api/assistant/chat"' in script

from backend.aiml_proxy import aiml_proxy_target


def test_remediation_proxy_routes_are_method_and_path_scoped():
    assert aiml_proxy_target("GET", "/api/aiml/findings") == "/aiml/findings"
    assert aiml_proxy_target(
        "POST",
        "/api/aiml/findings/finding-123/remediation/preview",
    ) == "/aiml/findings/finding-123/remediation/preview"
    assert aiml_proxy_target(
        "POST",
        "/api/aiml/findings/finding-123/remediation/approval-request",
    ) == "/aiml/findings/finding-123/remediation/approval-request"
    assert aiml_proxy_target(
        "GET",
        "/api/aiml/approval-requests/request-123",
    ) == "/aiml/approval-requests/request-123"
    assert aiml_proxy_target(
        "POST",
        "/api/aiml/approval-requests/request-123/reject",
    ) == "/aiml/approval-requests/request-123/reject"


def test_remediation_proxy_rejects_unexpected_methods_and_path_segments():
    assert aiml_proxy_target("GET", "/api/aiml/findings/finding-123/remediation/preview") is None
    assert aiml_proxy_target("DELETE", "/api/aiml/approval-requests/request-123") is None
    assert aiml_proxy_target(
        "POST",
        "/api/aiml/findings/../remediation/preview",
    ) is None
    assert aiml_proxy_target(
        "POST",
        "/api/aiml/approval-requests/request-123/approve/extra",
    ) is None

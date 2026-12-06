import json
import sys
import types

import pytest
from botocore.exceptions import ClientError

from backend import cloud_connections


def test_aws_connection_check_uses_configured_identity_and_closes_client(monkeypatch):
    calls = []

    class FakeClient:
        closed = False

        def get_caller_identity(self):
            return {"Account": "123456789012"}

        def close(self):
            self.closed = True

    client = FakeClient()

    class FakeSession:
        region_name = "us-east-1"

        def client(self, name):
            assert name == "sts"
            return client

    def fake_session(**kwargs):
        calls.append(kwargs)
        return FakeSession()

    monkeypatch.setattr(cloud_connections, "create_aws_session", fake_session)
    result = cloud_connections.verify_cloud_connection({
        "provider": "aws",
        "profile_name": "prod-readonly",
        "region_name": "us-east-1",
        "role_arn": "arn:aws:iam::123456789012:role/ReadOnly",
    })

    assert result == {"provider": "aws", "account_id": "123456789012"}
    assert calls == [{
        "profile_name": "prod-readonly",
        "region_name": "us-east-1",
        "role_arn": "arn:aws:iam::123456789012:role/ReadOnly",
    }]
    assert client.closed


def test_aws_connection_check_validates_configured_security_hub_queue(monkeypatch):
    calls = []

    class FakeClient:
        def __init__(self, client_name):
            self.client_name = client_name
            self.closed = False

        def get_caller_identity(self):
            assert self.client_name == "sts"
            return {"Account": "123456789012"}

        def get_queue_attributes(self, **kwargs):
            assert self.client_name == "sqs"
            assert kwargs["AttributeNames"] == ["QueueArn"]
            return {"Attributes": {"QueueArn": "arn:aws:sqs:us-east-1:123456789012:events"}}

        def close(self):
            self.closed = True

    clients = []

    class FakeSession:
        region_name = "us-east-1"

        def client(self, name):
            calls.append(name)
            client = FakeClient(name)
            clients.append(client)
            return client

    def fake_session(**kwargs):
        return FakeSession()

    monkeypatch.setattr(cloud_connections, "create_aws_session", fake_session)
    result = cloud_connections.verify_cloud_connection({
        "provider": "aws",
        "event_queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/events",
    })

    assert result == {"provider": "aws", "account_id": "123456789012"}
    assert calls == ["sts", "sqs"]
    assert all(client.closed for client in clients)


def test_aws_discovery_returns_identity_and_default_region(monkeypatch):
    class FakeClient:
        def get_caller_identity(self):
            return {"Account": "123456789012"}

        def close(self):
            pass

    class FakeSession:
        region_name = "us-west-2"

        def client(self, name):
            assert name == "sts"
            return FakeClient()

    calls = []

    def fake_session(**kwargs):
        calls.append(kwargs)
        return FakeSession()

    monkeypatch.setattr(cloud_connections, "create_aws_session", fake_session)
    result = cloud_connections.discover_cloud_connection(
        "aws", {"profile_name": "work", "role_arn": "arn:aws:iam::123456789012:role/ReadOnly"}
    )

    assert result == {
        "provider": "aws",
        "account_id": "123456789012",
        "region_name": "us-west-2",
    }
    assert calls == [{
        "profile_name": "work",
        "region_name": None,
        "role_arn": "arn:aws:iam::123456789012:role/ReadOnly",
    }]


def test_aws_invalid_token_error_gives_credential_recovery_steps(monkeypatch):
    class FakeClient:
        closed = False

        def get_caller_identity(self):
            raise ClientError(
                {"Error": {"Code": "InvalidClientTokenId", "Message": "invalid token"}},
                "GetCallerIdentity",
            )

        def close(self):
            self.closed = True

    client = FakeClient()

    class FakeSession:
        region_name = "us-east-1"

        def client(self, name):
            assert name == "sts"
            return client

    def fake_session(**kwargs):
        assert kwargs == {"profile_name": None, "region_name": None, "role_arn": None}
        return FakeSession()

    monkeypatch.setattr(
        cloud_connections,
        "create_aws_session",
        fake_session,
    )
    with pytest.raises(cloud_connections.CloudConnectionError) as error:
        cloud_connections.discover_cloud_connection("aws")

    assert "aws sts get-caller-identity" in str(error.value)
    assert "aws sso login --profile <profile>" in str(error.value)
    assert "AWS_SESSION_TOKEN" in str(error.value)
    assert client.closed


def test_direct_aws_invalid_token_error_explains_supported_credentials(monkeypatch):
    class FakeClient:
        def get_caller_identity(self):
            raise ClientError(
                {"Error": {"Code": "InvalidClientTokenId", "Message": "invalid token"}},
                "GetCallerIdentity",
            )

        def close(self):
            pass

    client = FakeClient()

    class FakeSession:
        region_name = "us-east-1"

        def client(self, name):
            assert name == "sts"
            return client

    monkeypatch.setattr(
        cloud_connections,
        "create_aws_session",
        lambda **_kwargs: FakeSession(),
    )
    with pytest.raises(cloud_connections.CloudConnectionError) as error:
        cloud_connections.verify_cloud_connection(
            {"provider": "aws", "credential_mode": "direct"},
            aws_credentials={
                "access_key_id": "test-access-key",
                "secret_access_key": "test-secret-key",
            },
        )

    message = str(error.value)
    assert "active, matching IAM access-key pair" in message
    assert "temporary STS, SSO, or assumed-role credentials" in message
    assert "aws sts get-caller-identity" not in message


def test_azure_discovery_lists_enabled_subscriptions(monkeypatch):
    class FakeCredential:
        closed = False

        def get_token(self, scope):
            assert scope == "https://management.azure.com/.default"
            return types.SimpleNamespace(token="test-token")

        def close(self):
            self.closed = True

    credential = FakeCredential()
    azure = types.ModuleType("azure")
    azure.__path__ = []
    core = types.ModuleType("azure.core")
    core.__path__ = []
    exceptions = types.ModuleType("azure.core.exceptions")
    exceptions.AzureError = type("AzureError", (Exception,), {})
    identity = types.ModuleType("azure.identity")
    identity.DefaultAzureCredential = lambda: credential
    azure.core = core
    azure.identity = identity
    core.exceptions = exceptions
    monkeypatch.setitem(sys.modules, "azure", azure)
    monkeypatch.setitem(sys.modules, "azure.core", core)
    monkeypatch.setitem(sys.modules, "azure.core.exceptions", exceptions)
    monkeypatch.setitem(sys.modules, "azure.identity", identity)

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            del exc_type, exc_value, traceback
            return False

        def read(self):
            return json.dumps({"value": [
                {"subscriptionId": "sub-enabled", "displayName": "Production", "state": "Enabled"},
                {"subscriptionId": "sub-disabled", "displayName": "Disabled", "state": "Disabled"},
                {"displayName": "Malformed"},
            ]}).encode("utf-8")

    def fake_urlopen(request, timeout):
        assert request.full_url == (
            "https://management.azure.com/subscriptions?api-version=2022-12-01"
        )
        assert timeout == 10
        return FakeResponse()

    monkeypatch.setattr(cloud_connections, "urlopen", fake_urlopen)
    result = cloud_connections.discover_cloud_connection("azure")

    assert result == {
        "provider": "azure",
        "subscriptions": [{
            "subscription_id": "sub-enabled",
            "display_name": "Production",
        }],
    }
    assert credential.closed


def test_gcp_discovery_uses_adc_project_and_verifies_network_access(monkeypatch):
    google = types.ModuleType("google")
    google.__path__ = []
    google_auth = types.ModuleType("google.auth")

    def fake_default(**kwargs):
        assert kwargs == {"scopes": ["https://www.googleapis.com/auth/cloud-platform"]}
        return "test-credentials", "test-project-123"

    google_auth.default = fake_default
    google_auth_exceptions = types.ModuleType("google.auth.exceptions")
    google_auth_exceptions.DefaultCredentialsError = type(
        "DefaultCredentialsError", (Exception,), {}
    )
    api_core = types.ModuleType("google.api_core")
    api_core.__path__ = []
    api_exceptions = types.ModuleType("google.api_core.exceptions")
    api_exceptions.Forbidden = type("Forbidden", (Exception,), {})
    api_exceptions.GoogleAPIError = type("GoogleAPIError", (Exception,), {})
    cloud = types.ModuleType("google.cloud")
    cloud.__path__ = []

    class FakeNetworksClient:
        def __init__(self, credentials):
            assert credentials == "test-credentials"
            self.closed = False

        def list(self, request):
            assert request == {"project": "test-project-123", "page_size": 1}
            return iter(())

        def close(self):
            self.closed = True

    networks_clients = []

    def create_networks_client(**kwargs):
        client = FakeNetworksClient(**kwargs)
        networks_clients.append(client)
        return client

    compute_v1 = types.ModuleType("google.cloud.compute_v1")
    compute_v1.NetworksClient = create_networks_client
    cloud.compute_v1 = compute_v1
    google.auth = google_auth
    google_auth.exceptions = google_auth_exceptions
    google.api_core = api_core
    api_core.exceptions = api_exceptions
    google.cloud = cloud
    for name, module in (
        ("google", google),
        ("google.auth", google_auth),
        ("google.auth.exceptions", google_auth_exceptions),
        ("google.api_core", api_core),
        ("google.api_core.exceptions", api_exceptions),
        ("google.cloud", cloud),
        ("google.cloud.compute_v1", compute_v1),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    result = cloud_connections.discover_cloud_connection("gcp")

    assert result == {"provider": "gcp", "project_id": "test-project-123"}
    assert networks_clients[0].closed

from types import SimpleNamespace

import pytest

from network_scanner import scanner
from network_scanner.collectors import CollectorError
from network_scanner.models.network import NetworkInventory, NetworkResource


def test_missing_provider_scope_is_reported_as_an_actionable_scan_error(monkeypatch):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.delenv("GCLOUD_PROJECT", raising=False)
    with pytest.raises(CollectorError, match="Azure scanning requires subscription_id"):
        scanner.scan_network("azure", subscription_id=None)

    with pytest.raises(CollectorError, match="GCP scanning requires project_id"):
        scanner.scan_network("gcp", project_id=None)


def test_multi_cloud_scan_returns_partial_results_and_provider_errors(monkeypatch):
    def collect(provider, _config):
        if provider == "aws":
            return NetworkInventory()
        raise CollectorError(f"{provider} access denied")

    monkeypatch.setattr(scanner, "_scan_provider", collect)

    result = scanner.scan_network("all")

    assert result["providers_scanned"] == ["AWS"]
    assert result["provider_errors"] == {
        "AZURE": "azure access denied",
        "GCP": "gcp access denied",
    }
    assert result["outcome"] == "PARTIAL"
    assert result["summary"]["total_monitored_network_resources"] == 0


def test_all_provider_scan_uses_only_configured_providers(monkeypatch):
    scanned = []

    def collect(provider, _config):
        scanned.append(provider)
        return NetworkInventory()

    monkeypatch.setattr(scanner, "_scan_provider", collect)
    result = scanner.scan_network("all", providers={
        "aws": {"provider": "aws"},
        "gcp": {"provider": "gcp"},
    })

    assert sorted(scanned) == ["aws", "gcp"]
    assert result["providers_scanned"] == ["AWS", "GCP"]
    assert result["provider_errors"] == {}
    assert result["outcome"] == "SUCCESS"


def test_aws_provider_scan_uses_direct_credentials(monkeypatch):
    credentials = {
        "access_key_id": "test-access-key",
        "secret_access_key": "test-secret-key",
    }
    calls = []

    class FakeSession:
        def client(self, service):
            assert service in {"ec2", "elbv2", "elb"}
            return object()

    def fake_session(**kwargs):
        calls.append(kwargs)
        return FakeSession()

    monkeypatch.setattr(scanner, "create_aws_session", fake_session)
    monkeypatch.setattr(
        scanner,
        "collect_aws_inventory",
        lambda _ec2, _elbv2, _elb: NetworkInventory(),
    )

    result = scanner._scan_provider("aws", {
        "profile_name": None,
        "region_name": "us-east-1",
        "role_arn": None,
        "aws_credentials": credentials,
    })

    assert result.resources == []
    assert calls == [{
        "profile_name": None,
        "region_name": "us-east-1",
        "role_arn": None,
        "aws_credentials": credentials,
    }]


def test_aws_scan_covers_all_enabled_regions_when_region_is_not_configured(monkeypatch):
    class FakeSession:
        region_name = None

        def __init__(self):
            self.discovery_complete = False

        def client(self, service, region_name=None):
            if service == "ec2" and region_name == "us-east-1" and not self.discovery_complete:
                self.discovery_complete = True
                return SimpleNamespace(describe_regions=lambda **_kwargs: {"Regions": [
                    {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
                    {"RegionName": "eu-west-1", "OptInStatus": "opted-in"},
                    {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"},
                ]})
            return (service, region_name)

    collected_regions = []

    def collect(ec2, _elbv2, _elb):
        collected_regions.append(ec2[1])
        return NetworkInventory(resources=[
            NetworkResource("vpc", "AWS", f"vpc-{ec2[1]}")
        ])

    monkeypatch.setattr(scanner, "create_aws_session", lambda **_kwargs: FakeSession())
    monkeypatch.setattr(scanner, "collect_aws_inventory", collect)

    inventory = scanner._scan_provider("aws", {})

    assert collected_regions == ["eu-west-1", "us-east-1"]
    assert {resource.region for resource in inventory.resources} == set(collected_regions)
    assert inventory.coverage_errors == []

from datetime import datetime, timezone
import time

from backend import data_service
from cloud_credentials import boto3
from network_scanner.models.finding import Finding


def test_to_record_normalizes_data_finding():
    finding = Finding(
        "DATA-002",
        "reports",
        "reports",
        "Data Protection",
        "HIGH",
        "S3 bucket does not have default encryption enabled",
        "No encryption rule",
        "Enable encryption",
    )

    record = data_service.to_record(finding, datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat())

    assert record["finding_id"] == "DATA-002:reports"
    assert record["domain"] == "Data"
    assert record["resource_type"] == "S3Bucket"
    assert record["source"] == "live-data-scan"
    assert record["risk_score"] == 8


def test_data_service_preserves_previous_result_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(data_service, "RESULTS_PATH", tmp_path / "latest.json")
    previous = {
        "source": "live-data-scan",
        "findings": [],
    }
    data_service.atomic_write(previous)

    class FailingScanner:
        def __call__(self, _client):
            raise RuntimeError("permission denied")

    class FakeSession:
        def client(self, _service):
            return object()

    monkeypatch.setattr(boto3, "Session", lambda **_kwargs: FakeSession())
    service = data_service.DataScanService(scanner=FailingScanner())
    service.lock.acquire()
    service._run("job", None, None)

    assert data_service.load_latest() == previous
    assert service.status["state"] == "FAILED"


def test_data_scan_uses_direct_aws_credentials(tmp_path, monkeypatch):
    credentials = {
        "access_key_id": "test-access-key",
        "secret_access_key": "test-secret-key",
    }
    calls = []

    class FakeSession:
        def client(self, service):
            assert service == "s3"
            return object()

    def fake_session(profile_name, region_name, role_arn, aws_credentials=None):
        calls.append((profile_name, region_name, role_arn, aws_credentials))
        return FakeSession()

    monkeypatch.setattr(data_service, "create_aws_session", fake_session)
    service = data_service.DataScanService(
        scanner=lambda _client: [],
        results_path=tmp_path / "latest.json",
    )
    service.start(region_name="us-east-1", aws_credentials=credentials)

    deadline = time.time() + 2
    while service.status["state"] == "RUNNING" and time.time() < deadline:
        time.sleep(0.01)

    assert service.status["state"] == "SUCCEEDED"
    assert calls == [(None, "us-east-1", None, credentials)]
    result_text = (tmp_path / "latest.json").read_text(encoding="utf-8")
    assert credentials["secret_access_key"] not in result_text
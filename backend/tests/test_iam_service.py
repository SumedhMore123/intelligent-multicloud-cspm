import json
import time

from backend import iam_service


def test_scan_service_writes_validated_empty_success(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_service, "RESULTS_PATH", tmp_path / "latest.json")
    service = iam_service.IAMScanService(scanner=type("Scanner", (), {"scan_iam": lambda self: []})())

    started = service.start()
    assert started["state"] == "RUNNING"
    deadline = time.time() + 2
    while service.status["state"] == "RUNNING" and time.time() < deadline:
        time.sleep(0.01)

    latest = iam_service.load_latest()
    assert latest["outcome"] == "SUCCESS"
    assert latest["findings"] == []
    assert json.loads((tmp_path / "latest.json").read_text())["summary"]["total"] == 0


def test_failed_scan_preserves_previous_success(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_service, "RESULTS_PATH", tmp_path / "latest.json")
    previous = {
        "source": "live-iam-scan",
        "findings": [],
    }
    iam_service.atomic_write(previous)

    class FailingScanner:
        def scan_iam(self):
            raise RuntimeError("credentials unavailable")

    service = iam_service.IAMScanService(scanner=FailingScanner())
    service.start()
    deadline = time.time() + 2
    while service.status["state"] == "RUNNING" and time.time() < deadline:
        time.sleep(0.01)

    assert service.status["state"] == "FAILED"
    assert iam_service.load_latest() == previous


def test_iam_scan_uses_direct_aws_credentials(tmp_path, monkeypatch):
    credentials = {
        "access_key_id": "test-access-key",
        "secret_access_key": "test-secret-key",
    }
    calls = []

    class FakeIAMClient:
        pass

    class FakeSession:
        def client(self, service):
            assert service == "iam"
            return FakeIAMClient()

    class FakeScanner:
        def scan_iam(self, client):
            assert isinstance(client, FakeIAMClient)
            return []

    def fake_session(profile_name, region_name, role_arn, aws_credentials=None):
        calls.append((profile_name, region_name, role_arn, aws_credentials))
        return FakeSession()

    monkeypatch.setattr(iam_service, "create_aws_session", fake_session)
    monkeypatch.setattr(iam_service, "load_scanner", FakeScanner)
    service = iam_service.IAMScanService(results_path=tmp_path / "latest.json")
    service.start(region_name="us-east-1", aws_credentials=credentials)

    deadline = time.time() + 2
    while service.status["state"] == "RUNNING" and time.time() < deadline:
        time.sleep(0.01)

    assert service.status["state"] == "SUCCEEDED"
    assert calls == [(None, "us-east-1", None, credentials)]
    result_text = (tmp_path / "latest.json").read_text(encoding="utf-8")
    assert credentials["secret_access_key"] not in result_text

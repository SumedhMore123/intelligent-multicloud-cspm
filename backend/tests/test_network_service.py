from datetime import datetime, timezone
from types import SimpleNamespace

from backend import network_service
from network_scanner.models.finding import Finding


def test_network_finding_is_normalized_for_dashboard():
    finding = Finding(
        "NET-001",
        "public-sg",
        "sg-123",
        "Network Security",
        "HIGH",
        "SSH exposed to the Internet",
        "TCP port 22 allows 0.0.0.0/0",
        "Restrict SSH access.",
    )
    result = network_service.to_record(finding, datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat())

    assert result["finding_id"] == "NET-001:sg-123"
    assert result["domain"] == "Network"
    assert result["source"] == "live-network-scan"
    assert result["risk_score"] == 8
    assert result["title"] == "SSH exposed to the Internet"
    assert result["region"] == ""
    assert result["security_impact"] == ""
    assert result["configuration"] == {}
    assert result["detected_at"] == datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat()


def test_completed_network_scans_are_archived_with_the_latest_result(
    monkeypatch, tmp_path
):
    results_path = tmp_path / "latest_network_scan.json"
    monkeypatch.setattr(
        network_service,
        "create_aws_session",
        lambda *_args, **_kwargs: SimpleNamespace(
            client=lambda _service: object()
        ),
    )
    service = network_service.NetworkScanService(
        scanner=lambda _client: [],
        results_path=results_path,
    )
    service.status["started_at"] = "2026-01-01T00:00:00+00:00"
    service.lock.acquire()

    service._run(
        "job-1", None, None, "aws", None, None, None,
    )

    latest = network_service.load_latest(results_path)
    history = network_service.load_history(results_path)
    assert latest["job_id"] == "job-1"
    assert len(history) == 1
    assert history[0]["job_id"] == "job-1"
    assert history[0]["completed_at"]

from backend.server import _build_backend_report


def test_backend_report_builder_supports_all_advertised_types():
    findings = [{
        "finding_id": "NET-001",
        "finding": "SSH port 22 is publicly accessible",
        "severity": "CRITICAL",
        "status": "OPEN",
        "cloud": "AWS",
        "domain": "NETWORK",
        "resource_type": "Security Group",
        "resource_id": "sg-123",
        "evidence": "TCP port 22 is open to 0.0.0.0/0",
    }]
    filters = {
        "cloud": "AWS",
        "domain": "Network",
        "severity": "all",
        "status": "all",
        "dateRange": "all",
    }

    for report_type in ("executive", "findings", "cloud", "compliance", "inventory", "policies"):
        report = _build_backend_report(report_type, findings, filters)
        assert report["report_type"] == report_type
        assert report["assessment_overview"]["finding_count"] == 1
        assert report["affected_resources"] == ["sg-123"]


def test_backend_report_builder_handles_zero_scope_results():
    report = _build_backend_report("executive", [], {
        "cloud": "all",
        "domain": "all",
        "severity": "all",
        "status": "all",
        "dateRange": "all",
    })
    assert report["assessment_overview"]["finding_count"] == 0
    assert report["affected_resources"] == []

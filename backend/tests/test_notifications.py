import json

from backend.notifications import NotificationService


def finding(identifier, severity="HIGH"):
    return {
        "finding_id": identifier,
        "finding": f"Finding {identifier}",
        "severity": severity,
        "status": "OPEN",
        "cloud": "AWS",
        "resource_id": f"arn:aws:s3:::{identifier}",
    }


def test_scan_notifications_seed_existing_findings_and_emit_only_new(tmp_path, monkeypatch):
    service = NotificationService()
    monkeypatch.setattr(service, "_poll_sqs", lambda *_args: ([], [], None))
    initial = {"iam": {"job_id": "job-1", "findings": [finding("old")]}}

    seeded = service.poll("user", tmp_path, initial)
    assert seeded["notifications"] == []

    updated = {"iam": {"job_id": "job-2", "findings": [finding("old"), finding("new")]}}
    result = service.poll("user", tmp_path, updated)
    assert [item["title"] for item in result["notifications"]] == ["Finding new"]
    assert result["unread_count"] == 1

    repeated = service.poll("user", tmp_path, updated)
    assert len(repeated["notifications"]) == 1

    service.poll("user", tmp_path, {
        "iam": {"job_id": "job-3", "outcome": "PARTIAL", "findings": []}
    })
    after_partial = service.poll("user", tmp_path, {
        "iam": {"job_id": "job-4", "outcome": "SUCCESS", "findings": [finding("old")]}
    })
    assert len(after_partial["notifications"]) == 1


def test_read_state_and_security_hub_payload_deduplicate(tmp_path, monkeypatch):
    service = NotificationService()
    event = {
        "id": "event-1",
        "time": "2025-01-01T00:00:00Z",
        "detail": {
            "findings": [
                {
                    "Id": "sh-finding-1",
                    "Title": "Public storage",
                    "Severity": {"Label": "CRITICAL"},
                    "Resources": [{"Type": "AwsS3Bucket", "Id": "bucket-1"}],
                },
                {
                    "Id": "resolved",
                    "Severity": {"Label": "HIGH"},
                    "Workflow": {"Status": "RESOLVED"},
                },
            ]
        },
    }
    monkeypatch.setattr(
        service,
        "_poll_sqs",
        lambda *_args: (service._security_hub_notifications(event), [], None),
    )

    queue_config = {
        "event_queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/events"
    }
    first = service.poll("user", tmp_path, {}, queue_config)
    assert len(first["notifications"]) == 1
    assert first["notifications"][0]["source"] == "AWS Security Hub"
    assert first["unread_count"] == 1

    monkeypatch.setattr(service, "_poll_sqs", lambda *_args: ([], [], None))
    assert service.mark_all_read("user", tmp_path) == {"unread_count": 0}
    read_result = service.poll(
        "user", tmp_path, {}, queue_config
    )
    assert read_result["unread_count"] == 0
    assert read_result["notifications"][0]["read"] is True


def test_security_hub_parser_handles_malformed_optional_fields():
    payload = {
        "id": "event-2",
        "detail": {
            "findings": [
                {
                    "Id": "valid",
                    "Severity": {"Label": "MEDIUM"},
                    "Resources": "not-a-list",
                    "Types": "not-a-list",
                    "ProductFields": "not-an-object",
                    "Remediation": "not-an-object",
                },
                {
                    "Id": "bad-severity",
                    "Severity": ["HIGH"],
                },
                None,
            ]
        },
    }

    parsed = NotificationService._parse_sqs_body(json.dumps(payload))
    assert len(parsed) == 1
    assert parsed[0]["finding"]["resource_id"] == ""
    assert parsed[0]["finding"]["category"] == "Security Hub"
    assert parsed[0]["finding"]["evidence"] == {}
    assert parsed[0]["finding"]["recommendation"] == ""


def test_sqs_message_envelope_is_parsed():
    event = {
        "detail": {
            "findings": [
                {"Id": "wrapped", "Severity": {"Label": "HIGH"}},
            ]
        }
    }
    envelope = {"Type": "Notification", "Message": json.dumps(event)}
    parsed = NotificationService._parse_sqs_body(json.dumps(envelope))

    assert len(parsed) == 1
    assert parsed[0]["finding"]["finding_id"] == "wrapped"


def test_sqs_messages_are_acknowledged_only_after_notifications_are_saved(
    tmp_path, monkeypatch
):
    service = NotificationService()
    notification = {
        "id": "security-hub:event-1",
        "source": "AWS Security Hub",
        "title": "New event",
        "read": False,
    }
    queue_config = {
        "event_queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/events"
    }
    monkeypatch.setattr(
        service, "_poll_sqs", lambda *_args: ([notification], ["receipt-1"], None)
    )
    acknowledgements = []

    def acknowledge(_config, _credentials, receipts):
        state = json.loads((tmp_path / "notifications.json").read_text(encoding="utf-8"))
        assert state["notifications"][0]["id"] == notification["id"]
        acknowledgements.extend(receipts)
        return None

    monkeypatch.setattr(service, "_delete_sqs_messages", acknowledge)
    result = service.poll("user", tmp_path, {}, queue_config)

    assert acknowledgements == ["receipt-1"]
    assert result["notifications"][0]["id"] == notification["id"]

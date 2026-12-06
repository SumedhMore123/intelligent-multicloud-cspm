import importlib.util
from datetime import datetime, timezone


def load_scanner():
    spec = importlib.util.spec_from_file_location("iam_scanner", "iam-scanner/scanner.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeIAM:
    def get_paginator(self, name):
        assert name == "list_users"
        return type("Paginator", (), {"paginate": lambda self: [{"Users": [{"UserName": "alice"}]}]})()

    def list_mfa_devices(self, UserName):
        return {"MFADevices": []}

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": []}

    def list_attached_user_policies(self, UserName):
        return {"AttachedPolicies": []}


def test_scanner_returns_stable_normalized_records():
    scanner = load_scanner()
    records = scanner.scan_iam(FakeIAM(), datetime(2026, 1, 1, tzinfo=timezone.utc))

    assert records[0]["finding_id"] == "IAM-001:iam-user/alice"
    assert records[0]["domain"] == "IAM"
    assert records[0]["status"] == "OPEN"
    assert records[1]["status"] == "PASS"


def test_scanner_flags_direct_administrator_access_only():
    scanner = load_scanner()

    class IAMWithAttachedPolicies(FakeIAM):
        def list_attached_user_policies(self, UserName):
            assert UserName == "alice"
            return {
                "AttachedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    },
                    {
                        "PolicyName": "AdministratorAccess-Amplify",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess-Amplify",
                    },
                    {
                        "PolicyName": "AmazonS3ReadOnlyAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
                    },
                ]
            }

    records = scanner.scan_iam(
        IAMWithAttachedPolicies(),
        datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    admin_findings = [record for record in records if record["rule_id"] == "IAM-004"]

    assert len(admin_findings) == 1
    assert admin_findings[0]["severity"] == "CRITICAL"
    assert admin_findings[0]["resource_id"] == "iam-user/alice/policy/AdministratorAccess"
    assert "AdministratorAccess" in admin_findings[0]["evidence"]

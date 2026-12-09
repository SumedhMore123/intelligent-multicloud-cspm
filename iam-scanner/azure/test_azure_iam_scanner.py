
from unittest.mock import patch
import unittest
from types import SimpleNamespace

from azure_scanner import AzureIAMScanner


# -------------------------
# Mock Azure Authorization Client
# -------------------------

class MockRoleAssignments:

    def list_for_subscription(self):
        return [
            SimpleNamespace(
                id="assignment-owner",
                role_definition_id="/subscriptions/test/providers/Microsoft.Authorization/roleDefinitions/owner-id",
                principal_id="user-001",
                scope="/subscriptions/test"
            )
        ]


class MockRoleDefinitions:

    def get_by_id(self, scope, role_definition_id):

        if role_definition_id == "owner-id":
            return SimpleNamespace(
                role_name="Owner",
                permissions=[
                    SimpleNamespace(
                        actions=["*"],
                        data_actions=["*"],
                        not_actions=[],
                        not_data_actions=[]
                    )
                ]
            )

        raise ValueError("Unexpected role definition")


class MockAuthorizationClient:

    def __init__(self):
        self.role_assignments = MockRoleAssignments()
        self.role_definitions = MockRoleDefinitions()


# -------------------------
# Azure IAM Scanner Tests
# -------------------------

class TestAzureIAMScanner(unittest.TestCase):

    def setUp(self):

        self.scanner = AzureIAMScanner(
            subscription_id="test-subscription",
            credential=object(),
            authorization_client=MockAuthorizationClient()
        )

    def test_privileged_role_detection(self):

        self.scanner.check_privileged_roles()

        self.assertTrue(
            any(
                finding["finding_id"] == "AZ-IAM-001"
                for finding in self.scanner.findings
            )
        )

    def test_excessive_permissions_detection(self):

        self.scanner.check_excessive_permissions()

        self.assertTrue(
            any(
                finding["finding_id"] == "AZ-IAM-003"
                for finding in self.scanner.findings
            )
        )

    def test_mfa_enforcement(self):

        policies = [
            {
                "state": "enabled",
                "conditions": {
                    "users": {
                        "includeUsers": ["All"],
                        "excludeUsers": [],
                        "excludeGroups": [],
                        "excludeRoles": []
                    }
                },
                "grantControls": {
                    "builtInControls": ["mfa"]
                }
            }
        ]

        self.scanner.check_mfa_enforcement(policies)

        self.assertFalse(
            any(
                finding["finding_id"] == "AZ-IAM-002"
                for finding in self.scanner.findings
            )
        )

    def test_mfa_missing_detection(self):

        self.scanner.check_mfa_enforcement([])

        self.assertTrue(
            any(
                finding["finding_id"] == "AZ-IAM-002"
                for finding in self.scanner.findings
            )
        )

    def test_expired_secret_detection(self):

        applications = [
            {
                "appId": "app-001",
                "displayName": "Test Application",
                "passwordCredentials": [
                    {
                        "keyId": "secret-001",
                        "endDateTime": "2020-01-01T00:00:00Z"
                    }
                ]
            }
        ]

        self.scanner.check_expired_client_secrets(applications)

        self.assertTrue(
            any(
                finding["finding_id"] == "AZ-IAM-004"
                for finding in self.scanner.findings
            )
        )

    # -------------------------
    # Complete Azure Scan Test
    # -------------------------

    def test_complete_azure_scan(self):

        self.scanner.findings = []

        mock_data = {
            "conditional_access_policies": [
                {
                    "state": "enabled",
                    "conditions": {
                        "users": {
                            "includeUsers": ["All"],
                            "excludeUsers": [],
                            "excludeGroups": [],
                            "excludeRoles": []
                        }
                    },
                    "grantControls": {
                        "builtInControls": ["mfa"]
                    }
                }
            ],
            "applications": [
                {
                    "id": "test-app-id",
                    "appId": "test-client-id",
                    "displayName": "Test Application",
                    "passwordCredentials": [
                        {
                            "keyId": "expired-key",
                            "endDateTime": "2020-01-01T00:00:00Z"
                        }
                    ]
                }
            ]
        }

        with patch.object(self.scanner, "save_findings"):
            findings = self.scanner.run_scan(mock_data)

        finding_ids = {
            finding["finding_id"]
            for finding in findings
        }

        self.assertIn("AZ-IAM-001", finding_ids)
        self.assertIn("AZ-IAM-003", finding_ids)
        self.assertIn("AZ-IAM-004", finding_ids)
        self.assertNotIn("AZ-IAM-002", finding_ids)

        self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)

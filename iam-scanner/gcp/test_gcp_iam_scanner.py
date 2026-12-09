
import unittest
from unittest.mock import patch

from gcp_scanner import GCPIAMScanner


class TestGCPIAMScanner(unittest.TestCase):

    def setUp(self):

        self.scanner = GCPIAMScanner(
            project_id="test-project"
        )

    def test_privileged_role_detection(self):

        policy = {
            "bindings": [
                {
                    "role": "roles/owner",
                    "members": ["user:test@example.com"]
                }
            ]
        }

        self.scanner.check_privileged_roles(policy)

        self.assertTrue(
            any(f["finding_id"] == "GCP-IAM-001"
                for f in self.scanner.findings)
        )

    def test_service_account_key_age(self):

        accounts = [
            {"email": "test@test-project.iam.gserviceaccount.com"}
        ]

        keys = {
            "test@test-project.iam.gserviceaccount.com": [
                {
                    "name": "key-001",
                    "keyType": "USER_MANAGED",
                    "validAfterTime": "2025-01-01T00:00:00Z"
                }
            ]
        }

        self.scanner.check_service_account_key_age(accounts, keys)

        self.assertTrue(
            any(f["finding_id"] == "GCP-IAM-002"
                for f in self.scanner.findings)
        )

    def test_public_iam_access(self):

        policy = {
            "bindings": [
                {
                    "role": "roles/viewer",
                    "members": ["allUsers"]
                }
            ]
        }

        self.scanner.check_public_iam_access(policy)

        self.assertTrue(
            any(f["finding_id"] == "GCP-IAM-003"
                for f in self.scanner.findings)
        )

    def test_excessive_permissions(self):

        policy = {
            "bindings": [
                {
                    "role": "projects/test-project/roles/customRole",
                    "members": ["user:test@example.com"]
                }
            ]
        }

        roles = {
            "projects/test-project/roles/customRole": {
                "includedPermissions": [
                    "iam.serviceAccounts.setIamPolicy"
                ]
            }
        }

        self.scanner.check_excessive_permissions(policy, roles)

        self.assertTrue(
            any(f["finding_id"] == "GCP-IAM-004"
                for f in self.scanner.findings)
        )

    def test_clean_public_access(self):

        policy = {
            "bindings": [
                {
                    "role": "roles/viewer",
                    "members": ["user:test@example.com"]
                }
            ]
        }

        self.scanner.check_public_iam_access(policy)

        self.assertEqual(len(self.scanner.findings), 0)

    def test_complete_gcp_scan(self):

        mock_data = {
            "policy": {
                "bindings": [
                    {
                        "role": "roles/owner",
                        "members": ["user:owner@example.com"]
                    },
                    {
                        "role": "roles/viewer",
                        "members": ["allUsers"]
                    },
                    {
                        "role": "projects/test-project/roles/customRole",
                        "members": ["user:admin@example.com"]
                    }
                ]
            },

            "service_accounts": [
                {
                    "email": "test@test-project.iam.gserviceaccount.com"
                }
            ],

            "service_account_keys": {
                "test@test-project.iam.gserviceaccount.com": [
                    {
                        "name": "key-001",
                        "keyType": "USER_MANAGED",
                        "validAfterTime": "2025-01-01T00:00:00Z"
                    }
                ]
            },

            "roles": {
                "projects/test-project/roles/customRole": {
                    "includedPermissions": [
                        "iam.serviceAccounts.setIamPolicy"
                    ]
                }
            }
        }

        with patch.object(self.scanner, "save_findings"):

            findings = self.scanner.run_scan(mock_data)

        finding_ids = {
            finding["finding_id"]
            for finding in findings
        }

        self.assertIn("GCP-IAM-001", finding_ids)
        self.assertIn("GCP-IAM-002", finding_ids)
        self.assertIn("GCP-IAM-003", finding_ids)
        self.assertIn("GCP-IAM-004", finding_ids)

        self.assertEqual(len(findings), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)

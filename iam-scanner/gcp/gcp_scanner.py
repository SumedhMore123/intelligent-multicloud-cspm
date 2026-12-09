
import json
import requests
from datetime import datetime, timezone, timedelta
from urllib.parse import quote

import google.auth
from google.auth.transport.requests import AuthorizedSession


class GCPIAMScanner:

    def __init__(self, project_id, credentials=None, session=None):

        self.project_id = project_id
        self.credentials = credentials
        self.session = session
        self.findings = []

    # -------------------------
    # API Helpers
    # -------------------------

    def get_session(self):

        if self.session is None:

            if self.credentials is None:
                self.credentials, _ = google.auth.default(
                    scopes=["https://www.googleapis.com/auth/cloud-platform"]
                )

            self.session = AuthorizedSession(self.credentials)

        return self.session

    def get_json(self, method, url, **kwargs):

        response = getattr(self.get_session(), method)(
            url,
            timeout=30,
            **kwargs
        )

        response.raise_for_status()

        return response.json()

    def get_project_iam_policy(self):

        url = (
            "https://cloudresourcemanager.googleapis.com/v1/"
            f"projects/{self.project_id}:getIamPolicy"
        )

        return self.get_json(
            "post",
            url,
            json={"options": {"requestedPolicyVersion": 3}}
        )

    def get_service_accounts(self):

        url = (
            "https://iam.googleapis.com/v1/projects/"
            f"{self.project_id}/serviceAccounts"
        )

        accounts = []

        while url:

            data = self.get_json("get", url)

            accounts.extend(data.get("accounts", []))

            token = data.get("nextPageToken")

            url = (
                "https://iam.googleapis.com/v1/projects/"
                f"{self.project_id}/serviceAccounts"
                f"?pageToken={quote(token)}"
                if token else None
            )

        return accounts

    def get_service_account_keys(self, email):

        encoded_email = quote(email, safe="@._-")

        url = (
            "https://iam.googleapis.com/v1/projects/"
            f"{self.project_id}/serviceAccounts/"
            f"{encoded_email}/keys?keyTypes=USER_MANAGED"
        )

        keys = []

        while url:

            data = self.get_json("get", url)

            keys.extend(data.get("keys", []))

            token = data.get("nextPageToken")

            url = (
                f"https://iam.googleapis.com/v1/projects/"
                f"{self.project_id}/serviceAccounts/"
                f"{encoded_email}/keys"
                f"?keyTypes=USER_MANAGED&pageToken={quote(token)}"
                if token else None
            )

        return keys

    def get_role_definition(self, role_name):

        encoded_role = quote(role_name, safe="/")

        url = f"https://iam.googleapis.com/v1/{encoded_role}"

        return self.get_json("get", url)

    # -------------------------
    # Finding Generator
    # -------------------------

    def add_finding(
        self,
        finding_id,
        resource_type,
        resource_id,
        finding,
        severity,
        evidence,
        recommendation,
        risk_score
    ):

        self.findings.append({
            "finding_id": finding_id,
            "cloud": "GCP",
            "resource_type": resource_type,
            "resource_id": resource_id,
            "category": "IAM Security",
            "finding": finding,
            "severity": severity,
            "evidence": evidence,
            "recommendation": recommendation,
            "status": "OPEN",
            "risk_score": risk_score,
            "detected_at": datetime.now(timezone.utc).isoformat()
        })

    # -------------------------
    # GCP-IAM-001:
    # Owner / Editor Role Detection
    # -------------------------

    def check_privileged_roles(self, policy):

        for binding in policy.get("bindings", []):

            role = binding.get("role", "")

            if role not in ["roles/owner", "roles/editor"]:
                continue

            severity = "HIGH" if role == "roles/owner" else "MEDIUM"

            for member in binding.get("members", []):

                self.add_finding(
                    finding_id="GCP-IAM-001",
                    resource_type="IAMBinding",
                    resource_id=member,
                    finding=f"Privileged project role assigned: {role}",
                    severity=severity,
                    evidence=(
                        f"Member: {member}; "
                        f"Role: {role}; "
                        f"Project: {self.project_id}"
                    ),
                    recommendation=(
                        "Review the role assignment and replace "
                        "broad Owner or Editor access with "
                        "least-privilege roles."
                    ),
                    risk_score=90 if severity == "HIGH" else 70
                )

    # -------------------------
    # GCP-IAM-002:
    # Service Account Key Age
    # -------------------------

    def check_service_account_key_age(
        self,
        service_accounts,
        keys_by_account
    ):

        now = datetime.now(timezone.utc)
        threshold = timedelta(days=90)

        for account in service_accounts:

            email = account.get("email")

            if not email:
                continue

            for key in keys_by_account.get(email, []):

                if key.get("keyType") != "USER_MANAGED":
                    continue

                created = key.get("validAfterTime")

                if not created:
                    continue

                created = datetime.fromisoformat(
                    created.replace("Z", "+00:00")
                )

                age = now - created

                if age > threshold:

                    self.add_finding(
                        finding_id="GCP-IAM-002",
                        resource_type="ServiceAccountKey",
                        resource_id=key.get("name", email),
                        finding="Service account key is older than 90 days",
                        severity="MEDIUM",
                        evidence=(
                            f"Service Account: {email}; "
                            f"Key creation time: {created.isoformat()}; "
                            f"Key age: {age.days} days"
                        ),
                        recommendation=(
                            "Review old service account keys. "
                            "Rotate or delete keys that are no longer needed."
                        ),
                        risk_score=65
                    )

    # -------------------------
    # GCP-IAM-003:
    # Public IAM Access
    # -------------------------

    def check_public_iam_access(self, policy):

        public_members = [
            "allUsers",
            "allAuthenticatedUsers"
        ]

        for binding in policy.get("bindings", []):

            role = binding.get("role", "")

            for member in binding.get("members", []):

                if member not in public_members:
                    continue

                self.add_finding(
                    finding_id="GCP-IAM-003",
                    resource_type="IAMBinding",
                    resource_id=member,
                    finding=f"Public IAM access detected through {role}",
                    severity="HIGH",
                    evidence=(
                        f"Public principal: {member}; "
                        f"Role: {role}; "
                        f"Project: {self.project_id}"
                    ),
                    recommendation=(
                        "Remove public IAM principals unless "
                        "public access is explicitly required."
                    ),
                    risk_score=90
                )

    # -------------------------
    # GCP-IAM-004:
    # Excessive Permissions
    # -------------------------

    def check_excessive_permissions(
        self,
        policy,
        role_definitions
    ):

        risky_permissions = {
            "*",
            "iam.serviceAccounts.setIamPolicy",
            "iam.serviceAccountKeys.create",
            "iam.serviceAccountKeys.disable",
            "iam.serviceAccountKeys.delete",
            "iam.serviceAccounts.actAs",
            "iam.roles.update",
            "iam.roles.delete",
            "resourcemanager.projects.setIamPolicy"
        }

        for binding in policy.get("bindings", []):

            role_name = binding.get("role", "")

            # Owner and Editor are already handled by check 001.
            if role_name in ["roles/owner", "roles/editor"]:
                continue

            role = role_definitions.get(role_name, {})

            permissions = role.get("includedPermissions", [])

            detected = [
                permission
                for permission in permissions
                if permission in risky_permissions
            ]

            if not detected:
                continue

            for member in binding.get("members", []):

                self.add_finding(
                    finding_id="GCP-IAM-004",
                    resource_type="IAMBinding",
                    resource_id=member,
                    finding=(
                        f"Potentially excessive permissions detected "
                        f"in role: {role_name}"
                    ),
                    severity="HIGH",
                    evidence=(
                        f"Member: {member}; "
                        f"Role: {role_name}; "
                        f"Risky permissions: {detected}"
                    ),
                    recommendation=(
                        "Review the role permissions and remove "
                        "unnecessary high-impact permissions. "
                        "Apply least privilege."
                    ),
                    risk_score=85
                )

    # -------------------------
    # Complete Scan
    # -------------------------

    def run_scan(self, mock_data=None):

        self.findings = []

        if mock_data is not None:

            policy = mock_data.get("policy", {})
            service_accounts = mock_data.get("service_accounts", [])
            keys_by_account = mock_data.get("service_account_keys", {})
            role_definitions = mock_data.get("roles", {})

        else:

            policy = self.get_project_iam_policy()
            service_accounts = self.get_service_accounts()

            keys_by_account = {}

            for account in service_accounts:

                email = account.get("email")

                if email:
                    keys_by_account[email] = (
                        self.get_service_account_keys(email)
                    )

            role_definitions = {}

            role_names = {
                binding.get("role")
                for binding in policy.get("bindings", [])
                if binding.get("role") not in [
                    "roles/owner",
                    "roles/editor"
                ]
            }

            for role_name in role_names:

                if role_name:
                    role_definitions[role_name] = (
                        self.get_role_definition(role_name)
                    )

        self.check_privileged_roles(policy)

        self.check_service_account_key_age(
            service_accounts,
            keys_by_account
        )

        self.check_public_iam_access(policy)

        self.check_excessive_permissions(
            policy,
            role_definitions
        )

        self.save_findings()

        return self.findings

    # -------------------------
    # Save Findings
    # -------------------------

    def save_findings(self):

        with open("gcp_iam_findings.json", "w") as file:
            json.dump(self.findings, file, indent=4)

        print(
            f"GCP IAM scan completed. "
            f"{len(self.findings)} findings generated."
        )

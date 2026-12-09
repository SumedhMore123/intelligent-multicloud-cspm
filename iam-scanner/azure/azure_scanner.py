
import json
import requests

from datetime import datetime, timezone
from azure.identity import DefaultAzureCredential
from azure.mgmt.authorization import AuthorizationManagementClient

# -------------------------
# Azure IAM Scanner
# -------------------------

class AzureIAMScanner:

    
    def __init__(
        self,
        subscription_id,
        credential=None,
        authorization_client=None
    ):

        self.subscription_id = subscription_id

        self.credential = credential or DefaultAzureCredential()

        self.authorization_client = (
            authorization_client
            or AuthorizationManagementClient(
                self.credential,
                self.subscription_id
            )
        )

        self.findings = []

    
    # -------------------------
    # Microsoft Graph API
    # -------------------------

    def get_graph_data(self, endpoint):


        # -------------------------
        # Collect Conditional Access Policies
        # -------------------------

        def collect_conditional_access_policies(self):

            return self.get_graph_data(
                "identity/conditionalAccess/policies"
            )

        # -------------------------
        # Collect App Registrations
        # -------------------------

        def collect_applications(self):

            return self.get_graph_data(
                "applications?$select=id,appId,displayName,passwordCredentials"
            )


        token = self.credential.get_token(
            "https://graph.microsoft.com/.default"
        ).token

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json"
        }

        url = f"https://graph.microsoft.com/v1.0/{endpoint}"

        results = []

        while url:

            response = requests.get(
                url,
                headers=headers,
                timeout=30
            )

            response.raise_for_status()

            data = response.json()

            results.extend(data.get("value", []))

            url = data.get("@odata.nextLink")

        return results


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
            "cloud": "Azure",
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
    # AZ-IAM-001:
    # Privileged Role Assignments
    # -------------------------


    # -------------------------
    # Get Azure Role Definition
    # -------------------------

    def get_role_definition(self, assignment):

        role_definition_id = assignment.role_definition_id.split("/")[-1]

        return self.authorization_client.role_definitions.get_by_id(
            assignment.scope,
            role_definition_id
        )

    def check_privileged_roles(self):

        privileged_roles = {
            "Owner": "HIGH",
            "User Access Administrator": "HIGH",
            "Contributor": "MEDIUM"
        }

        assignments = (
            self.authorization_client.role_assignments
            .list_for_subscription()
        )

        for assignment in assignments:

            role_definition = self.get_role_definition(assignment)

            role_name = role_definition.role_name

            if role_name in privileged_roles:

                severity = privileged_roles[role_name]

                self.add_finding(
                    finding_id="AZ-IAM-001",
                    resource_type="RoleAssignment",
                    resource_id=assignment.id,
                    finding=f"Privileged role assigned: {role_name}",
                    severity=severity,
                    evidence=(
                        f"Principal ID: {assignment.principal_id}; "
                        f"Role: {role_name}; "
                        f"Scope: {assignment.scope}"
                    ),
                    recommendation=(
                        "Review this role assignment and apply "
                        "the principle of least privilege."
                    ),
                    risk_score=90 if severity == "HIGH" else 60
                )

    
    # -------------------------
    # AZ-IAM-002:
    # MFA Enforcement
    # -------------------------

    
    # -------------------------
    # AZ-IAM-002:
    # MFA Enforcement
    # -------------------------

    def check_mfa_enforcement(self, policies):

        mfa_enforced_for_all = False

        for policy in policies:

            if policy.get("state") != "enabled":
                continue

            conditions = policy.get("conditions", {})
            users = conditions.get("users", {})
            grant_controls = policy.get("grantControls", {})

            include_users = users.get("includeUsers", [])
            exclude_users = users.get("excludeUsers", [])
            exclude_groups = users.get("excludeGroups", [])
            exclude_roles = users.get("excludeRoles", [])

            built_in_controls = grant_controls.get(
                "builtInControls", []
            )

            applies_to_all = (
                "All" in include_users
                and not exclude_users
                and not exclude_groups
                and not exclude_roles
            )

            requires_mfa = "mfa" in built_in_controls

            if applies_to_all and requires_mfa:
                mfa_enforced_for_all = True
                break

        if not mfa_enforced_for_all:

            self.add_finding(
                finding_id="AZ-IAM-002",
                resource_type="ConditionalAccess",
                resource_id="Organization",
                finding="Organization-wide MFA enforcement could not be confirmed",
                severity="HIGH",
                evidence=(
                    "No enabled Conditional Access policy was found "
                    "requiring MFA for all users without user, group "
                    "or role exclusions."
                ),
                recommendation=(
                    "Configure an enabled Conditional Access policy "
                    "requiring MFA for all users."
                ),
                risk_score=85
            )


    # -------------------------
    # AZ-IAM-003:
    # Excessive Permissions
    # -------------------------

    def check_excessive_permissions(self):

        assignments = (
            self.authorization_client.role_assignments
            .list_for_subscription()
        )

        for assignment in assignments:

            try:
                role_definition = self.get_role_definition(assignment)

                role_name = role_definition.role_name

                for permission in role_definition.permissions or []:

                    actions = permission.actions or []
                    data_actions = permission.data_actions or []

                    not_actions = permission.not_actions or []
                    not_data_actions = permission.not_data_actions or []

                    risky_actions = []
                    risky_data_actions = []

                    for action in actions:

                        action_lower = action.lower()

                        if action_lower in [
                            "*",
                            "*/write",
                            "*/delete",
                            "microsoft.authorization/*",
                            "microsoft.authorization/roleassignments/write",
                            "microsoft.authorization/roledefinitions/write"
                        ]:
                            risky_actions.append(action)

                    for action in data_actions:

                        action_lower = action.lower()

                        if action_lower == "*" or action_lower.endswith("/*"):
                            risky_data_actions.append(action)

                    if risky_actions or risky_data_actions:

                        severity = "HIGH"

                        if "*" in actions and not_actions:
                            severity = "MEDIUM"

                        self.add_finding(
                            finding_id="AZ-IAM-003",
                            resource_type="RoleAssignment",
                            resource_id=assignment.id,
                            finding=(
                                f"Potentially excessive permissions "
                                f"detected in role: {role_name}"
                            ),
                            severity=severity,
                            evidence=(
                                f"Role: {role_name}; "
                                f"Principal ID: {assignment.principal_id}; "
                                f"Scope: {assignment.scope}; "
                                f"Risky Actions: {risky_actions}; "
                                f"Risky Data Actions: {risky_data_actions}; "
                                f"Excluded Actions: {not_actions}; "
                                f"Excluded Data Actions: {not_data_actions}"
                            ),
                            recommendation=(
                                "Review the assigned role permissions "
                                "and remove unnecessary wildcard or "
                                "high-risk actions. Apply least privilege."
                            ),
                            risk_score=85 if severity == "HIGH" else 65
                        )

                        break

            except Exception as error:

                print(
                    f"Could not inspect role assignment "
                    f"{assignment.id}: {error}"
                )

    
    # -------------------------
    # AZ-IAM-004:
    # Expired Client Secrets
    # -------------------------

    def check_expired_client_secrets(self, applications):

        current_time = datetime.now(timezone.utc)

        for application in applications:

            app_id = application.get("appId", "Unknown")
            app_name = application.get("displayName", "Unknown")

            password_credentials = application.get(
                "passwordCredentials", []
            )

            for credential in password_credentials:

                end_date = credential.get("endDateTime")

                if not end_date:
                    continue

                expiry_date = datetime.fromisoformat(
                    end_date.replace("Z", "+00:00")
                )

                if expiry_date < current_time:

                    self.add_finding(
                        finding_id="AZ-IAM-004",
                        resource_type="Application",
                        resource_id=app_id,
                        finding="Expired client secret detected",
                        severity="MEDIUM",
                        evidence=(
                            f"Application: {app_name}; "
                            f"Secret Key ID: {credential.get('keyId')}; "
                            f"Expiry Date: {end_date}"
                        ),
                        recommendation=(
                            "Remove expired credentials and rotate "
                            "secrets where required. Store active "
                            "credentials securely."
                        ),
                        risk_score=60
                    )


    # -------------------------
    # Run Complete Azure IAM Scan
    # -------------------------

    def run_scan(self, mock_data=None):

        mock_data = mock_data or {}

        try:
            self.check_privileged_roles()
            self.check_excessive_permissions()

            policies = mock_data.get(
                "conditional_access_policies"
            )

            if policies is None:
                policies = self.collect_conditional_access_policies()

            applications = mock_data.get("applications")

            if applications is None:
                applications = self.collect_applications()

            self.check_mfa_enforcement(policies)
            self.check_expired_client_secrets(applications)

        except Exception as error:
            print(f"Azure IAM scan error: {error}")
            raise

        self.save_findings()

        return self.findings


    # -------------------------
    # Export Findings
    # -------------------------

    def save_findings(self):

        with open("azure_iam_findings.json", "w") as file:
            json.dump(self.findings, file, indent=4)

        print(
            f"Azure IAM scan completed. "
            f"{len(self.findings)} findings generated."
        )

import fnmatch
from botocore.exceptions import ClientError
import boto3
import json
import time
from datetime import datetime, timezone

# Connect to AWS IAM
iam = boto3.client("iam")
sts = boto3.client("sts")

# -------------------------
# Helper: build a finding in the standard schema
# -------------------------

SEVERITY_WEIGHT = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "PASS": 0}

def find_risky_actions(statement):
    """Return the risky actions an Allow statement grants (empty list if none)."""
    actions = statement.get("Action", [])
    resources = statement.get("Resource", [])

    if isinstance(actions, str):
        actions = [actions]
    if isinstance(resources, str):
        resources = [resources]

    # Full wildcard permission
    if "*" in actions:
        return ["*"]

    # Sensitive IAM actions on all resources.
    # The policy's action can contain a wildcard (for example iam:Create*),
    # so match each risky action against the policy's action pattern.
    if "*" not in resources:
        return []

    return [
        action for action in actions
        if any(fnmatch.fnmatchcase(risky, action.lower()) for risky in RISKY_ACTIONS)
    ]

def compute_risk_score(severity, exposure_weight=1, privilege_weight=1):
    """
    exposure_weight: how reachable/attackable this resource is (1=low, 2=medium, 3=high)
    privilege_weight: how much damage this could cause if exploited (1=low, 2=medium, 3=high)
    """
    return SEVERITY_WEIGHT.get(severity, 0) * exposure_weight * privilege_weight

def make_finding(finding_id, resource_type, resource_id, finding, severity, evidence, status,
                  exposure_weight=1, privilege_weight=1):
    now = datetime.now(timezone.utc).isoformat()
    return {
        "finding_id": finding_id,
        "cloud": "AWS",
        "resource_type": resource_type,
        "resource_id": resource_id,
        "category": "IAM Security",
        "finding": finding,
        "severity": severity,
        "evidence": evidence,
        "status": status,
        "risk_score": compute_risk_score(severity, exposure_weight, privilege_weight),
        "detected_at": now,
        "first_seen": now,
        "last_seen": now
    }

# Checks that can do the most damage if exploited (used for risk_score)
PRIVILEGE_BY_CHECK = {"IAM-006": 3, "IAM-008": 3, "IAM-012": 3}

def apply_weights(findings, start_index, exposure_weight):
    """Recalculate risk_score for findings added since start_index."""
    for f in findings[start_index:]:
        privilege_weight = PRIVILEGE_BY_CHECK.get(f["finding_id"], 1)
        f["risk_score"] = compute_risk_score(f["severity"], exposure_weight, privilege_weight)


# -------------------------
# Helper: check a policy's statements for wildcard Action/Resource (used by IAM-006)
# -------------------------

RISKY_ACTIONS = {
    "iam:*",
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:attachuserpolicy",
    "iam:putuserpolicy",
}

def check_statements_for_wildcards(statements, source_label, username, findings):
    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue

        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = statement.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        # Existing check: unrestricted wildcard Action
        if "*" in actions:
            findings.append(make_finding(
                finding_id="IAM-006",
                resource_type="IAMUser",
                resource_id=username,
                finding="Policy grants unrestricted permissions",
                severity="HIGH",
                evidence=(
                    f"{source_label} grants wildcard Action '*' "
                    f"for user '{username}'"
                ),
                status="OPEN"
            ))
            return True

        # NEW: risky IAM actions on all resources
        if "*" in resources:
            risky = find_risky_actions(statement)
            if risky:
                findings.append(make_finding(
                    finding_id="IAM-006",
                    resource_type="IAMUser",
                    resource_id=username,
                    finding="Policy grants risky IAM permissions on all resources",
                    severity="HIGH",
                    evidence=(
                        f"{source_label} allows {', '.join(risky)} "
                        f"on Resource '*' for user '{username}'"
                    ),
                    status="OPEN"
                ))
                return True

    return False


# -------------------------
# Helper: check a policy's statements for NotAction / NotResource (used by IAM-012)
# -------------------------
def check_statements_for_inverted_permissions(statements, source_label, username, findings):
    if isinstance(statements, dict):
        statements = [statements]

    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue

        has_not_action = "NotAction" in statement
        has_not_resource = "NotResource" in statement

        if has_not_action or has_not_resource:
            inverted_parts = []
            if has_not_action:
                inverted_parts.append("NotAction")
            if has_not_resource:
                inverted_parts.append("NotResource")

            inverted_type = " and ".join(inverted_parts)

            findings.append(make_finding(
                finding_id="IAM-012",
                resource_type="IAMUser",
                resource_id=username,
                finding="Policy uses inverted permission logic",
                severity="HIGH",
                evidence=f"{source_label} uses {inverted_type}, which allows all actions/resources except those listed — often broader than intended",
                status="OPEN"
            ))
            return True
    return False


findings = []

# Get all IAM users
users = []
for page in iam.get_paginator("list_users").paginate():
    users.extend(page["Users"])


# =============================
# USER CHECKS: IAM-001, 002, 003, 005, 006, 007, 011, 012
# =============================
for user in users:
    username = user["UserName"]

    user_start = len(findings)

    try:
        iam.get_login_profile(UserName=username)
        has_console_password = True
    except iam.exceptions.NoSuchEntityException:
        has_console_password = False

    # -------------------------
    # IAM-001: MFA Check
    # -------------------------
    mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]

    if not mfa_devices:
        if has_console_password:
            findings.append(make_finding(
                "IAM-001", "IAMUser", username,
                "MFA is not enabled", "HIGH",
                f"IAM user '{username}' has a console password but no MFA device", "OPEN"
            ))
        else:
            findings.append(make_finding(
                "IAM-001", "IAMUser", username,
                "MFA is not applicable because the user has no console access",
                "INFO",
                f"IAM user '{username}' has no console password, so MFA is not required for console sign-in",
                "INFO"
            ))
    else:
        findings.append(make_finding(
            "IAM-001", "IAMUser", username,
            "MFA is enabled", "PASS",
            f"IAM user '{username}' has MFA configured", "PASS"
        ))

    # -------------------------
    # IAM-002: Access Key Age
    # -------------------------
    access_keys = iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
    active_keys = [key for key in access_keys if key["Status"] == "Active"]

    for key in active_keys:
        key_age = (datetime.now(timezone.utc) - key["CreateDate"]).days

        if key_age > 90:
            findings.append(make_finding(
                "IAM-002", "IAMUser", username,
                "Access key is older than 90 days", "MEDIUM",
                f"Access key {key['AccessKeyId']} is {key_age} days old", "OPEN"
            ))
        else:
            findings.append(make_finding(
                "IAM-002", "IAMUser", username,
                "Access key is within the 90-day rotation period", "PASS",
                f"Access key {key['AccessKeyId']} is {key_age} days old", "PASS"
            ))

    if not active_keys:
        findings.append(make_finding(
            "IAM-002", "IAMUser", username,
            "No active access keys found", "PASS",
            f"IAM user '{username}' has no active access keys", "PASS"
        ))

    # -------------------------
    # IAM-003: Unused Credentials
    # -------------------------
    for key in active_keys:
        last_used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
        last_used_date = last_used.get("AccessKeyLastUsed", {}).get("LastUsedDate")

        if not last_used_date:
            findings.append(make_finding(
                "IAM-003", "IAMUser", username,
                "Access key has never been used", "MEDIUM",
                f"Access key {key['AccessKeyId']} has no recorded usage", "OPEN"
            ))
        else:
            days_unused = (datetime.now(timezone.utc) - last_used_date).days
            if days_unused > 90:
                findings.append(make_finding(
                    "IAM-003", "IAMUser", username,
                    "Access key has not been used for over 90 days", "MEDIUM",
                    f"Access key {key['AccessKeyId']} was last used {days_unused} days ago", "OPEN"
                ))
            else:
                findings.append(make_finding(
                    "IAM-003", "IAMUser", username,
                    "Access key has been used", "PASS",
                    f"Access key {key['AccessKeyId']} was last used on {last_used_date.isoformat()}", "PASS"
                ))

    if not active_keys:
        findings.append(make_finding(
            "IAM-003", "IAMUser", username,
            "No active access keys to check", "PASS",
            f"IAM user '{username}' has no active access keys to evaluate", "PASS"
        ))

    # -------------------------
    # IAM-005: Policy Inventory (kept internally for IAM-006/012, also emitted as INFO)
    # -------------------------
    policy_inventory = {
        "direct_managed_policies": [],
        "inline_policies": [],
        "group_policies": []
    }

    attached_policies = iam.list_attached_user_policies(UserName=username)["AttachedPolicies"]
    for policy in attached_policies:
        policy_inventory["direct_managed_policies"].append({
            "policy_name": policy["PolicyName"],
            "policy_arn": policy["PolicyArn"]
        })

    inline_policy_names = iam.list_user_policies(UserName=username)["PolicyNames"]
    for policy_name in inline_policy_names:
        policy_document = iam.get_user_policy(
            UserName=username, PolicyName=policy_name
        )["PolicyDocument"]
        policy_inventory["inline_policies"].append({
            "policy_name": policy_name,
            "policy_document": policy_document
        })

    groups = iam.list_groups_for_user(UserName=username)["Groups"]
    for group in groups:
        group_name = group["GroupName"]
        group_attached_policies = iam.list_attached_group_policies(
            GroupName=group_name
        )["AttachedPolicies"]
        for policy in group_attached_policies:
            policy_inventory["group_policies"].append({
                "group_name": group_name,
                "policy_name": policy["PolicyName"],
                "policy_arn": policy["PolicyArn"]
            })

    findings.append(make_finding(
        "IAM-005", "IAMUser", username,
        "Policy inventory collected", "INFO",
        policy_inventory, "INFO"
    ))

    # -------------------------
    # IAM-006: Excessive Permissions (direct / inline / group)
    # -------------------------
    found_wildcard = False

    for policy in policy_inventory["direct_managed_policies"]:
        policy_arn = policy["policy_arn"]
        default_version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        document = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        )["PolicyVersion"]["Document"]
        if check_statements_for_wildcards(document["Statement"], f"Direct policy '{policy['policy_name']}'", username, findings):
            found_wildcard = True

    for policy in policy_inventory["inline_policies"]:
        if check_statements_for_wildcards(policy["policy_document"]["Statement"], f"Inline policy '{policy['policy_name']}'", username, findings):
            found_wildcard = True

    for policy in policy_inventory["group_policies"]:
        policy_arn = policy["policy_arn"]
        default_version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        document = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        )["PolicyVersion"]["Document"]
        if check_statements_for_wildcards(document["Statement"], f"Group '{policy['group_name']}' policy '{policy['policy_name']}'", username, findings):
            found_wildcard = True

    if not found_wildcard:
        findings.append(make_finding(
            "IAM-006", "IAMUser", username,
            "No excessive permissions detected", "PASS",
            f"No unrestricted or risky IAM permissions found across direct, inline, or group policies for '{username}'",            
            "PASS"
        ))

    # -------------------------
    # IAM-007: Least Privilege Analysis
    # -------------------------
    
    # Check whether this user has Allow statements using NotAction/NotResource
    has_inverted_permissions = False

    policy_collections = [
        policy_inventory["direct_managed_policies"],
        policy_inventory["inline_policies"],
        policy_inventory["group_policies"]
    ]

    for policies in policy_collections:
        for policy in policies:
            if "policy_document" in policy:
                document = policy["policy_document"]
            else:
                policy_arn = policy["policy_arn"]
                version_id = iam.get_policy(
                    PolicyArn=policy_arn
                )["Policy"]["DefaultVersionId"]

                document = iam.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version_id
                )["PolicyVersion"]["Document"]

            statements = document.get("Statement", [])

            if isinstance(statements, dict):
                statements = [statements]

            for statement in statements:
                if (
                    statement.get("Effect") == "Allow"
                    and (
                        "NotAction" in statement
                        or "NotResource" in statement
                    )
                ):
                    has_inverted_permissions = True
                    break

            if has_inverted_permissions:
                break

        if has_inverted_permissions:
            break
    
    
    if has_inverted_permissions:
        response = {"JobStatus": "SKIPPED"}
    else:
        user_arn = user["Arn"]

        job_id = iam.generate_service_last_accessed_details(
            Arn=user_arn
        )["JobId"]

        response = {"JobStatus": "IN_PROGRESS"}

        for _ in range(30):
            response = iam.get_service_last_accessed_details(
                JobId=job_id
            )

            if response["JobStatus"] != "IN_PROGRESS":
                break

            time.sleep(2)


    if has_inverted_permissions:
        findings.append(make_finding(
            "IAM-007", "IAMUser", username,
            "Unused permission analysis is limited", "INFO",
            f"User '{username}' has an Allow statement using "
            "NotAction or NotResource. Service usage analysis "
            "was skipped because it may produce misleading results.",
            "INFO"
        ))

    elif response["JobStatus"] != "COMPLETED":
        findings.append(make_finding(
            "IAM-007", "IAMUser", username,
            "Could not check service usage", "INFO",
            f"AWS did not finish the last-accessed report for '{username}' "
            f"(status: {response['JobStatus']})", "INFO"
        ))

    else:
        services_data = response.get("ServicesLastAccessed", [])

        never_used_services = []
        stale_services = []

        for service in services_data:
            service_name = service["ServiceName"]
            last_authenticated = service.get("LastAuthenticated")

            if not last_authenticated:
                never_used_services.append(service_name)
            else:
                days_since_used = (
                    datetime.now(timezone.utc) - last_authenticated
                ).days

                if days_since_used > 90:
                    stale_services.append((service_name, days_since_used))

        if never_used_services:
            preview = ", ".join(never_used_services[:5])
            more_count = len(never_used_services) - 5

            findings.append(make_finding(
                "IAM-007", "IAMUser", username,
                f"{len(never_used_services)} granted service(s) have never been used",
                "LOW",
                f"User '{username}' has access to {len(never_used_services)} AWS services "
                f"with no recorded usage (e.g. {preview}"
                f"{f', and {more_count} more' if more_count > 0 else ''})",
                "OPEN"
            ))

        if stale_services:
            preview = ", ".join(
                f"{name} ({days}d)" for name, days in stale_services[:5]
            )
            more_count = len(stale_services) - 5

            findings.append(make_finding(
                "IAM-007", "IAMUser", username,
                f"{len(stale_services)} granted service(s) unused for over 90 days",
                "LOW",
                f"User '{username}' has {len(stale_services)} services not accessed "
                f"in 90+ days (e.g. {preview}"
                f"{f', and {more_count} more' if more_count > 0 else ''})",
                "OPEN"
            ))

        if not never_used_services and not stale_services:
            findings.append(make_finding(
                "IAM-007", "IAMUser", username,
                "No unused permissions detected", "PASS",
                f"All granted service access for '{username}' is actively used",
                "PASS"
            ))

    # -------------------------
    # IAM-011: Dual Credential Exposure
    # -------------------------
    

    has_active_keys = len(active_keys) > 0

    if has_console_password and has_active_keys:
        findings.append(make_finding(
            "IAM-011", "IAMUser", username,
            "User has both console password and active access keys", "MEDIUM",
            f"IAM user '{username}' has a console login profile AND {len(active_keys)} active access key(s)", "OPEN"
        ))
    else:
        findings.append(make_finding(
            "IAM-011", "IAMUser", username,
            "User does not have dual credential exposure", "PASS",
            f"IAM user '{username}' has console password: {has_console_password}, active access keys: {len(active_keys)}", "PASS"
        ))

    # -------------------------
    # IAM-012: NotAction / NotResource Detection
    # -------------------------
    found_inverted = False

    for policy in policy_inventory["direct_managed_policies"]:
        policy_arn = policy["policy_arn"]
        default_version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        document = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        )["PolicyVersion"]["Document"]
        if check_statements_for_inverted_permissions(document["Statement"], f"Direct policy '{policy['policy_name']}'", username, findings):
            found_inverted = True

    for policy in policy_inventory["inline_policies"]:
        if check_statements_for_inverted_permissions(policy["policy_document"]["Statement"], f"Inline policy '{policy['policy_name']}'", username, findings):
            found_inverted = True

    for policy in policy_inventory["group_policies"]:
        policy_arn = policy["policy_arn"]
        default_version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        document = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        )["PolicyVersion"]["Document"]
        if check_statements_for_inverted_permissions(document["Statement"], f"Group '{policy['group_name']}' policy '{policy['policy_name']}'", username, findings):
            found_inverted = True

    if not found_inverted:
        findings.append(make_finding(
            "IAM-012", "IAMUser", username,
            "No inverted permission logic detected", "PASS",
            f"No NotAction/NotResource statements found across direct, inline, or group policies for '{username}'", "PASS"
        ))

    # -------------------------
    # IAM-013: Multiple Active Access Keys
    # -------------------------
    if len(active_keys) > 1:
        findings.append(make_finding(
            "IAM-013", "IAMUser", username,
            "User has multiple active access keys", "MEDIUM",
            f"IAM user '{username}' has {len(active_keys)} active access keys simultaneously", "OPEN"
        ))
    else:
        findings.append(make_finding(
            "IAM-013", "IAMUser", username,
            "User does not have multiple active access keys", "PASS",
            f"IAM user '{username}' has {len(active_keys)} active access key(s)", "PASS"
        ))

    # -------------------------
    # IAM-014: Console Access Without MFA
    # -------------------------
    if has_console_password and not mfa_devices:
        findings.append(make_finding(
            "IAM-014", "IAMUser", username,
            "User has console access without MFA", "HIGH",
            f"IAM user '{username}' has a console login profile but no MFA device configured", "OPEN"
        ))
    else:
        findings.append(make_finding(
            "IAM-014", "IAMUser", username,
            "Console access (if any) is protected by MFA, or no console access exists", "PASS",
            f"IAM user '{username}' has console password: {has_console_password}, MFA configured: {bool(mfa_devices)}", "PASS"
        ))

    # Reachable = someone can actually sign in as this user
    exposure = 3 if (has_console_password or has_active_keys) else 1
    apply_weights(findings, user_start, exposure)


# =============================
# ROLE CHECKS: IAM-008, IAM-009
# =============================
roles = []
for page in iam.get_paginator("list_roles").paginate():
    roles.extend(page["Roles"])

my_account_id = sts.get_caller_identity()["Account"]

for role in roles:
    role_name = role["RoleName"]
    role_start = len(findings)
    role_has_findings = False

        # -------------------------
    # IAM-008 Check 1: Trust policy — who can assume this role?
    # -------------------------
    open_trust_statements = role["AssumeRolePolicyDocument"]["Statement"]
    if isinstance(open_trust_statements, dict):
        open_trust_statements = [open_trust_statements]

    for statement in open_trust_statements:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        aws_principal = principal.get("AWS") if isinstance(principal, dict) else None
        if isinstance(aws_principal, str):
            aws_principal = [aws_principal]

        if principal == "*" or (aws_principal and "*" in aws_principal):
            findings.append(make_finding(
                "IAM-008", "IAMRole", role_name,
                "Role trust policy allows any AWS account to assume it", "HIGH",
                f"Role '{role_name}' has Principal '*' in its trust policy", "OPEN"
            ))
            role_has_findings = True


    # -------------------------
    # IAM-008 Check 2: Permissions policy — what can this role do?
    # -------------------------
    attached_policies = iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]

    for policy in attached_policies:
        policy_arn = policy["PolicyArn"]
        default_version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
        document = iam.get_policy_version(
            PolicyArn=policy_arn, VersionId=default_version_id
        )["PolicyVersion"]["Document"]

        statements = document["Statement"]
        if isinstance(statements, dict):
            statements = [statements]

        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue

            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            risky = find_risky_actions(statement)
            if risky:
                findings.append(make_finding(
                    "IAM-008", "IAMRole", role_name,
                    "Role has wildcard or risky permissions", "HIGH",
                    f"Policy '{policy['PolicyName']}' attached to role '{role_name}' allows risky permissions: {', '.join(risky)}", "OPEN"
                ))
                role_has_findings = True

    # Inline policies on the role
    try:
        inline_role_policy_names = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    except ClientError as e:
        inline_role_policy_names = []
        role_has_findings = True  # so we don't print a misleading PASS
        findings.append(make_finding(
            "IAM-008", "IAMRole", role_name,
            "Could not read inline role policies", "INFO",
            f"Check the scanner's permissions: {e.response['Error']['Code']}", "INFO"
        ))

    for policy_name in inline_role_policy_names:
        document = iam.get_role_policy(
            RoleName=role_name, PolicyName=policy_name
        )["PolicyDocument"]
        inline_statements = document["Statement"]
        if isinstance(inline_statements, dict):
            inline_statements = [inline_statements]

        for statement in inline_statements:
            if statement.get("Effect") != "Allow":
                continue
            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            risky = find_risky_actions(statement)
            if risky:
                findings.append(make_finding(
                    "IAM-008", "IAMRole", role_name,
                    "Role has wildcard or risky permissions", "HIGH",
                    f"Inline policy '{policy_name}' on role '{role_name}' allows risky permissions: {', '.join(risky)}", "OPEN"
                ))
                role_has_findings = True

    if not role_has_findings:
        findings.append(make_finding(
            "IAM-008", "IAMRole", role_name,
            "No role misconfigurations detected", "PASS",
            f"Role '{role_name}' has a scoped trust policy and no wildcard permissions", "PASS"
        ))

    # -------------------------
    # IAM-009: Cross-Account Trust
    # -------------------------
    found_cross_account = False

    trust_policy = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]

    trust_statements = trust_policy["Statement"]

    if isinstance(trust_statements, dict):
        trust_statements = [trust_statements]

    for statement in trust_statements:
        principal = statement.get("Principal", {})
        aws_principal = principal.get("AWS") if isinstance(principal, dict) else None

        if not aws_principal:
            continue

        if isinstance(aws_principal, str):
            aws_principal = [aws_principal]

        for entry in aws_principal:
            if entry == "*":
                continue

            if ":" in entry:
                trusted_account_id = entry.split(":")[4]
            else:
                trusted_account_id = entry

            if trusted_account_id != my_account_id:
                findings.append(make_finding(
                    "IAM-009", "IAMRole", role_name,
                    "Role trusts an external AWS account", "MEDIUM",
                    f"Role '{role_name}' trust policy allows account '{trusted_account_id}' (not your account '{my_account_id}') to assume it", "OPEN"
                ))
                found_cross_account = True

    if not found_cross_account:
        findings.append(make_finding(
            "IAM-009", "IAMRole", role_name,
            "No external account trust detected", "PASS",
            f"Role '{role_name}' trust policy does not reference any external AWS accounts", "PASS"
        ))

    apply_weights(findings, role_start, 1)


# =============================
# IAM-010: Root Account Security
# =============================
account_summary = iam.get_account_summary()["SummaryMap"]

if account_summary.get("AccountMFAEnabled") == 0:
    findings.append(make_finding(
        "IAM-010", "RootAccount", "root",
        "Root account does not have MFA enabled", "HIGH",
        "AccountMFAEnabled is 0 in account summary", "OPEN"
    ))
else:
    findings.append(make_finding(
        "IAM-010", "RootAccount", "root",
        "Root account has MFA enabled", "PASS",
        "AccountMFAEnabled is 1 in account summary", "PASS"
    ))

if account_summary.get("AccountAccessKeysPresent") == 1:
    findings.append(make_finding(
        "IAM-010", "RootAccount", "root",
        "Root account has active access keys", "HIGH",
        "AccountAccessKeysPresent is 1 in account summary", "OPEN"
    ))
else:
    findings.append(make_finding(
        "IAM-010", "RootAccount", "root",
        "Root account has no access keys", "PASS",
        "AccountAccessKeysPresent is 0 in account summary", "PASS"
    ))

# =============================
# IAM-004: Account Password Policy
# =============================
try:
    pw_policy = iam.get_account_password_policy()["PasswordPolicy"]
    min_length = pw_policy.get("MinimumPasswordLength", 0)
    if min_length < 14:
        findings.append(make_finding(
            "IAM-004", "Account", "password-policy",
            "Password policy allows fewer than 14 characters", "MEDIUM",
            f"Minimum password length is {min_length}", "OPEN"
        ))
    else:
        findings.append(make_finding(
            "IAM-004", "Account", "password-policy",
            "Password policy requires at least 14 characters", "PASS",
            f"Minimum password length is {min_length}", "PASS"
        ))
except iam.exceptions.NoSuchEntityException:
    findings.append(make_finding(
        "IAM-004", "Account", "password-policy",
        "No custom password policy is set", "LOW",
        "The AWS account has no custom IAM account password policy configured", "OPEN"
    ))
except Exception as e:
    findings.append(make_finding(
        "IAM-004", "Account", "password-policy",
        "Could not read the password policy", "INFO",
        f"Check the scanner's permissions: {e}", "INFO"
    ))


# =============================
# Save + Display findings
# =============================
with open("iam_findings.json", "w") as f:
    json.dump(findings, f, indent=4, default=str)

print(f"Scan complete. {len(findings)} findings written to iam_findings.json")

for finding in findings:
    print(json.dumps(finding, indent=4, default=str))

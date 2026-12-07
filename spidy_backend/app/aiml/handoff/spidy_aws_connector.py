"""
Spidy Part 5.2 — AWS read-only connector using Boto3.

Implements the Part 5.1 CloudConnector contract. Supports discovery of:
- EC2 instances
- EC2 security groups
- S3 buckets and selected public-access/encryption configuration
- IAM roles and trust-policy exposure

All cloud API calls are read-only. No remediation or write API is implemented.
AWS credentials are resolved by Boto3's standard credential chain; secret values
are never accepted as constructor arguments, stored in this module, or logged.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Iterable
from urllib.parse import unquote
import json
import os
import time

from .spidy_cloud_connector_architecture import (
    CloudConnector,
    ConnectorPolicy,
    ConnectorHealth,
    NormalizedCloudResource,
    NormalizedCloudFinding,
    normalize_provider,
)


class AwsConnectorError(RuntimeError):
    """Sanitized AWS connector error that avoids echoing credentials or responses."""


def _tag_map(tags: Optional[List[Dict[str, Any]]]) -> Dict[str, str]:
    return {
        str(tag.get("Key", "")): str(tag.get("Value", ""))
        for tag in (tags or [])
        if tag.get("Key") is not None
    }


def _safe_name(value: Optional[str], fallback: str) -> str:
    return str(value).strip() if value and str(value).strip() else fallback


def _is_public_cidr(rule: Dict[str, Any]) -> bool:
    for item in rule.get("IpRanges", []) or []:
        if item.get("CidrIp") == "0.0.0.0/0":
            return True
    for item in rule.get("Ipv6Ranges", []) or []:
        if item.get("CidrIpv6") == "::/0":
            return True
    return False


def _ports(rule: Dict[str, Any]) -> str:
    protocol = str(rule.get("IpProtocol", "unknown"))
    if protocol == "-1":
        return "all ports"
    start, end = rule.get("FromPort"), rule.get("ToPort")
    if start is None:
        return protocol
    if end is None or start == end:
        return f"{protocol}/{start}"
    return f"{protocol}/{start}-{end}"


def _contains_wildcard_principal(policy_doc: Any) -> bool:
    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(unquote(policy_doc))
        except Exception:
            return False
    if not isinstance(policy_doc, dict):
        return False
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            for value in principal.values():
                if value == "*":
                    return True
                if isinstance(value, list) and "*" in value:
                    return True
    return False


class AwsReadOnlyConnector(CloudConnector):
    provider = "AWS"

    def __init__(
        self,
        region_name: Optional[str] = None,
        profile_name: Optional[str] = None,
        policy: Optional[ConnectorPolicy] = None,
        session: Any = None,
        client_factory: Any = None,
        max_buckets_to_inspect: int = 100,
        max_roles_to_inspect: int = 300,
        include_services: Optional[Iterable[str]] = None,
    ):
        policy = policy or ConnectorPolicy(
            dry_run=True, allow_write_operations=False, approval_required=True
        )
        if policy.allow_write_operations or not policy.dry_run:
            raise ValueError("AWS connector is read-only in Part 5.2.")
        if max_buckets_to_inspect < 1 or max_roles_to_inspect < 1:
            raise ValueError("inspection limits must be positive")
        self.region_name = (
            region_name or os.getenv("AWS_DEFAULT_REGION") or os.getenv("AWS_REGION")
        )
        self.profile_name = profile_name
        self._session = session
        self._client_factory = client_factory
        self.max_buckets_to_inspect = int(max_buckets_to_inspect)
        self.max_roles_to_inspect = int(max_roles_to_inspect)
        self.include_services = set(
            include_services or {"ec2", "s3", "iam"}
        )
        invalid = self.include_services - {"ec2", "s3", "iam"}
        if invalid:
            raise ValueError(f"Unsupported AWS service scope: {sorted(invalid)}")
        self.last_warnings: List[Dict[str, str]] = []
        self.last_scan_summary: Dict[str, Any] = {}
        self._clients: Dict[str, Any] = {}
        super().__init__(policy=policy)

    def _get_session(self):
        if self._session is not None:
            return self._session
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise AwsConnectorError(
                "boto3 is not installed. Run `%pip install -q boto3` in Colab."
            ) from exc
        config = Config(
            connect_timeout=self.policy.request_timeout_seconds,
            read_timeout=self.policy.request_timeout_seconds,
            retries={"max_attempts": 5, "mode": "standard"},
            user_agent_extra="Spidy-Cloud-Security-Assistant/1.0"
        )
        kwargs = {}
        if self.profile_name:
            kwargs["profile_name"] = self.profile_name
        if self.region_name:
            kwargs["region_name"] = self.region_name
        self._session = boto3.session.Session(**kwargs)
        self._default_config = config
        return self._session

    def _client(self, service: str, region_name: Optional[str] = None):
        key = f"{service}:{region_name or 'global'}"
        if key in self._clients:
            return self._clients[key]
        if self._client_factory:
            client = self._client_factory(service, region_name)
        else:
            session = self._get_session()
            config = getattr(self, "_default_config", None)
            kwargs = {}
            if region_name:
                kwargs["region_name"] = region_name
            elif self.region_name:
                kwargs["region_name"] = self.region_name
            if config is not None:
                kwargs["config"] = config
            client = session.client(service, **kwargs)
        self._clients[key] = client
        return client

    @staticmethod
    def _error_code(exc: Exception) -> str:
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            return str(response.get("Error", {}).get("Code", type(exc).__name__))
        return type(exc).__name__

    def _warn(self, service: str, operation: str, exc: Exception):
        self.last_warnings.append({
            "service": service,
            "operation": operation,
            "error_code": self._error_code(exc),
            "message": "Read operation unavailable; result may be incomplete."
        })

    def _paginate(self, client, operation: str, result_key: str, **kwargs):
        """Prefer SDK paginator; enforce total item ceiling."""
        items = []
        try:
            paginator = client.get_paginator(operation)
            for page in paginator.paginate(**kwargs):
                items.extend(page.get(result_key, []) or [])
                if len(items) >= self.policy.max_inventory_items:
                    return items[:self.policy.max_inventory_items]
        except Exception as exc:
            # Some narrow test doubles or SDK operations may not expose a paginator.
            if self._error_code(exc) not in {"OperationNotPageableError", "AttributeError"}:
                raise
            token = None
            while True:
                call_kwargs = dict(kwargs)
                if token:
                    call_kwargs["NextToken"] = token
                page = getattr(client, operation)(**call_kwargs)
                items.extend(page.get(result_key, []) or [])
                if len(items) >= self.policy.max_inventory_items:
                    break
                token = page.get("NextToken")
                if not token:
                    break
        return items[:self.policy.max_inventory_items]

    def _require_region(self):
        if not self.region_name:
            raise AwsConnectorError(
                "AWS region is not set. Pass region_name='ap-south-1' or set AWS_DEFAULT_REGION."
            )
        return self.region_name

    def connect(self) -> ConnectorHealth:
        """Validate credential chain with STS without printing identity details."""
        try:
            sts = self._client("sts")
            sts.get_caller_identity()
            mode = "live_read_only"
            message = f"AWS identity verified; configured region={self.region_name or 'session default'}."
            return ConnectorHealth("AWS", True, mode, message)
        except Exception as exc:
            code = self._error_code(exc)
            self._warn("sts", "GetCallerIdentity", exc)
            return ConnectorHealth(
                "AWS", False, "live_read_only",
                f"AWS credential/identity check failed ({code}). Check profile, role, region and network."
            )

    def _ec2_inventory(self):
        region = self._require_region()
        ec2 = self._client("ec2", region)
        resources = []
        try:
            instances = self._paginate(ec2, "describe_instances", "Reservations")
            for reservation in instances:
                for inst in reservation.get("Instances", []) or []:
                    iid = inst.get("InstanceId")
                    if not iid:
                        continue
                    resources.append(NormalizedCloudResource(
                        provider="AWS",
                        resource_id=iid,
                        resource_type="ec2_instance",
                        name=_safe_name(next((t["Value"] for t in inst.get("Tags", []) if t.get("Key") == "Name"), None), iid),
                        region=region,
                        tags=_tag_map(inst.get("Tags")),
                        properties={
                            "state": (inst.get("State") or {}).get("Name"),
                            "instance_type": inst.get("InstanceType"),
                            "vpc_id": inst.get("VpcId"),
                            "subnet_id": inst.get("SubnetId"),
                            "public_ip": inst.get("PublicIpAddress"),
                            "security_group_ids": [g.get("GroupId") for g in inst.get("SecurityGroups", [])],
                        }
                    ))
        except Exception as exc:
            self._warn("ec2", "DescribeInstances", exc)

        try:
            groups = self._paginate(ec2, "describe_security_groups", "SecurityGroups")
            for group in groups:
                gid = group.get("GroupId")
                if not gid:
                    continue
                resources.append(NormalizedCloudResource(
                    provider="AWS", resource_id=gid, resource_type="ec2_security_group",
                    name=_safe_name(group.get("GroupName"), gid), region=region,
                    tags=_tag_map(group.get("Tags")),
                    properties={
                        "vpc_id": group.get("VpcId"),
                        "description": group.get("Description"),
                        "ingress_rule_count": len(group.get("IpPermissions", []) or []),
                        "egress_rule_count": len(group.get("IpPermissionsEgress", []) or []),
                    }
                ))
        except Exception as exc:
            self._warn("ec2", "DescribeSecurityGroups", exc)
        return resources

    def _s3_inventory(self):
        s3 = self._client("s3")
        resources = []
        try:
            response = s3.list_buckets()
            buckets = (response.get("Buckets", []) or [])[:self.max_buckets_to_inspect]
        except Exception as exc:
            self._warn("s3", "ListBuckets", exc)
            return resources
        for bucket in buckets:
            name = bucket.get("Name")
            if not name:
                continue
            region = None
            try:
                loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
                region = loc or "us-east-1"
            except Exception as exc:
                self._warn("s3", "GetBucketLocation", exc)
            resources.append(NormalizedCloudResource(
                provider="AWS", resource_id=f"arn:aws:s3:::{name}",
                resource_type="s3_bucket", name=name, region=region,
                properties={"creation_date": str(bucket.get("CreationDate")) if bucket.get("CreationDate") else None}
            ))
        return resources

    def _iam_inventory(self):
        iam = self._client("iam")
        resources = []
        try:
            roles = self._paginate(iam, "list_roles", "Roles")
        except Exception as exc:
            self._warn("iam", "ListRoles", exc)
            return resources
        for role in roles[:self.max_roles_to_inspect]:
            name = role.get("RoleName")
            arn = role.get("Arn")
            if not name or not arn:
                continue
            resources.append(NormalizedCloudResource(
                provider="AWS", resource_id=arn, resource_type="iam_role",
                name=name, region="global",
                tags={tag.get("Key", ""): tag.get("Value", "") for tag in role.get("Tags", [])},
                properties={
                    "path": role.get("Path"),
                    "create_date": str(role.get("CreateDate")) if role.get("CreateDate") else None,
                    "max_session_duration": role.get("MaxSessionDuration"),
                }
            ))
        return resources

    def list_resources(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        resources = []
        if "ec2" in self.include_services:
            resources.extend(self._ec2_inventory())
        if "s3" in self.include_services:
            resources.extend(self._s3_inventory())
        if "iam" in self.include_services:
            resources.extend(self._iam_inventory())
        if filters.get("resource_type"):
            resources = [r for r in resources if r.resource_type.lower() == str(filters["resource_type"]).lower()]
        if filters.get("region"):
            resources = [r for r in resources if (r.region or "").lower() == str(filters["region"]).lower()]
        resources = resources[:self.policy.max_inventory_items]
        self.last_scan_summary = {
            "provider": "AWS",
            "resource_count": len(resources),
            "services": sorted(self.include_services),
            "warnings": list(self.last_warnings),
            "complete": len(self.last_warnings) == 0
        }
        return resources

    def get_resource(self, resource_id: str) -> Optional[NormalizedCloudResource]:
        if not resource_id:
            raise ValueError("resource_id is required")
        # Exact ID lookup uses read-only service APIs only.
        if resource_id.startswith("i-"):
            region = self._require_region()
            try:
                ec2 = self._client("ec2", region)
                response = ec2.describe_instances(InstanceIds=[resource_id])
                for reservation in response.get("Reservations", []):
                    for inst in reservation.get("Instances", []):
                        return NormalizedCloudResource(
                            "AWS", resource_id, "ec2_instance", resource_id, region,
                            _tag_map(inst.get("Tags")),
                            {"state": (inst.get("State") or {}).get("Name"),
                             "instance_type": inst.get("InstanceType"),
                             "public_ip": inst.get("PublicIpAddress")}
                        )
            except Exception as exc:
                self._warn("ec2", "DescribeInstances", exc)
        elif resource_id.startswith("sg-"):
            region = self._require_region()
            try:
                groups = self._client("ec2", region).describe_security_groups(GroupIds=[resource_id]).get("SecurityGroups", [])
                if groups:
                    g = groups[0]
                    return NormalizedCloudResource("AWS", resource_id, "ec2_security_group",
                        _safe_name(g.get("GroupName"), resource_id), region, _tag_map(g.get("Tags")),
                        {"vpc_id": g.get("VpcId"), "description": g.get("Description")})
            except Exception as exc:
                self._warn("ec2", "DescribeSecurityGroups", exc)
        elif resource_id.startswith("arn:aws:s3:::"):
            name = resource_id.rsplit(":::", 1)[-1]
            return self._get_bucket_resource(name)
        elif resource_id.startswith("arn:aws:iam::"):
            role_name = resource_id.rsplit("/", 1)[-1]
            return self._get_role_resource(role_name)
        elif not resource_id.startswith("arn:") and "/" not in resource_id:
            # Treat a plain name as an S3 bucket name; callers can use ARN for role resources.
            return self._get_bucket_resource(resource_id)
        return None

    def _get_bucket_resource(self, name):
        try:
            response = self._client("s3").list_buckets()
            match = next((b for b in response.get("Buckets", []) if b.get("Name") == name), None)
            if not match:
                return None
            region = self._client("s3").get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
            return NormalizedCloudResource("AWS", f"arn:aws:s3:::{name}", "s3_bucket", name, region,
                properties={"creation_date": str(match.get("CreationDate")) if match.get("CreationDate") else None})
        except Exception as exc:
            self._warn("s3", "GetBucketResource", exc)
            return None

    def _get_role_resource(self, role_name):
        try:
            role = self._client("iam").get_role(RoleName=role_name).get("Role", {})
            if not role:
                return None
            return NormalizedCloudResource("AWS", role.get("Arn", role_name), "iam_role", role_name,
                "global", properties={"path": role.get("Path"),
                                      "max_session_duration": role.get("MaxSessionDuration")})
        except Exception as exc:
            self._warn("iam", "GetRole", exc)
            return None

    def _ec2_security_findings(self):
        region = self._require_region()
        findings = []
        try:
            groups = self._paginate(self._client("ec2", region), "describe_security_groups", "SecurityGroups")
            for group in groups:
                gid = group.get("GroupId")
                for rule in group.get("IpPermissions", []) or []:
                    if not _is_public_cidr(rule):
                        continue
                    from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
                    protocol = str(rule.get("IpProtocol", ""))
                    exposed_ports = []
                    if protocol == "-1":
                        exposed_ports = ["all"]
                    elif from_port is not None:
                        if from_port <= 22 <= (to_port if to_port is not None else from_port):
                            exposed_ports.append("22/SSH")
                        if from_port <= 3389 <= (to_port if to_port is not None else from_port):
                            exposed_ports.append("3389/RDP")
                    if exposed_ports or protocol == "-1":
                        title = "Security group exposes administrative or all-port ingress publicly"
                        severity = "critical" if protocol == "-1" else "high"
                        findings.append(NormalizedCloudFinding(
                            provider="AWS", finding_id=f"AWS-EC2-PUBLIC-{gid}-{len(findings)+1}",
                            resource_id=gid, category="NETWORK", title=title, severity=severity,
                            description=f"Public source range detected for {_ports(rule)}; ports flagged={exposed_ports or ['all']}.",
                            source="boto3_ec2_describe_security_groups",
                            metadata={"region": region, "source_cidrs": [
                                x.get("CidrIp") for x in rule.get("IpRanges", []) if x.get("CidrIp") == "0.0.0.0/0"
                            ] + [
                                x.get("CidrIpv6") for x in rule.get("Ipv6Ranges", []) if x.get("CidrIpv6") == "::/0"
                            ]}
                        ))
        except Exception as exc:
            self._warn("ec2", "DescribeSecurityGroupsForFindings", exc)
        return findings

    def _s3_findings(self):
        findings = []
        try:
            buckets = (self._client("s3").list_buckets().get("Buckets", []) or [])[:self.max_buckets_to_inspect]
        except Exception as exc:
            self._warn("s3", "ListBucketsForFindings", exc)
            return findings
        s3 = self._client("s3")
        for bucket in buckets:
            name = bucket.get("Name")
            if not name:
                continue
            arn = f"arn:aws:s3:::{name}"
            # Confirm public policy status when permission is available.
            try:
                status = s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {})
                if status.get("IsPublic") is True:
                    findings.append(NormalizedCloudFinding(
                        "AWS", f"AWS-S3-PUBLIC-POLICY-{name}", arn, "STORAGE",
                        "S3 bucket policy is public", "critical",
                        "AWS reports that the bucket policy grants public access.",
                        source="boto3_s3_get_bucket_policy_status",
                        metadata={"bucket": name, "is_public_policy": True}
                    ))
            except Exception as exc:
                code = self._error_code(exc)
                # Absence of a bucket policy is not itself a public exposure.
                if code not in {"NoSuchBucketPolicy", "NoSuchBucketPolicyStatus"}:
                    self._warn("s3", "GetBucketPolicyStatus", exc)
            # Public ACL check.
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                public_grants = []
                for grant in acl.get("Grants", []) or []:
                    grantee = grant.get("Grantee", {}) or {}
                    if grantee.get("URI", "").endswith((
                        "/AllUsers", "/AuthenticatedUsers"
                    )):
                        public_grants.append(grantee.get("URI"))
                if public_grants:
                    findings.append(NormalizedCloudFinding(
                        "AWS", f"AWS-S3-PUBLIC-ACL-{name}", arn, "STORAGE",
                        "S3 bucket ACL includes a public group", "high",
                        "Bucket ACL includes AllUsers or AuthenticatedUsers group grants.",
                        source="boto3_s3_get_bucket_acl",
                        metadata={"bucket": name, "public_grantees": public_grants}
                    ))
            except Exception as exc:
                self._warn("s3", "GetBucketAcl", exc)
            # Bucket-level public access block settings; missing config is a gap,
            # not proof the bucket is publicly accessible.
            try:
                config = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
                disabled = [key for key in (
                    "BlockPublicAcls", "IgnorePublicAcls",
                    "BlockPublicPolicy", "RestrictPublicBuckets"
                ) if config.get(key) is False]
                if disabled:
                    findings.append(NormalizedCloudFinding(
                        "AWS", f"AWS-S3-PAB-DISABLED-{name}", arn, "STORAGE",
                        "One or more bucket public-access-block controls are disabled", "medium",
                        "Bucket-level S3 Block Public Access settings include disabled controls; account-level settings were not assessed.",
                        source="boto3_s3_get_public_access_block",
                        metadata={"bucket": name, "disabled_controls": disabled}
                    ))
            except Exception as exc:
                code = self._error_code(exc)
                if code not in {"NoSuchPublicAccessBlockConfiguration"}:
                    self._warn("s3", "GetPublicAccessBlock", exc)
                else:
                    findings.append(NormalizedCloudFinding(
                        "AWS", f"AWS-S3-PAB-MISSING-{name}", arn, "STORAGE",
                        "Bucket-level public-access-block configuration not found", "medium",
                        "No bucket-level Block Public Access configuration was returned; account-level controls may still apply.",
                        source="boto3_s3_get_public_access_block",
                        metadata={"bucket": name, "account_level_controls_assessed": False}
                    ))
        return findings

    def _iam_findings(self):
        findings = []
        iam = self._client("iam")
        try:
            roles = self._paginate(iam, "list_roles", "Roles")
        except Exception as exc:
            self._warn("iam", "ListRolesForFindings", exc)
            return findings
        for role in roles[:self.max_roles_to_inspect]:
            name = role.get("RoleName")
            if not name:
                continue
            try:
                detail = iam.get_role(RoleName=name).get("Role", {})
                trust = detail.get("AssumeRolePolicyDocument", {})
                if _contains_wildcard_principal(trust):
                    arn = detail.get("Arn", role.get("Arn", name))
                    findings.append(NormalizedCloudFinding(
                        "AWS", f"AWS-IAM-WILDCARD-TRUST-{name}", arn, "IAM",
                        "IAM role trust policy contains a wildcard principal", "high",
                        "Role trust policy includes a Principal wildcard; review conditions and intended external identities.",
                        source="boto3_iam_get_role",
                        metadata={"role_name": name, "trust_policy_wildcard": True}
                    ))
            except Exception as exc:
                self._warn("iam", "GetRoleForFindings", exc)
        return findings

    def list_findings(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        findings = []
        if "ec2" in self.include_services:
            findings.extend(self._ec2_security_findings())
        if "s3" in self.include_services:
            findings.extend(self._s3_findings())
        if "iam" in self.include_services:
            findings.extend(self._iam_findings())
        if filters.get("category"):
            findings = [f for f in findings if f.category.lower() == str(filters["category"]).lower()]
        if filters.get("severity"):
            findings = [f for f in findings if f.severity == str(filters["severity"]).lower()]
        if filters.get("resource_id"):
            findings = [f for f in findings if f.resource_id == filters["resource_id"]]
        self.last_scan_summary = {
            "provider": "AWS", "finding_count": len(findings),
            "warnings": list(self.last_warnings), "complete": len(self.last_warnings) == 0
        }
        return findings[:self.policy.max_inventory_items]

    def execute_remediation(self, *args, **kwargs):
        raise PermissionError(
            "AWS write operations are not implemented in Part 5.2. "
            "This connector is read-only; remediation execution is out of scope."
        )

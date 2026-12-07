"""
Spidy Part 5.4 — Google Cloud Platform (GCP) read-only connector.

Implements the Part 5.1 CloudConnector contract.

Read-only discovery:
- Compute Engine VM instances (aggregated across zones)
- VPC firewall rules and public ingress exposure
- Cloud Storage bucket metadata, IAM bindings, Public Access Prevention (PAP),
  and Uniform Bucket-Level Access (UBLA)
- Project-level IAM policy bindings with public principals

No create/update/delete/patch/setIamPolicy operations are called.
The connector does not execute remediation.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
import os
import re

from .spidy_cloud_connector_architecture import (
    CloudConnector,
    ConnectorPolicy,
    ConnectorHealth,
    NormalizedCloudResource,
    NormalizedCloudFinding,
)


class GCPConnectorError(RuntimeError):
    """Sanitized GCP connector error. Does not print credential values."""


def _get(obj: Any, name: str, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    try:
        return list(value)
    except TypeError:
        return []


def _map(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        return dict(value)
    except Exception:
        return {}


def _last_segment(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return str(value).rstrip("/").split("/")[-1] or None


def _is_public_source(value: Any) -> bool:
    return str(value or "").strip().lower() in {"0.0.0.0/0", "::/0"}


def _allowed_ports(rule: Any) -> List[str]:
    ports = []
    for item in _as_list(_get(rule, "allowed")):
        protocol = str(_get(item, "IPProtocol", _get(item, "ip_protocol", ""))).lower()
        item_ports = _as_list(_get(item, "ports"))
        if not item_ports:
            ports.append(f"{protocol or 'all'}/*")
        else:
            ports.extend(f"{protocol}/{p}" for p in item_ports)
    return ports or ["all/*"]


def _port_contains(port_text: str, port: int) -> bool:
    text = str(port_text).strip()
    if text == "*":
        return True
    if text.isdigit():
        return int(text) == port
    match = re.fullmatch(r"(\d+)-(\d+)", text)
    if match:
        return int(match.group(1)) <= port <= int(match.group(2))
    return False


def _firewall_severity(rule: Any) -> Optional[str]:
    ports = _allowed_ports(rule)
    protocols = [str(_get(x, "IPProtocol", _get(x, "ip_protocol", ""))).lower()
                 for x in _as_list(_get(rule, "allowed"))]
    if any(p in {"all", "*"} for p in protocols) or any(x.endswith("/*") for x in ports):
        return "critical"
    if any(_port_contains(x.split("/", 1)[-1], 22) or
           _port_contains(x.split("/", 1)[-1], 3389) for x in ports):
        return "high"
    return "medium"


def _policy_bindings(policy: Any) -> List[Any]:
    return _as_list(_get(policy, "bindings"))


def _binding_members(binding: Any) -> List[str]:
    return [str(x) for x in _as_list(_get(binding, "members"))]


def _bucket_iam_config(bucket: Any) -> Any:
    return _get(bucket, "iam_configuration")


def _bucket_public_policy(bucket: Any) -> List[Dict[str, str]]:
    try:
        policy = bucket.get_iam_policy(requested_policy_version=3)
    except TypeError:
        policy = bucket.get_iam_policy()
    except Exception:
        raise
    public = []
    for binding in _policy_bindings(policy):
        role = str(_get(binding, "role", "unknown"))
        for member in _binding_members(binding):
            if member in {"allUsers", "allAuthenticatedUsers"}:
                public.append({"role": role, "member": member})
    return public


class GCPReadOnlyConnector(CloudConnector):
    provider = "GCP"

    def __init__(
        self,
        project_id: Optional[str] = None,
        credentials: Any = None,
        policy: Optional[ConnectorPolicy] = None,
        client_factory: Any = None,
        include_services=None,
    ):
        policy = policy or ConnectorPolicy(
            dry_run=True, allow_write_operations=False, approval_required=True
        )
        if policy.allow_write_operations or not policy.dry_run:
            raise ValueError("GCP connector is read-only in Part 5.4.")
        self.project_id = project_id or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCLOUD_PROJECT")
        self.credentials = credentials
        self.client_factory = client_factory
        self.include_services = set(include_services or {
            "compute", "firewalls", "storage", "iam"
        })
        invalid = self.include_services - {"compute", "firewalls", "storage", "iam"}
        if invalid:
            raise ValueError(f"Unsupported GCP service scope: {sorted(invalid)}")
        self._clients: Dict[str, Any] = {}
        self.last_warnings: List[Dict[str, str]] = []
        self.last_scan_summary: Dict[str, Any] = {}
        super().__init__(policy=policy)

    def _get_credentials(self):
        if self.credentials is not None:
            return self.credentials
        try:
            import google.auth
        except ImportError as exc:
            raise GCPConnectorError(
                "google-auth is not installed. Install the Part 5.4 requirements."
            ) from exc
        self.credentials, detected_project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
        )
        if not self.project_id and detected_project:
            self.project_id = detected_project
        return self.credentials

    def _client(self, service: str):
        if service in self._clients:
            return self._clients[service]
        if not self.project_id:
            raise GCPConnectorError(
                "GCP project ID is missing. Set GOOGLE_CLOUD_PROJECT or pass project_id."
            )
        if self.client_factory is not None:
            client = self.client_factory(service, self.project_id)
        else:
            credentials = self._get_credentials()
            try:
                if service == "compute":
                    from google.cloud import compute_v1
                    client = compute_v1.InstancesClient(credentials=credentials)
                elif service == "firewalls":
                    from google.cloud import compute_v1
                    client = compute_v1.FirewallsClient(credentials=credentials)
                elif service == "storage":
                    from google.cloud import storage
                    client = storage.Client(project=self.project_id, credentials=credentials)
                elif service == "iam":
                    from google.cloud import resourcemanager_v3
                    client = resourcemanager_v3.ProjectsClient(credentials=credentials)
                else:
                    raise ValueError(f"Unknown GCP client service: {service}")
            except ImportError as exc:
                raise GCPConnectorError(
                    "GCP SDK dependency missing. Install google-auth, google-cloud-compute, "
                    "google-cloud-storage and google-cloud-resource-manager."
                ) from exc
        self._clients[service] = client
        return client

    @staticmethod
    def _error_code(exc: Exception) -> str:
        code = getattr(exc, "code", None)
        if callable(code):
            try:
                code = code()
            except Exception:
                code = None
        if code is not None:
            return str(code).split(".")[-1]
        status = getattr(exc, "status_code", None)
        if status:
            return f"HTTP_{status}"
        return type(exc).__name__

    def _warn(self, service: str, operation: str, exc: Exception):
        self.last_warnings.append({
            "service": service,
            "operation": operation,
            "error_code": self._error_code(exc),
            "message": "Read operation unavailable; scan result may be incomplete."
        })

    def connect(self) -> ConnectorHealth:
        if not self.project_id:
            return ConnectorHealth(
                "GCP", False, "live_read_only",
                "GCP project ID is not configured."
            )
        try:
            # Offline tests and controlled integrations may inject clients directly;
            # do not resolve Application Default Credentials in that case.
            if self.client_factory is None:
                self._get_credentials()
            # Verify project-level read permission where available. A failure here
            # is reported as a health failure, not bypassed.
            projects = self._client("iam")
            project = projects.get_project(request={"name": f"projects/{self.project_id}"})
            state = str(_get(project, "state", ""))
            return ConnectorHealth(
                "GCP", True, "live_read_only",
                f"Application credentials resolved and project metadata read; state={state or 'unknown'}."
            )
        except Exception as exc:
            self._warn("iam", "ProjectsGet", exc)
            return ConnectorHealth(
                "GCP", False, "live_read_only",
                f"GCP identity/project check failed ({self._error_code(exc)}). Check ADC, project ID and read permissions."
            )

    def _compute_instances(self):
        client = self._client("compute")
        resources = []
        try:
            pager = client.aggregated_list(request={"project": self.project_id})
            for scope, response in pager:
                for instance in _as_list(_get(response, "instances")):
                    name = _get(instance, "name")
                    if not name:
                        continue
                    zone_url = str(_get(instance, "zone", "") or scope)
                    zone = _last_segment(zone_url)
                    resource_id = f"projects/{self.project_id}/zones/{zone}/instances/{name}"
                    network_interfaces = []
                    for nic in _as_list(_get(instance, "network_interfaces")):
                        network_interfaces.append({
                            "network": _get(nic, "network"),
                            "network_ip": _get(nic, "network_i_p", _get(nic, "networkIP")),
                            "external_ips": [
                                _get(_get(access, "nat_i_p", _get(access, "natIP")), "address")
                                if not isinstance(_get(access, "nat_i_p", _get(access, "natIP")), str)
                                else _get(access, "nat_i_p", _get(access, "natIP"))
                                for access in _as_list(_get(nic, "access_configs"))
                            ]
                        })
                    tags = _as_list(_get(instance, "labels"))
                    resources.append(NormalizedCloudResource(
                        provider="GCP",
                        resource_id=resource_id,
                        resource_type="compute_instance",
                        name=name,
                        region=zone,
                        tags={str(k): str(v) for k, v in _map(_get(instance, "labels")).items()},
                        properties={
                            "machine_type": _last_segment(_get(instance, "machine_type")),
                            "status": _get(instance, "status"),
                            "network_interfaces": network_interfaces,
                            "service_accounts": [
                                _get(sa, "email") for sa in _as_list(_get(instance, "service_accounts"))
                                if _get(sa, "email")
                            ],
                            "label_count": len(tags),
                        }
                    ))
                    if len(resources) >= self.policy.max_inventory_items:
                        return resources
        except Exception as exc:
            self._warn("compute", "InstancesAggregatedList", exc)
        return resources

    def _firewall_resources(self):
        client = self._client("firewalls")
        resources = []
        try:
            pager = client.list(project=self.project_id)
            for rule in pager:
                name = _get(rule, "name")
                if not name:
                    continue
                resource_id = f"projects/{self.project_id}/global/firewalls/{name}"
                resources.append(NormalizedCloudResource(
                    provider="GCP", resource_id=resource_id,
                    resource_type="vpc_firewall_rule", name=name, region="global",
                    properties={
                        "network": _get(rule, "network"),
                        "direction": _get(rule, "direction"),
                        "disabled": _get(rule, "disabled", False),
                        "priority": _get(rule, "priority"),
                        "source_ranges": _as_list(_get(rule, "source_ranges")),
                        "target_tags": _as_list(_get(rule, "target_tags")),
                        "allowed": [
                            {"ip_protocol": _get(item, "IPProtocol", _get(item, "ip_protocol")),
                             "ports": _as_list(_get(item, "ports"))}
                            for item in _as_list(_get(rule, "allowed"))
                        ],
                    }
                ))
                if len(resources) >= self.policy.max_inventory_items:
                    break
        except Exception as exc:
            self._warn("firewalls", "FirewallsList", exc)
        return resources

    def _storage_buckets(self):
        client = self._client("storage")
        resources = []
        try:
            buckets = client.list_buckets(project=self.project_id, max_results=self.policy.max_inventory_items)
            for bucket in buckets:
                # list_buckets may return partial objects. Reload bucket metadata
                # before reading IAM configuration and policy.
                try:
                    bucket.reload()
                except Exception as exc:
                    self._warn("storage", f"BucketReload:{_get(bucket, 'name', 'unknown')}", exc)
                name = _get(bucket, "name")
                if not name:
                    continue
                iam_cfg = _bucket_iam_config(bucket)
                resources.append(NormalizedCloudResource(
                    provider="GCP", resource_id=f"gs://{name}",
                    resource_type="cloud_storage_bucket", name=name,
                    region=_get(bucket, "location"),
                    tags={str(k): str(v) for k, v in _map(_get(bucket, "labels")).items()},
                    properties={
                        "storage_class": _get(bucket, "storage_class"),
                        "public_access_prevention": _get(iam_cfg, "public_access_prevention"),
                        "uniform_bucket_level_access": _get(iam_cfg, "uniform_bucket_level_access_enabled"),
                        "versioning_enabled": _get(_get(bucket, "versioning"), "enabled"),
                        "retention_period": _get(_get(bucket, "retention_policy"), "retention_period"),
                        "default_kms_key_name": _get(bucket, "default_kms_key_name"),
                    }
                ))
                if len(resources) >= self.policy.max_inventory_items:
                    break
        except Exception as exc:
            self._warn("storage", "BucketsList", exc)
        return resources

    def list_resources(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        resources = []
        if "compute" in self.include_services:
            resources.extend(self._compute_instances())
        if "firewalls" in self.include_services:
            resources.extend(self._firewall_resources())
        if "storage" in self.include_services:
            resources.extend(self._storage_buckets())
        if filters.get("resource_type"):
            resources = [x for x in resources if x.resource_type.lower() == str(filters["resource_type"]).lower()]
        if filters.get("region"):
            resources = [x for x in resources if (x.region or "").lower() == str(filters["region"]).lower()]
        result = resources[:self.policy.max_inventory_items]
        self.last_scan_summary = {
            "provider": "GCP", "resource_count": len(result),
            "services": sorted(self.include_services),
            "warnings": list(self.last_warnings),
            "complete": len(self.last_warnings) == 0
        }
        return result

    def _firewall_findings(self):
        findings = []
        try:
            pager = self._client("firewalls").list(project=self.project_id)
            for rule in pager:
                if bool(_get(rule, "disabled", False)):
                    continue
                direction = str(_get(rule, "direction", "INGRESS")).upper()
                if direction not in {"INGRESS", "IN"}:
                    continue
                public_sources = [
                    str(x) for x in _as_list(_get(rule, "source_ranges")) if _is_public_source(x)
                ]
                if not public_sources:
                    continue
                severity = _firewall_severity(rule)
                name = _get(rule, "name") or "unnamed-firewall"
                allowed = _allowed_ports(rule)
                findings.append(NormalizedCloudFinding(
                    provider="GCP",
                    finding_id=f"GCP-FW-PUBLIC-{name}",
                    resource_id=f"projects/{self.project_id}/global/firewalls/{name}",
                    category="NETWORK",
                    title="VPC firewall allows public ingress",
                    severity=severity or "medium",
                    description=(
                        f"Ingress firewall rule {name!r} accepts source range(s) {public_sources}; "
                        f"allowed protocol/ports={allowed}. Review intended exposure, target tags and source restrictions."
                    ),
                    source="google.cloud.compute_v1.FirewallsClient.list",
                    metadata={
                        "firewall_name": name,
                        "source_ranges": public_sources,
                        "allowed": allowed,
                        "target_tags": _as_list(_get(rule, "target_tags")),
                        "target_service_accounts": _as_list(_get(rule, "target_service_accounts")),
                        "network": _get(rule, "network"),
                        "priority": _get(rule, "priority"),
                    }
                ))
        except Exception as exc:
            self._warn("firewalls", "FirewallsListForFindings", exc)
        return findings

    def _storage_findings(self):
        findings = []
        try:
            buckets = self._client("storage").list_buckets(
                project=self.project_id, max_results=self.policy.max_inventory_items
            )
        except Exception as exc:
            self._warn("storage", "BucketsListForFindings", exc)
            return findings

        for bucket in buckets:
            name = _get(bucket, "name")
            if not name:
                continue
            try:
                bucket.reload()
            except Exception as exc:
                self._warn("storage", f"BucketReloadForFindings:{name}", exc)

            iam_cfg = _bucket_iam_config(bucket)
            pap = str(_get(iam_cfg, "public_access_prevention") or "inherited").lower()
            ubla = _get(iam_cfg, "uniform_bucket_level_access_enabled")

            try:
                public_grants = _bucket_public_policy(bucket)
            except Exception as exc:
                self._warn("storage", f"BucketGetIamPolicy:{name}", exc)
                public_grants = []

            if public_grants and pap != "enforced":
                findings.append(NormalizedCloudFinding(
                    provider="GCP",
                    finding_id=f"GCP-GCS-PUBLIC-IAM-{name}",
                    resource_id=f"gs://{name}",
                    category="STORAGE",
                    title="Cloud Storage bucket IAM policy contains public principals",
                    severity="high",
                    description=(
                        "Bucket IAM policy contains allUsers or allAuthenticatedUsers. "
                        "Bucket-level Public Access Prevention is not reported as enforced. "
                        "An ancestor organization policy may still enforce public access prevention; "
                        "verify effective policy before classifying the bucket as publicly reachable."
                    ),
                    source="google.cloud.storage.bucket.Bucket.get_iam_policy",
                    metadata={
                        "bucket": name,
                        "public_bindings": public_grants,
                        "public_access_prevention": pap,
                        "effective_ancestor_policy_checked": False,
                    }
                ))
            elif public_grants and pap == "enforced":
                # The policy bindings remain present but PAP blocks public access.
                # Record no public-exposure finding here.
                pass

            if ubla is False:
                findings.append(NormalizedCloudFinding(
                    provider="GCP",
                    finding_id=f"GCP-GCS-UBLA-DISABLED-{name}",
                    resource_id=f"gs://{name}",
                    category="STORAGE",
                    title="Cloud Storage uniform bucket-level access is disabled",
                    severity="medium",
                    description=(
                        "Uniform bucket-level access is disabled, so IAM and ACLs can both grant access. "
                        "This is not proof of public exposure; inspect bucket and object ACLs if applicable."
                    ),
                    source="google.cloud.storage.bucket.Bucket.iam_configuration",
                    metadata={"bucket": name, "uniform_bucket_level_access": False}
                ))
        return findings

    def _project_iam_findings(self):
        findings = []
        try:
            policy = self._client("iam").get_iam_policy(
                request={"resource": f"projects/{self.project_id}"}
            )
        except Exception as exc:
            self._warn("iam", "ProjectsGetIamPolicy", exc)
            return findings
        for binding in _policy_bindings(policy):
            role = str(_get(binding, "role", "unknown"))
            members = _binding_members(binding)
            public_members = [m for m in members if m in {"allUsers", "allAuthenticatedUsers"}]
            if not public_members:
                continue
            broad_role = role in {"roles/owner", "roles/editor"}
            findings.append(NormalizedCloudFinding(
                provider="GCP",
                finding_id=f"GCP-PROJECT-IAM-PUBLIC-{role.replace('/', '-')}",
                resource_id=f"projects/{self.project_id}",
                category="IAM",
                title="Project IAM policy grants a role to a public principal",
                severity="critical" if broad_role else "high",
                description=(
                    f"Project IAM binding {role!r} includes {public_members}. "
                    "Review the intended audience and the exact permissions granted by the role."
                ),
                source="google.cloud.resourcemanager_v3.ProjectsClient.get_iam_policy",
                metadata={"role": role, "public_members": public_members}
            ))
        return findings

    def list_findings(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        findings = []
        if "firewalls" in self.include_services:
            findings.extend(self._firewall_findings())
        if "storage" in self.include_services:
            findings.extend(self._storage_findings())
        if "iam" in self.include_services:
            findings.extend(self._project_iam_findings())
        if filters.get("category"):
            findings = [x for x in findings if x.category.lower() == str(filters["category"]).lower()]
        if filters.get("severity"):
            findings = [x for x in findings if x.severity == str(filters["severity"]).lower()]
        if filters.get("resource_id"):
            findings = [x for x in findings if x.resource_id == filters["resource_id"]]
        findings = findings[:self.policy.max_inventory_items]
        self.last_scan_summary = {
            "provider": "GCP", "finding_count": len(findings),
            "warnings": list(self.last_warnings),
            "complete": len(self.last_warnings) == 0
        }
        return findings

    def get_resource(self, resource_id: str) -> Optional[NormalizedCloudResource]:
        if not resource_id:
            raise ValueError("resource_id is required")
        # Read-only lookup from the same live inventory APIs. This avoids
        # inventing resource-type-specific resource-name parsing.
        resources = self.list_resources()
        return next((x for x in resources if x.resource_id == resource_id), None)

    def execute_remediation(self, *args, **kwargs):
        raise PermissionError(
            "GCP write operations are not implemented in Part 5.4. "
            "This connector is read-only."
        )

    def close(self):
        for client in self._clients.values():
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if self.credentials is not None:
            close = getattr(self.credentials, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

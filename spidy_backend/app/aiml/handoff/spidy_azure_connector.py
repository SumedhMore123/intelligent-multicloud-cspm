"""
Spidy Part 5.3 — Azure read-only connector.

Implements the Part 5.1 CloudConnector contract with Azure management SDKs.
Read-only discovery scope:
- Virtual Machines
- Network Security Groups (custom inbound rules)
- Storage Accounts (selected network/TLS/public-blob posture settings)

No create/update/delete APIs are called. No remediation is executed.
Authentication uses Azure Identity DefaultAzureCredential or an injected credential.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Iterable
import os
import re

from .spidy_cloud_connector_architecture import (
    CloudConnector,
    ConnectorPolicy,
    ConnectorHealth,
    NormalizedCloudResource,
    NormalizedCloudFinding,
    normalize_provider,
)


class AzureConnectorError(RuntimeError):
    """Sanitized Azure connector error; does not echo credential values."""


def _get(obj: Any, name: str, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _get_path(obj: Any, *path, default=None):
    current = obj
    for name in path:
        current = _get(current, name, None)
        if current is None:
            return default
    return current


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    try:
        return list(value)
    except TypeError:
        return []


def _tags(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items() if v is not None}


def _resource_group_from_id(resource_id: str) -> Optional[str]:
    if not resource_id:
        return None
    match = re.search(r"/resourceGroups/([^/]+)", resource_id, flags=re.I)
    return match.group(1) if match else None


def _last_id_segment(resource_id: str) -> Optional[str]:
    if not resource_id:
        return None
    return resource_id.rstrip("/").split("/")[-1] or None


def _public_source(prefix: Any) -> bool:
    if prefix is None:
        return False
    value = str(prefix).strip().lower()
    return value in {
        "*", "internet", "0.0.0.0/0", "::/0", "0.0.0.0-255.255.255.255"
    }


def _rule_public_sources(rule: Any) -> List[str]:
    values = []
    single = _get(rule, "source_address_prefix")
    if single:
        values.append(str(single))
    values.extend(str(x) for x in (_get(rule, "source_address_prefixes") or []))
    return sorted({x for x in values if _public_source(x)})


def _port_tokens(rule: Any) -> List[str]:
    values = []
    single = _get(rule, "destination_port_range")
    if single:
        values.append(str(single).strip())
    values.extend(str(x).strip() for x in (_get(rule, "destination_port_ranges") or []))
    return values or ["*"]


def _port_hits(value: str, port: int) -> bool:
    value = value.strip().lower()
    if value in {"*", "any"}:
        return True
    if value.isdigit():
        return int(value) == port
    match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", value)
    if match:
        low, high = int(match.group(1)), int(match.group(2))
        return low <= port <= high
    return False


def _is_all_ports(tokens: List[str], protocol: Any) -> bool:
    protocol_text = str(protocol or "").strip().lower()
    return protocol_text in {"*", "any"} or any(x.strip().lower() in {"*", "any", "0-65535"} for x in tokens)


def _severity_for_nsg_rule(rule: Any, ports: List[str]) -> Optional[str]:
    protocol = _get(rule, "protocol", "")
    if _is_all_ports(ports, protocol):
        return "critical"
    if any(_port_hits(value, 22) or _port_hits(value, 3389) for value in ports):
        return "high"
    return None


class AzureReadOnlyConnector(CloudConnector):
    provider = "AZURE"

    def __init__(
        self,
        subscription_id: Optional[str] = None,
        credential: Any = None,
        policy: Optional[ConnectorPolicy] = None,
        client_factory: Any = None,
        include_services: Optional[Iterable[str]] = None,
    ):
        policy = policy or ConnectorPolicy(
            dry_run=True, allow_write_operations=False, approval_required=True
        )
        if policy.allow_write_operations or not policy.dry_run:
            raise ValueError("Azure connector is read-only in Part 5.3.")
        self.subscription_id = subscription_id or os.getenv("AZURE_SUBSCRIPTION_ID")
        self._credential = credential
        self._client_factory = client_factory
        self._clients: Dict[str, Any] = {}
        self.include_services = set(include_services or {"compute", "network", "storage"})
        invalid = self.include_services - {"compute", "network", "storage"}
        if invalid:
            raise ValueError(f"Unsupported Azure service scope: {sorted(invalid)}")
        self.last_warnings: List[Dict[str, str]] = []
        self.last_scan_summary: Dict[str, Any] = {}
        super().__init__(policy=policy)

    def _get_credential(self):
        if self._credential is not None:
            return self._credential
        try:
            from azure.identity import DefaultAzureCredential
        except ImportError as exc:
            raise AzureConnectorError(
                "azure-identity is not installed. Install the Part 5.3 requirements."
            ) from exc
        # Uses configured service-principal environment variables, managed identity,
        # Azure CLI and other supported credential sources without printing secrets.
        self._credential = DefaultAzureCredential()
        return self._credential

    def _client(self, service: str):
        if service in self._clients:
            return self._clients[service]
        if not self.subscription_id:
            raise AzureConnectorError(
                "AZURE_SUBSCRIPTION_ID is missing. Set it in environment variables or Colab Secrets."
            )
        if self._client_factory is not None:
            client = self._client_factory(service, self.subscription_id)
        else:
            credential = self._get_credential()
            try:
                if service == "resource":
                    from azure.mgmt.resource import ResourceManagementClient
                    client = ResourceManagementClient(credential, self.subscription_id)
                elif service == "compute":
                    from azure.mgmt.compute import ComputeManagementClient
                    client = ComputeManagementClient(credential, self.subscription_id)
                elif service == "network":
                    from azure.mgmt.network import NetworkManagementClient
                    client = NetworkManagementClient(credential, self.subscription_id)
                elif service == "storage":
                    from azure.mgmt.storage import StorageManagementClient
                    client = StorageManagementClient(credential, self.subscription_id)
                else:
                    raise ValueError(f"Unknown Azure client service: {service}")
            except ImportError as exc:
                raise AzureConnectorError(
                    "Azure management SDK is incomplete. Install azure-identity, azure-mgmt-resource, "
                    "azure-mgmt-compute, azure-mgmt-network and azure-mgmt-storage."
                ) from exc
        self._clients[service] = client
        return client

    @staticmethod
    def _error_code(exc: Exception) -> str:
        status = getattr(exc, "status_code", None)
        response = getattr(exc, "response", None)
        code = None
        if response is not None:
            body = getattr(response, "json", None)
            try:
                body_value = body() if callable(body) else {}
                code = _get_path(body_value, "error", "code")
            except Exception:
                code = None
        if code:
            return str(code)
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

    def _bounded(self, iterable, limit=None):
        cap = min(limit or self.policy.max_inventory_items, self.policy.max_inventory_items)
        items = []
        try:
            for item in iterable:
                items.append(item)
                if len(items) >= cap:
                    break
        except Exception as exc:
            raise exc
        return items

    def connect(self) -> ConnectorHealth:
        """Check subscription-level ARM authorization by reading provider metadata."""
        if not self.subscription_id:
            return ConnectorHealth(
                "AZURE", False, "live_read_only",
                "AZURE_SUBSCRIPTION_ID is not configured."
            )
        try:
            providers = self._client("resource").providers
            providers.get("Microsoft.Compute")
            return ConnectorHealth(
                "AZURE", True, "live_read_only",
                "Azure Resource Manager identity and subscription access check passed."
            )
        except Exception as exc:
            code = self._error_code(exc)
            self._warn("resource", "ProvidersGet(Microsoft.Compute)", exc)
            return ConnectorHealth(
                "AZURE", False, "live_read_only",
                f"Azure identity/subscription check failed ({code}). Check tenant, subscription and Reader permissions."
            )

    def _list_vms(self):
        try:
            client = self._client("compute")
            values = self._bounded(client.virtual_machines.list_all())
        except Exception as exc:
            self._warn("compute", "VirtualMachinesListAll", exc)
            return []
        output = []
        for vm in values:
            resource_id = _get(vm, "id")
            name = _get(vm, "name") or _last_id_segment(resource_id or "")
            if not resource_id or not name:
                continue
            tags = _tags(_get(vm, "tags"))
            network_profile = _get(vm, "network_profile")
            nics = [
                _get(nic, "id")
                for nic in (_get(network_profile, "network_interfaces") or [])
                if _get(nic, "id")
            ]
            output.append(NormalizedCloudResource(
                provider="AZURE",
                resource_id=resource_id,
                resource_type="virtual_machine",
                name=name,
                region=_get(vm, "location"),
                tags=tags,
                properties={
                    "vm_size": _get_path(vm, "hardware_profile", "vm_size"),
                    "os_type": _get_path(vm, "storage_profile", "os_disk", "os_type"),
                    "network_interface_ids": nics,
                    "provisioning_state": _get_path(vm, "provisioning_state"),
                }
            ))
        return output

    def _list_nsgs(self):
        try:
            client = self._client("network")
            values = self._bounded(client.network_security_groups.list_all())
        except Exception as exc:
            self._warn("network", "NetworkSecurityGroupsListAll", exc)
            return []
        output = []
        for nsg in values:
            resource_id = _get(nsg, "id")
            name = _get(nsg, "name") or _last_id_segment(resource_id or "")
            if not resource_id or not name:
                continue
            props = _get(nsg, "properties", nsg)
            rules = _as_list(_get(props, "security_rules"))
            output.append(NormalizedCloudResource(
                provider="AZURE",
                resource_id=resource_id,
                resource_type="network_security_group",
                name=name,
                region=_get(nsg, "location"),
                tags=_tags(_get(nsg, "tags")),
                properties={
                    "security_rule_count": len(rules),
                    "default_security_rule_count": len(_as_list(_get(props, "default_security_rules"))),
                    "provisioning_state": _get(props, "provisioning_state"),
                }
            ))
        return output

    def _list_storage(self):
        try:
            client = self._client("storage")
            values = self._bounded(client.storage_accounts.list())
        except Exception as exc:
            self._warn("storage", "StorageAccountsList", exc)
            return []
        output = []
        for account in values:
            resource_id = _get(account, "id")
            name = _get(account, "name") or _last_id_segment(resource_id or "")
            if not resource_id or not name:
                continue
            props = _get(account, "properties", account)
            network_rules = _get(props, "network_rule_set")
            encryption = _get(props, "encryption")
            blob_encryption = _get_path(encryption, "services", "blob", "enabled")
            output.append(NormalizedCloudResource(
                provider="AZURE",
                resource_id=resource_id,
                resource_type="storage_account",
                name=name,
                region=_get(account, "location"),
                tags=_tags(_get(account, "tags")),
                properties={
                    "kind": _get(account, "kind"),
                    "sku": _get_path(account, "sku", "name"),
                    "public_network_access": _get(props, "public_network_access"),
                    "allow_blob_public_access": _get(props, "allow_blob_public_access"),
                    "https_traffic_only_enabled": _get(props, "enable_https_traffic_only"),
                    "minimum_tls_version": _get(props, "minimum_tls_version"),
                    "network_default_action": _get(network_rules, "default_action"),
                    "blob_encryption_enabled": blob_encryption,
                }
            ))
        return output

    def list_resources(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        resources = []
        if "compute" in self.include_services:
            resources.extend(self._list_vms())
        if "network" in self.include_services:
            resources.extend(self._list_nsgs())
        if "storage" in self.include_services:
            resources.extend(self._list_storage())
        if filters.get("resource_type"):
            resources = [r for r in resources if r.resource_type.lower() == str(filters["resource_type"]).lower()]
        if filters.get("region"):
            resources = [r for r in resources if (r.region or "").lower() == str(filters["region"]).lower()]
        resources = resources[:self.policy.max_inventory_items]
        self.last_scan_summary = {
            "provider": "AZURE",
            "resource_count": len(resources),
            "services": sorted(self.include_services),
            "warnings": list(self.last_warnings),
            "complete": len(self.last_warnings) == 0
        }
        return resources

    def _nsg_findings(self):
        try:
            values = self._bounded(self._client("network").network_security_groups.list_all())
        except Exception as exc:
            self._warn("network", "NetworkSecurityGroupsListAllForFindings", exc)
            return []
        findings = []
        for nsg in values:
            resource_id = _get(nsg, "id")
            name = _get(nsg, "name") or _last_id_segment(resource_id or "")
            props = _get(nsg, "properties", nsg)
            for rule in _as_list(_get(props, "security_rules")):
                direction = str(_get(rule, "direction", "")).lower()
                access = str(_get(rule, "access", "")).lower()
                if direction != "inbound" or access != "allow":
                    continue
                public_sources = _rule_public_sources(rule)
                if not public_sources:
                    continue
                ports = _port_tokens(rule)
                severity = _severity_for_nsg_rule(rule, ports)
                if not severity:
                    continue
                protocol = str(_get(rule, "protocol", "unknown"))
                rule_name = _get(rule, "name") or "unnamed-rule"
                findings.append(NormalizedCloudFinding(
                    provider="AZURE",
                    finding_id=f"AZURE-NSG-{name}-{rule_name}",
                    resource_id=resource_id or name or "unknown",
                    category="NETWORK",
                    title="Network Security Group allows public inbound administrative or all-port traffic",
                    severity=severity,
                    description=(
                        f"Custom inbound Allow rule {rule_name!r} accepts public source prefix(es) "
                        f"{public_sources} for destination port(s) {ports} using protocol {protocol}. "
                        "Validate the business requirement and restrict source ranges."
                    ),
                    source="azure_mgmt_network.network_security_groups.list_all",
                    metadata={
                        "nsg_name": name,
                        "rule_name": rule_name,
                        "priority": _get(rule, "priority"),
                        "source_prefixes": public_sources,
                        "destination_ports": ports,
                        "protocol": protocol,
                    }
                ))
        return findings

    def _storage_findings(self):
        try:
            values = self._bounded(self._client("storage").storage_accounts.list())
        except Exception as exc:
            self._warn("storage", "StorageAccountsListForFindings", exc)
            return []
        findings = []
        for account in values:
            resource_id = _get(account, "id")
            name = _get(account, "name") or _last_id_segment(resource_id or "")
            if not resource_id or not name:
                continue
            props = _get(account, "properties", account)
            pna = str(_get(props, "public_network_access") or "").lower()
            allow_blob = _get(props, "allow_blob_public_access")
            https_only = _get(props, "enable_https_traffic_only")
            min_tls = str(_get(props, "minimum_tls_version") or "").upper()
            net_rules = _get(props, "network_rule_set")
            default_action = str(_get(net_rules, "default_action") or "").lower()

            if allow_blob is True:
                findings.append(NormalizedCloudFinding(
                    provider="AZURE",
                    finding_id=f"AZURE-STORAGE-BLOB-PUBLIC-SETTING-{name}",
                    resource_id=resource_id,
                    category="STORAGE",
                    title="Storage account permits container-level public blob access",
                    severity="medium",
                    description=(
                        "The account setting permits containers to be configured for public blob access. "
                        "This does not prove that any container is currently public; inspect container access levels separately."
                    ),
                    source="azure_mgmt_storage.storage_accounts.list",
                    metadata={"storage_account": name, "allow_blob_public_access": True}
                ))

            if pna == "enabled" and default_action == "allow":
                findings.append(NormalizedCloudFinding(
                    provider="AZURE",
                    finding_id=f"AZURE-STORAGE-NETWORK-OPEN-{name}",
                    resource_id=resource_id,
                    category="NETWORK",
                    title="Storage account network firewall default action allows traffic",
                    severity="medium",
                    description=(
                        "Public network access is enabled and the storage firewall default action is Allow. "
                        "This concerns network reachability; authentication may still be required and it does not prove anonymous data access."
                    ),
                    source="azure_mgmt_storage.storage_accounts.list",
                    metadata={
                        "storage_account": name,
                        "public_network_access": _get(props, "public_network_access"),
                        "network_default_action": _get(net_rules, "default_action")
                    }
                ))

            if https_only is False:
                findings.append(NormalizedCloudFinding(
                    provider="AZURE",
                    finding_id=f"AZURE-STORAGE-HTTPS-OPTIONAL-{name}",
                    resource_id=resource_id,
                    category="ENCRYPTION",
                    title="Storage account does not enforce HTTPS-only traffic",
                    severity="medium",
                    description="The storage account property enable_https_traffic_only is false.",
                    source="azure_mgmt_storage.storage_accounts.list",
                    metadata={"storage_account": name, "https_traffic_only_enabled": False}
                ))

            if min_tls in {"TLS1_0", "TLS1_1"}:
                findings.append(NormalizedCloudFinding(
                    provider="AZURE",
                    finding_id=f"AZURE-STORAGE-TLS-OLD-{name}",
                    resource_id=resource_id,
                    category="ENCRYPTION",
                    title="Storage account minimum TLS version is below TLS 1.2",
                    severity="high",
                    description=f"Storage account minimum_tls_version is {min_tls}. Review support requirements and move to TLS 1.2 or later.",
                    source="azure_mgmt_storage.storage_accounts.list",
                    metadata={"storage_account": name, "minimum_tls_version": min_tls}
                ))
        return findings

    def list_findings(self, filters=None):
        filters = filters or {}
        self.last_warnings = []
        findings = []
        if "network" in self.include_services:
            findings.extend(self._nsg_findings())
        if "storage" in self.include_services:
            findings.extend(self._storage_findings())
        if filters.get("category"):
            findings = [f for f in findings if f.category.lower() == str(filters["category"]).lower()]
        if filters.get("severity"):
            findings = [f for f in findings if f.severity == str(filters["severity"]).lower()]
        if filters.get("resource_id"):
            findings = [f for f in findings if f.resource_id == filters["resource_id"]]
        findings = findings[:self.policy.max_inventory_items]
        self.last_scan_summary = {
            "provider": "AZURE",
            "finding_count": len(findings),
            "warnings": list(self.last_warnings),
            "complete": len(self.last_warnings) == 0
        }
        return findings

    def get_resource(self, resource_id: str) -> Optional[NormalizedCloudResource]:
        if not resource_id:
            raise ValueError("resource_id is required")
        resource_group = _resource_group_from_id(resource_id)
        name = _last_id_segment(resource_id)
        lower = resource_id.lower()
        if not resource_group or not name:
            return None
        try:
            if "/providers/microsoft.compute/virtualmachines/" in lower:
                vm = self._client("compute").virtual_machines.get(resource_group, name)
                return self._vm_to_resource(vm)
            if "/providers/microsoft.network/networksecuritygroups/" in lower:
                nsg = self._client("network").network_security_groups.get(resource_group, name)
                return self._nsg_to_resource(nsg)
            if "/providers/microsoft.storage/storageaccounts/" in lower:
                account = self._client("storage").storage_accounts.get_properties(resource_group, name)
                return self._storage_to_resource(account)
        except Exception as exc:
            service = "compute" if "microsoft.compute" in lower else "network" if "microsoft.network" in lower else "storage"
            self._warn(service, "GetResource", exc)
            return None
        return None

    def _vm_to_resource(self, vm):
        rid = _get(vm, "id")
        name = _get(vm, "name") or _last_id_segment(rid or "")
        if not rid or not name:
            return None
        nics = [_get(x, "id") for x in (_get(_get(vm, "network_profile"), "network_interfaces") or []) if _get(x, "id")]
        return NormalizedCloudResource("AZURE", rid, "virtual_machine", name,
            _get(vm, "location"), _tags(_get(vm, "tags")),
            {"vm_size": _get_path(vm, "hardware_profile", "vm_size"),
             "network_interface_ids": nics})

    def _nsg_to_resource(self, nsg):
        rid = _get(nsg, "id")
        name = _get(nsg, "name") or _last_id_segment(rid or "")
        if not rid or not name:
            return None
        props = _get(nsg, "properties", nsg)
        return NormalizedCloudResource("AZURE", rid, "network_security_group", name,
            _get(nsg, "location"), _tags(_get(nsg, "tags")),
            {"security_rule_count": len(_as_list(_get(props, "security_rules")))})

    def _storage_to_resource(self, account):
        rid = _get(account, "id")
        name = _get(account, "name") or _last_id_segment(rid or "")
        if not rid or not name:
            return None
        props = _get(account, "properties", account)
        return NormalizedCloudResource("AZURE", rid, "storage_account", name,
            _get(account, "location"), _tags(_get(account, "tags")),
            {"public_network_access": _get(props, "public_network_access"),
             "allow_blob_public_access": _get(props, "allow_blob_public_access"),
             "minimum_tls_version": _get(props, "minimum_tls_version")})

    def close(self):
        for client in self._clients.values():
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if self._credential is not None:
            close = getattr(self._credential, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

    def execute_remediation(self, *args, **kwargs):
        raise PermissionError(
            "Azure write operations are not implemented in Part 5.3. "
            "This connector is read-only."
        )

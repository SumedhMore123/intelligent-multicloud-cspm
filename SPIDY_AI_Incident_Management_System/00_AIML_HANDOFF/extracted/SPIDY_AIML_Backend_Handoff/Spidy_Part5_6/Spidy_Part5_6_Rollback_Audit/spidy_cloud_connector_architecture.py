
"""Spidy Part 5.1: provider-neutral, read-only cloud connector architecture."""
from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import hashlib, json, os, uuid

SUPPORTED = {"AWS", "AZURE", "GCP"}
ALIASES = {
    "AWS":"AWS", "AMAZON":"AWS", "AMAZON WEB SERVICES":"AWS",
    "AZURE":"AZURE", "MICROSOFT AZURE":"AZURE",
    "GCP":"GCP", "GOOGLE CLOUD":"GCP", "GOOGLE CLOUD PLATFORM":"GCP"
}

def normalize_provider(provider: str) -> str:
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("provider must be a non-empty string")
    value = ALIASES.get(provider.strip().upper())
    if value not in SUPPORTED:
        raise ValueError(f"Unsupported provider: {provider!r}")
    return value

def now_iso():
    return datetime.now(timezone.utc).isoformat()

@dataclass
class ConnectorPolicy:
    dry_run: bool = True
    allow_write_operations: bool = False
    approval_required: bool = True
    max_inventory_items: int = 500
    request_timeout_seconds: int = 30

    def __post_init__(self):
        if not 1 <= self.max_inventory_items <= 10000:
            raise ValueError("max_inventory_items must be between 1 and 10000")
        if not 1 <= self.request_timeout_seconds <= 300:
            raise ValueError("request_timeout_seconds must be between 1 and 300")
        if self.allow_write_operations:
            raise ValueError("Part 5.1 is read-only; write operations cannot be enabled")
        if not self.dry_run:
            raise ValueError("Part 5.1 requires dry_run=True")

@dataclass
class CredentialReference:
    """Names of environment variables only; never stores or prints secret values."""
    mode: str = "environment_or_managed_identity"
    access_key_env: Optional[str] = None
    secret_key_env: Optional[str] = None
    tenant_id_env: Optional[str] = None
    client_id_env: Optional[str] = None
    client_secret_env: Optional[str] = None
    subscription_id_env: Optional[str] = None
    project_id_env: Optional[str] = None
    use_managed_identity: bool = False

    def presence_report(self) -> Dict[str, bool]:
        return {name: bool(os.getenv(name)) for key, name in asdict(self).items()
                if key.endswith("_env") and name}

@dataclass
class NormalizedCloudResource:
    provider: str
    resource_id: str
    resource_type: str
    name: str
    region: Optional[str] = None
    tags: Dict[str, str] = field(default_factory=dict)
    properties: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=now_iso)

    def __post_init__(self):
        self.provider = normalize_provider(self.provider)
        if not self.resource_id or not self.resource_type or not self.name:
            raise ValueError("resource_id, resource_type and name are required")

@dataclass
class NormalizedCloudFinding:
    provider: str
    finding_id: str
    resource_id: str
    category: str
    title: str
    severity: str
    description: str = ""
    status: str = "open"
    source: str = "cloud_connector"
    observed_at: str = field(default_factory=now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.provider = normalize_provider(self.provider)
        if not self.finding_id or not self.resource_id or not self.title:
            raise ValueError("finding_id, resource_id and title are required")
        allowed = {"informational", "low", "medium", "high", "critical", "unknown"}
        self.severity = str(self.severity or "unknown").lower()
        if self.severity not in allowed:
            self.severity = "unknown"

@dataclass
class ConnectorHealth:
    provider: str
    connected: bool
    mode: str
    message: str
    checked_at: str = field(default_factory=now_iso)

class AuditChain:
    def __init__(self):
        self.events = []

    def append(self, event_type, provider, details):
        previous = self.events[-1]["event_hash"] if self.events else "GENESIS"
        event = {
            "event_id": str(uuid.uuid4()), "timestamp": now_iso(),
            "event_type": event_type, "provider": normalize_provider(provider),
            "details": details, "previous_hash": previous
        }
        event["event_hash"] = hashlib.sha256(
            (previous + json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)).encode()
        ).hexdigest()
        self.events.append(event)
        return dict(event)

    def verify(self):
        previous = "GENESIS"
        for event in self.events:
            body = {k:v for k,v in event.items() if k != "event_hash"}
            digest = hashlib.sha256(
                (previous + json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)).encode()
            ).hexdigest()
            if event.get("previous_hash") != previous or event.get("event_hash") != digest:
                return False
            previous = digest
        return True

class CloudConnector(ABC):
    provider: str

    def __init__(self, policy=None):
        self.policy = policy or ConnectorPolicy()
        self.provider = normalize_provider(self.provider)

    @abstractmethod
    def connect(self) -> ConnectorHealth: ...
    @abstractmethod
    def list_resources(self, filters=None) -> List[NormalizedCloudResource]: ...
    @abstractmethod
    def get_resource(self, resource_id: str) -> Optional[NormalizedCloudResource]: ...
    @abstractmethod
    def list_findings(self, filters=None) -> List[NormalizedCloudFinding]: ...

    def execute_remediation(self, *args, **kwargs):
        raise PermissionError("Write operations are disabled in Part 5.1.")

class ConnectorRegistry:
    def __init__(self):
        self._connectors = {}

    def register(self, connector):
        provider = normalize_provider(connector.provider)
        if provider in self._connectors:
            raise ValueError(f"Connector already registered: {provider}")
        self._connectors[provider] = connector

    def get(self, provider):
        key = normalize_provider(provider)
        if key not in self._connectors:
            raise KeyError(f"No connector registered for {key}")
        return self._connectors[key]

    def providers(self):
        return sorted(self._connectors)

class MockCloudConnector(CloudConnector):
    """Synthetic offline adapter. It never contacts an actual cloud account."""
    def __init__(self, provider, resources=None, findings=None, policy=None):
        self.provider = normalize_provider(provider)
        self._resources = list(resources or [])
        self._findings = list(findings or [])
        super().__init__(policy)

    def connect(self):
        return ConnectorHealth(self.provider, True, "mock_read_only",
                               "Mock adapter only; no cloud account contacted.")

    def list_resources(self, filters=None):
        filters = filters or {}
        rows = self._resources
        if filters.get("resource_type"):
            rows = [r for r in rows if r.resource_type.lower() == str(filters["resource_type"]).lower()]
        if filters.get("region"):
            rows = [r for r in rows if (r.region or "").lower() == str(filters["region"]).lower()]
        return rows[:self.policy.max_inventory_items]

    def get_resource(self, resource_id):
        return next((r for r in self._resources if r.resource_id == resource_id), None)

    def list_findings(self, filters=None):
        filters = filters or {}
        rows = self._findings
        if filters.get("category"):
            rows = [f for f in rows if f.category.lower() == str(filters["category"]).lower()]
        if filters.get("status"):
            rows = [f for f in rows if f.status.lower() == str(filters["status"]).lower()]
        return rows[:self.policy.max_inventory_items]

class SpidyCloudConnectorArchitecture:
    def __init__(self, registry, policy=None):
        self.registry = registry
        self.policy = policy or ConnectorPolicy()
        if self.policy.allow_write_operations or not self.policy.dry_run:
            raise ValueError("Part 5.1 orchestration is read-only and dry-run only")
        self.audit = AuditChain()

    def health_check(self, provider):
        connector = self.registry.get(provider)
        result = asdict(connector.connect())
        self.audit.append("CONNECTOR_HEALTH_CHECK", provider,
                          {"connected": result["connected"], "mode": result["mode"]})
        return result

    def inventory(self, provider, filters=None):
        rows = self.registry.get(provider).list_resources(filters)
        self.audit.append("READ_RESOURCE_INVENTORY", provider,
                          {"count": len(rows), "filters": filters or {}})
        return [asdict(x) for x in rows]

    def findings(self, provider, filters=None):
        rows = self.registry.get(provider).list_findings(filters)
        self.audit.append("READ_SECURITY_FINDINGS", provider,
                          {"count": len(rows), "filters": filters or {}})
        return [asdict(x) for x in rows]

    def resource(self, provider, resource_id):
        row = self.registry.get(provider).get_resource(resource_id)
        self.audit.append("READ_RESOURCE_DETAIL", provider,
                          {"resource_id": resource_id, "found": row is not None})
        return asdict(row) if row else None

    def verify_audit(self):
        return self.audit.verify()

def create_mock_registry():
    examples = {
        "AWS": (
            [NormalizedCloudResource("AWS", "arn:aws:ec2:ap-south-1:000000000000:security-group/sg-demo",
             "security_group", "demo-security-group", "ap-south-1", {"environment":"test"}, {"ingress_rule_count":1})],
            [NormalizedCloudFinding("AWS", "MOCK-AWS-001",
             "arn:aws:ec2:ap-south-1:000000000000:security-group/sg-demo",
             "NETWORK", "Example permissive SSH ingress", "high", "Synthetic sample only.", source="mock")]
        ),
        "AZURE": (
            [NormalizedCloudResource("AZURE", "/subscriptions/demo/resourceGroups/test/providers/Microsoft.Network/networkSecurityGroups/nsg-demo",
             "network_security_group", "demo-nsg", "centralindia", {"environment":"test"}, {"rule_count":1})],
            [NormalizedCloudFinding("AZURE", "MOCK-AZURE-001",
             "/subscriptions/demo/resourceGroups/test/providers/Microsoft.Network/networkSecurityGroups/nsg-demo",
             "NETWORK", "Example broad inbound rule", "high", "Synthetic sample only.", source="mock")]
        ),
        "GCP": (
            [NormalizedCloudResource("GCP", "projects/demo-project/global/firewalls/fw-demo",
             "firewall_rule", "demo-firewall", "global", {"environment":"test"}, {"allowed_sources":["0.0.0.0/0"]})],
            [NormalizedCloudFinding("GCP", "MOCK-GCP-001",
             "projects/demo-project/global/firewalls/fw-demo",
             "NETWORK", "Example public ingress rule", "high", "Synthetic sample only.", source="mock")]
        )
    }
    registry = ConnectorRegistry()
    for provider, (resources, findings) in examples.items():
        registry.register(MockCloudConnector(provider, resources, findings))
    return registry

def normalize_remediation_target(plan):
    if not isinstance(plan, dict):
        raise TypeError("plan must be a dictionary")
    provider = plan.get("provider") or plan.get("cloud_provider")
    resource_id = plan.get("resource_id") or plan.get("resource_arn") or plan.get("target_resource")
    return {
        "provider": normalize_provider(provider) if provider else None,
        "resource_id": str(resource_id) if resource_id else None
    }

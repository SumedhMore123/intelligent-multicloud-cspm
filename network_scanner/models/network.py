"""Provider-neutral network inventory and finding models."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class NetworkResource:
    resource_type: str
    provider: str
    resource_id: str
    region: str = ""
    network_id: str = ""
    subnet_id: str = ""
    associated_ips: list[str] = field(default_factory=list)
    security_rule_ids: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityRule:
    rule_id: str
    firewall_id: str
    direction: str
    action: str
    source_cidrs: list[str] = field(default_factory=list)
    destination_cidrs: list[str] = field(default_factory=list)
    protocol: str = "*"
    from_port: int = 0
    to_port: int = 65535
    priority: int | None = None
    applies_to: list[str] = field(default_factory=list)
    ordered: bool = False
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkFinding:
    resource_id: str
    provider: str
    severity: str
    rule_id: str
    title: str
    description: str
    evidence: dict[str, Any]
    remediation: str
    category: str = "Direct Exposure"
    resource_type: str = "NetworkResource"
    resource_name: str = ""
    region: str = ""
    security_impact: str = ""
    configuration: dict[str, Any] = field(default_factory=dict)
    detected_at: str = ""

    def to_dict(self):
        return {
            "resource_id": self.resource_id,
            "provider": self.provider,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "category": self.category,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "region": self.region,
            "security_impact": self.security_impact,
            "configuration": self.configuration,
            "detected_at": self.detected_at,
        }


@dataclass
class NetworkInventory:
    resources: list[NetworkResource] = field(default_factory=list)
    rules: list[SecurityRule] = field(default_factory=list)
    coverage_errors: list[str] = field(default_factory=list)

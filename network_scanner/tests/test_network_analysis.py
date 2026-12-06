import json
from pathlib import Path

import pytest

from network_scanner.analysis import analyze_network
from network_scanner.models.network import NetworkInventory, NetworkResource, SecurityRule


FIXTURES = Path(__file__).parent / "fixtures" / "network_topologies.json"


def load_topologies():
    return json.loads(FIXTURES.read_text(encoding="utf-8"))


def topology_inventory(provider, scenario):
    topology = load_topologies()[provider]
    scenario_data = topology["scenarios"][scenario]
    firewall_id = topology["firewall_id"]
    resource_id = f"{provider}-instance"
    resource = NetworkResource(
        topology["resource_type"],
        provider.upper(),
        resource_id,
        associated_ips=scenario_data["public_ips"],
        security_rule_ids=[firewall_id],
        attributes={
            "internet_route": scenario_data["route"],
            "required_firewall_layers": {topology["layer"]: [firewall_id]},
        },
    )
    inventory = NetworkInventory(resources=[resource])
    if scenario in {"partial", "full"}:
        inventory.rules.append(SecurityRule(
            rule_id=f"{scenario}-rule",
            firewall_id=firewall_id,
            direction="ingress",
            action=scenario_data["action"],
            source_cidrs=["0.0.0.0/0", "::/0"],
            protocol="tcp",
            from_port=22,
            to_port=22,
            priority=100,
            ordered=provider != "aws",
        ))
    if provider == "aws":
        resource.attributes["required_firewall_layers"]["aws_network_acl"] = ["acl-fixture"]
        inventory.rules.append(SecurityRule(
            rule_id="acl-allow",
            firewall_id="acl-fixture",
            direction="ingress",
            action="allow",
            source_cidrs=["0.0.0.0/0", "::/0"],
            protocol="-1",
            priority=100,
            ordered=True,
        ))
    return inventory


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
def test_zero_partial_and_full_exposure_are_distinguished(provider):
    zero_findings, zero_summary = analyze_network(topology_inventory(provider, "zero"))
    partial_findings, partial_summary = analyze_network(topology_inventory(provider, "partial"))
    full_findings, full_summary = analyze_network(topology_inventory(provider, "full"))

    assert zero_summary["publicly_exposed_resources"] == 0
    assert partial_summary["publicly_exposed_resources"] == 0
    assert full_summary["publicly_exposed_resources"] == 1
    assert not any(item.rule_id == "NET-EXPOSURE-001" for item in zero_findings + partial_findings)
    assert any(item.rule_id == "NET-EXPOSURE-001" for item in full_findings)


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
def test_public_ip_without_active_internet_route_is_not_effectively_exposed(provider):
    inventory = topology_inventory(provider, "full")
    inventory.resources[0].attributes["internet_route"] = False

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 0
    assert not any(item.rule_id == "NET-EXPOSURE-001" for item in findings)


def test_database_port_on_full_internet_path_is_critical():
    inventory = topology_inventory("aws", "full")
    rule = inventory.rules[0]
    rule.from_port = 5432
    rule.to_port = 5432

    findings, summary = analyze_network(inventory)

    exposure = next(item for item in findings if item.rule_id == "NET-EXPOSURE-001")
    assert exposure.severity == "CRITICAL"
    assert exposure.evidence["port"] == 5432
    assert summary["cis_aligned_controls"]["evaluated"] == 3


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
def test_non_risky_inbound_service_counts_as_effective_exposure(provider):
    inventory = topology_inventory(provider, "full")
    inventory.rules[0].from_port = 443
    inventory.rules[0].to_port = 443
    if provider == "aws":
        inventory.rules[-1].protocol = "6"

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.rule_id == "NET-EXPOSURE-002" for item in findings)


def test_aws_tcp_ingress_is_not_effective_when_nacl_only_allows_udp():
    inventory = topology_inventory("aws", "full")
    inventory.rules[-1].protocol = "udp"

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 0
    assert not any(item.rule_id == "NET-EXPOSURE-001" for item in findings)


def test_earlier_deny_rule_prevents_later_allow_from_counting_as_exposure():
    inventory = topology_inventory("azure", "full")
    allow = inventory.rules[0]
    allow.priority = 200
    inventory.rules.append(SecurityRule(
        rule_id="higher-precedence-deny",
        firewall_id=allow.firewall_id,
        direction="ingress",
        action="deny",
        source_cidrs=["0.0.0.0/0", "::/0"],
        protocol="tcp",
        from_port=22,
        to_port=22,
        priority=100,
        ordered=True,
    ))

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 0
    assert not any(item.rule_id == "NET-EXPOSURE-001" for item in findings)
    assert not any(item.rule_id == "NET-PORT-001" for item in findings)

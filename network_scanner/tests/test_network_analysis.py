import json
from pathlib import Path

import pytest

from network_scanner.analysis import (
    _consolidate_overlapping_findings,
    analyze_network,
)
from network_scanner.models.network import (
    NetworkFinding,
    NetworkInventory,
    NetworkResource,
    SecurityRule,
)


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
        inventory.rules.append(SecurityRule(
            rule_id="acl-egress-allow",
            firewall_id="acl-fixture",
            direction="egress",
            action="allow",
            destination_cidrs=["0.0.0.0/0", "::/0"],
            protocol="-1",
            from_port=0,
            to_port=65535,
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


def test_aws_ingress_is_not_exposed_when_nacl_blocks_return_traffic():
    inventory = topology_inventory("aws", "full")
    inventory.rules.append(SecurityRule(
        rule_id="acl-egress-deny",
        firewall_id="acl-fixture",
        direction="egress",
        action="deny",
        destination_cidrs=["0.0.0.0/0", "::/0"],
        protocol="-1",
        from_port=0,
        to_port=65535,
        priority=50,
        ordered=True,
    ))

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


def test_network_hygiene_findings_include_full_resource_context():
    resource = NetworkResource(
        "network_interface",
        "AWS",
        "eni-orphaned",
        region="us-east-1",
        attributes={
            "name": "detached-interface",
            "attached": False,
            "interface_type": "interface",
            "status": "available",
        },
    )

    findings, _summary = analyze_network(NetworkInventory(resources=[resource]))

    finding = next(item for item in findings if item.rule_id == "NET-ENI-001")
    record = finding.to_dict()
    assert record["resource_type"] == "network_interface"
    assert record["resource_name"] == "detached-interface"
    assert record["region"] == "us-east-1"
    assert record["security_impact"]
    assert record["configuration"]["attached"] is False
    assert record["detected_at"]


def test_non_public_or_attached_addresses_are_not_reported_as_unused():
    resources = [
        NetworkResource(
            "public_ip", "GCP", "reserved-address",
            associated_ips=["198.51.100.10"],
            attributes={
                "attached": False, "status": "RESERVED", "users": [],
                "allocation_type": "EXTERNAL",
            },
        ),
        NetworkResource(
            "public_ip", "GCP", "in-use-address",
            associated_ips=["198.51.100.11"],
            attributes={
                "attached": True, "status": "IN_USE", "users": ["instance-1"],
                "allocation_type": "EXTERNAL",
            },
        ),
        NetworkResource(
            "public_ip", "GCP", "unknown-status-address",
            associated_ips=["198.51.100.12"],
            attributes={
                "attached": False, "status": "", "users": [],
                "allocation_type": "EXTERNAL",
            },
        ),
        NetworkResource(
            "public_ip", "GCP", "internal-address",
            associated_ips=["10.0.0.10"],
            attributes={
                "attached": False, "status": "RESERVED", "users": [],
                "allocation_type": "INTERNAL",
            },
        ),
    ]

    findings, _summary = analyze_network(NetworkInventory(resources=resources))

    assert [item.resource_id for item in findings if item.rule_id == "NET-IP-001"] == [
        "reserved-address",
    ]


def _single_rule_public_inventory(protocol, from_port, to_port):
    resource = NetworkResource(
        "vm",
        "Azure",
        "vm-1",
        associated_ips=["198.51.100.20"],
        security_rule_ids=["nsg-1"],
        attributes={
            "internet_route": True,
            "required_firewall_layers": {"azure_nic_nsg": ["nsg-1"]},
        },
    )
    rule = SecurityRule(
        rule_id="allow-public",
        firewall_id="nsg-1",
        direction="ingress",
        action="allow",
        source_cidrs=["0.0.0.0/0"],
        protocol=protocol,
        from_port=from_port,
        to_port=to_port,
        priority=100,
        applies_to=["vm-1"],
        ordered=True,
    )
    return NetworkInventory(resources=[resource], rules=[rule])


def test_public_ssh_has_one_finding_with_exposure_evidence():
    findings, _summary = analyze_network(
        _single_rule_public_inventory("tcp", 22, 22)
    )

    ssh_findings = [
        item for item in findings
        if item.resource_id == "vm-1"
        and item.rule_id in {"NET-EXPOSURE-001", "NET-PORT-001"}
    ]
    assert len(ssh_findings) == 1
    assert ssh_findings[0].rule_id == "NET-EXPOSURE-001"
    assert ssh_findings[0].evidence["port"] == 22
    assert ssh_findings[0].severity == "HIGH"


def test_unrestricted_all_port_rule_consolidates_service_findings():
    findings, _summary = analyze_network(
        _single_rule_public_inventory("*", 0, 65535)
    )

    security_findings = [
        item for item in findings
        if item.resource_id == "vm-1"
        and item.rule_id in {
            "NET-FW-001", "NET-EXPOSURE-001", "NET-EXPOSURE-002",
        }
    ]
    assert len(security_findings) == 1
    finding = security_findings[0]
    assert finding.rule_id == "NET-FW-001"
    assert finding.severity == "CRITICAL"
    assert {22, 5432}.issubset({
        service["port"] for service in finding.evidence["exposed_services"]
    })
    assert finding.evidence["firewall_rule"]["ports"] == [0, 65535]


def _azure_lateral_inventory(
    allow_protocol="*",
    deny_source=None,
    deny_protocol="*",
    deny_ports=(0, 65535),
    deny_destination=None,
):
    resource = NetworkResource(
        "vm",
        "Azure",
        "vm-1",
        security_rule_ids=["nsg-1"],
        attributes={
            "network_cidrs": ["10.1.0.0/16"],
            "required_firewall_layers": {"azure_nic_nsg": ["nsg-1"]},
        },
    )
    allow = SecurityRule(
        rule_id="allow-internal",
        firewall_id="nsg-1",
        direction="ingress",
        action="allow",
        source_cidrs=["10.0.0.0/8"],
        protocol=allow_protocol,
        from_port=0,
        to_port=65535,
        priority=200,
        applies_to=["vm-1"],
        ordered=True,
    )
    rules = [allow]
    if deny_source is not None:
        rules.append(SecurityRule(
            rule_id="deny-before-allow",
            firewall_id="nsg-1",
            direction="ingress",
            action="deny",
            source_cidrs=[deny_source],
            destination_cidrs=(
                [deny_destination] if deny_destination else []
            ),
            protocol=deny_protocol,
            from_port=deny_ports[0],
            to_port=deny_ports[1],
            priority=100,
            applies_to=["vm-1"],
            ordered=True,
        ))
    return NetworkInventory(resources=[resource], rules=rules)


def test_azure_matching_higher_priority_deny_suppresses_lateral_access():
    findings, _summary = analyze_network(
        _azure_lateral_inventory(deny_source="10.1.0.0/16")
    )

    assert not any(item.rule_id == "NET-SEGMENT-001" for item in findings)


def test_azure_deny_with_different_source_does_not_suppress_lateral_access():
    findings, _summary = analyze_network(
        _azure_lateral_inventory(deny_source="10.2.0.0/16")
    )

    assert any(item.rule_id == "NET-SEGMENT-001" for item in findings)


@pytest.mark.parametrize(
    ("firewall_id", "applies_to"),
    [("nsg-unattached", ["vm-1"]), ("nsg-1", ["vm-other"])],
)
def test_azure_deny_on_an_unrelated_layer_or_resource_does_not_suppress_allow(
    firewall_id, applies_to
):
    inventory = _azure_lateral_inventory(deny_source="10.1.0.0/16")
    deny = inventory.rules.pop()
    deny.firewall_id = firewall_id
    deny.applies_to = applies_to
    inventory.rules.append(deny)

    findings, _summary = analyze_network(inventory)

    assert any(item.rule_id == "NET-SEGMENT-001" for item in findings)


@pytest.mark.parametrize(
    ("allow_protocol", "deny_protocol", "deny_ports", "deny_destination"),
    [
        ("tcp", "udp", (0, 65535), None),
        ("tcp", "tcp", (22, 22), None),
        ("tcp", "tcp", (0, 65535), "10.2.0.0/16"),
    ],
)
def test_azure_unrelated_deny_scope_does_not_hide_custom_lateral_allow(
    allow_protocol, deny_protocol, deny_ports, deny_destination
):
    findings, _summary = analyze_network(_azure_lateral_inventory(
        allow_protocol=allow_protocol,
        deny_source="10.1.0.0/16",
        deny_protocol=deny_protocol,
        deny_ports=deny_ports,
        deny_destination=deny_destination,
    ))

    assert any(item.rule_id == "NET-SEGMENT-001" for item in findings)


def test_azure_custom_lateral_allow_is_detected_without_a_matching_deny():
    findings, _summary = analyze_network(_azure_lateral_inventory())

    finding = next(
        item for item in findings if item.rule_id == "NET-SEGMENT-001"
    )
    assert finding.evidence["firewall_rule"]["rule_id"] == "allow-internal"


def test_finding_consolidation_handles_a_large_indexed_workload():
    findings = []
    for index in range(1000):
        firewall_rule = {
            "firewall_id": f"firewall-{index}",
            "rule_id": f"rule-{index}",
            "direction": "ingress",
            "action": "allow",
            "source_cidrs": ["0.0.0.0/0"],
            "destination_cidrs": [],
            "protocol": "tcp",
            "ports": [0, 65535],
            "priority": 100,
        }
        findings.append(NetworkFinding(
            resource_id=f"vm-{index}",
            provider="GCP",
            severity="HIGH",
            rule_id="NET-FW-001",
            title="Broad Internet firewall rule",
            description="Broad inbound rule.",
            evidence={"firewall_rule": firewall_rule},
            remediation="Restrict the rule.",
        ))
        findings.append(NetworkFinding(
            resource_id=f"vm-{index}",
            provider="GCP",
            severity="CRITICAL",
            rule_id="NET-EXPOSURE-001",
            title="SSH exposed to the Internet",
            description="SSH is reachable.",
            evidence={
                "firewall_rule": firewall_rule,
                "port": 22,
                "network_interface_id": f"nic-{index}",
            },
            remediation="Restrict SSH.",
        ))

    consolidated = _consolidate_overlapping_findings(findings)

    assert len(consolidated) == 1000
    assert all(
        finding.severity == "CRITICAL"
        and len(finding.evidence["exposed_services"]) == 1
        for finding in consolidated
    )


def test_multi_interface_paths_do_not_mix_public_ip_and_firewall_context():
    resource = NetworkResource(
        "vm",
        "Azure",
        "vm-1",
        associated_ips=["198.51.100.20"],
        attributes={
            "network_interfaces": [{
                "network_interface_id": "nic-private",
                "network_id": "vnet-private",
                "subnet_id": "subnet-private",
                "associated_ips": ["198.51.100.20"],
                "security_rule_ids": ["nsg-closed"],
                "firewall_ids": ["nsg-closed"],
                "required_firewall_layers": {
                    "azure_nic_nsg": ["nsg-closed"],
                },
                "internet_route": False,
                "internet_route_path": [],
                "network_cidrs": ["10.0.2.0/24"],
            }, {
                "network_interface_id": "nic-public",
                "network_id": "vnet-public",
                "subnet_id": "subnet-public",
                "associated_ips": [],
                "security_rule_ids": ["nsg-open"],
                "firewall_ids": ["nsg-open"],
                "required_firewall_layers": {
                    "azure_nic_nsg": ["nsg-open"],
                },
                "internet_route": True,
                "internet_route_path": [{"next_hop": "Internet"}],
                "network_cidrs": ["10.0.1.0/24"],
            }],
        },
    )
    inventory = NetworkInventory(resources=[resource], rules=[SecurityRule(
        rule_id="allow-ssh",
        firewall_id="nsg-open",
        direction="ingress",
        action="allow",
        source_cidrs=["0.0.0.0/0"],
        protocol="tcp",
        from_port=22,
        to_port=22,
    )])

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 0
    assert not any(item.rule_id == "NET-EXPOSURE-001" for item in findings)


def test_gcp_hierarchical_rule_does_not_match_another_nics_vpc_cidr():
    network_a = "projects/project/global/networks/network-a"
    network_b = "projects/project/global/networks/network-b"
    policy_id = "organizations/123/firewallPolicies/policy"
    resource = NetworkResource(
        "compute_instance",
        "GCP",
        "vm-1",
        security_rule_ids=[policy_id],
        attributes={
            "network_cidrs": ["10.3.0.0/24", "10.4.0.0/24"],
            "network_interfaces": [{
                "network_interface_id": "nic-a",
                "network_id": network_a,
                "network_cidrs": ["10.3.0.0/24"],
                "security_rule_ids": [policy_id],
                "firewall_ids": [policy_id],
                "required_firewall_layers": {
                    "gcp_hierarchical_firewall": [policy_id],
                },
            }, {
                "network_interface_id": "nic-b",
                "network_id": network_b,
                "network_cidrs": ["10.4.0.0/24"],
                "security_rule_ids": [policy_id],
                "firewall_ids": [policy_id],
                "required_firewall_layers": {
                    "gcp_hierarchical_firewall": [policy_id],
                },
            }],
        },
    )
    rule = SecurityRule(
        rule_id="policy-rule-a",
        firewall_id=policy_id,
        direction="ingress",
        action="allow",
        source_cidrs=["10.4.0.0/24"],
        protocol="tcp",
        from_port=0,
        to_port=65535,
        priority=100,
        applies_to=["vm-1"],
        ordered=True,
        raw={"target_networks": [network_a]},
    )

    findings, _summary = analyze_network(
        NetworkInventory(resources=[resource], rules=[rule])
    )

    assert not any(item.rule_id == "NET-SEGMENT-001" for item in findings)


def test_multi_interface_finding_identifies_the_interface_with_the_public_path():
    resource = NetworkResource(
        "vm",
        "Azure",
        "vm-1",
        attributes={
            "network_interfaces": [{
                "network_interface_id": "nic-public",
                "associated_ips": ["198.51.100.21"],
                "security_rule_ids": ["nsg-open"],
                "required_firewall_layers": {"azure_nic_nsg": ["nsg-open"]},
                "internet_route": True,
                "internet_route_path": [{"next_hop": "Internet"}],
            }, {
                "network_interface_id": "nic-private",
                "associated_ips": [],
                "security_rule_ids": ["nsg-closed"],
                "required_firewall_layers": {"azure_nic_nsg": ["nsg-closed"]},
                "internet_route": False,
                "internet_route_path": [],
            }],
        },
    )
    inventory = NetworkInventory(resources=[resource], rules=[SecurityRule(
        rule_id="allow-ssh",
        firewall_id="nsg-open",
        direction="ingress",
        action="allow",
        source_cidrs=["0.0.0.0/0"],
        protocol="tcp",
        from_port=22,
        to_port=22,
    )])

    findings, summary = analyze_network(inventory)

    finding = next(
        item for item in findings if item.rule_id == "NET-EXPOSURE-001"
    )
    assert summary["publicly_exposed_resources"] == 1
    assert finding.evidence["network_interface_id"] == "nic-public"
    assert finding.evidence["public_ips"] == ["198.51.100.21"]

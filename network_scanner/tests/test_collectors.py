from types import SimpleNamespace

from network_scanner.analysis import analyze_network
from network_scanner.azure_collector import collect_azure_inventory
from network_scanner.collectors import collect_aws_inventory
from network_scanner.gcp_collector import collect_gcp_inventory


class FakePaginator:
    def __init__(self, response):
        self.response = response

    def paginate(self, **_kwargs):
        return [self.response]


class FakeEC2:
    def __init__(self, responses):
        self.responses = responses

    def get_paginator(self, operation):
        key = {
            "describe_vpcs": "Vpcs",
            "describe_subnets": "Subnets",
            "describe_route_tables": "RouteTables",
            "describe_security_groups": "SecurityGroups",
            "describe_network_acls": "NetworkAcls",
            "describe_instances": "Reservations",
            "describe_network_interfaces": "NetworkInterfaces",
            "describe_addresses": "Addresses",
            "describe_internet_gateways": "InternetGateways",
            "describe_nat_gateways": "NatGateways",
            "describe_vpc_peering_connections": "VpcPeeringConnections",
        }[operation]
        return FakePaginator({key: self.responses.get(key, [])})


class FakeELBv2:
    def __init__(self, load_balancers, listeners):
        self.load_balancers = load_balancers
        self.listeners = listeners

    def get_paginator(self, operation):
        if operation == "describe_load_balancers":
            return FakePaginator({"LoadBalancers": self.load_balancers})
        if operation == "describe_listeners":
            return FakeELBv2ListenerPaginator(self.listeners)
        raise AssertionError(f"Unexpected ELB operation: {operation}")


class FakeELBv2ListenerPaginator:
    def __init__(self, listeners):
        self.listeners = listeners

    def paginate(self, LoadBalancerArn=None, **_kwargs):
        listeners = self.listeners
        if isinstance(listeners, dict):
            listeners = listeners.get(LoadBalancerArn, [])
        return [{"Listeners": listeners}]


class FakeClassicELB:
    def __init__(self, load_balancers):
        self.load_balancers = load_balancers

    def get_paginator(self, operation):
        assert operation == "describe_load_balancers"
        return FakePaginator({"LoadBalancerDescriptions": self.load_balancers})


def _aws_load_balancer_inventory(
    load_balancers,
    listeners,
    security_groups=None,
    subnets=None,
    network_acls=None,
    instances=None,
    network_interfaces=None,
):
    subnets = subnets or [
        {"SubnetId": "subnet-a", "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24"},
        {"SubnetId": "subnet-b", "VpcId": "vpc-1", "CidrBlock": "10.0.2.0/24"},
    ]
    security_groups = security_groups or [{
        "GroupId": "sg-open",
        "GroupName": "open",
        "VpcId": "vpc-1",
        "IpPermissions": [{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
        "IpPermissionsEgress": [{
            "IpProtocol": "-1",
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    }]
    if network_acls is None:
        network_acls = [
            {
                "NetworkAclId": f"acl-{subnet['SubnetId']}",
                "VpcId": subnet["VpcId"],
                "Associations": [{"SubnetId": subnet["SubnetId"]}],
                "Entries": [
                    {
                        "RuleNumber": 100,
                        "Egress": False,
                        "RuleAction": "allow",
                        "Protocol": "-1",
                        "CidrBlock": "0.0.0.0/0",
                    },
                    {
                        "RuleNumber": 100,
                        "Egress": True,
                        "RuleAction": "allow",
                        "Protocol": "-1",
                        "CidrBlock": "0.0.0.0/0",
                    },
                ],
            }
            for subnet in subnets
        ]
    vpc_ids = {
        subnet["VpcId"] for subnet in subnets if subnet.get("VpcId")
    } | {
        load_balancer.get("VpcId")
        for load_balancer in load_balancers
        if load_balancer.get("VpcId")
    }
    ec2 = FakeEC2({
        "Vpcs": [
            {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16"}
            for vpc_id in sorted(vpc_ids)
        ],
        "Subnets": subnets,
        "RouteTables": [
            {
                "RouteTableId": f"rtb-{subnet['SubnetId']}",
                "VpcId": subnet["VpcId"],
                "Associations": [{"SubnetId": subnet["SubnetId"]}],
                "Routes": [{
                    "State": "active",
                    "DestinationCidrBlock": "0.0.0.0/0",
                    "GatewayId": "igw-fixture",
                }],
            }
            for subnet in subnets
        ],
        "SecurityGroups": security_groups,
        "NetworkAcls": network_acls,
        "Reservations": [{"Instances": instances or []}],
        "NetworkInterfaces": network_interfaces or [],
    })
    inventory = collect_aws_inventory(
        ec2,
        FakeELBv2(load_balancers, listeners),
    )
    return inventory, analyze_network(inventory)


def test_aws_collector_correlates_instance_route_sg_and_nacl():
    ec2 = FakeEC2({
        "Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}],
        "Subnets": [{
            "SubnetId": "subnet-1",
            "VpcId": "vpc-1",
            "CidrBlock": "10.0.1.0/24",
            "AvailabilityZone": "us-east-1a",
        }],
        "RouteTables": [{
            "RouteTableId": "rtb-1",
            "VpcId": "vpc-1",
            "Associations": [{"SubnetId": "subnet-1"}],
            "Routes": [{
                "State": "active",
                "DestinationCidrBlock": "0.0.0.0/0",
                "GatewayId": "igw-1",
            }],
        }],
        "SecurityGroups": [{
            "GroupId": "sg-1",
            "GroupName": "web",
            "VpcId": "vpc-1",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }],
        "Addresses": [{
            "AllocationId": "eipalloc-unattached",
            "PublicIp": "198.51.100.99",
        }],
        "NetworkAcls": [{
            "NetworkAclId": "acl-1",
            "VpcId": "vpc-1",
            "Associations": [{"SubnetId": "subnet-1"}],
            "Entries": [{
                "RuleNumber": 100,
                "Egress": False,
                "RuleAction": "allow",
                "Protocol": "-1",
                "CidrBlock": "0.0.0.0/0",
            }, {
                "RuleNumber": 100,
                "Egress": True,
                "RuleAction": "allow",
                "Protocol": "-1",
                "CidrBlock": "0.0.0.0/0",
            }],
        }],
        "Reservations": [{
            "Instances": [{
                "InstanceId": "i-1",
                "VpcId": "vpc-1",
                "SubnetId": "subnet-1",
                "PublicIpAddress": "198.51.100.40",
                "Placement": {"AvailabilityZone": "us-east-1a"},
                "State": {"Name": "running"},
                "Tags": [{"Key": "Name", "Value": "web"}],
            }],
        }],
        "NetworkInterfaces": [{
            "NetworkInterfaceId": "eni-1",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-1",
            "Attachment": {"InstanceId": "i-1"},
            "Groups": [{"GroupId": "sg-1"}],
            "PrivateIpAddresses": [],
        }, {
            "NetworkInterfaceId": "eni-unused",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-1",
            "Status": "available",
            "InterfaceType": "interface",
            "Groups": [],
            "PrivateIpAddresses": [],
        }],
    })

    inventory = collect_aws_inventory(ec2)
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == "i-1" and item.rule_id == "NET-EXPOSURE-001" for item in findings)
    unattached_interface = next(
        item for item in inventory.resources
        if item.resource_id == "eni-unused"
    )
    assert unattached_interface.attributes["attached"] is False
    assert any(
        item.resource_id == "eni-unused" and item.rule_id == "NET-ENI-001"
        for item in findings
    )
    assert not any(
        item.resource_id == "eni-1" and item.rule_id == "NET-ENI-001"
        for item in findings
    )
    unattached_ip = next(
        item for item in inventory.resources
        if item.resource_id == "eipalloc-unattached"
    )
    assert unattached_ip.attributes["attached"] is False
    assert any(
        item.resource_id == "eipalloc-unattached" and item.rule_id == "NET-IP-001"
        for item in findings
    )


def test_aws_multi_nic_instance_keeps_public_ip_and_route_context_separate():
    inventory = collect_aws_inventory(FakeEC2({
        "Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}],
        "Subnets": [{
            "SubnetId": "subnet-public",
            "VpcId": "vpc-1",
            "CidrBlock": "10.0.1.0/24",
        }, {
            "SubnetId": "subnet-private",
            "VpcId": "vpc-1",
            "CidrBlock": "10.0.2.0/24",
        }],
        "RouteTables": [{
            "RouteTableId": "rtb-public",
            "VpcId": "vpc-1",
            "Associations": [{"SubnetId": "subnet-public"}],
            "Routes": [{
                "State": "active",
                "DestinationCidrBlock": "0.0.0.0/0",
                "GatewayId": "igw-1",
            }],
        }, {
            "RouteTableId": "rtb-private",
            "VpcId": "vpc-1",
            "Associations": [{"SubnetId": "subnet-private"}],
            "Routes": [{
                "State": "active",
                "DestinationCidrBlock": "0.0.0.0/0",
                "NatGatewayId": "nat-1",
            }],
        }],
        "SecurityGroups": [{
            "GroupId": "sg-open",
            "GroupName": "open",
            "VpcId": "vpc-1",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }, {
            "GroupId": "sg-closed",
            "GroupName": "closed",
            "VpcId": "vpc-1",
            "IpPermissions": [],
        }],
        "Reservations": [{
            "Instances": [{
                "InstanceId": "i-multi",
                "VpcId": "vpc-1",
                "SubnetId": "subnet-public",
                "Placement": {"AvailabilityZone": "us-east-1a"},
                "State": {"Name": "running"},
            }],
        }],
        "NetworkInterfaces": [{
            "NetworkInterfaceId": "eni-public-route",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-public",
            "Attachment": {"InstanceId": "i-multi", "DeviceIndex": 0},
            "Groups": [{"GroupId": "sg-open"}],
            "PrivateIpAddresses": [],
        }, {
            "NetworkInterfaceId": "eni-public-ip",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-private",
            "Attachment": {"InstanceId": "i-multi", "DeviceIndex": 1},
            "Groups": [{"GroupId": "sg-closed"}],
            "PrivateIpAddresses": [{
                "PrivateIpAddress": "10.0.2.10",
                "Association": {"PublicIp": "198.51.100.62"},
            }],
        }],
    }))
    instance = next(
        item for item in inventory.resources if item.resource_id == "i-multi"
    )
    paths = {
        path["network_interface_id"]: path
        for path in instance.attributes["network_interfaces"]
    }
    findings, summary = analyze_network(inventory)

    assert paths["eni-public-route"]["internet_route"] is True
    assert paths["eni-public-route"]["associated_ips"] == []
    assert paths["eni-public-route"]["security_rule_ids"] == ["sg-open"]
    assert paths["eni-public-ip"]["internet_route"] is False
    assert paths["eni-public-ip"]["associated_ips"] == ["198.51.100.62"]
    assert paths["eni-public-ip"]["security_rule_ids"] == ["sg-closed"]
    assert summary["publicly_exposed_resources"] == 0
    assert not any(
        item.resource_id == "i-multi" and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_internet_facing_load_balancer_without_security_groups_is_analyzed():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/public/abc"
    inventory, (findings, summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "public",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": [],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
            "State": {"Code": "active"},
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
    )

    assert summary["publicly_exposed_resources"] == 1
    assert any(
        item.resource_id == arn and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_load_balancer_with_unresolved_nacl_association_is_incomplete():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/incomplete/one"
    inventory, (findings, summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "incomplete",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
        network_acls=[],
    )

    lb = next(item for item in inventory.resources if item.resource_id == arn)
    assert lb.attributes["network_analysis_incomplete"] is True
    assert any(arn in error and "network ACL" in error for error in inventory.coverage_errors)
    assert summary["publicly_exposed_resources"] == 0
    assert not any(
        item.resource_id == arn
        and item.rule_id in {"NET-EXPOSURE-001", "NET-EXPOSURE-002"}
        for item in findings
    )


def test_aws_load_balancer_exposure_uses_attached_security_group_and_listener():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/public/one"
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "public",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
    )

    ssh_rule = next(
        rule for rule in inventory.rules
        if rule.firewall_id == "sg-open" and rule.direction == "ingress"
    )
    assert arn in ssh_rule.applies_to
    finding = next(
        item for item in findings
        if item.resource_id == arn and item.rule_id == "NET-EXPOSURE-001"
    )
    assert finding.evidence["port"] == 22
    assert finding.evidence["firewall_rule"]["firewall_id"] == "sg-open"


def test_aws_load_balancer_does_not_report_security_group_port_without_listener():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/no-ssh"
    _inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "web",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 80, "Protocol": "HTTP"}]},
    )

    assert not any(
        item.resource_id == arn
        and item.rule_id in {"NET-EXPOSURE-001", "NET-EXPOSURE-002", "NET-PORT-001"}
        for item in findings
    )


def test_aws_load_balancer_uses_nacl_associated_with_its_subnet():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/nacl/a"
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "nacl",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
    )

    lb = next(item for item in inventory.resources if item.resource_id == arn)
    acl_ids = lb.attributes["required_firewall_layers"]["aws_network_acl"]
    assert acl_ids == ["acl-subnet-a"]
    assert all(
        arn in rule.applies_to
        for rule in inventory.rules
        if rule.firewall_id == "acl-subnet-a"
    )
    assert any(
        item.resource_id == arn and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_load_balancer_does_not_inherit_nacl_from_another_subnet_or_vpc():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/isolated/a"
    subnets = [
        {"SubnetId": "subnet-a", "VpcId": "vpc-a", "CidrBlock": "10.1.1.0/24"},
        {"SubnetId": "subnet-b", "VpcId": "vpc-b", "CidrBlock": "10.2.1.0/24"},
    ]
    network_acls = [
        {
            "NetworkAclId": "acl-a",
            "VpcId": "vpc-a",
            "Associations": [{"SubnetId": "subnet-a"}],
            "Entries": [
                {
                    "RuleNumber": 100,
                    "Egress": False,
                    "RuleAction": "allow",
                    "Protocol": "-1",
                    "CidrBlock": "0.0.0.0/0",
                },
                {
                    "RuleNumber": 100,
                    "Egress": True,
                    "RuleAction": "allow",
                    "Protocol": "-1",
                    "CidrBlock": "0.0.0.0/0",
                },
            ],
        },
        {
            "NetworkAclId": "acl-b",
            "VpcId": "vpc-b",
            "Associations": [{"SubnetId": "subnet-b"}],
            "Entries": [
                {
                    "RuleNumber": 100,
                    "Egress": False,
                    "RuleAction": "deny",
                    "Protocol": "-1",
                    "CidrBlock": "0.0.0.0/0",
                },
                {
                    "RuleNumber": 100,
                    "Egress": True,
                    "RuleAction": "allow",
                    "Protocol": "-1",
                    "CidrBlock": "0.0.0.0/0",
                },
            ],
        },
    ]
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "isolated",
            "Scheme": "internet-facing",
            "VpcId": "vpc-a",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
        security_groups=[{
            "GroupId": "sg-open",
            "GroupName": "open",
            "VpcId": "vpc-a",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }],
        subnets=subnets,
        network_acls=network_acls,
    )

    lb = next(item for item in inventory.resources if item.resource_id == arn)
    assert lb.attributes["required_firewall_layers"]["aws_network_acl"] == ["acl-a"]
    assert not any(
        rule.firewall_id == "acl-b" and arn in rule.applies_to
        for rule in inventory.rules
    )
    assert any(
        item.resource_id == arn and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_load_balancer_does_not_inherit_unattached_security_group_rules():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/attached/no-ssh"
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "attached",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-attached"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
        security_groups=[
            {
                "GroupId": "sg-attached",
                "GroupName": "attached",
                "VpcId": "vpc-1",
                "IpPermissions": [],
            },
            {
                "GroupId": "sg-unrelated",
                "GroupName": "unrelated",
                "VpcId": "vpc-1",
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }],
            },
        ],
    )

    assert not any(
        rule.firewall_id == "sg-unrelated" and arn in rule.applies_to
        for rule in inventory.rules
    )
    assert not any(
        item.resource_id == arn and item.rule_id.startswith("NET-EXPOSURE-")
        for item in findings
    )


def test_aws_load_balancer_applicability_preserves_ec2_instance_findings():
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shared/one"
    instance = {
        "InstanceId": "i-public",
        "VpcId": "vpc-1",
        "SubnetId": "subnet-a",
        "PublicIpAddress": "198.51.100.10",
        "State": {"Name": "running"},
    }
    interface = {
        "NetworkInterfaceId": "eni-public",
        "VpcId": "vpc-1",
        "SubnetId": "subnet-a",
        "Attachment": {"InstanceId": "i-public", "DeviceIndex": 0},
        "Groups": [{"GroupId": "sg-open"}],
        "PrivateIpAddresses": [{
            "PrivateIpAddress": "10.0.1.10",
            "Association": {"PublicIp": "198.51.100.10"},
        }],
    }
    base = {
        "security_groups": None,
        "instances": [instance],
        "network_interfaces": [interface],
    }
    _baseline_inventory, (baseline_findings, _summary) = _aws_load_balancer_inventory(
        [], {}, **base
    )
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        [{
            "LoadBalancerArn": arn,
            "LoadBalancerName": "shared",
            "Scheme": "internet-facing",
            "VpcId": "vpc-1",
            "SecurityGroups": ["sg-open"],
            "AvailabilityZones": [{"SubnetId": "subnet-a"}],
        }],
        {arn: [{"Port": 22, "Protocol": "TCP"}]},
        **base,
    )

    def instance_exposures(items):
        return sorted(
            (item.rule_id, item.severity, item.evidence)
            for item in items if item.resource_id == "i-public"
        )

    assert instance_exposures(findings) == instance_exposures(baseline_findings)
    ssh_rule = next(
        rule for rule in inventory.rules
        if rule.firewall_id == "sg-open" and rule.direction == "ingress"
    )
    assert set(ssh_rule.applies_to) == {"i-public", arn}


def test_aws_multiple_load_balancers_sharing_security_group_are_correlated():
    lb_a = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shared/a"
    lb_b = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shared/b"
    load_balancers = [{
        "LoadBalancerArn": arn,
        "LoadBalancerName": name,
        "Scheme": "internet-facing",
        "VpcId": "vpc-1",
        "SecurityGroups": ["sg-shared"],
        "AvailabilityZones": [{"SubnetId": subnet_id}],
    } for arn, name, subnet_id in (
        (lb_a, "shared-a", "subnet-a"),
        (lb_b, "shared-b", "subnet-b"),
    )]
    inventory, (findings, _summary) = _aws_load_balancer_inventory(
        load_balancers,
        {
            lb_a: [{"Port": 80, "Protocol": "HTTP"}],
            lb_b: [{"Port": 443, "Protocol": "HTTPS"}],
        },
        security_groups=[{
            "GroupId": "sg-shared",
            "GroupName": "shared",
            "VpcId": "vpc-1",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }],
    )

    shared_rule = next(
        rule for rule in inventory.rules
        if rule.firewall_id == "sg-shared" and rule.direction == "ingress"
    )
    assert set(shared_rule.applies_to) == {lb_a, lb_b}
    assert {
        item.resource_id for item in findings
        if item.rule_id in {"NET-EXPOSURE-001", "NET-EXPOSURE-002"}
    } >= {lb_a, lb_b}


def test_aws_classic_load_balancer_listener_is_analyzed():
    inventory = collect_aws_inventory(
        FakeEC2({}),
        elb_client=FakeClassicELB([{
            "LoadBalancerName": "classic-public",
            "DNSName": "classic-public.example",
            "Scheme": "internet-facing",
            "ListenerDescriptions": [{
                "Listener": {
                    "LoadBalancerPort": 22,
                    "Protocol": "TCP",
                },
            }],
            "SecurityGroups": [],
            "Subnets": [],
        }]),
    )

    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(
        item.resource_id == "classic-public"
        and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_classic_load_balancer_uses_attached_security_group_and_subnet_nacl():
    inventory = collect_aws_inventory(
        FakeEC2({
            "Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}],
            "Subnets": [{
                "SubnetId": "subnet-a",
                "VpcId": "vpc-1",
                "CidrBlock": "10.0.1.0/24",
            }],
            "SecurityGroups": [{
                "GroupId": "sg-open",
                "GroupName": "open",
                "VpcId": "vpc-1",
                "IpPermissions": [{
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }],
            }],
            "NetworkAcls": [{
                "NetworkAclId": "acl-a",
                "VpcId": "vpc-1",
                "Associations": [{"SubnetId": "subnet-a"}],
                "Entries": [
                    {
                        "RuleNumber": 100,
                        "Egress": False,
                        "RuleAction": "allow",
                        "Protocol": "-1",
                        "CidrBlock": "0.0.0.0/0",
                    },
                    {
                        "RuleNumber": 100,
                        "Egress": True,
                        "RuleAction": "allow",
                        "Protocol": "-1",
                        "CidrBlock": "0.0.0.0/0",
                    },
                ],
            }],
        }),
        elb_client=FakeClassicELB([{
            "LoadBalancerName": "classic-public",
            "VPCId": "vpc-1",
            "Scheme": "internet-facing",
            "Subnets": ["subnet-a"],
            "SecurityGroups": ["sg-open"],
            "ListenerDescriptions": [{
                "Listener": {
                    "LoadBalancerPort": 22,
                    "Protocol": "TCP",
                },
            }],
        }]),
    )
    findings, _summary = analyze_network(inventory)

    lb = next(
        item for item in inventory.resources
        if item.resource_id == "classic-public"
    )
    assert lb.attributes["required_firewall_layers"]["aws_network_acl"] == ["acl-a"]
    assert all(
        "classic-public" in rule.applies_to
        for rule in inventory.rules
        if rule.firewall_id in {"sg-open", "acl-a"}
    )
    assert any(
        item.resource_id == "classic-public"
        and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_aws_collector_keeps_active_vpc_peering_in_inventory():
    inventory = collect_aws_inventory(FakeEC2({
        "VpcPeeringConnections": [{
            "VpcPeeringConnectionId": "pcx-1",
            "Status": {"Code": "active"},
            "RequesterVpcInfo": {"VpcId": "vpc-1"},
            "AccepterVpcInfo": {"VpcId": "vpc-2"},
        }],
    }))

    peering = next(item for item in inventory.resources if item.resource_type == "peering")
    assert peering.resource_id == "pcx-1"
    assert peering.attributes["peer_network_id"] == "vpc-2"


def test_azure_collector_maps_public_vm_and_nsg_rule():
    subnet_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/public"
    vnet_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/vnet"
    nsg_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkSecurityGroups/nsg"
    public_ip_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/publicIPAddresses/ip"
    nic_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/nic"
    vm_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Compute/virtualMachines/vm"

    compute = SimpleNamespace(virtual_machines=SimpleNamespace(list_all=lambda: [{
        "id": vm_id,
        "name": "vm",
        "location": "eastus",
        "network_profile": {"network_interfaces": [{"id": nic_id}]},
    }]))
    network = SimpleNamespace(
        network_interfaces=SimpleNamespace(list_all=lambda: [{
            "id": nic_id,
            "location": "eastus",
            "network_security_group": {"id": nsg_id},
            "ip_configurations": [{
                "subnet": {"id": subnet_id},
                "public_ip_address": {"id": public_ip_id},
            }],
        }]),
        public_ip_addresses=SimpleNamespace(list_all=lambda: [{
            "id": public_ip_id,
            "name": "ip",
            "ip_address": "198.51.100.41",
        }, {
            "id": f"{public_ip_id}-unattached",
            "name": "unattached",
            "ip_address": "198.51.100.99",
        }]),
        public_ip_prefixes=SimpleNamespace(list_all=lambda: []),
        virtual_networks=SimpleNamespace(list_all=lambda: [{
            "id": vnet_id,
            "name": "vnet",
            "location": "eastus",
            "address_space": {"address_prefixes": ["10.1.0.0/16"]},
            "subnets": [{
                "id": subnet_id,
                "name": "public",
                "address_prefix": "10.1.1.0/24",
                "route_table": {"id": "route-table"},
                "network_security_group": {"id": nsg_id},
            }],
        }]),
        route_tables=SimpleNamespace(list_all=lambda: [{
            "id": "route-table",
            "routes": [{
                "address_prefix": "0.0.0.0/0",
                "next_hop_type": "Internet",
            }],
        }]),
        network_security_groups=SimpleNamespace(list_all=lambda: [{
            "id": nsg_id,
            "security_rules": [{
                "id": "allow-ssh",
                "name": "allow-ssh",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "Internet",
                "destination_port_range": "22",
                "protocol": "Tcp",
                "priority": 100,
            }, {
                "id": "allow-internal-all",
                "name": "allow-internal-all",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "10.1.0.0/16",
                "destination_port_range": "*",
                "protocol": "*",
                "priority": 200,
            }],
            "default_security_rules": [{
                "id": "Default/AllowVnetInBound",
                "name": "AllowVnetInBound",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "VirtualNetwork",
                "destination_port_range": "*",
                "protocol": "*",
                "priority": 65000,
            }],
        }]),
        azure_firewalls=SimpleNamespace(list_all=lambda: []),
        firewall_policies=SimpleNamespace(list_all=lambda: []),
        firewall_policy_rule_collection_groups=SimpleNamespace(list=lambda *_args: []),
        load_balancers=SimpleNamespace(list_all=lambda: []),
        application_gateways=SimpleNamespace(list_all=lambda: []),
        virtual_network_gateways=SimpleNamespace(list=lambda *_args: []),
        express_route_circuits=SimpleNamespace(list_all=lambda: []),
    )

    inventory = collect_azure_inventory("subscription", {"compute": compute, "network": network})
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == vm_id and item.rule_id == "NET-EXPOSURE-001" for item in findings)
    assert any(
        item.resource_id == f"{public_ip_id}-unattached"
        and item.rule_id == "NET-IP-001"
        for item in findings
    )
    lateral_findings = [
        item for item in findings if item.rule_id == "NET-SEGMENT-001"
    ]
    assert len(lateral_findings) == 1
    assert lateral_findings[0].evidence["firewall_rule"]["rule_id"] == "allow-internal-all"
    default_rule = next(
        rule for rule in inventory.rules if rule.rule_id == "Default/AllowVnetInBound"
    )
    assert default_rule.raw["default_rule"] is True


def test_azure_multi_nic_instance_keeps_nsg_and_subnet_paths_separate():
    vnet_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/vnet"
    public_subnet_id = f"{vnet_id}/subnets/public"
    private_subnet_id = f"{vnet_id}/subnets/private"
    open_nsg_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkSecurityGroups/open"
    closed_nsg_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkSecurityGroups/closed"
    public_nic_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/nic-public-route"
    private_nic_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/nic-public-ip"
    public_ip_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/publicIPAddresses/ip"
    vm_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Compute/virtualMachines/vm"
    compute = SimpleNamespace(virtual_machines=SimpleNamespace(list_all=lambda: [{
        "id": vm_id,
        "name": "vm",
        "location": "eastus",
        "network_profile": {"network_interfaces": [
            {"id": public_nic_id},
            {"id": private_nic_id},
        ]},
    }]))
    network = SimpleNamespace(
        network_interfaces=SimpleNamespace(list_all=lambda: [{
            "id": public_nic_id,
            "location": "eastus",
            "network_security_group": {"id": open_nsg_id},
            "ip_configurations": [{"subnet": {"id": public_subnet_id}}],
        }, {
            "id": private_nic_id,
            "location": "eastus",
            "network_security_group": {"id": closed_nsg_id},
            "ip_configurations": [{
                "subnet": {"id": private_subnet_id},
                "public_ip_address": {"id": public_ip_id},
            }],
        }]),
        public_ip_addresses=SimpleNamespace(list_all=lambda: [{
            "id": public_ip_id,
            "name": "ip",
            "ip_address": "198.51.100.63",
        }]),
        public_ip_prefixes=SimpleNamespace(list_all=lambda: []),
        virtual_networks=SimpleNamespace(list_all=lambda: [{
            "id": vnet_id,
            "name": "vnet",
            "location": "eastus",
            "address_space": {"address_prefixes": ["10.5.0.0/16"]},
            "subnets": [{
                "id": public_subnet_id,
                "name": "public",
                "address_prefix": "10.5.1.0/24",
                "route_table": {"id": "rt-public"},
            }, {
                "id": private_subnet_id,
                "name": "private",
                "address_prefix": "10.5.2.0/24",
                "route_table": {"id": "rt-private"},
            }],
        }]),
        route_tables=SimpleNamespace(list_all=lambda: [{
            "id": "rt-public",
            "routes": [{
                "address_prefix": "0.0.0.0/0",
                "next_hop_type": "Internet",
            }],
        }, {
            "id": "rt-private",
            "routes": [{
                "address_prefix": "0.0.0.0/0",
                "next_hop_type": "VirtualAppliance",
            }],
        }]),
        network_security_groups=SimpleNamespace(list_all=lambda: [{
            "id": open_nsg_id,
            "security_rules": [{
                "id": "allow-ssh",
                "name": "allow-ssh",
                "direction": "Inbound",
                "access": "Allow",
                "source_address_prefix": "Internet",
                "destination_port_range": "22",
                "protocol": "Tcp",
                "priority": 100,
            }],
            "default_security_rules": [],
        }, {
            "id": closed_nsg_id,
            "security_rules": [],
            "default_security_rules": [],
        }]),
        azure_firewalls=SimpleNamespace(list_all=lambda: []),
        firewall_policies=SimpleNamespace(list_all=lambda: []),
        firewall_policy_rule_collection_groups=SimpleNamespace(list=lambda *_args: []),
        load_balancers=SimpleNamespace(list_all=lambda: []),
        application_gateways=SimpleNamespace(list_all=lambda: []),
        virtual_network_gateways=SimpleNamespace(list=lambda *_args: []),
        express_route_circuits=SimpleNamespace(list_all=lambda: []),
    )

    inventory = collect_azure_inventory("subscription", {
        "compute": compute, "network": network,
    })
    instance = next(
        item for item in inventory.resources if item.resource_id == vm_id
    )
    paths = {
        path["network_interface_id"]: path
        for path in instance.attributes["network_interfaces"]
    }
    findings, summary = analyze_network(inventory)

    assert paths[public_nic_id.lower()]["subnet_id"] == public_subnet_id
    assert paths[public_nic_id.lower()]["internet_route"] is True
    assert paths[public_nic_id.lower()]["associated_ips"] == []
    assert paths[public_nic_id.lower()]["security_rule_ids"] == [open_nsg_id.lower()]
    assert paths[private_nic_id.lower()]["subnet_id"] == private_subnet_id
    assert paths[private_nic_id.lower()]["internet_route"] is False
    assert paths[private_nic_id.lower()]["associated_ips"] == ["198.51.100.63"]
    assert paths[private_nic_id.lower()]["security_rule_ids"] == [closed_nsg_id.lower()]
    assert summary["publicly_exposed_resources"] == 0
    assert not any(
        item.resource_id == vm_id and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def test_azure_outbound_nsg_destination_is_analyzed_as_egress():
    nsg_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkSecurityGroups/nsg"
    subnet_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/private"
    nic_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/nic"
    vm_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Compute/virtualMachines/vm"

    compute = SimpleNamespace(virtual_machines=SimpleNamespace(list_all=lambda: [{
        "id": vm_id,
        "name": "vm",
        "network_profile": {"network_interfaces": [{"id": nic_id}]},
    }]))
    network = SimpleNamespace(
        network_interfaces=SimpleNamespace(list_all=lambda: [{
            "id": nic_id,
            "network_security_group": {"id": nsg_id},
            "ip_configurations": [{"subnet": {"id": subnet_id}}],
        }]),
        public_ip_addresses=SimpleNamespace(list_all=lambda: []),
        public_ip_prefixes=SimpleNamespace(list_all=lambda: []),
        virtual_networks=SimpleNamespace(list_all=lambda: [{
            "id": subnet_id.rsplit("/subnets/", 1)[0],
            "name": "vnet",
            "address_space": {"address_prefixes": ["10.0.0.0/16"]},
            "subnets": [{
                "id": subnet_id,
                "name": "private",
                "address_prefix": "10.0.1.0/24",
            }],
        }]),
        route_tables=SimpleNamespace(list_all=lambda: []),
        network_security_groups=SimpleNamespace(list_all=lambda: [{
            "id": nsg_id,
            "security_rules": [{
                "id": f"{nsg_id}/securityRules/allow-internet",
                "name": "allow-internet",
                "direction": "Outbound",
                "access": "Allow",
                "source_address_prefix": "VirtualNetwork",
                "destination_address_prefix": "Internet",
                "destination_port_range": "*",
                "protocol": "*",
                "priority": 100,
            }],
            "default_security_rules": [],
        }]),
        azure_firewalls=SimpleNamespace(list_all=lambda: []),
        firewall_policies=SimpleNamespace(list_all=lambda: []),
        firewall_policy_rule_collection_groups=SimpleNamespace(list=lambda *_args: []),
        load_balancers=SimpleNamespace(list_all=lambda: []),
        application_gateways=SimpleNamespace(list_all=lambda: []),
        virtual_network_gateways=SimpleNamespace(list=lambda *_args: []),
        express_route_circuits=SimpleNamespace(list_all=lambda: []),
    )

    inventory = collect_azure_inventory("subscription", {
        "compute": compute, "network": network,
    })
    findings, _summary = analyze_network(inventory)

    assert any(
        item.resource_id == vm_id and item.rule_id == "NET-EGRESS-001"
        for item in findings
    )


def test_azure_public_load_balancer_inbound_nat_rule_is_scanned():
    public_ip_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/publicIPAddresses/ip"
    load_balancer_id = "/subscriptions/test/resourceGroups/net/providers/Microsoft.Network/loadBalancers/lb"
    compute = SimpleNamespace(virtual_machines=SimpleNamespace(list_all=lambda: []))
    network = SimpleNamespace(
        network_interfaces=SimpleNamespace(list_all=lambda: []),
        public_ip_addresses=SimpleNamespace(list_all=lambda: [{
            "id": public_ip_id, "ip_address": "198.51.100.42",
        }]),
        public_ip_prefixes=SimpleNamespace(list_all=lambda: []),
        virtual_networks=SimpleNamespace(list_all=lambda: []),
        route_tables=SimpleNamespace(list_all=lambda: []),
        network_security_groups=SimpleNamespace(list_all=lambda: []),
        azure_firewalls=SimpleNamespace(list_all=lambda: []),
        firewall_policies=SimpleNamespace(list_all=lambda: []),
        firewall_policy_rule_collection_groups=SimpleNamespace(list=lambda *_args: []),
        load_balancers=SimpleNamespace(list_all=lambda: [{
            "id": load_balancer_id,
            "frontend_ip_configurations": [{
                "public_ip_address": {"id": public_ip_id},
            }],
            "inbound_nat_rules": [{
                "name": "admin-rdp",
                "protocol": "Tcp",
                "frontend_port": 3389,
                "backend_port": 3389,
            }],
        }]),
        application_gateways=SimpleNamespace(list_all=lambda: []),
        virtual_network_gateways=SimpleNamespace(list=lambda *_args: []),
        express_route_circuits=SimpleNamespace(list_all=lambda: []),
    )

    inventory = collect_azure_inventory("subscription", {
        "compute": compute, "network": network,
    })
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(
        item.resource_id == load_balancer_id and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


class FakeGCPClient:
    def __init__(self, items, resource_key=None):
        self.items = items
        self.resource_key = resource_key

    def list(self, request):
        assert request["project"] == "project"
        return self.items

    def aggregated_list(self, request):
        assert request["project"] == "project"
        return SimpleNamespace(items={
            "scope": {self.resource_key: self.items},
        })


class FakeGCPPolicyClient:
    def __init__(self, policies):
        self.policies = policies

    def list(self, request):
        assert request["parent_id"] == "organizations/123"
        return self.policies


def _gcp_multi_nic_clients(
    firewalls=None, policy=None, public_instances=False, include_second_instance=False
):
    network_a = "https://compute.googleapis.com/compute/v1/projects/project/global/networks/network-a"
    network_b = "https://compute.googleapis.com/compute/v1/projects/project/global/networks/network-b"
    subnet_a = "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/subnetworks/subnet-a"
    subnet_b = "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/subnetworks/subnet-b"
    instance_a = "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a/instances/vm-a"
    instance_b = "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a/instances/vm-b"

    def make_instance(instance_url, interfaces):
        return {
            "self_link": instance_url,
            "name": instance_url.rsplit("/", 1)[-1],
            "status": "RUNNING",
            "zone": "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a",
            "network_interfaces": interfaces,
            "tags": {"items": ["web"]},
            "service_accounts": [{"email": "vm-sa@project.iam.gserviceaccount.com"}],
        }

    instance_a_interfaces = [{
        "name": "nic0",
        "network": network_a,
        "subnetwork": subnet_a,
        "access_configs": [{
            "nat_ip": "198.51.100.51",
        }] if public_instances else [],
    }, {
        "name": "nic1",
        "network": network_b,
        "subnetwork": subnet_b,
    }]
    instances = [make_instance(instance_a, instance_a_interfaces)]
    if include_second_instance:
        instances.append(make_instance(instance_b, [{
            "name": "nic0",
            "network": network_b,
            "subnetwork": subnet_b,
            "access_configs": [{
                "nat_ip": "198.51.100.52",
            }] if public_instances else [],
        }]))

    routes = []
    if public_instances:
        routes = [{
            "name": f"default-{network_name}",
            "network": network_url,
            "dest_range": "0.0.0.0/0",
            "next_hop_gateway": "projects/project/global/gateways/default-internet-gateway",
        } for network_name, network_url in (
            ("a", network_a), ("b", network_b),
        )]
    clients = {
        "instances": FakeGCPClient(instances, "instances"),
        "networks": FakeGCPClient([
            {"self_link": network_a, "name": "network-a"},
            {"self_link": network_b, "name": "network-b"},
        ]),
        "subnetworks": FakeGCPClient([{
            "self_link": subnet_a,
            "name": "subnet-a",
            "network": network_a,
            "region": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1",
            "ip_cidr_range": "10.3.0.0/24",
        }, {
            "self_link": subnet_b,
            "name": "subnet-b",
            "network": network_b,
            "region": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1",
            "ip_cidr_range": "10.4.0.0/24",
        }], "subnetworks"),
        "routes": FakeGCPClient(routes),
        "firewalls": FakeGCPClient(firewalls or []),
        "addresses": FakeGCPClient([], "addresses"),
        "forwarding_rules": FakeGCPClient([], "forwarding_rules"),
        "routers": FakeGCPClient([], "routers"),
    }
    if policy is not None:
        clients["firewall_policies"] = FakeGCPPolicyClient([policy])
    return clients, {
        "network_a": network_a,
        "network_b": network_b,
        "instance_a": instance_a,
        "instance_b": instance_b,
    }


def _gcp_hierarchical_policy(rule):
    return {
        "self_link": (
            "https://compute.googleapis.com/compute/v1/organizations/123/"
            "firewallPolicies/policy"
        ),
        "name": "policy",
        "associations": [{
            "attachment_target": "organizations/123",
            "priority": 100,
        }],
        "rules": [rule],
    }


def test_gcp_collector_maps_public_instance_firewall_and_route():
    network_url = "https://compute.googleapis.com/compute/v1/projects/project/global/networks/net"
    subnet_url = "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/subnetworks/subnet"
    vm_url = "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a/instances/vm"
    firewall_url = "https://compute.googleapis.com/compute/v1/projects/project/global/firewalls/ssh"
    clients = {
        "instances": FakeGCPClient([{
            "self_link": vm_url,
            "name": "vm",
            "status": "RUNNING",
            "zone": "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a",
            "network_interfaces": [{
                "network": network_url,
                "subnetwork": subnet_url,
                "access_configs": [{"nat_i_p": "198.51.100.42"}],
            }],
            "tags": {"items": ["web"]},
        }], "instances"),
        "networks": FakeGCPClient([{"self_link": network_url, "name": "net"}]),
        "subnetworks": FakeGCPClient([{
            "self_link": subnet_url,
            "name": "subnet",
            "network": network_url,
            "region": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1",
            "ip_cidr_range": "10.2.0.0/24",
        }], "subnetworks"),
        "routes": FakeGCPClient([{
            "name": "default",
            "network": network_url,
            "dest_range": "0.0.0.0/0",
            "next_hop_gateway": "https://compute.googleapis.com/compute/v1/projects/project/global/gateways/default-internet-gateway",
        }]),
        "firewalls": FakeGCPClient([{
            "self_link": firewall_url,
            "name": "ssh",
            "network": network_url,
            "direction": "INGRESS",
            "priority": 1000,
            "source_ranges": ["0.0.0.0/0"],
            "target_tags": ["web"],
            "allowed": [{"ip_protocol": "tcp", "ports": ["22"]}],
        }]),
        "addresses": FakeGCPClient([{
            "self_link": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/addresses/unused",
            "name": "unused",
            "address": "198.51.100.80",
            "status": "RESERVED",
            "users": [],
            "address_type": "EXTERNAL",
        }, {
            "self_link": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/addresses/internal",
            "name": "internal",
            "address": "10.2.0.80",
            "status": "RESERVED",
            "users": [],
            "address_type": "INTERNAL",
        }], "addresses"),
        "forwarding_rules": FakeGCPClient([], "forwarding_rules"),
        "routers": FakeGCPClient([], "routers"),
    }

    inventory = collect_gcp_inventory("project", clients)
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == vm_url and item.rule_id == "NET-EXPOSURE-001" for item in findings)
    assert any(
        item.resource_id.endswith("/addresses/unused")
        and item.rule_id == "NET-IP-001"
        for item in findings
    )
    external_address = next(
        item for item in inventory.resources
        if item.resource_id.endswith("/addresses/unused")
    )
    internal_address = next(
        item for item in inventory.resources
        if item.resource_id.endswith("/addresses/internal")
    )
    assert external_address.resource_type == "public_ip"
    assert external_address.attributes["allocation_type"] == "EXTERNAL"
    assert internal_address.resource_type == "ip_address"
    assert internal_address.attributes["allocation_type"] == "INTERNAL"
    assert not any(
        item.resource_id.endswith("/addresses/internal")
        and item.rule_id == "NET-IP-001"
        for item in findings
    )


def test_gcp_multi_nic_instance_keeps_network_routes_and_firewalls_separate():
    network_a = "https://compute.googleapis.com/compute/v1/projects/project/global/networks/public"
    network_b = "https://compute.googleapis.com/compute/v1/projects/project/global/networks/private"
    subnet_a = "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/subnetworks/public"
    subnet_b = "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1/subnetworks/private"
    vm_url = "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a/instances/vm"
    firewall_url = "https://compute.googleapis.com/compute/v1/projects/project/global/firewalls/public-ssh"
    inventory = collect_gcp_inventory("project", {
        "instances": FakeGCPClient([{
            "self_link": vm_url,
            "name": "vm",
            "status": "RUNNING",
            "zone": "https://compute.googleapis.com/compute/v1/projects/project/zones/us-central1-a",
            "network_interfaces": [{
                "network": network_a,
                "subnetwork": subnet_a,
            }, {
                "network": network_b,
                "subnetwork": subnet_b,
                "access_configs": [{"nat_ip": "198.51.100.61"}],
            }],
            "tags": {"items": ["web"]},
        }], "instances"),
        "networks": FakeGCPClient([
            {"self_link": network_a, "name": "public"},
            {"self_link": network_b, "name": "private"},
        ]),
        "subnetworks": FakeGCPClient([{
            "self_link": subnet_a,
            "name": "public",
            "network": network_a,
            "region": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1",
            "ip_cidr_range": "10.3.0.0/24",
        }, {
            "self_link": subnet_b,
            "name": "private",
            "network": network_b,
            "region": "https://compute.googleapis.com/compute/v1/projects/project/regions/us-central1",
            "ip_cidr_range": "10.4.0.0/24",
        }], "subnetworks"),
        "routes": FakeGCPClient([{
            "name": "public-default",
            "network": network_a,
            "dest_range": "0.0.0.0/0",
            "next_hop_gateway": "projects/project/global/gateways/default-internet-gateway",
        }]),
        "firewalls": FakeGCPClient([{
            "self_link": firewall_url,
            "name": "public-ssh",
            "network": network_a,
            "direction": "INGRESS",
            "priority": 1000,
            "source_ranges": ["0.0.0.0/0"],
            "target_tags": ["web"],
            "allowed": [{"ip_protocol": "tcp", "ports": ["22"]}],
        }]),
        "addresses": FakeGCPClient([], "addresses"),
        "forwarding_rules": FakeGCPClient([], "forwarding_rules"),
        "routers": FakeGCPClient([], "routers"),
    })

    instance = next(
        item for item in inventory.resources if item.resource_id == vm_url
    )
    paths = {
        path["network_id"]: path
        for path in instance.attributes["network_interfaces"]
    }
    findings, summary = analyze_network(inventory)

    assert paths[network_a]["subnet_id"] == subnet_a
    assert paths[network_a]["internet_route"] is True
    assert paths[network_a]["firewall_ids"] == [firewall_url]
    assert paths[network_a]["associated_ips"] == []
    assert paths[network_b]["subnet_id"] == subnet_b
    assert paths[network_b]["internet_route"] is False
    assert paths[network_b]["firewall_ids"] == []
    assert paths[network_b]["associated_ips"] == ["198.51.100.61"]
    assert summary["publicly_exposed_resources"] == 0
    assert not any(
        item.resource_id == vm_url and item.rule_id == "NET-EXPOSURE-001"
        for item in findings
    )


def _hierarchical_rule(source_cidr, target_resources=None, target_accounts=None):
    rule = {
        "rule_name": "allow-internal",
        "priority": 100,
        "direction": "INGRESS",
        "action": "allow",
        "match": {
            "src_ip_ranges": [source_cidr],
            "layer4_configs": [{"ip_protocol": "tcp"}],
        },
    }
    if target_resources is not None:
        rule["target_resources"] = target_resources
    if target_accounts is not None:
        rule["target_service_accounts"] = target_accounts
    return rule


def test_gcp_hierarchical_rule_does_not_use_another_nics_vpc_cidr():
    clients, ids = _gcp_multi_nic_clients()
    policy = _gcp_hierarchical_policy(_hierarchical_rule(
        "10.4.0.0/24",
        target_resources=[ids["network_a"]],
        target_accounts=["vm-sa@project.iam.gserviceaccount.com"],
    ))
    clients["firewall_policies"] = FakeGCPPolicyClient([policy])

    inventory = collect_gcp_inventory(
        "project", clients, organization_id="123"
    )
    findings, _summary = analyze_network(inventory)

    assert not any(item.rule_id == "NET-SEGMENT-001" for item in findings)
    instance = next(
        item for item in inventory.resources
        if item.resource_id == ids["instance_a"]
    )
    rule = next(
        item for item in inventory.rules
        if item.firewall_id == policy["self_link"]
    )
    assert rule.applies_to == [ids["instance_a"]]
    assert {
        path["network_id"]: path["required_firewall_layers"]
        for path in instance.attributes["network_interfaces"]
    }[ids["network_a"]]["gcp_hierarchical_firewall"] == [policy["self_link"]]


def test_gcp_hierarchical_rule_still_finds_applicable_lateral_access():
    clients, ids = _gcp_multi_nic_clients()
    policy = _gcp_hierarchical_policy(_hierarchical_rule(
        "10.3.0.0/24",
        target_resources=[ids["network_a"]],
        target_accounts=["vm-sa@project.iam.gserviceaccount.com"],
    ))
    clients["firewall_policies"] = FakeGCPPolicyClient([policy])

    inventory = collect_gcp_inventory(
        "project", clients, organization_id="123"
    )
    findings, _summary = analyze_network(inventory)

    finding = next(
        item for item in findings if item.rule_id == "NET-SEGMENT-001"
    )
    assert finding.resource_id == ids["instance_a"]
    assert finding.evidence["network_interface_id"] == "nic0"


def test_gcp_hierarchical_policy_rule_not_targeting_instance_is_not_applied():
    clients, ids = _gcp_multi_nic_clients()
    policy_rule = _hierarchical_rule(
        "0.0.0.0/0",
        target_resources=[ids["network_a"]],
        target_accounts=["different-sa@project.iam.gserviceaccount.com"],
    )
    policy_rule["match"]["layer4_configs"] = [{"ip_protocol": "*"}]
    policy = _gcp_hierarchical_policy(policy_rule)
    clients["firewall_policies"] = FakeGCPPolicyClient([policy])

    inventory = collect_gcp_inventory(
        "project", clients, organization_id="123"
    )
    findings, _summary = analyze_network(inventory)

    rule = next(
        item for item in inventory.rules
        if item.firewall_id == policy["self_link"]
    )
    assert rule.applies_to == []
    assert not any(
        item.resource_id == policy["self_link"]
        and item.rule_id in {"NET-FW-001", "NET-PORT-001", "NET-SEGMENT-001"}
        for item in findings
    )


def test_gcp_hierarchical_rule_without_explicit_targets_applies_at_org_scope():
    clients, ids = _gcp_multi_nic_clients()
    policy = _gcp_hierarchical_policy(_hierarchical_rule("10.3.0.0/24"))
    clients["firewall_policies"] = FakeGCPPolicyClient([policy])

    inventory = collect_gcp_inventory(
        "project", clients, organization_id="123"
    )
    findings, _summary = analyze_network(inventory)

    rule = next(
        item for item in inventory.rules
        if item.firewall_id == policy["self_link"]
    )
    assert rule.applies_to == [ids["instance_a"]]
    assert any(item.rule_id == "NET-SEGMENT-001" for item in findings)


def test_gcp_unresolved_secure_tag_target_is_reported_as_coverage_gap():
    clients, ids = _gcp_multi_nic_clients()
    policy_rule = _hierarchical_rule(
        "10.3.0.0/24",
        target_resources=[ids["network_a"]],
    )
    policy_rule["target_secure_tags"] = [{"name": "tagValues/123"}]
    policy = _gcp_hierarchical_policy(policy_rule)
    clients["firewall_policies"] = FakeGCPPolicyClient([policy])

    inventory = collect_gcp_inventory(
        "project", clients, organization_id="123"
    )
    findings, _summary = analyze_network(inventory)
    instance = next(
        item for item in inventory.resources
        if item.resource_id == ids["instance_a"]
    )
    paths = {
        path["network_id"]: path
        for path in instance.attributes["network_interfaces"]
    }

    assert any("secure-tag targets" in error for error in inventory.coverage_errors)
    assert paths[ids["network_a"]]["network_analysis_incomplete"] is True
    assert not any(item.rule_id == "NET-SEGMENT-001" for item in findings)


def test_gcp_firewall_targeting_and_broad_findings_use_applicable_instances():
    network_a = (
        "https://compute.googleapis.com/compute/v1/projects/project/"
        "global/networks/network-a"
    )
    clients, ids = _gcp_multi_nic_clients(
        firewalls=[{
            "self_link": (
                "https://compute.googleapis.com/compute/v1/projects/project/"
                "global/firewalls/network-a-open"
            ),
            "name": "network-a-open",
            "network": network_a,
            "direction": "INGRESS",
            "priority": 1000,
            "source_ranges": ["0.0.0.0/0"],
            "target_tags": ["web"],
            "allowed": [{"ip_protocol": "*"}],
        }],
        public_instances=True,
        include_second_instance=True,
    )
    inventory = collect_gcp_inventory("project", clients)
    firewall_rule = next(
        rule for rule in inventory.rules
        if rule.raw.get("network_id") == network_a
    )

    findings, _summary = analyze_network(inventory)

    assert firewall_rule.applies_to == [ids["instance_a"]]
    broad = next(
        item for item in findings
        if item.resource_id == ids["instance_a"] and item.rule_id == "NET-FW-001"
    )
    assert broad.severity == "CRITICAL"
    assert {22, 5432}.issubset({
        service["port"] for service in broad.evidence["exposed_services"]
    })
    assert not any(
        item.resource_id == ids["instance_b"]
        and item.rule_id in {"NET-FW-001", "NET-EXPOSURE-001"}
        for item in findings
    )

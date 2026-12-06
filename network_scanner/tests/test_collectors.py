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
        }],
    })

    inventory = collect_aws_inventory(ec2)
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == "i-1" and item.rule_id == "NET-EXPOSURE-001" for item in findings)
    unattached_ip = next(
        item for item in inventory.resources
        if item.resource_id == "eipalloc-unattached"
    )
    assert unattached_ip.attributes["attached"] is False
    assert not any(item.resource_id == "eipalloc-unattached" for item in findings)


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

    inventory = collect_azure_inventory("subscription", {"compute": compute, "network": network})
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == vm_id and item.rule_id == "NET-EXPOSURE-001" for item in findings)
    assert not any(
        item.resource_id == f"{public_ip_id}-unattached"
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
        "addresses": FakeGCPClient([], "addresses"),
        "forwarding_rules": FakeGCPClient([], "forwarding_rules"),
        "routers": FakeGCPClient([], "routers"),
    }

    inventory = collect_gcp_inventory("project", clients)
    findings, summary = analyze_network(inventory)

    assert summary["publicly_exposed_resources"] == 1
    assert any(item.resource_id == vm_url and item.rule_id == "NET-EXPOSURE-001" for item in findings)

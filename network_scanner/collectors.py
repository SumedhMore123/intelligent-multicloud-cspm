"""Read-only cloud inventory collectors for network exposure analysis."""

from .models.network import NetworkInventory, NetworkResource, SecurityRule


class CollectorError(RuntimeError):
    """A cloud inventory collection failure with an actionable message."""


def _aws_pages(client, operation, result_key, **kwargs):
    try:
        paginator = client.get_paginator(operation)
    except Exception:
        paginator = None
    if paginator is not None:
        return [
            item
            for page in paginator.paginate(**kwargs)
            for item in page.get(result_key, [])
        ]
    response = getattr(client, operation)(**kwargs)
    return response.get(result_key, [])


def _aws_route_is_internet(route_table):
    return any(
        route.get("State", "active") == "active"
        and route.get("DestinationCidrBlock", route.get("DestinationIpv6CidrBlock"))
        in {"0.0.0.0/0", "::/0"}
        and route.get("GatewayId", "").startswith("igw-")
        for route in route_table.get("Routes", [])
    )


def collect_aws_inventory(ec2_client, elbv2_client=None):
    """Collect AWS network configuration using read-only EC2/ELB APIs."""
    inventory = NetworkInventory()
    try:
        vpcs = _aws_pages(ec2_client, "describe_vpcs", "Vpcs")
        subnets = _aws_pages(ec2_client, "describe_subnets", "Subnets")
        route_tables = _aws_pages(ec2_client, "describe_route_tables", "RouteTables")
        security_groups = _aws_pages(ec2_client, "describe_security_groups", "SecurityGroups")
        network_acls = _aws_pages(ec2_client, "describe_network_acls", "NetworkAcls")
        reservations = _aws_pages(ec2_client, "describe_instances", "Reservations")
        instances = [
            instance
            for reservation in reservations
            for instance in reservation.get("Instances", [])
        ]
        network_interfaces = _aws_pages(ec2_client, "describe_network_interfaces", "NetworkInterfaces")
        addresses = _aws_pages(ec2_client, "describe_addresses", "Addresses")
        internet_gateways = _aws_pages(ec2_client, "describe_internet_gateways", "InternetGateways")
        nat_gateways = _aws_pages(ec2_client, "describe_nat_gateways", "NatGateways")
        peerings = _aws_pages(ec2_client, "describe_vpc_peering_connections", "VpcPeeringConnections")
    except Exception as error:
        raise CollectorError(f"AWS network inventory collection failed: {error}") from error

    route_by_subnet = {}
    for table in route_tables:
        for association in table.get("Associations", []):
            subnet_id = association.get("SubnetId")
            if subnet_id:
                route_by_subnet[subnet_id] = table
    route_by_vpc = {
        table.get("VpcId"): table
        for table in route_tables
        if any(association.get("Main") for association in table.get("Associations", []))
    }

    vpc_names = {
        vpc["VpcId"]: next(
            (tag["Value"] for tag in vpc.get("Tags", []) if tag.get("Key") == "Name"),
            vpc["VpcId"],
        )
        for vpc in vpcs
    }
    vpc_cidrs = {
        vpc["VpcId"]: [
            block["CidrBlock"]
            for block in vpc.get("CidrBlockAssociationSet", [])
            if block.get("CidrBlock")
        ] + ([vpc["CidrBlock"]] if vpc.get("CidrBlock") else [])
        for vpc in vpcs
    }
    acl_by_subnet = {
        association.get("SubnetId"): acl["NetworkAclId"]
        for acl in network_acls
        for association in acl.get("Associations", [])
        if association.get("SubnetId")
    }
    for vpc in vpcs:
        inventory.resources.append(NetworkResource(
            "vpc", "AWS", vpc["VpcId"], vpc.get("Region", ""),
            network_id=vpc["VpcId"],
            attributes={
                "name": vpc_names[vpc["VpcId"]],
                "environment": next(
                    (tag["Value"] for tag in vpc.get("Tags", [])
                     if tag.get("Key", "").lower() in {"environment", "env"}),
                    "",
                ),
                "network_cidrs": vpc_cidrs[vpc["VpcId"]],
            },
        ))

    for subnet in subnets:
        table = route_by_subnet.get(subnet["SubnetId"]) or route_by_vpc.get(subnet.get("VpcId"))
        name = next(
            (tag["Value"] for tag in subnet.get("Tags", []) if tag.get("Key") == "Name"),
            subnet["SubnetId"],
        )
        inventory.resources.append(NetworkResource(
            "subnet", "AWS", subnet["SubnetId"], subnet.get("AvailabilityZone", ""),
            network_id=subnet.get("VpcId", ""), subnet_id=subnet["SubnetId"],
            attributes={
                "name": name,
                "network_cidrs": [subnet.get("CidrBlock")] if subnet.get("CidrBlock") else [],
                "internet_route": bool(table and _aws_route_is_internet(table)),
                "internet_route_path": [
                    {
                        "route_table_id": table.get("RouteTableId"),
                        "destination": route.get("DestinationCidrBlock", route.get("DestinationIpv6CidrBlock")),
                        "target": route.get("GatewayId"),
                    }
                    for route in (table or {}).get("Routes", [])
                    if route.get("GatewayId", "").startswith("igw-")
                ],
                "route_table_id": table.get("RouteTableId") if table else None,
            },
        ))

    for route_table in route_tables:
        inventory.resources.append(NetworkResource(
            "route_table", "AWS", route_table.get("RouteTableId", ""),
            network_id=route_table.get("VpcId", ""),
            attributes={"routes": route_table.get("Routes", [])},
        ))

    for address in addresses:
        inventory.resources.append(NetworkResource(
            "public_ip", "AWS", address.get("AllocationId", address.get("PublicIp", "")),
            associated_ips=[address["PublicIp"]] if address.get("PublicIp") else [],
            attributes={
                "attached": bool(address.get("AssociationId")),
                "network_interface_id": address.get("NetworkInterfaceId"),
                "instance_id": address.get("InstanceId"),
                "allocation_id": address.get("AllocationId"),
            },
        ))

    for nat_gateway in nat_gateways:
        inventory.resources.append(NetworkResource(
            "nat_gateway", "AWS", nat_gateway.get("NatGatewayId", ""),
            nat_gateway.get("AvailabilityZone", ""),
            network_id=nat_gateway.get("VpcId", ""),
            subnet_id=nat_gateway.get("SubnetId", ""),
            associated_ips=[
                address.get("PublicIp")
                for address in nat_gateway.get("NatGatewayAddresses", [])
                if address.get("PublicIp")
            ],
            attributes={
                "state": nat_gateway.get("State"),
                "connectivity_type": nat_gateway.get("ConnectivityType"),
            },
        ))

    for gateway in internet_gateways:
        for attachment in gateway.get("Attachments", []):
            if attachment.get("State") == "available":
                inventory.resources.append(NetworkResource(
                    "gateway", "AWS", gateway["InternetGatewayId"],
                    network_id=attachment.get("VpcId", ""),
                    attributes={"gateway_type": "internet", "state": attachment.get("State")},
                ))

    for eni in network_interfaces:
        instance_id = eni.get("Attachment", {}).get("InstanceId")
        if not instance_id:
            continue
        private_ips = [
            item.get("Association", {}).get("PublicIp")
            for item in eni.get("PrivateIpAddresses", [])
            if item.get("Association", {}).get("PublicIp")
        ]
        private_ips.extend(
            item.get("Ipv6Address")
            for item in eni.get("Ipv6Addresses", [])
            if item.get("Ipv6Address")
        )
        groups = [group.get("GroupId") for group in eni.get("Groups", []) if group.get("GroupId")]
        eni_id = eni.get("NetworkInterfaceId")
        if eni_id:
            inventory.resources.append(NetworkResource(
                "network_interface", "AWS", eni_id, eni.get("AvailabilityZone", ""),
                network_id=eni.get("VpcId", ""), subnet_id=eni.get("SubnetId", ""),
                associated_ips=private_ips,
                security_rule_ids=groups,
                attributes={"instance_id": instance_id},
            ))

    public_ip_by_eni = {}
    for address in addresses:
        if address.get("AssociationId"):
            public_ip_by_eni.setdefault(address.get("NetworkInterfaceId"), []).append(address["PublicIp"])

    for instance in instances:
        instance_id = instance.get("InstanceId")
        if not instance_id:
            continue
        interfaces = [
            eni for eni in network_interfaces
            if eni.get("Attachment", {}).get("InstanceId") == instance_id
        ]
        group_ids = sorted({
            group.get("GroupId")
            for eni in interfaces
            for group in eni.get("Groups", [])
            if group.get("GroupId")
        })
        subnet_id = instance.get("SubnetId", "")
        subnet = next((item for item in subnets if item.get("SubnetId") == subnet_id), {})
        route_table = route_by_subnet.get(subnet_id) or route_by_vpc.get(instance.get("VpcId"))
        ips = sorted({
            ip
            for eni in interfaces
            for item in eni.get("PrivateIpAddresses", [])
            for ip in [item.get("Association", {}).get("PublicIp")]
            if ip
        } | {
            ip for eni in interfaces
            for ip in public_ip_by_eni.get(eni.get("NetworkInterfaceId"), [])
        } | {
            item.get("Ipv6Address")
            for eni in interfaces
            for item in eni.get("Ipv6Addresses", [])
            if item.get("Ipv6Address")
        })
        if instance.get("PublicIpAddress"):
            ips.append(instance["PublicIpAddress"])
        tags = {tag.get("Key", ""): tag.get("Value", "") for tag in instance.get("Tags", [])}
        required_firewall_layers = {"aws_security_group": group_ids}
        acl_id = acl_by_subnet.get(subnet_id)
        if acl_id:
            required_firewall_layers["aws_network_acl"] = [acl_id]
        inventory.resources.append(NetworkResource(
            "instance", "AWS", instance_id, instance.get("Placement", {}).get("AvailabilityZone", ""),
            network_id=instance.get("VpcId", ""), subnet_id=subnet_id,
            associated_ips=sorted(set(ips)), security_rule_ids=group_ids,
            attributes={
                "name": tags.get("Name", instance_id),
                "tags": tags,
                "environment": tags.get("environment", tags.get("env", "")),
                "network_cidrs": vpc_cidrs.get(instance.get("VpcId"), []),
                "state": instance.get("State", {}).get("Name"),
                "internet_route": bool(route_table and _aws_route_is_internet(route_table)),
                "internet_route_path": [
                    {
                        "route_table_id": route_table.get("RouteTableId"),
                        "destination": route.get("DestinationCidrBlock", route.get("DestinationIpv6CidrBlock")),
                        "target": route.get("GatewayId"),
                    }
                    for route in (route_table or {}).get("Routes", [])
                    if route.get("GatewayId", "").startswith("igw-")
                ],
                "required_firewall_layers": required_firewall_layers,
            },
        ))

    for group in security_groups:
        group_id = group["GroupId"]
        inventory.resources.append(NetworkResource(
            "security_group", "AWS", group_id,
            network_id=group.get("VpcId", ""),
            attributes={"name": group.get("GroupName"), "description": group.get("Description")},
        ))
        attached = [
            resource.resource_id for resource in inventory.resources
            if resource.resource_type in {"instance", "load_balancer"}
            and group_id in resource.security_rule_ids
        ]
        for permission in group.get("IpPermissions", []):
            sources = [item["CidrIp"] for item in permission.get("IpRanges", []) if item.get("CidrIp")]
            sources.extend(item["CidrIpv6"] for item in permission.get("Ipv6Ranges", []) if item.get("CidrIpv6"))
            inventory.rules.append(SecurityRule(
                rule_id=f"{group_id}:ingress:{len(inventory.rules)}",
                firewall_id=group_id,
                direction="ingress",
                action="allow",
                source_cidrs=sources,
                protocol=permission.get("IpProtocol", "*"),
                from_port=permission.get("FromPort", 0) if permission.get("FromPort") is not None else 0,
                to_port=permission.get("ToPort", 65535) if permission.get("ToPort") is not None else 65535,
                applies_to=attached,
                raw={"group_name": group.get("GroupName"), "network_id": group.get("VpcId")},
            ))
        for permission in group.get("IpPermissionsEgress", []):
            destinations = [
                item["CidrIp"] for item in permission.get("IpRanges", [])
                if item.get("CidrIp")
            ]
            destinations.extend(
                item["CidrIpv6"] for item in permission.get("Ipv6Ranges", [])
                if item.get("CidrIpv6")
            )
            inventory.rules.append(SecurityRule(
                rule_id=f"{group_id}:egress:{len(inventory.rules)}",
                firewall_id=group_id,
                direction="egress",
                action="allow",
                destination_cidrs=destinations,
                protocol=permission.get("IpProtocol", "*"),
                from_port=permission.get("FromPort", 0) if permission.get("FromPort") is not None else 0,
                to_port=permission.get("ToPort", 65535) if permission.get("ToPort") is not None else 65535,
                applies_to=attached,
                raw={"group_name": group.get("GroupName"), "network_id": group.get("VpcId")},
            ))

    for acl in network_acls:
        acl_id = acl["NetworkAclId"]
        inventory.resources.append(NetworkResource(
            "network_acl", "AWS", acl_id,
            network_id=acl.get("VpcId", ""),
            attributes={"is_default": acl.get("IsDefault", False)},
        ))
        subnet_ids = [
            association.get("SubnetId")
            for association in acl.get("Associations", [])
            if association.get("SubnetId")
        ]
        affected = [
            resource.resource_id for resource in inventory.resources
            if resource.resource_type == "instance" and resource.subnet_id in subnet_ids
        ]
        for entry in acl.get("Entries", []):
            inventory.rules.append(SecurityRule(
                rule_id=f"{acl_id}:{entry.get('RuleNumber')}",
                firewall_id=acl_id,
                direction="ingress" if entry.get("Egress") is False else "egress",
                action="allow" if entry.get("RuleAction") == "allow" else "deny",
                source_cidrs=[
                    cidr for cidr in (
                        entry.get("CidrBlock"), entry.get("Ipv6CidrBlock")
                    ) if cidr
                ],
                protocol=entry.get("Protocol", "*"),
                from_port=entry.get("PortRange", {}).get("From", 0),
                to_port=entry.get("PortRange", {}).get("To", 65535),
                priority=entry.get("RuleNumber"),
                applies_to=affected,
                ordered=True,
                raw={"network_id": acl.get("VpcId"), "layer": "network_acl"},
            ))

    for peering in peerings:
        if peering.get("Status", {}).get("Code") != "active":
            continue
        request = peering.get("RequesterVpcInfo", {})
        accepter = peering.get("AccepterVpcInfo", {})
        peering_id = peering.get("VpcPeeringConnectionId")
        if peering_id:
            inventory.resources.append(NetworkResource(
                "peering", "AWS", peering_id,
                network_id=request.get("VpcId", ""),
                security_rule_ids=load_balancer.get("SecurityGroups", []),
                attributes={
                    "network_id": request.get("VpcId"),
                    "peer_network_id": accepter.get("VpcId"),
                    "state": "active",
                },
            ))

    if elbv2_client is not None:
        try:
            load_balancers = _aws_pages(elbv2_client, "describe_load_balancers", "LoadBalancers")
        except Exception as error:
            inventory.coverage_errors.append(f"AWS load balancers: {error}")
        else:
            for load_balancer in load_balancers:
                ips = []
                for zone in load_balancer.get("AvailabilityZones", []):
                    if zone.get("IpAddress"):
                        ips.append(zone["IpAddress"])
                    ips.extend(
                        address.get("IpAddress")
                        for address in zone.get("LoadBalancerAddresses", [])
                        if address.get("IpAddress")
                    )
                listeners = []
                try:
                    listener_items = _aws_pages(
                        elbv2_client,
                        "describe_listeners",
                        "Listeners",
                        LoadBalancerArn=load_balancer.get("LoadBalancerArn"),
                    )
                    listeners = [
                        {"port": listener["Port"], "protocol": listener.get("Protocol")}
                        for listener in listener_items
                        if listener.get("Port") is not None
                    ]
                except Exception as error:
                    inventory.coverage_errors.append(
                        f"AWS listeners for {load_balancer.get('LoadBalancerArn')}: {error}"
                    )
                inventory.resources.append(NetworkResource(
                    "load_balancer", "AWS", load_balancer.get("LoadBalancerArn", ""),
                    load_balancer.get("AvailabilityZones", [{}])[0].get("ZoneName", ""),
                    network_id=(load_balancer.get("VpcId") or ""),
                        associated_ips=ips,
                        security_rule_ids=load_balancer.get("SecurityGroups", []),
                    attributes={
                        "name": load_balancer.get("LoadBalancerName"),
                        "scheme": load_balancer.get("Scheme"),
                        "internet_route": load_balancer.get("Scheme") == "internet-facing",
                        "public_entrypoint": load_balancer.get("Scheme") == "internet-facing",
                        "listeners": listeners,
                        "state": load_balancer.get("State", {}).get("Code"),
                    },
                ))

    return inventory

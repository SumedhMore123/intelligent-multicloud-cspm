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


def _aws_internet_route_path(route_table):
    if not route_table:
        return []
    return [
        {
            "route_table_id": route_table.get("RouteTableId"),
            "destination": route.get(
                "DestinationCidrBlock", route.get("DestinationIpv6CidrBlock")
            ),
            "target": route.get("GatewayId"),
        }
        for route in route_table.get("Routes", [])
        if route.get("State", "active") == "active"
        and route.get("DestinationCidrBlock", route.get("DestinationIpv6CidrBlock"))
        in {"0.0.0.0/0", "::/0"}
        and (route.get("GatewayId") or "").startswith("igw-")
    ]


def _aws_route_is_internet(route_table):
    return bool(_aws_internet_route_path(route_table))


def _associate_aws_load_balancer_rules(inventory):
    rules_by_firewall = {}
    for rule in inventory.rules:
        rules_by_firewall.setdefault(rule.firewall_id, []).append(rule)

    for resource in inventory.resources:
        if resource.provider.upper() != "AWS" or resource.resource_type != "load_balancer":
            continue
        layers = resource.attributes.get("required_firewall_layers", {})
        associations = (
            (resource.security_rule_ids, False),
            (layers.get("aws_network_acl", []), True),
        )
        for firewall_ids, is_network_acl in associations:
            for firewall_id in firewall_ids:
                for rule in rules_by_firewall.get(firewall_id, []):
                    if (rule.raw.get("layer") == "network_acl") != is_network_acl:
                        continue
                    if resource.resource_id not in rule.applies_to:
                        rule.applies_to.append(resource.resource_id)


def _aws_load_balancer_acl_associations(
    subnet_ids, vpc_id, acl_by_subnet, subnet_vpc_by_id, acl_vpc_by_id,
    expects_subnets, missing_subnet=False,
):
    if not expects_subnets:
        return [], False

    incomplete = missing_subnet or not vpc_id or not subnet_ids
    acl_ids = set()
    for subnet_id in subnet_ids:
        acl_id = acl_by_subnet.get(subnet_id)
        if (
            not vpc_id
            or subnet_vpc_by_id.get(subnet_id) != vpc_id
            or not acl_id
            or acl_vpc_by_id.get(acl_id) != vpc_id
        ):
            incomplete = True
            continue
        acl_ids.add(acl_id)
    return sorted(acl_ids), incomplete


def collect_aws_inventory(ec2_client, elbv2_client=None, elb_client=None):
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
    subnet_vpc_by_id = {
        subnet.get("SubnetId"): subnet.get("VpcId")
        for subnet in subnets
        if subnet.get("SubnetId")
    }
    acl_vpc_by_id = {
        acl.get("NetworkAclId"): acl.get("VpcId")
        for acl in network_acls
        if acl.get("NetworkAclId")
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
                "internet_route_path": _aws_internet_route_path(table),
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
        attachment = eni.get("Attachment") or {}
        instance_id = attachment.get("InstanceId")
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
                attributes={
                    "instance_id": instance_id,
                    "attached": bool(
                        eni.get("AttachmentId") or attachment.get("InstanceId")
                    ),
                    "interface_type": eni.get("InterfaceType", "interface"),
                    "requester_managed": eni.get("RequesterManaged", False),
                    "status": eni.get("Status", ""),
                    "description": eni.get("Description", ""),
                },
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
            if (eni.get("Attachment") or {}).get("InstanceId") == instance_id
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
        interface_paths = []
        for eni in interfaces:
            eni_subnet_id = eni.get("SubnetId", "")
            eni_vpc_id = eni.get("VpcId") or instance.get("VpcId", "")
            eni_route_table = (
                route_by_subnet.get(eni_subnet_id)
                or route_by_vpc.get(eni_vpc_id)
            )
            eni_groups = sorted({
                group.get("GroupId")
                for group in eni.get("Groups", [])
                if group.get("GroupId")
            })
            eni_ips = {
                item.get("Association", {}).get("PublicIp")
                for item in eni.get("PrivateIpAddresses", [])
                if item.get("Association", {}).get("PublicIp")
            }
            eni_ips.update(public_ip_by_eni.get(eni.get("NetworkInterfaceId"), []))
            eni_ips.update(
                item.get("Ipv6Address")
                for item in eni.get("Ipv6Addresses", [])
                if item.get("Ipv6Address")
            )
            eni_firewall_layers = {"aws_security_group": eni_groups}
            eni_acl_id = acl_by_subnet.get(eni_subnet_id)
            if eni_acl_id:
                eni_firewall_layers["aws_network_acl"] = [eni_acl_id]
            interface_paths.append({
                "network_interface_id": eni.get("NetworkInterfaceId", ""),
                "network_id": eni_vpc_id,
                "subnet_id": eni_subnet_id,
                "associated_ips": sorted(eni_ips),
                "security_rule_ids": eni_groups,
                "network_cidrs": vpc_cidrs.get(eni_vpc_id, []),
                "internet_route": _aws_route_is_internet(eni_route_table),
                "internet_route_path": _aws_internet_route_path(eni_route_table),
                "required_firewall_layers": eni_firewall_layers,
            })
        if instance.get("PublicIpAddress") and interface_paths:
            if not any(
                instance["PublicIpAddress"] in path["associated_ips"]
                for path in interface_paths
            ):
                primary = next(
                    (
                        path for path, eni in zip(interface_paths, interfaces)
                        if (eni.get("Attachment") or {}).get("DeviceIndex") == 0
                    ),
                    interface_paths[0],
                )
                primary["associated_ips"] = sorted(set(primary["associated_ips"]) | {
                    instance["PublicIpAddress"]
                })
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
                "internet_route_path": _aws_internet_route_path(route_table),
                "required_firewall_layers": required_firewall_layers,
                "network_interfaces": interface_paths,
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
            direction = "ingress" if entry.get("Egress") is False else "egress"
            cidrs = [
                cidr for cidr in (
                    entry.get("CidrBlock"), entry.get("Ipv6CidrBlock")
                ) if cidr
            ]
            inventory.rules.append(SecurityRule(
                rule_id=f"{acl_id}:{entry.get('RuleNumber')}",
                firewall_id=acl_id,
                direction=direction,
                action="allow" if entry.get("RuleAction") == "allow" else "deny",
                source_cidrs=cidrs if direction == "ingress" else [],
                destination_cidrs=cidrs if direction == "egress" else [],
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
                listeners_collected = True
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
                    listeners_collected = False
                    inventory.coverage_errors.append(
                        f"AWS listeners for {load_balancer.get('LoadBalancerArn')}: {error}"
                    )
                security_group_ids = load_balancer.get("SecurityGroups", [])
                load_balancer_vpc_id = load_balancer.get("VpcId")
                availability_zones = load_balancer.get("AvailabilityZones", [])
                subnet_ids = [
                    zone.get("SubnetId")
                    for zone in availability_zones
                    if zone.get("SubnetId")
                ]
                acl_ids, network_analysis_incomplete = (
                    _aws_load_balancer_acl_associations(
                        subnet_ids,
                        load_balancer_vpc_id,
                        acl_by_subnet,
                        subnet_vpc_by_id,
                        acl_vpc_by_id,
                        expects_subnets=True,
                        missing_subnet=(
                            not availability_zones
                            or any(not zone.get("SubnetId") for zone in availability_zones)
                        ),
                    )
                )
                required_firewall_layers = {}
                if security_group_ids:
                    required_firewall_layers["aws_security_group"] = security_group_ids
                if acl_ids:
                    required_firewall_layers["aws_network_acl"] = acl_ids
                internet_facing = load_balancer.get("Scheme") == "internet-facing"
                resource_id = load_balancer.get("LoadBalancerArn", "")
                if network_analysis_incomplete:
                    inventory.coverage_errors.append(
                        f"AWS load balancer {resource_id}: subnet, VPC, or "
                        "network ACL association could not be verified"
                    )
                inventory.resources.append(NetworkResource(
                    "load_balancer", "AWS", resource_id,
                    next(iter(availability_zones), {}).get("ZoneName", ""),
                    network_id=(load_balancer.get("VpcId") or ""),
                    associated_ips=ips,
                    security_rule_ids=security_group_ids,
                    attributes={
                        "name": load_balancer.get("LoadBalancerName"),
                        "scheme": load_balancer.get("Scheme"),
                        "internet_route": internet_facing,
                        "public_entrypoint": internet_facing,
                        "listeners": listeners,
                        "listeners_collected": listeners_collected,
                        "required_firewall_layers": required_firewall_layers,
                        "network_analysis_incomplete": network_analysis_incomplete,
                        "state": load_balancer.get("State", {}).get("Code"),
                    },
                ))
                if internet_facing and not security_group_ids:
                    for listener in listeners:
                        port = listener["port"]
                        inventory.rules.append(SecurityRule(
                            rule_id=(
                                f"{load_balancer.get('LoadBalancerArn')}:"
                                f"listener:{port}"
                            ),
                            firewall_id=load_balancer.get("LoadBalancerArn", ""),
                            direction="ingress",
                            action="allow",
                            source_cidrs=["0.0.0.0/0", "::/0"],
                            protocol=str(listener.get("protocol", "tcp")).lower(),
                            from_port=port,
                            to_port=port,
                            applies_to=[load_balancer.get("LoadBalancerArn", "")],
                            raw={"entrypoint_type": "internet-facing_load_balancer"},
                        ))

    if elb_client is not None:
        try:
            load_balancers = _aws_pages(
                elb_client, "describe_load_balancers", "LoadBalancerDescriptions"
            )
        except Exception as error:
            inventory.coverage_errors.append(f"AWS classic load balancers: {error}")
        else:
            for load_balancer in load_balancers:
                listeners = [
                    {
                        "port": listener.get("LoadBalancerPort"),
                        "protocol": listener.get("Protocol"),
                    }
                    for description in load_balancer.get("ListenerDescriptions", [])
                    for listener in [description.get("Listener", {})]
                    if listener.get("LoadBalancerPort") is not None
                ]
                security_group_ids = load_balancer.get("SecurityGroups", [])
                load_balancer_vpc_id = load_balancer.get("VPCId")
                subnet_ids = load_balancer.get("Subnets", [])
                acl_ids, network_analysis_incomplete = (
                    _aws_load_balancer_acl_associations(
                        subnet_ids,
                        load_balancer_vpc_id,
                        acl_by_subnet,
                        subnet_vpc_by_id,
                        acl_vpc_by_id,
                        expects_subnets=bool(load_balancer_vpc_id or subnet_ids),
                    )
                )
                required_firewall_layers = {}
                if security_group_ids:
                    required_firewall_layers["aws_security_group"] = security_group_ids
                if acl_ids:
                    required_firewall_layers["aws_network_acl"] = acl_ids
                internet_facing = load_balancer.get("Scheme") == "internet-facing"
                resource_id = load_balancer.get("LoadBalancerName", "")
                if network_analysis_incomplete:
                    inventory.coverage_errors.append(
                        f"AWS classic load balancer {resource_id}: subnet, VPC, "
                        "or network ACL association could not be verified"
                    )
                inventory.resources.append(NetworkResource(
                    "load_balancer", "AWS", resource_id,
                    network_id=load_balancer.get("VPCId", ""),
                    security_rule_ids=security_group_ids,
                    attributes={
                        "name": resource_id,
                        "dns_name": load_balancer.get("DNSName"),
                        "scheme": load_balancer.get("Scheme"),
                        "internet_route": internet_facing,
                        "public_entrypoint": internet_facing,
                        "listeners": listeners,
                        "listeners_collected": True,
                        "required_firewall_layers": required_firewall_layers,
                        "network_analysis_incomplete": network_analysis_incomplete,
                    },
                ))
                if internet_facing and not security_group_ids:
                    for listener in listeners:
                        port = listener["port"]
                        inventory.rules.append(SecurityRule(
                            rule_id=f"{resource_id}:listener:{port}",
                            firewall_id=resource_id,
                            direction="ingress",
                            action="allow",
                            source_cidrs=["0.0.0.0/0", "::/0"],
                            protocol=str(listener.get("protocol", "tcp")).lower(),
                            from_port=port,
                            to_port=port,
                            applies_to=[resource_id],
                            raw={"entrypoint_type": "internet-facing_classic_load_balancer"},
                        ))

    _associate_aws_load_balancer_rules(inventory)
    return inventory

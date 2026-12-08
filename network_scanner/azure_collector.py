"""Azure Resource Manager read-only network collector."""

import ipaddress

from .collectors import CollectorError
from .models.network import NetworkInventory, NetworkResource, SecurityRule


def _get(value, name, default=None):
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _list(client, operation, *args):
    method = getattr(client, operation, None)
    if method is None:
        raise CollectorError(f"Azure client does not provide {operation}()")
    return list(method(*args))


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _resource_group(resource_id):
    parts = str(resource_id or "").split("/")
    try:
        return parts[parts.index("resourceGroups") + 1]
    except (ValueError, IndexError):
        return ""


def _enum_text(value, default=""):
    if isinstance(value, dict):
        value = value.get("type", value.get("value", default))
    else:
        value = getattr(value, "value", getattr(value, "type", value))
    return str(value or default).rsplit(".", 1)[-1]


def _is_external_address(value):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except (TypeError, ValueError):
        return value in {"Internet", "Any", "*"}
    if network.prefixlen == 0:
        return True
    non_public = (
        ("10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
         "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4")
        if network.version == 4 else
        ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
    )
    return not any(network.subnet_of(ipaddress.ip_network(block)) for block in non_public)


def _azure_clients(subscription_id, clients=None):
    if clients:
        return clients["compute"], clients["network"]
    try:
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.compute import ComputeManagementClient
        from azure.mgmt.network import NetworkManagementClient
    except ImportError as error:
        raise CollectorError(
            "Azure scanning requires azure-identity, azure-mgmt-compute, and "
            "azure-mgmt-network. Install the project requirements and configure "
            "Azure DefaultAzureCredential."
        ) from error
    try:
        credential = DefaultAzureCredential()
        return (
            ComputeManagementClient(credential, subscription_id),
            NetworkManagementClient(credential, subscription_id),
        )
    except Exception as error:
        raise CollectorError(f"Could not initialize Azure read-only clients: {error}") from error


def _protocol(value):
    if isinstance(value, list):
        value = value[0] if value else "*"
    text = _enum_text(value, "*").lower()
    return "*" if text in {"*", "ah", "esp"} else text


def _protocols(value):
    values = value if isinstance(value, list) else [value]
    return tuple(sorted({_protocol(item) for item in values})) or ("*",)


def _port_range(value):
    if value in (None, "*", "Any"):
        return 0, 65535
    try:
        if "-" in str(value):
            low, high = str(value).split("-", 1)
            return int(low), int(high)
        port = int(value)
        return port, port
    except (TypeError, ValueError):
        return 0, 65535


def _port_ranges(rule):
    values = _get(rule, "destination_port_ranges") or _get(rule, "destination_port_range")
    values = values if isinstance(values, list) else [values]
    return [_port_range(value) for value in values] or [(0, 65535)]


def _range_values(values):
    values = values if isinstance(values, list) else [values]
    return [_port_range(value) for value in values] or [(0, 65535)]


def _source_cidrs(values, network_cidrs):
    cidrs = []
    for value in values:
        if not value:
            continue
        if value in {"Internet", "Any", "*"}:
            cidrs.extend(("0.0.0.0/0", "::/0"))
        elif value == "VirtualNetwork":
            cidrs.extend(network_cidrs)
        elif value not in {"AzureLoadBalancer", "None"}:
            cidrs.append(str(value))
    return sorted(set(cidrs))


def collect_azure_inventory(subscription_id, clients=None):
    """Collect Azure VMs and network controls with read-only ARM operations."""
    compute, network = _azure_clients(subscription_id, clients)
    inventory = NetworkInventory()
    try:
        vms = _list(compute.virtual_machines, "list_all")
        nics = _list(network.network_interfaces, "list_all")
        public_ips = _list(network.public_ip_addresses, "list_all")
        public_ip_prefixes = _list(network.public_ip_prefixes, "list_all")
        vnets = _list(network.virtual_networks, "list_all")
        route_tables = _list(network.route_tables, "list_all")
        nsgs = _list(network.network_security_groups, "list_all")
        firewalls = _list(network.azure_firewalls, "list_all")
        firewall_policies = _list(network.firewall_policies, "list_all")
        load_balancers = _list(network.load_balancers, "list_all")
        application_gateways = _list(network.application_gateways, "list_all")
        virtual_gateways = []
        express_route_circuits = _list(network.express_route_circuits, "list_all")
    except Exception as error:
        raise CollectorError(f"Azure network inventory collection failed: {error}") from error

    public_ip_by_id = {
        str(_get(item, "id", "")).lower(): _get(item, "ip_address")
        for item in public_ips
        if _get(item, "id") and _get(item, "ip_address")
    }
    for public_ip in public_ips:
        inventory.resources.append(NetworkResource(
            "public_ip", "Azure", _get(public_ip, "id", ""),
            str(_get(public_ip, "location", "")),
            associated_ips=[_get(public_ip, "ip_address")]
            if _get(public_ip, "ip_address") else [],
            attributes={
                "name": _get(public_ip, "name"),
                "allocation_method": _get(public_ip, "public_ip_allocation_method"),
                "attached": bool(_get(public_ip, "ip_configuration")),
            },
        ))
    for prefix in public_ip_prefixes:
        inventory.resources.append(NetworkResource(
            "public_ip_prefix", "Azure", _get(prefix, "id", ""),
            str(_get(prefix, "location", "")),
            attributes={
                "name": _get(prefix, "name"),
                "prefix": _get(prefix, "ip_prefix"),
                "prefix_length": _get(prefix, "public_ip_prefix_length"),
            },
        ))
    route_table_by_id = {
        str(_get(item, "id", "")).lower(): item for item in route_tables
    }
    subnet_by_id = {}

    for vnet in vnets:
        vnet_id = _get(vnet, "id", "")
        address_space = _get(vnet, "address_space")
        cidrs = list(_get(address_space, "address_prefixes", []) or [])
        if not cidrs and _get(address_space, "address_prefix"):
            cidrs.append(_get(address_space, "address_prefix"))
        inventory.resources.append(NetworkResource(
            "vnet", "Azure", vnet_id, str(_get(vnet, "location", "")),
            network_id=vnet_id,
            attributes={
                "name": _get(vnet, "name"),
                "environment": (_get(vnet, "tags", {}) or {}).get(
                    "environment", (_get(vnet, "tags", {}) or {}).get("env", "")
                ),
                "network_cidrs": cidrs,
            },
        ))
        for subnet in _get(vnet, "subnets", []) or []:
            subnet_id = _get(subnet, "id", "")
            subnet_by_id[str(subnet_id).lower()] = subnet
            route_ref = _get(subnet, "route_table")
            route_id = _get(route_ref, "id", "")
            route_table = route_table_by_id.get(str(route_id).lower())
            routes = _get(route_table, "routes", []) if route_table else []
            default_routes = [
                route for route in routes or []
                if _get(route, "address_prefix") in {"0.0.0.0/0", "::/0"}
            ]
            internet_routes = [
                route for route in routes or []
                if _get(route, "next_hop_type") == "Internet"
                and _get(route, "address_prefix") in {"0.0.0.0/0", "::/0"}
            ]
            has_internet_route = (
                any(_get(route, "next_hop_type") == "Internet" for route in default_routes)
                if default_routes else True
            )
            nsg_ref = _get(subnet, "network_security_group")
            inventory.resources.append(NetworkResource(
                "subnet", "Azure", subnet_id, str(_get(vnet, "location", "")),
                network_id=vnet_id, subnet_id=subnet_id,
                attributes={
                    "name": _get(subnet, "name", ""),
                    "role": _get(subnet, "name", ""),
                    "network_cidrs": _as_list(_get(subnet, "address_prefixes") or _get(subnet, "address_prefix")),
                    "internet_route": has_internet_route,
                    "internet_route_path": [
                        {
                            "route_table_id": route_id,
                            "destination": _get(route, "address_prefix"),
                            "next_hop": _get(route, "next_hop_type"),
                        }
                        for route in internet_routes
                    ],
                    "nsg_id": _get(nsg_ref, "id"),
                    "route_table_id": route_id,
                    "network_cidrs_vnet": cidrs,
                },
            ))
        for peering in _get(vnet, "virtual_network_peerings", []) or []:
            remote = _get(peering, "remote_virtual_network")
            peer_id = _get(remote, "id")
            if peer_id:
                inventory.resources.append(NetworkResource(
                    "peering", "Azure", _get(peering, "id", ""),
                    str(_get(vnet, "location", "")),
                    network_id=vnet_id,
                    attributes={
                        "network_id": vnet_id,
                        "peer_network_id": peer_id,
                        "state": _get(peering, "peering_state"),
                    },
                ))

    resource_groups = set()
    for resource in list(vnets) + list(vms):
        group = _resource_group(_get(resource, "id"))
        if group:
            resource_groups.add(group)
    for resource_group in sorted(resource_groups):
        try:
            virtual_gateways.extend(
                _list(network.virtual_network_gateways, "list", resource_group)
            )
        except Exception as error:
            inventory.coverage_errors.append(
                f"Azure virtual network gateways in {resource_group}: {error}"
            )

    firewall_by_policy = {}
    for firewall in firewalls:
        policy_ref = _get(firewall, "firewall_policy")
        policy_id = str(_get(policy_ref, "id", "")).lower()
        if policy_id:
            firewall_by_policy.setdefault(policy_id, []).append(_get(firewall, "id", ""))
    for policy in firewall_policies:
        policy_id = _get(policy, "id", "")
        policy_rule_firewall_id = str(policy_id).lower()
        policy_name = _get(policy, "name", "")
        resource_group = _resource_group(policy_id)
        inventory.resources.append(NetworkResource(
            "firewall_policy", "Azure", policy_id,
            str(_get(policy, "location", "")),
            attributes={"name": policy_name},
        ))
        if not resource_group or not policy_name:
            continue
        try:
            groups = _list(
                network.firewall_policy_rule_collection_groups,
                "list",
                resource_group,
                policy_name,
            )
        except Exception as error:
            inventory.coverage_errors.append(
                f"Azure firewall policy rules for {policy_id}: {error}"
            )
            continue
        attached_firewalls = firewall_by_policy.get(str(policy_id).lower(), [])
        for group in groups:
            for collection in _get(group, "rule_collections", []) or []:
                collection_action = _enum_text(_get(collection, "action", "Deny"), "Deny")
                collection_priority = _get(collection, "priority", _get(group, "priority"))
                if collection_action.lower() == "dnat":
                    inventory.coverage_errors.append(
                        f"Azure Firewall Policy DNAT rules for {policy_id} are not "
                        "included in network exposure analysis."
                    )
                    continue
                for rule in _get(collection, "rules", []) or []:
                    if not (
                        _get(rule, "destination_ports")
                        or _get(rule, "ip_protocols")
                    ):
                        if any(_get(rule, key) for key in (
                            "target_fqdns", "target_urls", "fqdn_tags", "web_categories",
                        )):
                            inventory.coverage_errors.append(
                                f"Azure Firewall Policy application rules for {policy_id} "
                                "are not included in network exposure analysis."
                            )
                        continue
                    sources = _source_cidrs(
                        _as_list(_get(rule, "source_addresses")), []
                    )
                    destinations = _source_cidrs(
                        _as_list(_get(rule, "destination_addresses")), []
                    )
                    direction = (
                        "ingress" if any(_is_external_address(value) for value in sources)
                        else "egress"
                    )
                    group_priority = _get(group, "priority", 0) or 0
                    rule_priority = _get(collection, "priority", 0) or 0
                    for protocol in _protocols(_get(rule, "ip_protocols", "*")):
                        for low, high in _range_values(_get(rule, "destination_ports")):
                            inventory.rules.append(SecurityRule(
                                rule_id=str(_get(rule, "name", "")),
                                firewall_id=policy_rule_firewall_id,
                                direction=direction,
                                action=collection_action.lower(),
                                source_cidrs=sources,
                                destination_cidrs=destinations,
                                protocol=protocol,
                                from_port=low,
                                to_port=high,
                                priority=group_priority * 100000 + (collection_priority or rule_priority),
                                applies_to=attached_firewalls,
                                ordered=True,
                                raw={
                                    "policy_id": policy_id,
                                    "collection": _get(collection, "name"),
                                    "firewall_ids": attached_firewalls,
                                },
                            ))

    # The route table resources are included so the topology is visible even
    # when no subnet currently references a custom table.
    for route_table in route_tables:
        resource_id = _get(route_table, "id", "")
        routes = _get(route_table, "routes", []) or []
        inventory.resources.append(NetworkResource(
            "route_table", "Azure", resource_id, str(_get(route_table, "location", "")),
            attributes={
                "name": _get(route_table, "name"),
                "routes": [
                    {
                        "destination": _get(route, "address_prefix"),
                        "next_hop": _get(route, "next_hop_type"),
                    }
                    for route in routes
                ],
            },
        ))

    vm_nics = {}
    nic_to_vms = {}
    for vm in vms:
        vm_id = _get(vm, "id", "")
        refs = _get(_get(vm, "network_profile"), "network_interfaces", []) or []
        nic_ids = [str(_get(ref, "id", "")).lower() for ref in refs if _get(ref, "id")]
        vm_nics[vm_id] = nic_ids
        for nic_id in nic_ids:
            nic_to_vms.setdefault(nic_id, []).append(vm_id)

    nic_by_id = {}
    for nic in nics:
        nic_id = str(_get(nic, "id", "")).lower()
        nic_by_id[nic_id] = nic
        ip_configs = _get(nic, "ip_configurations", []) or []
        ips = []
        subnet_ids = []
        for config in ip_configs:
            public_ref = _get(config, "public_ip_address")
            public_id = str(_get(public_ref, "id", "")).lower()
            if public_ip_by_id.get(public_id):
                ips.append(public_ip_by_id[public_id])
            subnet_ref = _get(config, "subnet")
            subnet_id = _get(subnet_ref, "id")
            if subnet_id:
                subnet_ids.append(subnet_id)
        nsg_ref = _get(nic, "network_security_group")
        inventory.resources.append(NetworkResource(
            "network_interface", "Azure", _get(nic, "id", ""),
            str(_get(nic, "location", "")),
            subnet_id=subnet_ids[0] if subnet_ids else "",
            associated_ips=ips,
            security_rule_ids=[
                str(_get(nsg_ref, "id", "")).lower()
            ] if _get(nsg_ref, "id") else [],
            attributes={
                "name": _get(nic, "name"),
                "nsg_id": _get(nsg_ref, "id"),
                "vm_ids": nic_to_vms.get(nic_id, []),
                "attached": bool(
                    nic_to_vms.get(nic_id) or _get(nic, "virtual_machine")
                ),
                "ip_configuration_count": len(ip_configs),
            },
        ))

    for vm in vms:
        vm_id = _get(vm, "id", "")
        nic_ids = vm_nics.get(vm_id, [])
        nic_items = [nic_by_id[nic_id] for nic_id in nic_ids if nic_id in nic_by_id]
        subnet_ids = []
        attached_nsgs = set()
        nic_nsgs = set()
        ips = []
        interface_paths = []
        for nic in nic_items:
            nic_id = str(_get(nic, "id", "")).lower()
            nsg_ref = _get(nic, "network_security_group")
            interface_nsgs = set()
            if _get(nsg_ref, "id"):
                nsg_id = str(_get(nsg_ref, "id")).lower()
                nic_nsgs.add(nsg_id)
                interface_nsgs.add(nsg_id)
            interface_ips = []
            interface_subnets = []
            for config in _get(nic, "ip_configurations", []) or []:
                subnet_ref = _get(config, "subnet")
                subnet_id = _get(subnet_ref, "id")
                if subnet_id:
                    subnet_ids.append(subnet_id)
                    interface_subnets.append(subnet_id)
                public_ref = _get(config, "public_ip_address")
                public_ip = public_ip_by_id.get(str(_get(public_ref, "id", "")).lower())
                if public_ip:
                    ips.append(public_ip)
                    interface_ips.append(public_ip)
            interface_subnet_id = interface_subnets[0] if interface_subnets else ""
            interface_subnet = subnet_by_id.get(
                str(interface_subnet_id).lower(), {}
            )
            interface_subnet_nsg = _get(
                interface_subnet, "network_security_group"
            )
            interface_subnet_nsg_id = str(
                _get(interface_subnet_nsg, "id", "")
            ).lower()
            interface_layers = {}
            if interface_subnet_nsg_id:
                attached_nsgs.add(interface_subnet_nsg_id)
                interface_layers["azure_subnet_nsg"] = [interface_subnet_nsg_id]
            if interface_nsgs:
                interface_layers["azure_nic_nsg"] = sorted(interface_nsgs)
            interface_subnet_resource = next(
                (
                    item for item in inventory.resources
                    if item.resource_type == "subnet"
                    and item.resource_id.lower() == str(interface_subnet_id).lower()
                ),
                None,
            )
            interface_paths.append({
                "network_interface_id": nic_id,
                "network_id": (
                    interface_subnet_resource.network_id
                    if interface_subnet_resource else ""
                ),
                "subnet_id": interface_subnet_id,
                "associated_ips": sorted(set(interface_ips)),
                "security_rule_ids": sorted(
                    interface_nsgs | (
                        {interface_subnet_nsg_id}
                        if interface_subnet_nsg_id else set()
                    )
                ),
                "network_cidrs": (
                    interface_subnet_resource.attributes.get("network_cidrs_vnet", [])
                    if interface_subnet_resource else []
                ),
                "internet_route": bool(
                    interface_subnet_resource
                    and interface_subnet_resource.attributes.get("internet_route")
                ),
                "internet_route_path": (
                    interface_subnet_resource.attributes.get("internet_route_path", [])
                    if interface_subnet_resource else []
                ),
                "required_firewall_layers": interface_layers,
                "firewall_ids": sorted(
                    interface_nsgs | (
                        {interface_subnet_nsg_id}
                        if interface_subnet_nsg_id else set()
                    )
                ),
            })
        subnet_id = subnet_ids[0] if subnet_ids else ""
        subnet = subnet_by_id.get(str(subnet_id).lower(), {})
        subnet_nsg = _get(subnet, "network_security_group")
        if _get(subnet_nsg, "id"):
            attached_nsgs.add(str(_get(subnet_nsg, "id")).lower())
        attached_nsgs.update(nic_nsgs)
        required_firewall_layers = {}
        if _get(subnet_nsg, "id"):
            required_firewall_layers["azure_subnet_nsg"] = [
                str(_get(subnet_nsg, "id")).lower()
            ]
        if nic_nsgs:
            required_firewall_layers["azure_nic_nsg"] = sorted(nic_nsgs)
        subnet_resource = next(
            (item for item in inventory.resources
             if item.resource_type == "subnet" and item.resource_id.lower() == str(subnet_id).lower()),
            None,
        )
        tags = _get(vm, "tags", {}) or {}
        inventory.resources.append(NetworkResource(
            "vm", "Azure", vm_id, str(_get(vm, "location", "")),
            network_id=subnet_resource.network_id if subnet_resource else "",
            subnet_id=subnet_id, associated_ips=ips,
            security_rule_ids=sorted(attached_nsgs),
            attributes={
                "name": _get(vm, "name"),
                "tags": tags,
                "environment": tags.get("environment", tags.get("env", "")),
                "network_cidrs": (
                    subnet_resource.attributes.get("network_cidrs_vnet", [])
                    if subnet_resource else []
                ),
                "internet_route": bool(subnet_resource and subnet_resource.attributes.get("internet_route")),
                "internet_route_path": subnet_resource.attributes.get("internet_route_path", []) if subnet_resource else [],
                "firewall_ids": sorted(attached_nsgs),
                "required_firewall_layers": required_firewall_layers,
                "network_interfaces": interface_paths,
            },
        ))

    for nsg in nsgs:
        nsg_id = str(_get(nsg, "id", "")).lower()
        inventory.resources.append(NetworkResource(
            "network_security_group", "Azure", _get(nsg, "id", ""),
            str(_get(nsg, "location", "")),
            attributes={"name": _get(nsg, "name")},
        ))
        affected_resources = [
            item for item in inventory.resources
            if item.resource_type == "vm" and nsg_id in item.security_rule_ids
        ]
        affected = [item.resource_id for item in affected_resources]
        network_cidrs = sorted({
            cidr
            for item in affected_resources
            for subnet in inventory.resources
            if subnet.resource_type == "subnet" and subnet.resource_id == item.subnet_id
            for cidr in subnet.attributes.get("network_cidrs_vnet", [])
        })
        for rule_group, is_default in (
            (_get(nsg, "default_security_rules", []) or [], True),
            (_get(nsg, "security_rules", []) or [], False),
        ):
            for rule in rule_group:
                source_prefixes = _as_list(
                    _get(rule, "source_address_prefixes")
                    or _get(rule, "source_address_prefix")
                )
                destination_prefixes = _as_list(
                    _get(rule, "destination_address_prefixes")
                    or _get(rule, "destination_address_prefix")
                )
                direction = _enum_text(
                    _get(rule, "direction", "Inbound"), "Inbound"
                ).lower()
                for low, high in _port_ranges(rule):
                    inventory.rules.append(SecurityRule(
                        rule_id=str(_get(rule, "id", _get(rule, "name", ""))),
                        firewall_id=nsg_id,
                        direction=direction,
                        action=_enum_text(_get(rule, "access", "Deny"), "Deny").lower(),
                        source_cidrs=_source_cidrs(source_prefixes, network_cidrs),
                        destination_cidrs=_source_cidrs(destination_prefixes, network_cidrs),
                        protocol=_protocol(_get(rule, "protocol", "*")),
                        from_port=low,
                        to_port=high,
                        priority=_get(rule, "priority"),
                        applies_to=affected,
                        ordered=True,
                        raw={
                            "source_prefixes": source_prefixes,
                            "destination_prefixes": destination_prefixes,
                            "network_id": _get(_get(rule, "network_security_group", {}), "id"),
                            "default_rule": is_default,
                        },
                    ))

    for firewall in firewalls:
        firewall_id = _get(firewall, "id", "")
        policy_ref = _get(firewall, "firewall_policy")
        policy_id = str(_get(policy_ref, "id", "")).lower()
        public_ips = []
        for config in _get(firewall, "ip_configurations", []) or []:
            ref = _get(config, "public_ip_address")
            ip = public_ip_by_id.get(str(_get(ref, "id", "")).lower())
            if ip:
                public_ips.append(ip)
        inventory.resources.append(NetworkResource(
            "firewall", "Azure", firewall_id, str(_get(firewall, "location", "")),
            associated_ips=public_ips,
            security_rule_ids=[firewall_id] + ([policy_id] if policy_id else []),
            attributes={
                "name": _get(firewall, "name"),
                "public_ips": public_ips,
                "public_entrypoint": bool(public_ips),
                "internet_route": bool(public_ips),
                "required_firewall_layers": (
                    {"azure_firewall_policy": [policy_id]} if policy_id else {}
                ),
            },
        ))
        for collection in _get(firewall, "network_rule_collections", []) or []:
            properties = _get(collection, "properties", collection)
            action = _enum_text(_get(properties, "action", "Allow"), "Allow")
            priority = _get(properties, "priority")
            for rule in _get(properties, "rules", []) or []:
                source_prefixes = _as_list(_get(rule, "source_addresses"))
                destination_prefixes = _as_list(_get(rule, "destination_addresses"))
                direction = (
                    "ingress" if any(_is_external_address(value) for value in source_prefixes)
                    else "egress"
                )
                for protocol in _protocols(_get(rule, "protocols", "*")):
                    for low, high in _range_values(_get(rule, "destination_ports")):
                        inventory.rules.append(SecurityRule(
                            rule_id=str(_get(rule, "name", "")),
                            firewall_id=firewall_id,
                            direction=direction,
                            action=action.lower(),
                            source_cidrs=_source_cidrs(source_prefixes, []),
                            destination_cidrs=_source_cidrs(destination_prefixes, []),
                            protocol=protocol,
                            from_port=low,
                            to_port=high,
                            priority=priority,
                            ordered=True,
                            raw={"collection": _get(collection, "name")},
                        ))
        if _get(firewall, "nat_rule_collections", []):
            inventory.coverage_errors.append(
                f"Azure Firewall DNAT rules for {firewall_id} are not included "
                "in network exposure analysis."
            )
        if _get(firewall, "application_rule_collections", []):
            inventory.coverage_errors.append(
                f"Azure Firewall application rules for {firewall_id} are not "
                "included in network exposure analysis."
            )

    for resource_type, resources in (
        ("load_balancer", load_balancers),
        ("application_gateway", application_gateways),
        ("vpn_gateway", virtual_gateways),
        ("express_route_circuit", express_route_circuits),
    ):
        for resource in resources:
            resource_id = _get(resource, "id", "")
            ips = []
            for config in _get(resource, "frontend_ip_configurations", []) or []:
                ref = _get(config, "public_ip_address")
                ip = public_ip_by_id.get(str(_get(ref, "id", "")).lower())
                if ip:
                    ips.append(ip)
            inventory.resources.append(NetworkResource(
                resource_type, "Azure", resource_id,
                str(_get(resource, "location", "")),
                associated_ips=ips,
                security_rule_ids=[resource_id] if resource_type == "application_gateway" else [],
                attributes={
                    "name": _get(resource, "name"),
                    "public_ips": ips,
                    "public_entrypoint": bool(ips),
                    "internet_route": bool(ips),
                },
            ))
            if not ips or resource_type == "vpn_gateway":
                continue
            if resource_type == "load_balancer":
                listeners = [
                    (listener, "load_balancing_rule")
                    for listener in _get(resource, "load_balancing_rules", []) or []
                ] + [
                    (listener, "inbound_nat_rule")
                    for listener in _get(resource, "inbound_nat_rules", []) or []
                ]
                inventory.resources[-1].attributes["listeners_collected"] = True
                inventory.resources[-1].attributes["listeners"] = []
                for listener, listener_type in listeners:
                    port = _get(listener, "frontend_port")
                    try:
                        start = end = int(port)
                    except (TypeError, ValueError):
                        start, end = 0, 65535
                    inventory.resources[-1].attributes["listeners"].append({
                        "from_port": start,
                        "to_port": end,
                    })
                    inventory.rules.append(SecurityRule(
                        rule_id=str(_get(listener, "id", _get(listener, "name", ""))),
                        firewall_id=resource_id,
                        direction="ingress",
                        action="allow",
                        source_cidrs=["0.0.0.0/0", "::/0"],
                        protocol=_protocol(_get(listener, "protocol", "tcp")),
                        from_port=start,
                        to_port=end,
                        applies_to=[resource_id],
                        raw={
                            "backend_port": _get(listener, "backend_port"),
                            "entrypoint_type": listener_type,
                        },
                    ))
            elif resource_type == "application_gateway":
                inventory.resources[-1].attributes["listeners_collected"] = True
                inventory.resources[-1].attributes["listeners"] = []
                port_by_id = {
                    str(_get(port, "id", "")).lower(): _get(port, "port")
                    for port in _get(resource, "frontend_ports", []) or []
                }
                for listener in _get(resource, "http_listeners", []) or []:
                    frontend_port = _get(listener, "frontend_port")
                    port_id = str(_get(frontend_port, "id", "")).lower()
                    try:
                        port = int(port_by_id.get(port_id))
                    except (TypeError, ValueError):
                        continue
                    inventory.resources[-1].attributes["listeners"].append({
                        "port": port,
                    })
                    inventory.rules.append(SecurityRule(
                        rule_id=str(_get(listener, "id", _get(listener, "name", ""))),
                        firewall_id=resource_id,
                        direction="ingress",
                        action="allow",
                        source_cidrs=["0.0.0.0/0", "::/0"],
                        protocol="tcp",
                        from_port=port,
                        to_port=port,
                        applies_to=[resource_id],
                        raw={"protocol": _get(listener, "protocol"), "entrypoint_type": "application_gateway"},
                    ))

    return inventory

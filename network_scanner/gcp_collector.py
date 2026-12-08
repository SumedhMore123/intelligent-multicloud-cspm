"""Google Compute Engine read-only network collector."""

from .collectors import CollectorError
from .models.network import NetworkInventory, NetworkResource, SecurityRule


def _get(value, name, default=None):
    if isinstance(value, dict):
        return value.get(name, default)
    if hasattr(value, "to_dict"):
        return value.to_dict().get(name, default)
    return getattr(value, name, default)


def _iter_aggregated(client, operation, project):
    method = getattr(client, operation, None)
    if method is None:
        raise CollectorError(f"GCP client does not provide {operation}()")
    response = method(request={"project": project})
    values = getattr(response, "items", None)
    if isinstance(values, dict):
        for scope in values.values():
            for item in _get(scope, "instances", []) or []:
                yield item
            for key in ("networks", "subnetworks", "routes", "firewalls", "addresses",
                        "forwarding_rules", "routers", "firewall_policies"):
                for item in _get(scope, key, []) or []:
                    yield item
        return
    for item in response:
        if isinstance(item, tuple) and len(item) == 2:
            scope = item[1]
            for key in ("instances", "networks", "subnetworks", "routes", "firewalls",
                        "addresses", "forwarding_rules", "routers", "firewall_policies"):
                for nested in _get(scope, key, []) or []:
                    yield nested
        else:
            yield item


def _last(value):
    return str(value or "").rstrip("/").split("/")[-1]


def _network_key(value):
    parts = [part for part in str(value or "").lower().rstrip("/").split("/") if part]
    try:
        project_index = parts.index("projects")
        project = parts[project_index + 1]
        networks_index = parts.index("networks", project_index + 2)
        return project, parts[networks_index + 1]
    except (ValueError, IndexError):
        return None


def _network_matches(left, right):
    left_value = str(left or "").rstrip("/").lower()
    right_value = str(right or "").rstrip("/").lower()
    if not left_value or not right_value:
        return False
    left_key = _network_key(left)
    right_key = _network_key(right)
    return left_key == right_key if left_key and right_key else (
        left_value == right_value
    )


def _service_account_key(value):
    return str(value or "").lower().rstrip("/").rsplit("/", 1)[-1]


def _is_organization_target(target, organization_id):
    parts = [
        part for part in str(target or "").lower().rstrip("/").split("/") if part
    ]
    return len(parts) >= 2 and parts[-2:] == [
        "organizations", str(organization_id).lower()
    ]


def _is_folder_target(target):
    parts = [part for part in str(target or "").lower().rstrip("/").split("/") if part]
    return len(parts) >= 2 and parts[-2] == "folders"


def _add_coverage_error(inventory, message):
    if message not in inventory.coverage_errors:
        inventory.coverage_errors.append(message)


def _port_ranges(rule):
    ports = _get(rule, "ports", None)
    if not ports:
        return [(0, 65535)]
    ranges = []
    for value in ports:
        try:
            if "-" in str(value):
                start, end = str(value).split("-", 1)
                ranges.append((int(start), int(end)))
            else:
                port = int(value)
                ranges.append((port, port))
        except (TypeError, ValueError):
            ranges.append((0, 65535))
    return ranges or [(0, 65535)]


def _create_clients(clients=None):
    if clients:
        return clients
    try:
        from google.cloud import compute_v1
    except ImportError as error:
        raise CollectorError(
            "GCP scanning requires google-cloud-compute. Install the project "
            "requirements and configure Application Default Credentials."
        ) from error
    try:
        return {
            "instances": compute_v1.InstancesClient(),
            "networks": compute_v1.NetworksClient(),
            "subnetworks": compute_v1.SubnetworksClient(),
            "routes": compute_v1.RoutesClient(),
            "firewalls": compute_v1.FirewallsClient(),
            "addresses": compute_v1.AddressesClient(),
            "forwarding_rules": compute_v1.ForwardingRulesClient(),
            "routers": compute_v1.RoutersClient(),
            "firewall_policies": compute_v1.FirewallPoliciesClient(),
        }
    except Exception as error:
        raise CollectorError(f"Could not initialize GCP read-only clients: {error}") from error


_LIST_OPERATIONS = {
    "instances": "aggregated_list",
    "networks": "list",
    "subnetworks": "aggregated_list",
    "routes": "list",
    "firewalls": "list",
    "addresses": "aggregated_list",
    "forwarding_rules": "aggregated_list",
    "routers": "aggregated_list",
}


def collect_gcp_inventory(project, clients=None, organization_id=None):
    """Collect GCP Compute network resources and firewall configuration."""
    clients = _create_clients(clients)
    inventory = NetworkInventory()
    required = ("instances", "networks", "subnetworks", "routes", "firewalls",
                "addresses", "forwarding_rules", "routers")
    if any(key not in clients for key in required):
        raise CollectorError(f"GCP collector clients must include: {', '.join(required)}")
    try:
        values = {
            key: list(_iter_aggregated(
                clients[key], _LIST_OPERATIONS[key], project
            ))
            for key in required
        }
    except Exception as error:
        raise CollectorError(f"GCP network inventory collection failed: {error}") from error

    networks = values["networks"]
    subnetworks = values["subnetworks"]
    routes = values["routes"]
    firewalls = values["firewalls"]
    addresses = values["addresses"]
    forwarding_rules = values["forwarding_rules"]
    routers = values["routers"]
    instances = values["instances"]

    for network in networks:
        network_id = _get(network, "self_link", "") or _get(network, "name", "")
        cidrs = []
        inventory.resources.append(NetworkResource(
            "network", "GCP", network_id,
            network_id=network_id,
            attributes={
                "name": _get(network, "name"),
                "environment": _get(network, "name", ""),
                "network_cidrs": cidrs,
                "routing_mode": _get(network, "routing_config", {}).get("routing_mode")
                if isinstance(_get(network, "routing_config", {}), dict) else "",
            },
        ))
        for peering in _get(network, "peerings", []) or []:
            peer_network = _get(peering, "network", "")
            if peer_network:
                inventory.resources.append(NetworkResource(
                    "peering", "GCP",
                    f"{network_id}:{_get(peering, 'name', peer_network)}",
                    network_id=network_id,
                    attributes={
                        "network_id": network_id,
                        "peer_network_id": peer_network,
                        "state": _get(peering, "state"),
                    },
                ))

    subnet_by_url = {}
    subnet_cidrs = {}
    for subnet in subnetworks:
        subnet_url = _get(subnet, "self_link", "") or _get(subnet, "name", "")
        network_url = _get(subnet, "network", "")
        cidr = _get(subnet, "ip_cidr_range", "")
        subnet_by_url[subnet_url.lower()] = subnet
        subnet_cidrs[subnet_url.lower()] = cidr
        network_resource = next(
            (item for item in inventory.resources
             if item.resource_type == "network" and item.resource_id == network_url),
            None,
        )
        if network_resource and cidr:
            network_resource.attributes["network_cidrs"].append(cidr)
        inventory.resources.append(NetworkResource(
            "subnet", "GCP", subnet_url,
            _last(_get(subnet, "region", "")),
            network_id=network_url, subnet_id=subnet_url,
            attributes={
                "name": _get(subnet, "name"),
                "network_cidrs": [cidr] if cidr else [],
            },
        ))

    internet_routes = {}
    for route in routes:
        destination = _get(route, "dest_range", "")
        gateway = _get(route, "next_hop_gateway", "")
        is_internet = destination in {"0.0.0.0/0", "::/0"} and (
            "default-internet-gateway" in str(gateway)
        )
        network_url = _get(route, "network", "")
        if is_internet:
            internet_routes.setdefault(network_url, []).append({
                "route_id": _get(route, "name"),
                "destination": destination,
                "target": gateway,
            })
        inventory.resources.append(NetworkResource(
            "route", "GCP", _get(route, "self_link", "") or _get(route, "name", ""),
            network_id=network_url,
            attributes={
                "name": _get(route, "name"),
                "destination": destination,
                "next_hop": gateway,
                "internet_route": is_internet,
                "priority": _get(route, "priority"),
            },
        ))
    for subnet_resource in inventory.resources:
        if subnet_resource.resource_type != "subnet":
            continue
        paths = internet_routes.get(subnet_resource.network_id, [])
        subnet_resource.attributes["internet_route"] = bool(paths)
        subnet_resource.attributes["internet_route_path"] = paths

    for address in addresses:
        address_status = _get(address, "status", "")
        address_type = str(_get(address, "address_type", "") or "").upper()
        inventory.resources.append(NetworkResource(
            "public_ip" if address_type == "EXTERNAL" else "ip_address",
            "GCP", _get(address, "self_link", "") or _get(address, "name", ""),
            _last(_get(address, "region", "")),
            associated_ips=[_get(address, "address")] if _get(address, "address") else [],
            attributes={
                "name": _get(address, "name"),
                "status": address_status,
                "users": _get(address, "users", []),
                "attached": address_status == "IN_USE",
                "allocation_type": address_type,
            },
        ))

    firewall_by_network = {}
    for firewall in firewalls:
        network_url = _get(firewall, "network", "")
        firewall_id = _get(firewall, "self_link", "") or _get(firewall, "name", "")
        firewall_by_network.setdefault(network_url, []).append(firewall_id)
        inventory.resources.append(NetworkResource(
            "firewall", "GCP", firewall_id, network_id=network_url,
            attributes={
                "name": _get(firewall, "name"),
                "direction": _get(firewall, "direction"),
                "priority": _get(firewall, "priority", 1000),
                "target_tags": _get(firewall, "target_tags", []),
                "target_service_accounts": _get(firewall, "target_service_accounts", []),
            },
        ))
        for action_key, action in (("allowed", "allow"), ("denied", "deny")):
            for entry in _get(firewall, action_key, []) or []:
                for start, end in _port_ranges(entry):
                    inventory.rules.append(SecurityRule(
                        rule_id=firewall_id,
                        firewall_id=firewall_id,
                        direction=str(_get(firewall, "direction", "INGRESS")).lower(),
                        action=action,
                        source_cidrs=list(_get(firewall, "source_ranges", []) or []),
                        destination_cidrs=list(_get(firewall, "destination_ranges", []) or []),
                        protocol=str(_get(entry, "ip_protocol", "*")).lower(),
                        from_port=start,
                        to_port=end,
                        priority=_get(firewall, "priority", 1000),
                        ordered=True,
                        raw={
                            "network_id": network_url,
                            "target_tags": _get(firewall, "target_tags", []),
                            "target_service_accounts": _get(firewall, "target_service_accounts", []),
                            "disabled": _get(firewall, "disabled", False),
                            "logging": _get(firewall, "log_config"),
                        },
                    ))

    for instance in instances:
        instance_id = _get(instance, "self_link", "") or _get(instance, "name", "")
        network_interfaces = _get(instance, "network_interfaces", []) or []
        tags = list(_get(_get(instance, "tags"), "items", []) or [])
        service_accounts = [
            _get(account, "email") for account in _get(instance, "service_accounts", []) or []
            if _get(account, "email")
        ]
        interface_paths = []
        public_ips = set()
        applicable_firewalls = set()
        network_cidrs = set()
        for interface in network_interfaces:
            network_url = _get(interface, "network", "")
            subnet_url = _get(interface, "subnetwork", "")
            interface_ips = set()
            for access_config in _get(interface, "access_configs", []) or []:
                nat_ip = _get(access_config, "nat_i_p") or _get(access_config, "nat_ip")
                if nat_ip:
                    interface_ips.add(nat_ip)
                    public_ips.add(nat_ip)
            interface_firewalls = set()
            for firewall in firewalls:
                if not _network_matches(_get(firewall, "network", ""), network_url):
                    continue
                target_tags = set(_get(firewall, "target_tags", []) or [])
                target_accounts = {
                    _service_account_key(account)
                    for account in _get(firewall, "target_service_accounts", []) or []
                }
                if (
                    not target_tags and not target_accounts
                    or target_tags.intersection(tags)
                    or target_accounts.intersection(
                        _service_account_key(account) for account in service_accounts
                    )
                ):
                    firewall_id = (
                        _get(firewall, "self_link", "")
                        or _get(firewall, "name", "")
                    )
                    interface_firewalls.add(firewall_id)
                    applicable_firewalls.add(firewall_id)
            subnet_resource = next(
                (item for item in inventory.resources
                 if item.resource_type == "subnet"
                 and item.resource_id == subnet_url),
                None,
            )
            network_resource = next(
                (item for item in inventory.resources
                 if item.resource_type == "network"
                 and item.resource_id == network_url),
                None,
            )
            interface_cidrs = (
                network_resource.attributes.get("network_cidrs", [])
                if network_resource else []
            )
            network_cidrs.update(interface_cidrs)
            interface_paths.append({
                "network_interface_id": _get(interface, "name")
                or f"{_last(instance_id)}:{_last(network_url)}",
                "network_id": network_url,
                "subnet_id": subnet_url,
                "associated_ips": sorted(interface_ips),
                "security_rule_ids": sorted(interface_firewalls),
                "firewall_ids": sorted(interface_firewalls),
                "required_firewall_layers": (
                    {"gcp_firewall": sorted(interface_firewalls)}
                    if interface_firewalls else {}
                ),
                "internet_route": bool(
                    subnet_resource
                    and subnet_resource.attributes.get("internet_route")
                ),
                "internet_route_path": (
                    subnet_resource.attributes.get("internet_route_path", [])
                    if subnet_resource else []
                ),
                "network_cidrs": interface_cidrs,
            })
        network_url = next(
            (path["network_id"] for path in interface_paths if path["network_id"]),
            "",
        )
        subnet_url = next(
            (path["subnet_id"] for path in interface_paths if path["subnet_id"]),
            "",
        )
        first_path = interface_paths[0] if interface_paths else {}
        ips = sorted(public_ips)
        inventory.resources.append(NetworkResource(
            "compute_instance", "GCP", instance_id,
            _last(_get(instance, "zone", "")),
            network_id=network_url, subnet_id=subnet_url,
            associated_ips=ips, security_rule_ids=sorted(applicable_firewalls),
            attributes={
                "name": _get(instance, "name"),
                "state": _get(instance, "status"),
                "tags": tags,
                "service_accounts": service_accounts,
                "firewall_ids": sorted(applicable_firewalls),
                "required_firewall_layers": {
                    "gcp_firewall": sorted(applicable_firewalls),
                } if applicable_firewalls else {},
                "internet_route": first_path.get("internet_route", False),
                "internet_route_path": first_path.get("internet_route_path", []),
                "network_cidrs": sorted(network_cidrs),
                "network_interfaces": interface_paths,
            },
        ))
    instance_targets_by_firewall = {}
    for instance_resource in inventory.resources:
        if instance_resource.resource_type != "compute_instance":
            continue
        for interface in instance_resource.attributes.get("network_interfaces", []):
            for firewall_id in interface.get("firewall_ids", []):
                instance_targets_by_firewall.setdefault(firewall_id, set()).add(
                    instance_resource.resource_id
                )
    for rule in inventory.rules:
        if rule.raw.get("network_id") and rule.firewall_id in instance_targets_by_firewall:
            rule.applies_to = sorted(
                instance_targets_by_firewall[rule.firewall_id]
            )

    if organization_id:
        policy_client = clients.get("firewall_policies")
        if policy_client is None:
            _add_coverage_error(inventory,
                "GCP hierarchical firewall policies were not scanned: "
                "FirewallPoliciesClient is unavailable."
            )
        else:
            try:
                policies = list(policy_client.list(
                    request={"parent_id": f"organizations/{organization_id}"}
                ))
            except Exception as error:
                _add_coverage_error(inventory,
                    f"GCP hierarchical firewall policies: {error}"
                )
            else:
                _add_coverage_error(
                    inventory,
                    "Folder-level GCP hierarchical firewall policies and project "
                    "ancestry were not collected; only organization-level policy "
                    "associations can be evaluated.",
                )
                compute_resources = [
                    resource for resource in inventory.resources
                    if resource.resource_type == "compute_instance"
                ]
                for policy in policies:
                    policy_id = _get(policy, "self_link", "") or _get(policy, "name", "")
                    associations = _get(policy, "associations", []) or []
                    inventory.resources.append(NetworkResource(
                        "hierarchical_firewall_policy", "GCP", policy_id,
                        attributes={
                            "name": _get(policy, "name"),
                            "organization_id": organization_id,
                            "associations": [
                                _get(association, "attachment_target")
                                for association in associations
                            ],
                        },
                    ))
                    organization_associations = []
                    for association in associations:
                        attachment_target = _get(
                            association, "attachment_target", ""
                        )
                        if _is_organization_target(
                            attachment_target, organization_id
                        ):
                            organization_associations.append(association)
                        elif _is_folder_target(attachment_target):
                            _add_coverage_error(
                                inventory,
                                "A GCP hierarchical firewall policy is attached to "
                                f"{attachment_target}; project ancestry is unknown, "
                                "so the policy was not associated with compute "
                                "instances.",
                            )
                    if not organization_associations:
                        continue

                    scoped_interfaces = [
                        (resource, interface)
                        for resource in compute_resources
                        for interface in resource.attributes.get(
                            "network_interfaces", []
                        )
                    ]
                    for association in organization_associations:
                        for resource, interface in scoped_interfaces:
                            layers = resource.attributes.setdefault(
                                "required_firewall_layers", {}
                            )
                            hierarchy_ids = layers.setdefault(
                                "gcp_hierarchical_firewall", []
                            )
                            if policy_id not in hierarchy_ids:
                                hierarchy_ids.append(policy_id)
                            interface_layers = interface.setdefault(
                                "required_firewall_layers", {}
                            )
                            interface_hierarchy_ids = interface_layers.setdefault(
                                "gcp_hierarchical_firewall", []
                            )
                            if policy_id not in interface_hierarchy_ids:
                                interface_hierarchy_ids.append(policy_id)
                            interface["firewall_ids"] = sorted(
                                set(interface.get("firewall_ids", []))
                                | {policy_id}
                            )
                            interface["security_rule_ids"] = sorted(
                                set(interface.get("security_rule_ids", []))
                                | {policy_id}
                            )

                    for policy_rule in _get(policy, "rules", []) or []:
                        if _get(policy_rule, "disabled", False):
                            continue
                        target_resources = [
                            str(_get(target, "name", target))
                            for target in (
                                _get(policy_rule, "target_resources", []) or []
                            )
                        ]
                        target_accounts = [
                            _service_account_key(account)
                            for account in (
                                _get(policy_rule, "target_service_accounts", []) or []
                            )
                        ]
                        unresolved_targets = [
                            target for target in target_resources
                            if _network_key(target) is None
                        ]
                        if unresolved_targets:
                            _add_coverage_error(
                                inventory,
                                f"GCP hierarchical firewall policy {policy_id} "
                                "contains targetResources that could not be matched "
                                "to VPC networks.",
                            )
                            for resource, interface in scoped_interfaces:
                                accounts = {
                                    _service_account_key(account)
                                    for account in resource.attributes.get(
                                        "service_accounts", []
                                    )
                                }
                                if not target_accounts or accounts.intersection(
                                    target_accounts
                                ):
                                    interface["network_analysis_incomplete"] = True
                            continue
                        target_secure_tags = (
                            _get(policy_rule, "target_secure_tags", []) or []
                        )
                        target_type = str(
                            _get(policy_rule, "target_type", "") or ""
                        ).upper()
                        matcher = _get(policy_rule, "match", {}) or {}
                        matcher_data = (
                            matcher if isinstance(matcher, dict)
                            else matcher.to_dict() if hasattr(matcher, "to_dict")
                            else {}
                        )
                        supported_match_fields = {
                            "src_ip_ranges", "dest_ip_ranges", "layer4_configs",
                        }
                        unsupported_match_fields = [
                            key for key, value in matcher_data.items()
                            if key not in supported_match_fields
                            and value not in (None, "", [], False)
                        ]
                        candidates = []
                        for resource, interface in scoped_interfaces:
                            if target_resources and not any(
                                _network_matches(interface.get("network_id"), target)
                                for target in target_resources
                            ):
                                continue
                            accounts = {
                                _service_account_key(account)
                                for account in resource.attributes.get(
                                    "service_accounts", []
                                )
                            }
                            if target_accounts and not accounts.intersection(
                                target_accounts
                            ):
                                continue
                            candidates.append((resource, interface))

                        if target_type and target_type not in {"INSTANCE", "INSTANCES"}:
                            _add_coverage_error(
                                inventory,
                                f"GCP hierarchical firewall policy {policy_id} "
                                f"uses unsupported target type {target_type}.",
                            )
                            for _resource, interface in candidates:
                                interface["network_analysis_incomplete"] = True
                            continue
                        if target_secure_tags:
                            _add_coverage_error(
                                inventory,
                                f"GCP hierarchical firewall policy {policy_id} "
                                "uses secure-tag targets that this collector cannot "
                                "resolve.",
                            )
                            for _resource, interface in candidates:
                                interface["network_analysis_incomplete"] = True
                            continue
                        if unsupported_match_fields:
                            _add_coverage_error(
                                inventory,
                                f"GCP hierarchical firewall policy {policy_id} "
                                "uses unsupported match fields: "
                                f"{', '.join(sorted(unsupported_match_fields))}.",
                            )
                            for _resource, interface in candidates:
                                interface["network_analysis_incomplete"] = True
                            continue

                        action = str(
                            _get(policy_rule, "action", "deny")
                        ).lower()
                        if action not in {"allow", "deny", "goto_next"}:
                            _add_coverage_error(
                                inventory,
                                f"GCP hierarchical firewall policy {policy_id} "
                                f"uses unsupported action {action}.",
                            )
                            for _resource, interface in candidates:
                                interface["network_analysis_incomplete"] = True
                            continue

                        matcher = _get(policy_rule, "match", {}) or {}
                        sources = list(
                            _get(matcher, "src_ip_ranges", []) or []
                        )
                        destinations = list(
                            _get(matcher, "dest_ip_ranges", []) or []
                        )
                        layer4 = _get(matcher, "layer4_configs", []) or []
                        if not layer4:
                            layer4 = [{"ip_protocol": "*", "ports": []}]
                        matched_resources = sorted({
                            resource.resource_id for resource, _interface in candidates
                        })
                        matched_networks = sorted({
                            interface.get("network_id", "")
                            for _resource, interface in candidates
                            if interface.get("network_id")
                        }) if target_resources else []
                        for config in layer4:
                            for start, end in _port_ranges(config):
                                rule_id = (
                                    f"{policy_id}:{_get(policy_rule, 'priority', 0)}:"
                                    f"{_get(policy_rule, 'rule_name', '')}"
                                )
                                inventory.rules.append(SecurityRule(
                                    rule_id=rule_id,
                                    firewall_id=policy_id,
                                    direction=str(
                                        _get(policy_rule, "direction", "INGRESS")
                                    ).lower(),
                                    action=action,
                                    source_cidrs=sources,
                                    destination_cidrs=destinations,
                                    protocol=str(
                                        _get(config, "ip_protocol", "*")
                                    ).lower(),
                                    from_port=start,
                                    to_port=end,
                                    priority=_get(policy_rule, "priority"),
                                    applies_to=matched_resources,
                                    ordered=True,
                                    raw={
                                        "policy_id": policy_id,
                                        "association_targets": [
                                            _get(item, "attachment_target", "")
                                            for item in organization_associations
                                        ],
                                        "target_networks": matched_networks,
                                        "target_service_accounts": target_accounts,
                                        "association_priority": [
                                            _get(item, "priority")
                                            for item in organization_associations
                                        ],
                                    },
                                ))
    else:
        _add_coverage_error(inventory,
            "GCP organization-level hierarchical firewall policies were not scanned; "
            "provide organization_id to include them."
        )

    for router in routers:
        inventory.resources.append(NetworkResource(
            "cloud_router", "GCP",
            _get(router, "self_link", "") or _get(router, "name", ""),
            _last(_get(router, "region", "")),
            network_id=_get(router, "network", ""),
            attributes={
                "name": _get(router, "name"),
                "nat_configs": _get(router, "nats", []),
            },
        ))

    for rule in forwarding_rules:
        ip_address = _get(rule, "i_p_address") or _get(rule, "ip_address")
        rule_id = _get(rule, "self_link", "") or _get(rule, "name", "")
        is_public = bool(ip_address) and _get(rule, "load_balancing_scheme") != "INTERNAL"
        inventory.resources.append(NetworkResource(
            "forwarding_rule", "GCP",
            rule_id,
            _last(_get(rule, "region", "")),
            network_id=_get(rule, "network", ""),
            associated_ips=[ip_address] if ip_address else [],
            attributes={
                "name": _get(rule, "name"),
                "load_balancing_scheme": _get(rule, "load_balancing_scheme"),
                "target": _get(rule, "target"),
                "ports": _get(rule, "ports"),
                "internet_route": is_public,
                "public_entrypoint": is_public,
            },
        ))
        if is_public:
            port_range = _get(rule, "port_range")
            ports = _get(rule, "ports", []) or []
            if port_range:
                ports = [port_range]
            for value in ports or ["0-65535"]:
                try:
                    if "-" in str(value):
                        start, end = str(value).split("-", 1)
                        start, end = int(start), int(end)
                    else:
                        start = end = int(value)
                except (TypeError, ValueError):
                    start, end = 0, 65535
                inventory.rules.append(SecurityRule(
                    rule_id=f"{rule_id}:listener",
                    firewall_id=rule_id,
                    direction="ingress",
                    action="allow",
                    source_cidrs=["0.0.0.0/0", "::/0"],
                    protocol=str(_get(rule, "ip_protocol", "tcp")).lower(),
                    from_port=start,
                    to_port=end,
                    applies_to=[rule_id],
                    raw={"target": _get(rule, "target"), "entrypoint_type": "forwarding_rule"},
                ))

    return inventory

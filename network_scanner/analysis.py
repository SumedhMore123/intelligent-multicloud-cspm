"""Passive, provider-neutral network exposure analysis."""

import ipaddress
from collections import Counter

from .models.network import NetworkFinding


RISKY_PORTS = {
    21: ("FTP", "MEDIUM"),
    22: ("SSH", "HIGH"),
    23: ("Telnet", "MEDIUM"),
    80: ("unencrypted HTTP", "MEDIUM"),
    1433: ("Microsoft SQL Server", "CRITICAL"),
    3306: ("MySQL", "CRITICAL"),
    3389: ("RDP", "HIGH"),
    5432: ("PostgreSQL", "CRITICAL"),
    9200: ("Elasticsearch", "CRITICAL"),
    27017: ("MongoDB", "CRITICAL"),
}
DATABASE_PORTS = {1433, 3306, 5432, 9200, 27017}
_ENVIRONMENT_WORDS = ("prod", "production", "dev", "development", "test", "staging")
_DATABASE_WORDS = ("database", "db-", "-db", "backend", "back-end", "data")


def _is_external_cidr(value):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except (TypeError, ValueError):
        return False
    if network.prefixlen == 0:
        return True
    if network.version == 4:
        non_public = (
            "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
            "224.0.0.0/4",
        )
    else:
        non_public = ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
    return not any(network.subnet_of(ipaddress.ip_network(block)) for block in non_public)


def _is_broad_cidr(value):
    try:
        network = ipaddress.ip_network(value, strict=False)
    except (TypeError, ValueError):
        return False
    return network.prefixlen <= (16 if network.version == 4 else 32)


def _normalize_protocol(protocol):
    value = str(protocol).lower()
    return {
        "-1": "*",
        "all": "*",
        "any": "*",
        "6": "tcp",
        "17": "udp",
        "1": "icmp",
        "58": "icmpv6",
    }.get(value, value)


def _contains_port(rule, port, protocol="tcp"):
    rule_protocol = _normalize_protocol(rule.protocol)
    if rule_protocol == "*":
        return True
    return (
        rule_protocol == _normalize_protocol(protocol)
        and rule.from_port <= port <= rule.to_port
    )


def _cidr_contains(outer, inner):
    try:
        outer_network = ipaddress.ip_network(outer, strict=False)
        inner_network = ipaddress.ip_network(inner, strict=False)
    except (TypeError, ValueError):
        return False
    return outer_network.version == inner_network.version and inner_network.subnet_of(outer_network)


def _rule_matches_port(rule, port, protocol="tcp"):
    rule_protocol = _normalize_protocol(rule.protocol)
    expected_protocol = _normalize_protocol(protocol)
    if rule_protocol not in {"*", expected_protocol}:
        return False
    if expected_protocol in {"icmp", "icmpv6"}:
        return True
    return rule.from_port <= port <= rule.to_port


def _layer_allows(firewall_ids, layer_name, source_cidr, port, protocol, inventory):
    rules = [
        rule for rule in inventory.rules
        if rule.firewall_id in firewall_ids
        and rule.direction.lower() in {"ingress", "inbound"}
        and not rule.raw.get("disabled", False)
        and any(_cidr_contains(cidr, source_cidr) for cidr in rule.source_cidrs)
        and _rule_matches_port(rule, port, protocol)
    ]
    if not rules:
        return layer_name == "gcp_hierarchical_firewall"
    if layer_name in {"aws_security_group", "security_group"}:
        return any(rule.action.lower() in {"allow", "accept"} for rule in rules)
    if any(rule.ordered for rule in rules):
        rules.sort(key=lambda rule: (rule.priority is None, rule.priority or 0))
        action = rules[0].action.lower()
        return action in {"allow", "accept"} or (
            layer_name == "gcp_hierarchical_firewall" and action == "goto_next"
        )
    return any(rule.action.lower() in {"allow", "accept"} for rule in rules)


def _path_allows(resource, source_cidr, port, inventory, protocol="tcp"):
    layers = resource.attributes.get("required_firewall_layers", {})
    if not layers:
        return True
    return all(
        _layer_allows(
            firewall_ids, layer_name, source_cidr, port, protocol, inventory
        )
        for layer_name, firewall_ids in layers.items()
    )


def _port_range(rule):
    if rule.protocol in {"*", "-1", "any", "all"}:
        return 0, 65535
    return rule.from_port, rule.to_port


def _candidate_protocols(rule):
    protocol = _normalize_protocol(rule.protocol)
    return ("tcp", "udp", "icmp", "icmpv6") if protocol == "*" else (protocol,)


def _candidate_ports(resource, rule, source_cidr, protocol, inventory):
    start, end = _port_range(rule)
    if protocol in {"icmp", "icmpv6"}:
        return [0]
    candidates = {start, end}
    for firewall_ids in resource.attributes.get("required_firewall_layers", {}).values():
        for layer_rule in inventory.rules:
            if (
                layer_rule.firewall_id not in firewall_ids
                or layer_rule.direction.lower() not in {"ingress", "inbound"}
                or layer_rule.raw.get("disabled", False)
                or _normalize_protocol(layer_rule.protocol) not in {"*", protocol}
                or not any(
                    _cidr_contains(cidr, source_cidr)
                    for cidr in layer_rule.source_cidrs
                )
            ):
                continue
            lower, upper = _port_range(layer_rule)
            if lower > end or upper < start:
                continue
            candidates.update((
                max(start, lower - 1),
                max(start, lower),
                min(end, upper),
                min(end, upper + 1),
            ))
    return sorted(candidates)


def _resource_rules(resource, inventory):
    attached = set(resource.security_rule_ids)
    attached.update(resource.attributes.get("firewall_ids", []))
    for rule in inventory.rules:
        if (
            rule.firewall_id in attached
            or resource.resource_id in rule.applies_to
            or rule.applies_to and resource.resource_id in rule.applies_to
        ) and not rule.raw.get("disabled", False):
            yield rule


def _has_internet_route(resource):
    return bool(
        resource.attributes.get("internet_route")
        or resource.attributes.get("active_internet_route")
    )


def _public_ips(resource):
    values = list(resource.associated_ips)
    values.extend(resource.attributes.get("public_ips", []))
    public = set()
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            address = ipaddress.ip_address(value.split("/", 1)[0])
        except ValueError:
            continue
        if address.version == 4:
            non_public = (
                "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8",
                "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                "224.0.0.0/4",
            )
        else:
            non_public = ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
        if not any(address in ipaddress.ip_network(block) for block in non_public):
            public.add(value)
    return sorted(public)


def _is_compute_or_entrypoint(resource):
    return resource.resource_type.lower().replace("-", "_") in {
        "instance", "vm", "compute_instance", "ec2", "load_balancer",
        "application_gateway", "forwarding_rule",
    }


def _matching_ingress_rules(resource, inventory):
    for rule in _resource_rules(resource, inventory):
        if rule.direction.lower() not in {"ingress", "inbound"}:
            continue
        if rule.action.lower() not in {"allow", "accept"}:
            continue
        if not any(_is_external_cidr(cidr) for cidr in rule.source_cidrs):
            continue
        yield rule


def _finding(resource, rule_id, severity, title, description, evidence, remediation, category):
    return NetworkFinding(
        resource_id=resource.resource_id,
        provider=resource.provider,
        severity=severity,
        rule_id=rule_id,
        title=title,
        description=description,
        evidence=evidence,
        remediation=remediation,
        category=category,
    )


def _rule_evidence(rule):
    return {
        "firewall_id": rule.firewall_id,
        "rule_id": rule.rule_id,
        "direction": rule.direction,
        "action": rule.action,
        "source_cidrs": rule.source_cidrs,
        "destination_cidrs": rule.destination_cidrs,
        "protocol": rule.protocol,
        "ports": [rule.from_port, rule.to_port],
        "priority": rule.priority,
        "raw": rule.raw,
    }


def _environment(value):
    text = str(value).lower()
    return next((word for word in _ENVIRONMENT_WORDS if word in text), "")


def _overlaps(left, right):
    try:
        a = ipaddress.ip_network(left, strict=False)
        b = ipaddress.ip_network(right, strict=False)
        return a.version == b.version and a.overlaps(b)
    except (TypeError, ValueError):
        return False


def _denied_before(rule, source_cidrs, port, inventory):
    if not rule.ordered or rule.priority is None:
        return False
    for deny in inventory.rules:
        if (
            deny.firewall_id != rule.firewall_id
            or not deny.ordered
            or deny.action.lower() != "deny"
            or deny.direction.lower() != rule.direction.lower()
            or deny.priority is None
            or deny.priority >= rule.priority
            or not _rule_matches_port(deny, port)
        ):
            continue
        if any(
            _cidr_contains(deny_cidr, source_cidr)
            for deny_cidr in deny.source_cidrs
            for source_cidr in source_cidrs
        ):
            return True
    return False


def analyze_network(inventory):
    """Return findings and measured metrics from a normalized inventory."""
    findings = []
    exposed_resources = set()

    for resource in inventory.resources:
        if not _is_compute_or_entrypoint(resource):
            continue
        public_ips = _public_ips(resource)
        if not public_ips and resource.attributes.get("public_entrypoint"):
            public_ips = ["internet-facing entry point"]
        if not public_ips or not _has_internet_route(resource):
            continue
        for rule in _matching_ingress_rules(resource, inventory):
            source_cidrs = [cidr for cidr in rule.source_cidrs if _is_external_cidr(cidr)]
            effective_paths = []
            for source_cidr in source_cidrs:
                for protocol in _candidate_protocols(rule):
                    for port in _candidate_ports(
                        resource, rule, source_cidr, protocol, inventory
                    ):
                        if _path_allows(
                            resource, source_cidr, port, inventory, protocol
                        ):
                            effective_paths.append((source_cidr, protocol, port))
            if effective_paths:
                exposed_resources.add(resource.resource_id)

            risky_ports = [
                (port, name, severity)
                for port, (name, severity) in RISKY_PORTS.items()
                if _contains_port(rule, port)
                and (
                    resource.resource_type.lower() != "load_balancer"
                    or not resource.attributes.get("listeners")
                    or any(
                        listener.get("port") == port
                        or listener.get("from_port", 0) <= port <= listener.get("to_port", 65535)
                        for listener in resource.attributes.get("listeners", [])
                    )
                )
            ]
            for port, name, base_severity in risky_ports:
                exposed_sources = [
                    cidr for cidr in source_cidrs
                    if _path_allows(resource, cidr, port, inventory)
                ]
                if not exposed_sources:
                    continue
                severity = "CRITICAL" if port in DATABASE_PORTS else base_severity
                findings.append(_finding(
                    resource,
                    "NET-EXPOSURE-001",
                    severity,
                    f"{name} exposed to the Internet",
                    f"{resource.resource_type} has an active Internet route and public IP, "
                    f"while an inbound firewall rule allows {name} (port {port}) from an external CIDR.",
                    {
                        "public_ips": public_ips,
                        "allowed_source_cidrs": exposed_sources,
                        "internet_route": resource.attributes.get(
                            "internet_route_path",
                            resource.attributes.get("internet_route", True),
                        ),
                        "firewall_rule": _rule_evidence(rule),
                        "port": port,
                    },
                    f"Remove the public path or restrict {name} to explicitly authorized source networks.",
                    "Direct Exposure",
                ))
            if effective_paths and not any(
                finding.resource_id == resource.resource_id
                and finding.rule_id == "NET-EXPOSURE-001"
                for finding in findings
            ):
                source_cidr, protocol, port = effective_paths[0]
                findings.append(_finding(
                    resource,
                    "NET-EXPOSURE-002",
                    "MEDIUM",
                    "Internet-accessible service",
                    f"{resource.resource_type} has an active Internet route and public IP, "
                    f"while an inbound firewall rule allows {protocol.upper()} "
                    f"traffic from an external CIDR.",
                    {
                        "public_ips": public_ips,
                        "allowed_source_cidr": source_cidr,
                        "internet_route": resource.attributes.get(
                            "internet_route_path",
                            resource.attributes.get("internet_route", True),
                        ),
                        "firewall_rule": _rule_evidence(rule),
                        "protocol": protocol,
                        "port": port,
                    },
                    "Remove the public path or restrict inbound traffic to explicitly authorized source networks.",
                    "Direct Exposure",
                ))

    for rule in inventory.rules:
        if rule.direction.lower() not in {"ingress", "inbound", "egress", "outbound"}:
            continue
        if rule.action.lower() not in {"allow", "accept"}:
            continue
        is_egress = rule.direction.lower() in {"egress", "outbound"}
        exposed_cidrs = rule.destination_cidrs if is_egress else rule.source_cidrs
        external_sources = [
            cidr for cidr in exposed_cidrs
            if _is_external_cidr(cidr) and _is_broad_cidr(cidr)
        ]
        start, end = _port_range(rule)
        broad_ports = start == 0 and end == 65535
        risky = [
            (port, name, severity)
            for port, (name, severity) in RISKY_PORTS.items()
            if _contains_port(rule, port)
        ]
        targets = rule.applies_to or [rule.firewall_id]
        for target in targets:
            resource = next(
                (item for item in inventory.resources if item.resource_id == target),
                None,
            )
            if resource is None:
                continue
            if external_sources and (broad_ports or risky):
                if broad_ports:
                    findings.append(_finding(
                        resource,
                        "NET-EGRESS-001" if is_egress else "NET-FW-001",
                        "MEDIUM" if is_egress else "HIGH",
                        "Broad Internet egress rule" if is_egress else "Broad Internet firewall rule",
                        (
                            "An outbound allow rule permits all ports or protocols to a broad external CIDR."
                            if is_egress else
                            "An inbound allow rule permits all ports or protocols from a broad external CIDR."
                        ),
                        {"firewall_rule": _rule_evidence(rule)},
                        (
                            "Limit the rule to required protocols, ports, and destinations."
                            if is_egress else
                            "Limit the rule to required protocols, ports, and trusted source ranges."
                        ),
                        "Overly Permissive Egress" if is_egress else "Overly Permissive Ingress",
                    ))
                elif risky:
                    effective_risky = [
                        entry for entry in risky
                        if not _denied_before(rule, external_sources, entry[0], inventory)
                    ]
                    if not effective_risky:
                        continue
                    port, name, severity = effective_risky[0]
                    findings.append(_finding(
                        resource,
                        "NET-PORT-001",
                        severity,
                        f"Risky port {port} allowed from a broad CIDR",
                        f"The firewall permits {name} from an Internet-wide or broad source range.",
                        {"firewall_rule": _rule_evidence(rule), "port": port},
                        f"Restrict port {port} to trusted source ranges or remove the rule.",
                        "Overly Permissive Ingress",
                    ))

            network_cidrs = resource.attributes.get("network_cidrs", [])
            lateral = any(
                _overlaps(cidr, network_cidr)
                for cidr in rule.source_cidrs
                for network_cidr in network_cidrs
            )
            if (
                rule.direction.lower() in {"ingress", "inbound"}
                and lateral
                and (broad_ports or start == 0 and end == 65535)
            ):
                findings.append(_finding(
                    resource,
                    "NET-SEGMENT-001",
                    "HIGH",
                    "Unrestricted lateral network access",
                    "A broad inbound allow rule permits all ports from within the same network.",
                    {"firewall_rule": _rule_evidence(rule)},
                    "Segment workloads and restrict east-west access to required service flows.",
                    "Lateral Risk",
                ))

    for resource in inventory.resources:
        name = str(resource.attributes.get("name", "")).lower()
        role = str(resource.attributes.get("role", "")).lower()
        is_data_subnet = resource.resource_type.lower() == "subnet" and (
            any(word in name or word in role for word in _DATABASE_WORDS)
            or resource.attributes.get("contains_database", False)
        )
        if is_data_subnet and _has_internet_route(resource):
            findings.append(_finding(
                resource,
                "NET-SEGMENT-002",
                "HIGH",
                "Data subnet has an Internet route",
                "A database or backend subnet is associated with an active route to the Internet.",
                {"internet_route": resource.attributes.get("internet_route_path", True)},
                "Place data workloads in private subnets and remove unnecessary Internet routes.",
                "Missing Segmentation",
            ))

    for allow in inventory.rules:
        if not allow.ordered or allow.action.lower() not in {"allow", "accept"}:
            continue
        if allow.priority is None:
            target = next(
                (item for item in inventory.resources if item.resource_id == allow.firewall_id),
                None,
            )
            if target:
                findings.append(_finding(
                    target,
                    "NET-FW-002",
                    "MEDIUM",
                    "Ordered firewall rule has no priority",
                    "The rule is marked as ordered but has no priority value to establish evaluation order.",
                    {"firewall_rule": _rule_evidence(allow)},
                    "Assign an explicit priority and verify rule order against provider defaults.",
                    "Overly Permissive Ingress",
                ))
            continue
        for deny in inventory.rules:
            if (
                deny.firewall_id != allow.firewall_id
                or not deny.ordered
                or deny.action.lower() != "deny"
                or deny.direction.lower() != allow.direction.lower()
                or deny.priority is None
                or allow.priority >= deny.priority
            ):
                continue
            port_overlap = (
                allow.protocol in {"*", "-1", "any", "all"}
                or deny.protocol in {"*", "-1", "any", "all"}
                or max(allow.from_port, deny.from_port) <= min(allow.to_port, deny.to_port)
            )
            cidr_overlap = any(
                _overlaps(a, d)
                for a in allow.source_cidrs
                for d in deny.source_cidrs
            )
            if not (port_overlap and cidr_overlap):
                continue
            target = next(
                (item for item in inventory.resources if item.resource_id == allow.firewall_id),
                None,
            )
            if target:
                findings.append(_finding(
                    target,
                    "NET-FW-003",
                    "HIGH",
                    "Allow rule takes precedence over a deny rule",
                    "An earlier ordered allow rule overlaps a later deny rule.",
                    {
                        "allow_rule": _rule_evidence(allow),
                        "deny_rule": _rule_evidence(deny),
                    },
                    "Reorder or narrow the allow rule so the intended deny policy is effective.",
                    "Overly Permissive Ingress",
                ))

    peerings = [
        resource for resource in inventory.resources
        if resource.resource_type.lower() in {"peering", "vpc_peering", "vnet_peering"}
    ]
    networks = {
        resource.resource_id: resource
        for resource in inventory.resources
        if resource.resource_type.lower() in {"vpc", "vnet", "network"}
    }
    for peering in peerings:
        left_id = peering.attributes.get("network_id")
        right_id = peering.attributes.get("peer_network_id")
        left = networks.get(left_id)
        right = networks.get(right_id)
        if not left or not right:
            continue
        left_env = _environment(
            left.attributes.get("environment", left.attributes.get("name", ""))
        )
        right_env = _environment(
            right.attributes.get("environment", right.attributes.get("name", ""))
        )
        if left_env and right_env and left_env != right_env:
            findings.append(_finding(
                peering,
                "NET-SEGMENT-003",
                "HIGH",
                "Peering connects different environments",
                f"Network peering connects {left_env} and {right_env} environments.",
                {"network_id": left_id, "peer_network_id": right_id},
                "Review the trust boundary and restrict routes and firewall rules across environments.",
                "Lateral Risk",
            ))

    unique = {}
    for finding in findings:
        key = (finding.resource_id, finding.rule_id, finding.title)
        unique.setdefault(key, finding)
    findings = list(unique.values())
    severities = Counter(finding.severity for finding in findings)
    cis_controls = {
        "public_management_ports": any(
            finding.rule_id in {"NET-EXPOSURE-001", "NET-PORT-001"}
            and finding.severity in {"HIGH", "CRITICAL"}
            for finding in findings
        ),
        "public_database_ports": any(
            finding.rule_id == "NET-EXPOSURE-001"
            and finding.severity == "CRITICAL"
            for finding in findings
        ),
        "unrestricted_ingress": any(
            finding.rule_id == "NET-FW-001" for finding in findings
        ),
    }
    evaluated = len(cis_controls)
    passed = sum(not failed for failed in cis_controls.values())
    summary = {
        "total_monitored_network_resources": len(inventory.resources),
        "publicly_exposed_resources": len(exposed_resources),
        "findings_by_severity": {
            severity: severities.get(severity, 0)
            for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "cis_aligned_controls": {
            "score": round(passed * 100 / evaluated) if evaluated else None,
            "passed": passed,
            "evaluated": evaluated,
            "scope": "implemented network checks only; not a full CIS benchmark assessment",
            "controls": cis_controls,
        },
    }
    return findings, summary

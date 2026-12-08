"""Passive, provider-neutral network exposure analysis."""

import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone

from .models.network import NetworkFinding, NetworkResource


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
    return _rule_matches_port(rule, port, protocol)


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
    if rule_protocol not in {"*", expected_protocol} and not (
        rule_protocol == "tcp_udp" and expected_protocol in {"tcp", "udp"}
    ):
        return False
    if expected_protocol in {"icmp", "icmpv6"}:
        return True
    return rule.from_port <= port <= rule.to_port


def _service_account_key(value):
    return str(value or "").lower().rstrip("/").rsplit("/", 1)[-1]


def _rule_applies_to_resource(rule, resource):
    if rule.applies_to and resource.resource_id not in rule.applies_to:
        return False
    raw = rule.raw
    network_id = resource.network_id
    if raw.get("network_id") and resource.provider.upper() == "GCP":
        if raw["network_id"] != network_id:
            return False
    target_networks = raw.get("target_networks")
    if target_networks and network_id not in target_networks:
        return False
    target_accounts = raw.get("target_service_accounts") or []
    if target_accounts:
        accounts = {
            _service_account_key(account)
            for account in resource.attributes.get("service_accounts", [])
        }
        if not accounts.intersection(
            _service_account_key(account) for account in target_accounts
        ):
            return False
    target_tags = raw.get("target_tags") or []
    if target_tags:
        resource_tags = resource.attributes.get("tags", [])
        if isinstance(resource_tags, dict):
            resource_tags = resource_tags.get("items", [])
        if not set(target_tags).intersection(resource_tags or []):
            return False
    if resource.attributes.get("interface_context"):
        attached = set(resource.security_rule_ids)
        attached.update(resource.attributes.get("firewall_ids", []))
        for firewall_ids in resource.attributes.get(
            "required_firewall_layers", {}
        ).values():
            attached.update(firewall_ids)
        if rule.firewall_id not in attached:
            return False
    return True


def _layer_allows(
    firewall_ids, layer_name, source_cidr, port, protocol, inventory, resource,
    destination_cidr=None,
):
    if layer_name == "aws_network_acl":
        def first_action(firewall_id, direction, candidate_port, cidr_field):
            matching = [
                rule for rule in inventory.rules
                if rule.firewall_id == firewall_id
                and rule.direction.lower() == direction
                and not rule.raw.get("disabled", False)
                and _rule_applies_to_resource(rule, resource)
                and any(
                    _cidr_contains(cidr, source_cidr)
                    for cidr in getattr(rule, cidr_field)
                )
                and _rule_matches_port(rule, candidate_port, protocol)
            ]
            matching.sort(key=lambda rule: (
                rule.priority is None,
                rule.priority if rule.priority is not None else 0,
            ))
            return matching[0].action.lower() if matching else "deny"

        for current_firewall_id in firewall_ids:
            if first_action(
                current_firewall_id, "ingress", port, "source_cidrs"
            ) not in {"allow", "accept"}:
                continue
            if _normalize_protocol(protocol) in {"icmp", "icmpv6"}:
                if first_action(
                    current_firewall_id, "egress", 0, "destination_cidrs"
                ) in {"allow", "accept"}:
                    return True
                continue

            egress_rules = [
                rule for rule in inventory.rules
                if rule.firewall_id == current_firewall_id
                and rule.direction.lower() == "egress"
                and not rule.raw.get("disabled", False)
                and _rule_applies_to_resource(rule, resource)
                and any(
                    _cidr_contains(cidr, source_cidr)
                    for cidr in rule.destination_cidrs
                )
                and _normalize_protocol(rule.protocol) in {
                    "*", _normalize_protocol(protocol),
                }
                and rule.to_port >= 1024
                and rule.from_port <= 65535
            ]
            candidate_ports = {1024, 65535}
            for rule in egress_rules:
                candidate_ports.update((
                    max(1024, rule.from_port),
                    min(65535, rule.to_port),
                ))
            if any(
                    first_action(
                        current_firewall_id, "egress", candidate, "destination_cidrs"
                    ) in {"allow", "accept"}
                for candidate in candidate_ports
                if 1024 <= candidate <= 65535
            ):
                return True
        return False

    rules = [
        rule for rule in inventory.rules
        if rule.firewall_id in firewall_ids
        and rule.direction.lower() in {"ingress", "inbound"}
        and not rule.raw.get("disabled", False)
        and _rule_applies_to_resource(rule, resource)
        and any(_cidr_contains(cidr, source_cidr) for cidr in rule.source_cidrs)
        and (
            destination_cidr is None
            or not rule.destination_cidrs
            or any(
                _cidr_contains(cidr, destination_cidr)
                for cidr in rule.destination_cidrs
            )
        )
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


def _path_allows(
    resource, source_cidr, port, inventory, protocol="tcp",
    destination_cidr=None,
):
    layers = resource.attributes.get("required_firewall_layers", {})
    if not layers:
        return True
    return all(
        _layer_allows(
            firewall_ids, layer_name, source_cidr, port, protocol, inventory,
            resource, destination_cidr,
        )
        for layer_name, firewall_ids in layers.items()
    )


def _port_range(rule):
    if rule.protocol in {"*", "-1", "any", "all"}:
        return 0, 65535
    return rule.from_port, rule.to_port


def _candidate_protocols(rule):
    protocol = _normalize_protocol(rule.protocol)
    if protocol == "*":
        return "tcp", "udp", "icmp", "icmpv6"
    if protocol == "tcp_udp":
        return "tcp", "udp"
    return (protocol,)


def _candidate_ports(
    resource, rule, source_cidr, protocol, inventory, destination_cidr=None
):
    start, end = _port_range(rule)
    if protocol in {"icmp", "icmpv6"}:
        return [0]
    candidates = {start, end}
    if resource.resource_type.lower() == "load_balancer":
        for listener in resource.attributes.get("listeners", []):
            lower = listener.get("from_port", listener.get("port"))
            upper = listener.get("to_port", listener.get("port"))
            if lower is not None and start <= lower <= end:
                candidates.add(lower)
            if upper is not None and start <= upper <= end:
                candidates.add(upper)
    for firewall_ids in resource.attributes.get("required_firewall_layers", {}).values():
        for layer_rule in inventory.rules:
            if (
                layer_rule.firewall_id not in firewall_ids
                or layer_rule.direction.lower() not in {"ingress", "inbound"}
                or layer_rule.raw.get("disabled", False)
                or not _rule_applies_to_resource(layer_rule, resource)
                or (
                    destination_cidr is not None
                    and layer_rule.destination_cidrs
                    and not any(
                        _cidr_contains(cidr, destination_cidr)
                        for cidr in layer_rule.destination_cidrs
                    )
                )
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


def _listener_allows(resource, port, protocol):
    if resource.resource_type.lower() != "load_balancer":
        return True
    expected_protocol = _normalize_protocol(protocol)
    for listener in resource.attributes.get("listeners", []):
        lower = listener.get("from_port", listener.get("port"))
        upper = listener.get("to_port", listener.get("port"))
        if lower is None or upper is None or not lower <= port <= upper:
            continue
        listener_protocol = str(listener.get("protocol", "")).lower()
        allowed_protocols = {
            "http": {"tcp"},
            "https": {"tcp"},
            "ssl": {"tcp"},
            "tls": {"tcp"},
            "tcp": {"tcp"},
            "udp": {"udp"},
            "tcp_udp": {"tcp", "udp"},
        }.get(listener_protocol, {expected_protocol} if not listener_protocol else set())
        if expected_protocol in allowed_protocols:
            return True
    return False


def _resource_rules(resource, inventory):
    attached = set(resource.security_rule_ids)
    attached.update(resource.attributes.get("firewall_ids", []))
    for firewall_ids in resource.attributes.get(
        "required_firewall_layers", {}
    ).values():
        attached.update(firewall_ids)
    interface_scoped = resource.attributes.get("interface_context", False)
    for rule in inventory.rules:
        applies_to_resource = (
            rule.firewall_id in attached
            and _rule_applies_to_resource(rule, resource)
            if interface_scoped else
            (
                rule.firewall_id in attached
                or resource.resource_id in rule.applies_to
            )
            and _rule_applies_to_resource(rule, resource)
        )
        if applies_to_resource and not rule.raw.get("disabled", False):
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


def _analysis_resources(resources):
    for resource in resources:
        if not _is_compute_or_entrypoint(resource):
            continue
        interfaces = resource.attributes.get("network_interfaces") or []
        if not interfaces:
            yield resource
            continue
        for interface in interfaces:
            attributes = {
                key: value for key, value in resource.attributes.items()
                if key != "network_interfaces"
            }
            attributes.update(interface)
            attributes["interface_context"] = True
            attributes["network_interface_id"] = interface.get(
                "network_interface_id", ""
            )
            attributes["public_ips"] = interface.get("associated_ips", [])
            attributes["firewall_ids"] = interface.get(
                "firewall_ids", interface.get("security_rule_ids", [])
            )
            attributes["required_firewall_layers"] = interface.get(
                "required_firewall_layers", {}
            )
            yield NetworkResource(
                resource_type=resource.resource_type,
                provider=resource.provider,
                resource_id=resource.resource_id,
                region=resource.region,
                network_id=interface.get("network_id", resource.network_id),
                subnet_id=interface.get("subnet_id", resource.subnet_id),
                associated_ips=list(interface.get("associated_ips", [])),
                security_rule_ids=list(interface.get("security_rule_ids", [])),
                attributes=attributes,
            )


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
    if resource.attributes.get("interface_context"):
        evidence = dict(evidence)
        evidence.setdefault(
            "network_interface_id",
            resource.attributes.get("network_interface_id"),
        )
    impact = {
        "Direct Exposure": (
            "An external actor may reach the affected service and attempt unauthorized "
            "access or exploitation."
        ),
        "Overly Permissive Egress": (
            "The affected resource may communicate with unintended external destinations."
        ),
        "Overly Permissive Ingress": (
            "Unintended sources may access network services on the affected resource."
        ),
        "Lateral Risk": (
            "A compromised workload may use this connectivity to reach additional "
            "network resources."
        ),
        "Missing Segmentation": (
            "Sensitive workloads may be reachable through network paths intended for "
            "less trusted resources."
        ),
    }.get(category, "The network configuration may expose the affected resource to unintended access.")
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
        resource_type=resource.resource_type,
        resource_name=str(resource.attributes.get("name", "")),
        region=resource.region,
        security_impact=impact,
        configuration=dict(evidence),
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


def _cidr_intersections(left_cidrs, right_cidrs):
    intersections = set()
    for left in left_cidrs:
        for right in right_cidrs:
            try:
                left_network = ipaddress.ip_network(left, strict=False)
                right_network = ipaddress.ip_network(right, strict=False)
            except (TypeError, ValueError):
                continue
            if left_network.version != right_network.version:
                continue
            if left_network.subnet_of(right_network):
                intersections.add(str(left_network))
            elif right_network.subnet_of(left_network):
                intersections.add(str(right_network))
    return sorted(intersections)


def _protocol_covers(deny_protocol, traffic_protocol):
    deny = _normalize_protocol(deny_protocol)
    traffic = _normalize_protocol(traffic_protocol)
    if deny == "*":
        return True
    if traffic == "*":
        return False
    if deny == "tcp_udp":
        return traffic in {"tcp", "udp", "tcp_udp"}
    return deny == traffic


def _cidr_scopes_covered(deny_cidrs, traffic_cidrs):
    deny_cidrs = list(deny_cidrs or [])
    traffic_cidrs = list(traffic_cidrs or [])
    if not traffic_cidrs:
        return not deny_cidrs or (
            any(_cidr_contains(cidr, "0.0.0.0/0") for cidr in deny_cidrs)
            and any(_cidr_contains(cidr, "::/0") for cidr in deny_cidrs)
        )
    if not deny_cidrs:
        return True
    return all(
        any(_cidr_contains(deny_cidr, traffic_cidr) for deny_cidr in deny_cidrs)
        for traffic_cidr in traffic_cidrs
    )


def _denied_before(
    rule, source_cidrs, port, inventory, resource=None, protocol=None,
    destination_cidrs=None,
):
    if not rule.ordered or rule.priority is None:
        return False
    if resource is not None and not _rule_applies_to_resource(rule, resource):
        return False
    traffic_protocol = protocol or rule.protocol
    traffic_destinations = (
        rule.destination_cidrs
        if destination_cidrs is None
        else destination_cidrs
    )
    for deny in inventory.rules:
        if (
            deny.firewall_id != rule.firewall_id
            or not deny.ordered
            or deny.action.lower() != "deny"
            or deny.direction.lower() != rule.direction.lower()
            or deny.priority is None
            or deny.priority >= rule.priority
            or not _protocol_covers(deny.protocol, traffic_protocol)
            or not _rule_matches_port(deny, port)
            or (
                resource is not None
                and not _rule_applies_to_resource(deny, resource)
            )
            or not _cidr_scopes_covered(deny.source_cidrs, source_cidrs)
            or not _cidr_scopes_covered(
                deny.destination_cidrs, traffic_destinations
            )
        ):
            continue
        return True
    return False


_SEVERITY_RANK = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _rule_signature(evidence):
    if not isinstance(evidence, dict):
        return None
    return (
        evidence.get("firewall_id"),
        evidence.get("rule_id"),
        str(evidence.get("direction", "")).lower(),
        str(evidence.get("action", "")).lower(),
        tuple(sorted(str(value) for value in evidence.get("source_cidrs") or [])),
        tuple(sorted(str(value) for value in evidence.get("destination_cidrs") or [])),
        _normalize_protocol(evidence.get("protocol", "*")),
        tuple(evidence.get("ports") or []),
        evidence.get("priority"),
    )


def _finding_rule_signature(finding):
    evidence = finding.evidence
    if "firewall_rule" in evidence:
        return _rule_signature(evidence["firewall_rule"])
    if "allow_rule" in evidence or "deny_rule" in evidence:
        return (
            _rule_signature(evidence.get("allow_rule")),
            _rule_signature(evidence.get("deny_rule")),
        )
    return None


def _consolidation_key(finding):
    signature = _finding_rule_signature(finding)
    if signature is None:
        return None
    return finding.provider, finding.resource_id, signature


def _evidence_fingerprint(value):
    return json.dumps(value, sort_keys=True, default=str)


def _finding_merge_indexes(finding):
    evidence = finding.evidence
    paths = evidence.get("interface_paths")
    if paths is None and {"network_interface_id", "interface_paths"}.intersection(
        evidence
    ):
        paths = [{
            key: value for key, value in evidence.items()
            if key != "interface_paths"
        }]
    return {
        "firewall_rules": {
            _evidence_fingerprint(rule)
            for rule in evidence.get("firewall_rules", [])
        } | (
            {_evidence_fingerprint(evidence["firewall_rule"])}
            if evidence.get("firewall_rule") else set()
        ),
        "exposed_services": {
            _evidence_fingerprint(service)
            for service in evidence.get("exposed_services", [])
        },
        "related_evidence": {
            _evidence_fingerprint(item)
            for item in evidence.get("related_evidence", [])
        },
        "interface_paths": {
            _evidence_fingerprint(path) for path in paths or []
        },
    }


def _merge_finding(existing, duplicate, indexes):
    if _SEVERITY_RANK.get(duplicate.severity.upper(), 0) > _SEVERITY_RANK.get(
        existing.severity.upper(), 0
    ):
        existing.severity = duplicate.severity

    left_rule = existing.evidence.get("firewall_rule")
    right_rule = duplicate.evidence.get("firewall_rule")
    if left_rule and right_rule and left_rule != right_rule:
        rules = existing.evidence.setdefault("firewall_rules", [left_rule])
        fingerprint = _evidence_fingerprint(right_rule)
        if fingerprint not in indexes["firewall_rules"]:
            rules.append(right_rule)
            indexes["firewall_rules"].add(fingerprint)

    for key in ("public_ips", "allowed_source_cidrs"):
        values = set(existing.evidence.get(key, []))
        values.update(duplicate.evidence.get(key, []))
        if values:
            existing.evidence[key] = sorted(values)
    if duplicate.evidence.get("exposed_services"):
        services = existing.evidence.setdefault("exposed_services", [])
        for service in duplicate.evidence["exposed_services"]:
            fingerprint = _evidence_fingerprint(service)
            if fingerprint not in indexes["exposed_services"]:
                services.append(service)
                indexes["exposed_services"].add(fingerprint)

    path_fields = {"network_interface_id", "interface_paths"}
    if path_fields.intersection(existing.evidence) or path_fields.intersection(
        duplicate.evidence
    ):
        paths = existing.evidence.get("interface_paths")
        if paths is None:
            paths = [{
                key: value for key, value in existing.evidence.items()
                if key != "interface_paths"
            }]
        else:
            paths = list(paths)
        additional = duplicate.evidence.get("interface_paths")
        if additional is None:
            additional = [duplicate.evidence]
        for path in additional:
            fingerprint = _evidence_fingerprint(path)
            if fingerprint not in indexes["interface_paths"]:
                paths.append(path)
                indexes["interface_paths"].add(fingerprint)
        existing.evidence["interface_paths"] = paths
    elif duplicate.evidence != existing.evidence:
        related = existing.evidence.setdefault("related_evidence", [])
        fingerprint = _evidence_fingerprint(duplicate.evidence)
        if fingerprint not in indexes["related_evidence"]:
            related.append(duplicate.evidence)
            indexes["related_evidence"].add(fingerprint)

    existing.configuration = dict(existing.evidence)
    return existing


def _consolidate_overlapping_findings(findings):
    broad_rules = {}
    exposures_by_rule = {}
    service_indexes = {}
    for finding in findings:
        key = _consolidation_key(finding)
        if key is None:
            continue
        if finding.rule_id == "NET-FW-001":
            broad_rules.setdefault(key, []).append(finding)
            service_indexes[id(finding)] = {
                (
                    service.get("title"),
                    service.get("port"),
                    service.get("network_interface_id"),
                )
                for service in finding.evidence.get("exposed_services", [])
            }
        elif finding.rule_id in {"NET-EXPOSURE-001", "NET-EXPOSURE-002"}:
            exposures_by_rule.setdefault(key, []).append(finding)
    removed = set()
    for key, matching_broad_rules in broad_rules.items():
        for exposure in exposures_by_rule.get(key, []):
            service = {
                "title": exposure.title,
                "port": exposure.evidence.get("port"),
                "severity": exposure.severity,
                "network_interface_id": exposure.evidence.get(
                    "network_interface_id"
                ),
                "allowed_source_cidrs": exposure.evidence.get(
                    "allowed_source_cidrs",
                    [exposure.evidence.get("allowed_source_cidr")]
                    if exposure.evidence.get("allowed_source_cidr") else [],
                ),
                "evidence": exposure.evidence,
            }
            for broad in matching_broad_rules:
                services = broad.evidence.setdefault("exposed_services", [])
                service_key = (
                    service["title"],
                    service["port"],
                    service["network_interface_id"],
                )
                if service_key not in service_indexes[id(broad)]:
                    services.append(service)
                    service_indexes[id(broad)].add(service_key)
                if _SEVERITY_RANK.get(
                    exposure.severity.upper(), 0
                ) > _SEVERITY_RANK.get(broad.severity.upper(), 0):
                    broad.severity = exposure.severity
            removed.add(id(exposure))
        for broad in matching_broad_rules:
            if "exposed_services" in broad.evidence:
                broad.configuration = dict(broad.evidence)

    retained = [finding for finding in findings if id(finding) not in removed]
    exposures_by_port = {}
    for finding in retained:
        if finding.rule_id != "NET-EXPOSURE-001":
            continue
        key = (
            _consolidation_key(finding),
            finding.evidence.get("port"),
        )
        exposures_by_port.setdefault(key, []).append(finding)
    removed = set()
    for port_finding in retained:
        if port_finding.rule_id != "NET-PORT-001":
            continue
        key = (
            _consolidation_key(port_finding),
            port_finding.evidence.get("port"),
        )
        matching_exposures = exposures_by_port.get(key, [])
        if not matching_exposures:
            continue
        exposure = matching_exposures[0]
        if _SEVERITY_RANK.get(
            port_finding.severity.upper(), 0
        ) > _SEVERITY_RANK.get(exposure.severity.upper(), 0):
            exposure.severity = port_finding.severity
        removed.add(id(port_finding))
    return [finding for finding in retained if id(finding) not in removed]


def analyze_network(inventory):
    """Return findings and measured metrics from a normalized inventory."""
    findings = []
    exposed_resources = set()

    for resource in _analysis_resources(inventory.resources):
        if resource.attributes.get("network_analysis_incomplete"):
            continue
        public_ips = _public_ips(resource)
        if not public_ips and resource.attributes.get("public_entrypoint"):
            public_ips = ["internet-facing entry point"]
        if not public_ips or not _has_internet_route(resource):
            continue
        for rule in _matching_ingress_rules(resource, inventory):
            if (
                resource.resource_type.lower() == "load_balancer"
                and not resource.attributes.get("listeners_collected", False)
            ):
                continue
            source_cidrs = [cidr for cidr in rule.source_cidrs if _is_external_cidr(cidr)]
            effective_paths = []
            destination_scopes = (
                resource.attributes.get("network_cidrs", []) or [None]
            )
            for source_cidr in source_cidrs:
                for protocol in _candidate_protocols(rule):
                    for destination_cidr in destination_scopes:
                        for port in _candidate_ports(
                            resource, rule, source_cidr, protocol, inventory,
                            destination_cidr,
                        ):
                            if (
                                resource.resource_type.lower() == "load_balancer"
                                and not _listener_allows(resource, port, protocol)
                            ):
                                continue
                            if _path_allows(
                                resource, source_cidr, port, inventory, protocol,
                                destination_cidr,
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
                    or _listener_allows(resource, port, "tcp")
                )
            ]
            has_risky_exposure = False
            for port, name, base_severity in risky_ports:
                exposed_sources = [
                    cidr for cidr in source_cidrs
                    if any(
                        _path_allows(
                            resource, cidr, port, inventory, "tcp",
                            destination_cidr,
                        )
                        for destination_cidr in destination_scopes
                    )
                ]
                if not exposed_sources:
                    continue
                has_risky_exposure = True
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
            if effective_paths and not has_risky_exposure:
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

    for resource in inventory.resources:
        resource_type = resource.resource_type.lower().replace("-", "_")
        if resource_type == "network_interface":
            attached = resource.attributes.get("attached")
            interface_type = str(resource.attributes.get("interface_type", "")).lower()
            status = str(resource.attributes.get("status", "")).lower()
            if (
                attached is False
                and not resource.attributes.get("requester_managed", False)
                and interface_type in {"", "interface"}
                and status in {"", "available"}
            ):
                findings.append(_finding(
                    resource,
                    "NET-ENI-001",
                    "LOW",
                    "Unattached network interface",
                    "The network interface is not attached to a compute instance.",
                    {
                        "attached": False,
                        "interface_type": resource.attributes.get("interface_type"),
                        "status": resource.attributes.get("status"),
                        "ip_configuration_count": resource.attributes.get(
                            "ip_configuration_count"
                        ),
                        "network_id": resource.network_id,
                        "subnet_id": resource.subnet_id,
                    },
                    "Confirm the interface is not required by another service, then remove it or attach it to its intended workload.",
                    "Network Hygiene",
                ))
        elif resource_type == "public_ip":
            state = str(resource.attributes.get("status", "")).upper()
            users = resource.attributes.get("users") or []
            if resource.provider.upper() == "GCP":
                is_allocated_unused = (
                    str(resource.attributes.get("allocation_type", "")).upper()
                    == "EXTERNAL"
                    and resource.attributes.get("attached") is False
                    and not users
                    and state in {"RESERVED", "READY"}
                )
            else:
                is_allocated_unused = (
                    resource.attributes.get("attached") is False
                    and not users
                    and state in {"", "AVAILABLE", "RESERVED", "READY"}
                )
            if is_allocated_unused:
                findings.append(_finding(
                    resource,
                    "NET-IP-001",
                    "LOW",
                    "Unused public IP address",
                    "A public IP address is allocated but has no associated network resource.",
                    {
                        "public_ips": _public_ips(resource),
                        "allocation_method": resource.attributes.get("allocation_method"),
                        "status": resource.attributes.get("status"),
                        "attached": False,
                        "users": users,
                    },
                    "Release the address if it is no longer required, or associate it with the intended resource.",
                    "Network Hygiene",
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
        if (
            (rule.raw.get("network_id") or rule.raw.get("policy_id"))
            and not rule.applies_to
        ):
            continue
        targets = rule.applies_to or [rule.firewall_id]
        for target in targets:
            resource = next(
                (item for item in inventory.resources if item.resource_id == target),
                None,
            )
            if resource is None:
                continue
            target_risky = risky
            if (
                resource.resource_type.lower() == "load_balancer"
                and not is_egress
            ):
                target_risky = [
                    entry for entry in risky
                    if _listener_allows(resource, entry[0], "tcp")
                ]
            if external_sources and (broad_ports or target_risky):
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
                elif target_risky:
                    effective_risky = [
                        entry for entry in target_risky
                        if not _denied_before(
                            rule, external_sources, entry[0], inventory,
                            resource=resource, protocol="tcp",
                        )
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

            if (
                rule.direction.lower() in {"ingress", "inbound"}
                and broad_ports
                and not rule.raw.get("default_rule", False)
            ):
                contexts = list(_analysis_resources([resource])) or [resource]
                for context in contexts:
                    if context.attributes.get("network_analysis_incomplete"):
                        continue
                    network_cidrs = context.attributes.get("network_cidrs", [])
                    lateral_sources = _cidr_intersections(
                        rule.source_cidrs, network_cidrs
                    )
                    if not lateral_sources:
                        continue
                    lateral_destinations = (
                        _cidr_intersections(rule.destination_cidrs, network_cidrs)
                        if rule.destination_cidrs else sorted(set(network_cidrs))
                    )
                    if not lateral_destinations:
                        continue
                    if not _rule_applies_to_resource(rule, context):
                        continue
                    has_effective_lateral_path = False
                    for source_cidr in lateral_sources:
                        for protocol in _candidate_protocols(rule):
                            for destination_cidr in lateral_destinations:
                                for port in _candidate_ports(
                                    context, rule, source_cidr, protocol, inventory,
                                    destination_cidr,
                                ):
                                    if _denied_before(
                                        rule, [source_cidr], port, inventory,
                                        resource=context, protocol=protocol,
                                        destination_cidrs=[destination_cidr],
                                    ):
                                        continue
                                    if _path_allows(
                                        context, source_cidr, port, inventory,
                                        protocol, destination_cidr,
                                    ):
                                        has_effective_lateral_path = True
                                        break
                                if has_effective_lateral_path:
                                    break
                            if has_effective_lateral_path:
                                break
                        if has_effective_lateral_path:
                            break
                    if has_effective_lateral_path:
                        findings.append(_finding(
                            context,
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

    findings = _consolidate_overlapping_findings(findings)
    unique = {}
    merge_indexes = {}
    for finding in findings:
        key = (finding.provider, finding.resource_id, finding.rule_id, finding.title)
        if key in unique:
            existing = unique[key]
            _merge_finding(existing, finding, merge_indexes[id(existing)])
        else:
            unique[key] = finding
            merge_indexes[id(finding)] = _finding_merge_indexes(finding)
    findings = list(unique.values())
    detected_at = datetime.now(timezone.utc).isoformat()
    for finding in findings:
        finding.detected_at = detected_at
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

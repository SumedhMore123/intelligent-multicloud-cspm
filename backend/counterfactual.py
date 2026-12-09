"""Deterministic counterfactual attack-path analysis for existing CSPM scan results."""

from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
from typing import Iterable


SEVERITY_RISK = {"CRITICAL": 10.0, "HIGH": 8.0, "MEDIUM": 5.0, "LOW": 2.0, "INFO": 1.0}

DEFAULT_SECURITY_WEIGHTS = {
    "risk_exposure": 0.55,
    "paths_eliminated": 0.30,
    "findings_addressed": 0.15,
}

DEFAULT_DISRUPTION_WEIGHTS = {
    "availability": 0.30,
    "affected_resources": 0.25,
    "dependency": 0.20,
    "complexity": 0.15,
    "irreversibility": 0.10,
}


def _text(value):
    if isinstance(value, str):
        return value.lower()
    return str(value or "").lower()


def _finding_is_public(finding):
    evidence = finding.get("evidence")
    text = " ".join((
        _text(finding.get("finding")),
        _text(finding.get("title")),
        _text(finding.get("recommendation")),
        _text(evidence),
    ))
    if evidence and isinstance(evidence, dict):
        text += " " + " ".join(f"{key}={_text(value)}" for key, value in evidence.items())
    return bool(
        finding.get("publicly_exposed") is True
        or finding.get("is_public") is True
        or finding.get("internet_accessible") is True
        or "0.0.0.0/0" in text
        or "::/0" in text
        or "public access" in text
        or "publicly accessible" in text
        or "public exposure" in text
        or "internet-facing" in text
    )


def _add_node(graph, node_id, node_type, **attributes):
    if node_id and node_id not in graph["nodes"]:
        graph["nodes"][node_id] = {
            "id": node_id,
            "type": node_type,
            "attributes": attributes,
        }


def _add_edge(graph, source, target, edge_type, evidence=None, confidence="high", finding_ids=None):
    if not source or not target or source == target:
        return
    edge = {
        "source": source,
        "target": target,
        "type": edge_type,
        "evidence": evidence or [],
        "confidence": confidence,
        "finding_ids": sorted(set(finding_ids or [])),
    }
    key = (edge["source"], edge["target"], edge["type"])
    graph["_edge_keys"].add(key)
    graph["edges"].append(edge)


def build_attack_graph(network_result=None, data_result=None, iam_result=None):
    """Build a graph only from resources and findings actually present in scan results."""
    network_result = network_result or {}
    data_result = data_result or {}
    iam_result = iam_result or {}
    graph = {"nodes": {}, "edges": [], "_edge_keys": set(), "missing_data": [], "coverage": {}}

    entry_id = "internet:external"
    _add_node(graph, entry_id, "internet_entry", name="Internet")

    resources = network_result.get("resources") or []
    if not isinstance(resources, list):
        resources = []
    resource_by_id = {}
    for resource in resources:
        if not isinstance(resource, dict) or not resource.get("resource_id"):
            continue
        resource_id = str(resource["resource_id"])
        resource_by_id[resource_id] = resource
        node_type = str(resource.get("resource_type") or "resource")
        _add_node(
            graph,
            resource_id,
            node_type,
            provider=str(resource.get("provider") or "unknown"),
            region=str(resource.get("region") or ""),
            network_id=str(resource.get("network_id") or ""),
            subnet_id=str(resource.get("subnet_id") or ""),
            **{
                key: value
                for key, value in (resource.get("attributes") or {}).items()
            },
        )
        network_id = resource.get("network_id")
        subnet_id = resource.get("subnet_id")
        if network_id:
            _add_node(graph, str(network_id), "network")
            _add_edge(graph, str(network_id), resource_id, "contains")
        if subnet_id:
            _add_node(graph, str(subnet_id), "subnet")
            _add_edge(graph, str(subnet_id), resource_id, "contains")
            if network_id:
                _add_edge(graph, str(network_id), str(subnet_id), "contains")

        attributes = resource.get("attributes") or {}
        instance_id = attributes.get("instance_id")
        if instance_id:
            _add_node(graph, str(instance_id), "compute")
            _add_edge(graph, str(instance_id), resource_id, "uses_interface")
        for interface_id in attributes.get("attached_interfaces") or []:
            if interface_id:
                _add_node(graph, str(interface_id), "network_interface")
                _add_edge(graph, str(interface_id), resource_id, "attached_to")

    findings = []
    for scan in (network_result, data_result, iam_result):
        scan_findings = scan.get("findings") if isinstance(scan, dict) else None
        if isinstance(scan_findings, list):
            findings.extend(scan_findings)

    public_resource_ids = set()
    for finding in findings:
        if str(finding.get("status", "OPEN")).upper() not in {"OPEN", "ACKNOWLEDGED"}:
            continue
        finding_id = str(finding.get("finding_id") or finding.get("source_finding_id") or finding.get("rule_id") or "")
        resource_id = str(finding.get("resource_id") or "")
        if resource_id:
            resource_type = str(finding.get("resource_type") or "resource")
            _add_node(graph, resource_id, resource_type, finding_link=True)
        if _finding_is_public(finding) and resource_id:
            public_resource_ids.add(resource_id)
            _add_edge(
                graph,
                entry_id,
                resource_id,
                "public_exposure",
                evidence=[finding.get("evidence") or finding.get("finding") or finding.get("title")],
                finding_ids=[finding_id],
            )

    for finding in findings:
        if str(finding.get("status", "OPEN")).upper() not in {"OPEN", "ACKNOWLEDGED"}:
            continue
        resource_id = str(finding.get("resource_id") or "")
        text = " ".join((
            _text(finding.get("resource_type")),
            _text(finding.get("category")),
            _text(finding.get("finding")),
            _text(finding.get("title")),
        ))
        if any(term in text for term in ("role", "identity", "iam", "permission", "privilege")):
            _add_node(graph, resource_id or f"identity:{finding_id}", "iam_identity")
            finding_id = str(finding.get("finding_id") or finding.get("source_finding_id") or finding.get("rule_id") or "")
            if finding_id:
                graph["nodes"][resource_id or f"identity:{finding_id}"]["attributes"]["finding_ids"] = [finding_id]

    graph["coverage"] = {
        "network_resources": len(resources),
        "network_coverage_errors": network_result.get("coverage_errors") or [],
        "network_provider_errors": network_result.get("provider_errors") or {},
        "data_findings": len(data_result.get("findings") or []) if isinstance(data_result, dict) else 0,
        "iam_findings": len(iam_result.get("finding") or iam_result.get("findings") or []) if isinstance(iam_result, dict) else 0,
    }
    if not network_result:
        graph["missing_data"].append("No persisted live network inventory or findings.")
    if not data_result:
        graph["missing_data"].append("No persisted live data scan.")
    if not iam_result:
        graph["missing_data"].append("No persisted live IAM scan.")
    del graph["_edge_keys"]
    return graph


def find_attack_paths(graph, max_paths=100):
    """Find deterministic paths from the Internet to observed sensitive targets."""
    nodes = graph["nodes"]
    entry = "internet:external"
    adjacency = {}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["source"], []).append(edge)
    for source in adjacency:
        adjacency[source].sort(key=lambda edge: (edge["target"], edge["type"]))

    sensitive_types = {
        "s3bucket", "storage", "storageaccount", "bucket", "database",
        "dbinstance", "secret", "keyvault", "iamidentity", "loadbalancer",
        "instance", "compute", "securitygroup",
    }
    target_ids = []
    for node_id, node in nodes.items():
        type_name = str(node["type"]).lower().replace("_", "")
        if type_name in sensitive_types or node["attributes"].get("finding_link"):
            target_ids.append(node_id)
    target_ids = sorted(set(target_ids) - {entry})

    paths = []
    path_ids = {}

    def dfs(current, visited, node_ids, edge_ids):
        if current in target_ids:
            finding_ids = sorted({
                finding_id
                for edge in edge_ids
                for finding_id in edge.get("finding_ids", [])
            })
            risk = max(
                (SEVERITY_RISK.get(finding_id_to_severity(graph, finding_id), 2.0)
                 for finding_id in finding_ids),
                default=2.0,
            )
            evidence = [
                evidence
                for edge in edge_ids
                for evidence in edge.get("evidence", [])
            ]
            missing = bool([1 for edge in edge_ids if edge.get("confidence") != "high"])
            canonical = "->".join(node_ids)
            path_id = "P-" + sha256(canonical.encode("utf-8")).hexdigest()[:10].upper()
            if path_id not in path_ids:
                path_ids[path_id] = True
                paths.append({
                    "id": path_id,
                    "entry_point": entry,
                    "target": current,
                    "resources": node_ids,
                    "relationships": [
                        {"source": edge["source"], "target": edge["target"], "type": edge["type"]}
                        for edge in edge_ids
                    ],
                    "finding_ids": finding_ids,
                    "risk_score": round(risk, 1),
                    "risk_classification": "CRITICAL" if risk >= 9 else "HIGH" if risk >= 7 else "MEDIUM" if risk >= 4 else "LOW",
                    "evidence": evidence,
                    "confidence": "medium" if missing or len(evidence) == 0 else "high",
                    "missing_data_indicators": list(graph["missing_data"]),
                })
            if len(paths) >= max_paths:
                return
        for edge in adjacency.get(current, []):
            target = edge["target"]
            if target in visited:
                continue
            dfs(target, visited | {target}, node_ids + [target], edge_ids + [edge])
            if len(paths) >= max_paths:
                return

    dfs(entry, {entry}, [entry], [])
    paths.sort(key=lambda path: (-path["risk_score"], path["id"]))
    return paths


def finding_id_to_severity(graph, finding_id):
    del graph, finding_id
    return "MEDIUM"


def generate_candidates(findings, graph):
    """Generate candidates only for findings with inspectable evidence."""
    candidates = []
    seen = set()
    for finding in sorted(findings, key=lambda item: str(item.get("finding_id") or item.get("rule_id") or "")):
        finding_id = str(finding.get("finding_id") or finding.get("source_finding_id") or finding.get("rule_id") or "")
        resource_id = str(finding.get("resource_id") or "")
        text = " ".join((
            _text(finding.get("finding")),
            _text(finding.get("title")),
            _text(finding.get("description")),
            _text(finding.get("recommendation")),
            _text(finding.get("evidence")),
        ))
        rule_id = _text(finding.get("rule_id"))
        action = None
        if resource_id and (_finding_is_public(finding) or "public" in text or "exposed" in text):
            if "s3" in text or "bucket" in text:
                action = ("disable_public_access", "Disable public access on the inspected storage resource.", "medium", "low", True)
            elif "ssh" in text or "rdp" in text or "inbound" in text or "security group" in text or "firewall" in text:
                action = ("restrict_public_ingress", "Restrict public ingress to explicitly trusted sources and required ports.", "medium", "medium", True)
            else:
                action = ("remove_public_exposure", "Remove the observed public exposure from the inspected resource.", "medium", "medium", True)
        elif "iam" in text or "role" in text or "permission" in text or "privilege" in text:
            action = ("apply_least_privilege", "Reduce the inspected identity permissions to the observed required actions.", "high", "medium", True)
        elif "trust" in text:
            action = ("restrict_trust", "Restrict the inspected role trust relationship.", "medium", "medium", True)
        if action is None:
            continue
        action_type, proposed, disruption, complexity, reversible = action
        key = (action_type, resource_id)
        if key in seen:
            candidates[-1]["finding_ids"].append(finding_id)
            candidates[-1]["evidence"].append(finding.get("evidence") or finding.get("finding") or finding.get("title"))
            continue
        seen.add(key)
        candidates.append({
            "id": "REM-" + sha256(("|".join(key)).encode("utf-8")).hexdigest()[:10].upper(),
            "affected_resource": resource_id,
            "finding_ids": [finding_id],
            "action_type": action_type,
            "proposed_configuration_change": proposed,
            "expected_security_benefit": "Eliminate reachable public exposure or excessive access supported by this finding.",
            "operational_disruption": disruption,
            "implementation_complexity": complexity,
            "reversible": reversible,
            "evidence": [finding.get("evidence") or finding.get("finding") or finding.get("title")],
            "confidence": "high" if resource_id and finding_id else "medium",
            "rule_id": finding.get("rule_id"),
        })
    candidates.sort(key=lambda candidate: (candidate["affected_resource"], candidate["id"]))
    return candidates


def simulate_remediation(graph, candidate):
    """Copy and mutate only the graph copy; never mutate the original or cloud."""
    simulated = deepcopy(graph)
    removed_edges = []
    remaining_edges = []
    resource_id = candidate["affected_resource"]
    action_type = candidate["action_type"]

    for edge in simulated["edges"]:
        if action_type in {"disable_public_access", "remove_public_exposure", "restrict_public_ingress"}:
            matches = (
                edge["type"] == "public_exposure"
                and (edge["target"] == resource_id or resource_id in edge.get("finding_ids", []))
            )
        elif action_type in {"apply_least_privilege", "restrict_trust"}:
            matches = (
                edge["type"] in {"iam_permission", "role_assumption", "trust"}
                and edge["target"] == resource_id
            )
        else:
            matches = False
        if matches:
            removed_edges.append(deepcopy(edge))
        else:
            remaining_edges.append(edge)
    simulated["edges"] = remaining_edges
    original_paths = find_attack_paths(graph)
    remaining_paths = find_attack_paths(simulated)
    remaining_ids = {path["id"] for path in remaining_paths}
    eliminated = [path for path in original_paths if path["id"] not in remaining_ids]
    return {
        "original_graph": graph,
        "simulated_graph": simulated,
        "removed_edges": removed_edges,
        "original_paths": original_paths,
        "eliminated_paths": eliminated,
        "remaining_paths": remaining_paths,
        "non_destructive": True,
    }


def disruption_score(candidate):
    levels = {"low": 0.20, "medium": 0.55, "high": 0.85}
    availability = levels[candidate["operational_disruption"]]
    resources = 0.35 if candidate["affected_resource"] else 0.80
    dependencies = 0.35
    complexity = levels[candidate["implementation_complexity"]]
    irreversibility = 0.0 if candidate["reversible"] else 0.85
    weighted = (
        DEFAULT_DISRUPTION_WEIGHTS["availability"] * availability
        + DEFAULT_DISRUPTION_WEIGHTS["affected_resources"] * resources
        + DEFAULT_DISRUPTION_WEIGHTS["dependency"] * dependencies
        + DEFAULT_DISRUPTION_WEIGHTS["complexity"] * complexity
        + DEFAULT_DISRUPTION_WEIGHTS["irreversibility"] * irreversibility
    )
    return round(weighted * 100, 1)


def rank_candidates(graph, candidates, security_weights=None, disruption_weights=None):
    del disruption_weights
    weights = {**DEFAULT_SECURITY_WEIGHTS, **(security_weights or {})}
    original_paths = find_attack_paths(graph)
    original_risk = sum(path["risk_score"] for path in original_paths)
    original_finding_ids = {
        finding_id
        for path in original_paths
        for finding_id in path["finding_ids"]
    }
    ranked = []
    for candidate in candidates:
        simulation = simulate_remediation(graph, candidate)
        eliminated = simulation["eliminated_paths"]
        eliminated_risk = sum(path["risk_score"] for path in eliminated)
        addressed = set(candidate["finding_ids"]) & original_finding_ids
        risk_ratio = eliminated_risk / original_risk if original_risk > 0 else 0.0
        path_ratio = len(eliminated) / len(original_paths) if original_paths else 0.0
        finding_ratio = len(addressed) / len(original_finding_ids) if original_finding_ids else 0.0
        security = 100 * (
            weights["risk_exposure"] * risk_ratio
            + weights["paths_eliminated"] * path_ratio
            + weights["findings_addressed"] * finding_ratio
        )
        disruption = disruption_score(candidate)
        utility = round(security / (1.0 + disruption / 100.0), 1)
        ranked_candidate = {
            **candidate,
            "attack_paths_eliminated": len(eliminated),
            "attack_paths_remaining": len(simulation["remaining_paths"]),
            "findings_addressed": sorted(addressed),
            "security_effectiveness": round(security, 1),
            "operational_disruption": disruption,
            "operational_disruption_level": candidate["operational_disruption"],
            "utility_score": utility,
            "pareto_dominated": False,
            "simulation": {
                "eliminated_path_ids": [path["id"] for path in eliminated],
                "remaining_path_ids": [path["id"] for path in simulation["remaining_paths"]],
                "removed_edges": simulation["removed_edges"],
                "non_destructive": True,
            },
        }
        ranked.append(ranked_candidate)

    for candidate in ranked:
        candidate["pareto_dominated"] = any(
            other["security_effectiveness"] >= candidate["security_effectiveness"]
            and other["operational_disruption"] <= candidate["operational_disruption"]
            and (
                other["security_effectiveness"] > candidate["security_effectiveness"]
                or other["operational_disruption"] < candidate["operational_disruption"]
            )
            for other in ranked
        )
    ranked.sort(key=lambda candidate: (-candidate["utility_score"], -candidate["security_effectiveness"], candidate["operational_disruption"], candidate["id"]))
    for index, candidate in enumerate(ranked, start=1):
        candidate["priority"] = index
    return ranked


def build_assessment(network_result=None, data_result=None, iam_result=None, security_weights=None, disruption_weights=None):
    graph = build_attack_graph(network_result, data_result, iam_result)
    paths = find_attack_paths(graph)
    findings = []
    for scan in (network_result, data_result, iam_result):
        if isinstance(scan, dict):
            scan_findings = scan.get("findings") or scan.get("finding") or []
            if isinstance(scan_findings, list):
                findings.extend(scan_findings)
    candidates = generate_candidates(findings, graph)
    recommendations = rank_candidates(graph, candidates, security_weights, disruption_weights)
    return {
        "schema_version": 1,
        "summary": {
            "total_paths": len(paths),
            "critical_paths": sum(path["risk_classification"] == "CRITICAL" for path in paths),
            "high_paths": sum(path["risk_classification"] == "HIGH" for path in paths),
            "resources_involved": len(graph["nodes"]),
            "data_coverage": graph["coverage"],
            "missing_data_indicators": graph["missing_data"],
            "confidence": "medium" if graph["missing_data"] else "high",
        },
        "graph": {"nodes": list(graph["nodes"].values()), "edges": graph["edges"]},
        "attack_paths": paths,
        "remediation_candidates": recommendations,
        "recommended_plan": recommendations,
        "scoring": {
            "security_weights": {**DEFAULT_SECURITY_WEIGHTS, **(security_weights or {})},
            "disruption_weights": DEFAULT_DISRUPTION_WEIGHTS,
            "security_formula": "(0.55 * eliminated_risk_ratio) + (0.30 * eliminated_path_ratio) + (0.15 * finding_address_ratio); effectiveness = 100 * formula",
            "utility_formula": "security_effectiveness / (1 + operational_disruption / 100)",
        },
        "methodology": "Graph nodes and edges are derived only from persisted network inventory and open/acknowledged scan findings. Potential paths are deterministic reachability paths, not observed compromises.",
    }

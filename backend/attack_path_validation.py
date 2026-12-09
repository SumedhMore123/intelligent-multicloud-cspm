"""Deterministic, non-destructive validation of potential CSPM attack paths."""

from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
from typing import Iterable

from .counterfactual import build_attack_graph, find_attack_paths


ATTACKER_PROFILES = {
    "external-unauthenticated": {
        "id": "external-unauthenticated",
        "name": "External unauthenticated attacker",
        "initial_access_level": "No cloud credentials",
        "capabilities": [
            "Initiate connections from an external network",
            "Reach resources that collected evidence confirms are publicly reachable",
        ],
        "limitations": [
            "No cloud credentials or authenticated identity",
            "Cannot assume IAM permissions",
            "Cannot access resources protected only by IAM without verified authorization",
        ],
        "starting_resource": "internet:external",
        "trust_boundaries": ["Internet-to-cloud boundary"],
    },
    "compromised-workload": {
        "id": "compromised-workload",
        "name": "Compromised workload",
        "initial_access_level": "Access to a modeled compute resource",
        "capabilities": [
            "Use permissions assigned to the compromised workload identity",
            "Follow verified workload-to-resource relationships",
        ],
        "limitations": [
            "Cannot gain new privileges without verified role or trust evidence",
            "Cannot infer authorization from resource containment",
        ],
        "starting_resource": "modeled compute resource",
        "trust_boundaries": ["Workload identity", "Cloud service authorization"],
    },
    "low-privileged-cloud-identity": {
        "id": "low-privileged-cloud-identity",
        "name": "Low-privileged cloud identity",
        "initial_access_level": "A defined low-privilege cloud identity",
        "capabilities": [
            "Use explicitly supported IAM permissions",
            "Follow explicitly verified role-assumption or trust relationships",
        ],
        "limitations": [
            "Cannot use permissions not established by IAM evidence",
            "Cannot bypass resource policies or explicit denies",
        ],
        "starting_resource": "modeled cloud identity",
        "trust_boundaries": ["Identity authorization", "Role trust"],
    },
}


def get_attacker_profiles():
    return deepcopy(list(ATTACKER_PROFILES.values()))


def _finding_text(finding):
    parts = (
        finding.get("finding"),
        finding.get("title"),
        finding.get("description"),
        finding.get("category"),
        finding.get("resource_type"),
        finding.get("recommendation"),
    )
    return " ".join(str(part or "") for part in parts).lower()


def _finding_id(finding):
    return str(
        finding.get("finding_id")
        or finding.get("source_finding_id")
        or finding.get("rule_id")
        or ""
    )


def _evidence_condition(name, result, evidence, source, explanation):
    return {
        "name": name,
        "result": result,
        "evidence": evidence,
        "source": source,
        "explanation": explanation,
    }


def _status_from_conditions(conditions, mismatch=False):
    if mismatch:
        return "NOT_VALIDATED"
    results = [condition["result"] for condition in conditions]
    if "FAILED" in results:
        return "NOT_VALIDATED"
    if "SATISFIED" not in results:
        return "INCONCLUSIVE"
    if "NOT_ESTABLISHED" in results:
        return "INCONCLUSIVE"
    return "VALIDATED"


def _confidence(graph, conditions, finding):
    evaluated = len(conditions)
    satisfied = sum(condition["result"] == "SATISFIED" for condition in conditions)
    missing = sum(condition["result"] == "NOT_ESTABLISHED" for condition in conditions)
    failed = sum(condition["result"] == "FAILED" for condition in conditions)

    inventory_complete = 1.0
    if graph.get("missing_data"):
        inventory_complete = max(0.25, 1.0 - 0.25 * len(graph["missing_data"]))

    evidence_available = (satisfied + failed) / evaluated if evaluated else 0.0
    condition_completeness = 1.0 - (missing / evaluated) if evaluated else 0.0
    timestamp_available = 1.0 if finding.get("detected_at") or finding.get("last_seen") else 0.5

    score = (
        0.30 * inventory_complete
        + 0.30 * evidence_available
        + 0.25 * condition_completeness
        + 0.15 * timestamp_available
    )
    score = max(0.0, min(1.0, score))
    level = "HIGH" if score >= 0.80 else "MEDIUM" if score >= 0.55 else "LOW"
    return {
        "score": round(score, 3),
        "level": level,
        "formula": "0.30 inventory completeness + 0.30 evidence availability + 0.25 condition completeness + 0.15 timestamp availability",
        "components": {
            "inventory_complete": round(inventory_complete, 3),
            "evidence_available": round(evidence_available, 3),
            "condition_completeness": round(condition_completeness, 3),
            "timestamp_available": timestamp_available,
        },
    }


def _network_resource(graph, resource_id):
    node = graph["nodes"].get(resource_id)
    if not node:
        return None
    return node


def _public_finding(finding):
    text = _finding_text(finding)
    evidence = finding.get("evidence")
    evidence_text = str(evidence).lower() if evidence is not None else ""
    return (
        finding.get("publicly_exposed") is True
        or finding.get("is_public") is True
        or finding.get("internet_accessible") is True
        or "0.0.0.0/0" in evidence_text
        or "::/0" in evidence_text
        or "public access" in text
        or "publicly accessible" in text
        or "publicly exposed" in text
        or "exposed to the internet" in text
        or "internet-facing" in text
    )


def _explicit_network_block(finding, resource_node):
    text = _finding_text(finding)
    evidence_text = str(finding.get("evidence") or "").lower()
    node_attributes = resource_node["attributes"] if resource_node else {}
    blocked = (
        "blocked" in text
        or "denied" in text
        or "deny" in text
        or "prevented" in text
        or "no internet route" in text
        or "internet_route" in evidence_text and "false" in evidence_text
        or node_attributes.get("internet_route") is False
        or node_attributes.get("active_internet_route") is False
    )
    return blocked


def validate_finding(
    finding,
    profile_id,
    network_result=None,
    data_result=None,
    iam_result=None,
    graph=None,
    attack_path=None,
):
    """Validate one finding under one modeled attacker profile."""
    network_result = network_result or {}
    data_result = data_result or {}
    iam_result = iam_result or {}
    graph = graph or build_attack_graph(network_result, data_result, iam_result)
    finding_id = _finding_id(finding)
    profile = ATTACKER_PROFILES.get(profile_id)
    resource_id = str(finding.get("resource_id") or "")
    domain = str(finding.get("domain") or finding.get("category") or "").upper()
    text = _finding_text(finding)

    if profile is None:
        raise ValueError("Unsupported attacker profile.")

    compliance_only = (
        "compliance" in domain.lower()
        or "cis" in text
        or str(finding.get("category") or "").lower() in {"compliance", "cis"}
    )
    generic_no_resource = not resource_id
    if compliance_only and not any(term in text for term in ("network", "iam", "public", "bucket", "storage")):
        status = "NOT_APPLICABLE"
        conditions = [_evidence_condition(
            "Attack-path interpretation",
            "NOT_ESTABLISHED",
            {"finding_id": finding_id},
            "Existing finding",
            "The compliance observation has no meaningful modeled attack-path condition.",
        )]
    elif generic_no_resource:
        status = "NOT_APPLICABLE"
        conditions = [_evidence_condition(
            "Affected resource",
            "NOT_ESTABLISHED",
            {"finding_id": finding_id},
            "Existing finding",
            "No resource identity is available for finding-to-path association.",
        )]
    else:
        resource_node = _network_resource(graph, resource_id)
        is_public = _public_finding(finding)
        is_blocked = _explicit_network_block(finding, resource_node)
        conditions = []
        mismatch = False

        if profile_id == "compromised-workload":
            compute_exists = any(
                node["type"].lower() in {"compute", "instance", "network_interface"}
                and not node["attributes"].get("finding_link")
                for node in graph["nodes"].values()
            )
            if not compute_exists:
                mismatch = True
                conditions.append(_evidence_condition(
                    "Compromised workload starting resource",
                    "FAILED",
                    {"starting_resource": profile["starting_resource"]},
                    "Existing network inventory",
                    "No compute or network-interface starting resource is present in the collected graph.",
                ))
            else:
                conditions.append(_evidence_condition(
                    "Compromised workload starting resource",
                    "SATISFIED",
                    {"modeled_compute": True},
                    "Existing network inventory",
                    "A modeled compute or workload network resource is present.",
                ))
        elif profile_id == "low-privileged-cloud-identity":
            identity_evidence = [
                item for item in iam_result.get("findings", [])
                if str(item.get("resource_id") or "").startswith("iam")
                or "iam" in _finding_text(item)
            ]
            if identity_evidence:
                conditions.append(_evidence_condition(
                    "Identity permission boundary",
                    "SATISFIED",
                    {"identity_findings": len(identity_evidence)},
                    "IAM scan evidence",
                    "Collected IAM identity evidence is available for the low-privilege model.",
                ))
            else:
                mismatch = True
                conditions.append(_evidence_condition(
                    "Identity permission boundary",
                    "FAILED",
                    {"identity_findings": 0},
                    "IAM scan evidence",
                    "The profile requires a defined identity permission set, but IAM evidence is unavailable.",
                ))
        else:
            conditions.append(_evidence_condition(
                "External entry-point capability",
                "SATISFIED",
                {"entry_point": "internet:external"},
                "Attacker profile",
                "The profile is allowed to initiate external connections.",
            ))

        if is_public:
            conditions.append(_evidence_condition(
                "Observed public exposure",
                "SATISFIED",
                {
                    "finding_id": finding_id,
                    "evidence": finding.get("evidence"),
                },
                "Network finding" if domain == "NETWORK" or "network" in text else "Existing finding",
                "The finding records public exposure or an external source can reach the resource.",
            ))
        else:
            conditions.append(_evidence_condition(
                "Observed public exposure",
                "NOT_ESTABLISHED",
                {"finding_id": finding_id},
                "Existing finding",
                "The finding does not establish public exposure.",
            ))

        route_attributes = resource_node["attributes"] if resource_node else {}
        route = route_attributes.get("internet_route")
        active_route = route_attributes.get("active_internet_route")
        if is_blocked:
            conditions.append(_evidence_condition(
                "Network route and ingress support",
                "FAILED",
                {
                    "finding_evidence": finding.get("evidence"),
                    "internet_route": route,
                    "active_internet_route": active_route,
                },
                "Network inventory or finding evidence",
                "Collected evidence blocks, denies, or reports no route to the external entry.",
            ))
        elif route is True or active_route is True:
            conditions.append(_evidence_condition(
                "Network route and ingress support",
                "SATISFIED",
                {"internet_route": route, "active_internet_route": active_route},
                "Network inventory",
                "The collected resource has an active Internet route.",
            ))
        elif finding.get("evidence") and is_public:
            conditions.append(_evidence_condition(
                "Network route and ingress support",
                "SATISFIED",
                {"finding_evidence": finding.get("evidence")},
                "Network finding",
                "The finding supplies exposure evidence, but complete route and ingress details may remain incomplete.",
            ))
        else:
            conditions.append(_evidence_condition(
                "Network route and ingress support",
                "NOT_ESTABLISHED",
                {"finding_id": finding_id},
                "Network inventory",
                "No verified route, ingress rule, or public exposure evidence establishes reachability.",
            ))

        data_evidence = [
            item for item in data_result.get("findings", [])
            if str(item.get("resource_id") or "") == resource_id
        ]
        iam_matches = [
            item for item in iam_result.get("findings", [])
            if str(item.get("resource_id") or "") == resource_id
        ]
        denied_text = any(
            "deny" in _finding_text(item) or "denied" in _finding_text(item)
            for item in iam_matches
        )
        public_data_access = any(_public_finding(item) for item in data_evidence)

        if denied_text:
            conditions.append(_evidence_condition(
                "Resource-level authorization",
                "FAILED",
                {"finding_ids": [_finding_id(item) for item in iam_matches]},
                "IAM scan evidence",
                "Collected IAM evidence indicates denial or an authorization restriction.",
            ))
        elif public_data_access:
            conditions.append(_evidence_condition(
                "Resource-level authorization",
                "SATISFIED",
                {"finding_ids": [_finding_id(item) for item in data_evidence]},
                "Data scan evidence",
                "The inspected storage resource is supported as publicly accessible.",
            ))
        elif iam_matches:
            conditions.append(_evidence_condition(
                "Resource-level authorization",
                "NOT_ESTABLISHED",
                {"finding_ids": [_finding_id(item) for item in iam_matches]},
                "IAM scan evidence",
                "IAM findings do not establish allowed access to the target resource.",
            ))
        else:
            conditions.append(_evidence_condition(
                "Resource-level authorization",
                "NOT_ESTABLISHED",
                {"resource_id": resource_id},
                "IAM or data scan evidence",
                "No resource policy, explicit allow, or verified public storage authorization is available.",
            ))

        status = _status_from_conditions(conditions, mismatch=mismatch)

    satisfied = [condition["name"] for condition in conditions if condition["result"] == "SATISFIED"]
    failed = [condition["name"] for condition in conditions if condition["result"] == "FAILED"]
    missing = [condition["name"] for condition in conditions if condition["result"] == "NOT_ESTABLISHED"]
    confidence = _confidence(graph, conditions, finding)

    canonical = "|".join((
        finding_id,
        profile_id,
        str(attack_path.get("id") if attack_path else ""),
        status,
    ))
    validation_id = "VAL-" + sha256(canonical.encode("utf-8")).hexdigest()[:12].upper()
    explanation = (
        f"{finding_id} is {status} under the {profile['name']} model. "
        f"{len(satisfied)} conditions were satisfied, {len(failed)} failed, and "
        f"{len(missing)} could not be established."
    )
    if status == "INCONCLUSIVE":
        explanation += " Missing configuration or authorization evidence prevents a full exploitability validation."
    elif status == "NOT_VALIDATED":
        explanation += " The modeled path is not feasible with the currently established and disproved conditions."
    elif status == "VALIDATED":
        explanation += " All modeled required conditions are supported; this is simulation evidence, not observed compromise."

    evidence = [
        {
            "source": condition["source"],
            "finding_id": finding_id,
            "condition": condition["name"],
            "evidence": condition["evidence"],
        }
        for condition in conditions
    ]
    return {
        "validation_id": validation_id,
        "finding_id": finding_id,
        "attack_path_id": str(attack_path.get("id") if attack_path else ""),
        "attacker_profile": profile,
        "validation_status": status,
        "confidence": confidence,
        "conditions_evaluated": conditions,
        "conditions_satisfied": satisfied,
        "conditions_failed": failed,
        "missing_evidence": missing,
        "supporting_evidence": evidence,
        "explanation": explanation,
        "known_limitations": [
            "Configuration-based simulation only",
            "No active cloud testing or exploitation was performed",
            "Missing provider relationships remain inconclusive",
        ],
    }


def build_validation_assessment(
    network_result=None,
    data_result=None,
    iam_result=None,
    profile_id="external-unauthenticated",
    finding_id=None,
):
    network_result = network_result or {}
    data_result = data_result or {}
    iam_result = iam_result or {}
    graph = build_attack_graph(network_result, data_result, iam_result)
    paths = find_attack_paths(graph)
    findings = []
    for scan in (network_result, data_result, iam_result):
        scan_findings = scan.get("findings") or scan.get("finding") or []
        if isinstance(scan_findings, list):
            findings.extend(scan_findings)
    if finding_id:
        findings = [item for item in findings if _finding_id(item) == finding_id]

    results = []
    for finding in findings:
        resource_id = str(finding.get("resource_id") or "")
        matching_path = next(
            (path for path in paths if resource_id in path["resources"]),
            None,
        )
        results.append(validate_finding(
            finding,
            profile_id,
            network_result,
            data_result,
            iam_result,
            graph,
            matching_path,
        ))

    counts = {
        "VALIDATED": sum(item["validation_status"] == "VALIDATED" for item in results),
        "NOT_VALIDATED": sum(item["validation_status"] == "NOT_VALIDATED" for item in results),
        "INCONCLUSIVE": sum(item["validation_status"] == "INCONCLUSIVE" for item in results),
        "NOT_APPLICABLE": sum(item["validation_status"] == "NOT_APPLICABLE" for item in results),
    }
    evaluated = len(results)
    applicable = evaluated - counts["NOT_APPLICABLE"]
    coverage = applicable / evaluated if evaluated else 0.0
    return {
        "schema_version": 1,
        "selected_attacker_profile": ATTACKER_PROFILES[profile_id] if profile_id in ATTACKER_PROFILES else None,
        "summary": {
            "total_findings_evaluated": evaluated,
            "validated_findings": counts["VALIDATED"],
            "not_validated_findings": counts["NOT_VALIDATED"],
            "inconclusive_findings": counts["INCONCLUSIVE"],
            "not_applicable_findings": counts["NOT_APPLICABLE"],
            "total_attack_paths_evaluated": len(paths),
            "validation_coverage": round(coverage, 3),
            "data_completeness_indicators": graph["missing_data"],
        },
        "graph": {"nodes": list(graph["nodes"].values()), "edges": graph["edges"]},
        "attack_paths": paths,
        "validation_results": results,
    }

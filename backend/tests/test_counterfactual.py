from backend.counterfactual import (
    build_assessment,
    build_attack_graph,
    find_attack_paths,
    generate_candidates,
    rank_candidates,
    simulate_remediation,
)


def network_result(resources=None, findings=None, coverage_errors=None, provider_errors=None):
    return {
        "source": "live-network-scan",
        "resources": resources or [],
        "findings": findings or [],
        "coverage_errors": coverage_errors or [],
        "provider_errors": provider_errors or {},
    }


def test_graph_is_built_only_from_collected_resources_and_findings():
    result = network_result(
        resources=[{
            "resource_type": "security_group",
            "provider": "AWS",
            "resource_id": "sg-1",
            "network_id": "vpc-1",
            "subnet_id": "subnet-1",
            "attributes": {"internet_route": True},
        }],
        findings=[{
            "finding_id": "NET-1",
            "resource_id": "sg-1",
            "resource_type": "SecurityGroup",
            "finding": "SSH exposed to the Internet",
            "severity": "HIGH",
            "status": "OPEN",
            "evidence": {"source_cidr": "0.0.0.0/0", "port": 22},
        }],
    )

    graph = build_attack_graph(result, None, None)

    assert "sg-1" in graph["nodes"]
    assert "vpc-1" in graph["nodes"]
    assert "subnet-1" in graph["nodes"]
    assert any(edge["type"] == "public_exposure" and edge["target"] == "sg-1" for edge in graph["edges"])
    assert graph["coverage"]["network_resources"] == 1


def test_public_finding_identifies_a_potential_attack_path():
    graph = build_attack_graph(network_result(
        resources=[{"resource_type": "instance", "provider": "AWS", "resource_id": "i-1"}],
        findings=[{
            "finding_id": "NET-2",
            "resource_id": "i-1",
            "resource_type": "Instance",
            "finding": "Publicly exposed compute instance",
            "evidence": "0.0.0.0/0",
            "status": "OPEN",
        }],
    ))

    paths = find_attack_paths(graph)

    assert len(paths) == 1
    assert paths[0]["entry_point"] == "internet:external"
    assert paths[0]["target"] == "i-1"
    assert "P-" in paths[0]["id"]


def test_alternative_paths_are_detected_and_one_remediation_only_eliminates_one():
    graph = {
        "nodes": {
            "internet:external": {"id": "internet:external", "type": "internet_entry", "attributes": {}},
            "A": {"id": "A", "type": "instance", "attributes": {"finding_link": True}},
            "B": {"id": "B", "type": "bucket", "attributes": {"finding_link": True}},
        },
        "edges": [
            {"source": "internet:external", "target": "A", "type": "public_exposure", "evidence": ["A public"], "confidence": "high", "finding_ids": ["F-A"]},
            {"source": "internet:external", "target": "B", "type": "public_exposure", "evidence": ["B public"], "confidence": "high", "finding_ids": ["F-B"]},
        ],
        "missing_data": [],
        "coverage": {},
    }
    candidate = {
        "id": "REM-A",
        "affected_resource": "A",
        "finding_ids": ["F-A"],
        "action_type": "remove_public_exposure",
        "operational_disruption": "medium",
        "implementation_complexity": "medium",
        "reversible": True,
    }

    result = simulate_remediation(graph, candidate)

    assert len(find_attack_paths(graph)) == 2
    assert len(result["eliminated_paths"]) == 1
    assert len(result["remaining_paths"]) == 1
    assert len(find_attack_paths(graph)) == 2
    assert len(find_attack_paths(result["simulated_graph"])) == 1


def test_public_s3_finding_generates_evidence_based_candidate():
    finding = {
        "finding_id": "DATA-1",
        "resource_id": "bucket-1",
        "resource_type": "S3Bucket",
        "finding": "S3 bucket is publicly accessible",
        "evidence": {"BlockPublicAccess": False},
        "status": "OPEN",
        "recommendation": "Disable public access.",
    }
    graph = build_attack_graph(None, {"findings": [finding]}, None)

    candidates = generate_candidates([finding], graph)

    assert len(candidates) == 1
    assert candidates[0]["action_type"] == "disable_public_access"
    assert candidates[0]["affected_resource"] == "bucket-1"


def test_unsupported_finding_does_not_invent_a_remediation():
    candidates = generate_candidates([{
        "finding_id": "GENERIC-1",
        "resource_id": "r-1",
        "finding": "Generic compliance warning",
        "status": "OPEN",
        "evidence": {},
    }], {"nodes": {}, "edges": []})

    assert candidates == []


def test_ranker_compares_disruption_without_overriding_effectiveness():
    graph = {
        "nodes": {
            "internet:external": {"id": "internet:external", "type": "internet_entry", "attributes": {}},
            "A": {"id": "A", "type": "instance", "attributes": {"finding_link": True}},
        },
        "edges": [{"source": "internet:external", "target": "A", "type": "public_exposure", "evidence": ["public"], "confidence": "high", "finding_ids": ["F-A"]}],
        "missing_data": [],
        "coverage": {},
    }
    candidates = [
        {"id": "REM-LOW", "affected_resource": "A", "finding_ids": ["F-A"], "action_type": "remove_public_exposure", "operational_disruption": "low", "implementation_complexity": "low", "reversible": True},
        {"id": "REM-HIGH", "affected_resource": "A", "finding_ids": ["F-A"], "action_type": "remove_public_exposure", "operational_disruption": "high", "implementation_complexity": "high", "reversible": True},
    ]

    ranked = rank_candidates(graph, candidates)

    assert ranked[0]["id"] == "REM-LOW"
    assert ranked[0]["operational_disruption"] < ranked[1]["operational_disruption"]
    assert ranked[0]["utility_score"] > ranked[1]["utility_score"]


def test_missing_inventory_is_explicit_and_assessment_has_empty_state_data():
    assessment = build_assessment(None, None, None)

    assert assessment["summary"]["total_paths"] == 0
    assert assessment["remediation_candidates"] == []
    assert len(assessment["summary"]["missing_data_indicators"]) >= 3


def test_deterministic_simulation_is_repeatable_and_does_not_mutate_original():
    graph = build_attack_graph(network_result(
        resources=[{"resource_type": "security_group", "provider": "AWS", "resource_id": "sg-1"}],
        findings=[{
            "finding_id": "NET-3",
            "resource_id": "sg-1",
            "resource_type": "SecurityGroup",
            "finding": "Security group allows public SSH",
            "evidence": "0.0.0.0/0",
            "status": "OPEN",
        }],
    ))
    candidate = generate_candidates(graph_findings(graph), graph)[0]

    first = simulate_remediation(graph, candidate)
    second = simulate_remediation(graph, candidate)

    assert first["eliminated_paths"] == second["eliminated_paths"]
    assert first["remaining_paths"] == second["remaining_paths"]
    assert len(find_attack_paths(graph)) == 1
    assert first["simulated_graph"] is not graph


def graph_findings(graph):
    del graph
    return [{
        "finding_id": "NET-3",
        "resource_id": "sg-1",
        "resource_type": "SecurityGroup",
        "finding": "Security group allows public SSH",
        "evidence": "0.0.0.0/0",
        "status": "OPEN",
    }]

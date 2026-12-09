from backend.attack_path_validation import (
    ATTACKER_PROFILES,
    build_validation_assessment,
    validate_finding,
)
from backend.counterfactual import build_attack_graph


def network_result(resources=None, findings=None, coverage_errors=None, provider_errors=None):
    return {
        "source": "live-network-scan",
        "resources": resources or [],
        "findings": findings or [],
        "coverage_errors": coverage_errors or [],
        "provider_errors": provider_errors or {},
    }


def public_finding(resource_id="i-public", finding_id="NET-001"):
    return {
        "finding_id": finding_id,
        "rule_id": finding_id,
        "domain": "Network",
        "resource_id": resource_id,
        "resource_type": "Instance",
        "finding": "Publicly exposed resource",
        "evidence": {"source_cidr": "0.0.0.0/0", "protocol": "tcp", "port": 443},
        "severity": "HIGH",
        "status": "OPEN",
        "detected_at": "2026-12-09T00:00:00+00:00",
    }


def test_attacker_profiles_are_explicit_and_deterministic():
    assert set(ATTACKER_PROFILES) == {
        "external-unauthenticated",
        "compromised-workload",
        "low-privileged-cloud-identity",
    }
    assert ATTACKER_PROFILES["external-unauthenticated"]["starting_resource"] == "internet:external"


def test_public_exposure_without_resource_authorization_is_inconclusive():
    finding = public_finding()
    network = network_result(
        resources=[{
            "resource_type": "instance",
            "provider": "AWS",
            "resource_id": "i-public",
            "attributes": {"internet_route": True},
        }],
        findings=[finding],
    )
    graph = build_attack_graph(network, None, None)

    result = validate_finding(finding, "external-unauthenticated", network, None, None, graph)

    assert result["validation_status"] == "INCONCLUSIVE"
    assert "Resource-level authorization" in result["missing_evidence"]


def test_verified_network_block_is_not_validated():
    finding = public_finding()
    finding["finding"] = "Public exposure finding blocked by network control"
    finding["evidence"] = {"internet_route": False, "ingress_action": "deny"}
    network = network_result(
        resources=[{
            "resource_type": "instance",
            "provider": "AWS",
            "resource_id": "i-public",
            "attributes": {"internet_route": False},
        }],
        findings=[finding],
    )
    graph = build_attack_graph(network, None, None)

    result = validate_finding(finding, "external-unauthenticated", network, None, None, graph)

    assert result["validation_status"] == "NOT_VALIDATED"
    assert "Network route and ingress support" in result["conditions_failed"]


def test_all_supported_network_and_resource_access_conditions_validate():
    finding = public_finding("bucket-public", "DATA-001")
    network = network_result(
        resources=[{
            "resource_type": "bucket",
            "provider": "AWS",
            "resource_id": "bucket-public",
            "attributes": {"internet_route": True},
        }],
        findings=[finding],
    )
    data = {
        "source": "live-data-scan",
        "findings": [{
            "finding_id": "DATA-001",
            "resource_id": "bucket-public",
            "resource_type": "S3Bucket",
            "finding": "S3 bucket is publicly accessible",
            "evidence": {"BlockPublicAccess": False},
            "status": "OPEN",
        }],
    }

    result = validate_finding(
        finding,
        "external-unauthenticated",
        network,
        data,
        None,
        build_attack_graph(network, data, None),
    )

    assert result["validation_status"] == "VALIDATED"
    assert "Resource-level authorization" in result["conditions_satisfied"]


def test_compromised_workload_without_verified_compute_is_not_validated():
    finding = public_finding()
    network = network_result(findings=[finding])
    graph = build_attack_graph(network, None, None)

    result = validate_finding(finding, "compromised-workload", network, None, None, graph)

    assert result["validation_status"] == "NOT_VALIDATED"
    assert "Compromised workload starting resource" in result["conditions_failed"]


def test_low_privileged_identity_without_iam_evidence_is_not_validated():
    finding = public_finding()
    network = network_result(
        resources=[{
            "resource_type": "instance",
            "provider": "AWS",
            "resource_id": "i-public",
            "attributes": {"internet_route": True},
        }],
        findings=[finding],
    )

    result = validate_finding(
        finding,
        "low-privileged-cloud-identity",
        network,
        None,
        {"findings": []},
        build_attack_graph(network, None, {"findings": []}),
    )

    assert result["validation_status"] == "NOT_VALIDATED"
    assert "Identity permission boundary" in result["conditions_failed"]


def test_missing_inventory_is_inconclusive_not_negative():
    finding = {
        "finding_id": "NET-UNKNOWN",
        "domain": "Network",
        "resource_id": "r-unknown",
        "finding": "Network exposure",
        "evidence": {},
        "status": "OPEN",
    }
    network = network_result(findings=[finding])
    graph = build_attack_graph(network, None, None)

    result = validate_finding(finding, "external-unauthenticated", network, None, None, graph)

    assert result["validation_status"] == "INCONCLUSIVE"
    assert result["missing_evidence"]


def test_compliance_only_observation_is_not_applicable():
    finding = {
        "finding_id": "CIS-001",
        "domain": "Compliance",
        "category": "Compliance",
        "resource_id": "check-1",
        "finding": "Encryption policy check is incomplete",
        "evidence": {},
        "status": "OPEN",
    }
    graph = build_attack_graph(None, None, None)

    result = validate_finding(
        finding,
        "external-unauthenticated",
        None,
        None,
        None,
        graph,
    )

    assert result["validation_status"] == "NOT_APPLICABLE"


def test_validation_is_deterministic_and_does_not_mutate_original_graph():
    finding = public_finding()
    network = network_result(
        resources=[{
            "resource_type": "instance",
            "provider": "AWS",
            "resource_id": "i-public",
            "attributes": {"internet_route": True},
        }],
        findings=[finding],
    )
    graph = build_attack_graph(network, None, None)
    original = repr(graph)

    first = validate_finding(finding, "external-unauthenticated", network, None, None, graph)
    second = validate_finding(finding, "external-unauthenticated", network, None, None, graph)

    assert first == second
    assert repr(graph) == original

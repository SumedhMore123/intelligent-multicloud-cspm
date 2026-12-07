"""
Spidy Part 6.1 — End-to-end integration and readiness validation.

Uses the actual Part 3 model/RAG modules, Part 4 comparison/safety/approval
modules and Part 5 cloud connector/orchestration/recovery modules.

This is an OFFLINE integration suite:
- ML artifacts and the supplied synthetic remediation corpus are loaded.
- LLM interfaces are tested with a deterministic fake LLM response.
- AWS/Azure/GCP provider SDK connectors are tested with their fake-client suites.
- Cross-provider orchestration and recovery use mock cloud resources.

No real cloud account is accessed and no cloud change or rollback is executed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import copy
import json
import runpy
import tempfile
import traceback

from intentguard_ml_engine import IntentGuardPredictor
from intentguard_rag_engine import IntentGuardRAG, load_jsonl
from spidy_prompt_engine import SpidyPromptBuilder, sample_valid_response
from spidy_ml_llm_bridge import SpidyMLLLMBridge
from spidy_rag_llm_bridge import SpidyRAGLLMBridge
from spidy_remediation_comparison import (
    prepare_comparison_context,
    derive_comparison_constraints,
    generate_remediation_alternatives,
    build_part44_result,
)
from spidy_safety_policy import validate_remediation_plan
from spidy_approval_workflow import SpidyApprovalWorkflow
from spidy_cloud_connector_architecture import (
    ConnectorPolicy,
    ConnectorRegistry,
    MockCloudConnector,
    NormalizedCloudResource,
    SpidyCloudConnectorArchitecture,
)
from spidy_execution_orchestrator import (
    SpidyExecutionOrchestrator,
    OrchestrationError,
)
from spidy_recovery_audit import (
    SpidyRecoveryAuditManager,
    RecoveryAuditError,
)


class OfflineValidationLLM:
    """Deterministic fake generation client. It does not call an external API."""
    def __init__(self):
        self.calls = 0
        self.last_system_prompt = ""
        self.last_user_prompt = ""

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        self.calls += 1
        self.last_system_prompt = system_prompt
        self.last_user_prompt = user_prompt
        return json.dumps(sample_valid_response(), ensure_ascii=False)


def _read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _new_test_plan(provider: str, resource_id: str) -> Dict[str, Any]:
    return {
        "plan_id": f"PLAN-6.1-{provider}",
        "provider": provider,
        "resource_id": resource_id,
        "steps": [
            "Review the affected IAM role and stage a least-privilege policy replacement using observed workload requirements."
        ],
        "rollback_plan": (
            "Restore the previously captured IAM policy version if required workload checks fail."
        ),
        "preserve_availability": True,
        "requires_downtime": False,
        "finding": {
            "provider": provider,
            "category": "IAM",
            "title": "Overly broad IAM role permissions",
            "environment": "development",
            "resource_type": "iam_role",
            "resource_id": resource_id,
        },
        "safety": {
            "execution_authorized": False,
            "cloud_changes_performed": False,
        },
    }


def _assert_blocked(callable_obj, expected_exception, label: str) -> None:
    try:
        callable_obj()
    except expected_exception:
        return
    raise AssertionError(f"Safety gate failed: {label}")


def run_part6_1_suite(
    package_dir: str | Path,
    output_dir: str | Path,
    run_provider_fake_tests: bool = True,
) -> Dict[str, Any]:
    """
    Execute Part 6.1 end-to-end offline validation and save a JSON report.
    All test fixtures are clearly marked as synthetic/demo data.
    """
    package_dir = Path(package_dir).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    checks: List[Dict[str, Any]] = []

    def passed(name: str, detail: str = ""):
        checks.append({"check": name, "status": "PASS", "detail": detail})

    # ------------------------------------------------------------------
    # A. Part 3: actual ML models, 3.3 ML-to-LLM and 3.4 RAG-to-LLM.
    # ------------------------------------------------------------------
    expected_model_files = [
        "cspm_binary_classifier.joblib",
        "cspm_category_classifier.joblib",
        "contextual_risk_regressor.joblib",
        "iam_misconfiguration_classifier.joblib",
        "model_metadata.json",
    ]
    missing_models = [
        name for name in expected_model_files
        if not (package_dir / "trained_models" / name).is_file()
    ]
    if missing_models:
        raise FileNotFoundError(f"Missing trained model artifacts: {missing_models}")

    predictor = IntentGuardPredictor(package_dir / "trained_models")
    if len(predictor.models) != 4:
        raise AssertionError(f"Expected four trained models; loaded {len(predictor.models)}.")

    finding = _read_json(package_dir / "data" / "sample_finding_noncompliant.json")
    iam_profile = _read_json(package_dir / "data" / "sample_iam_profile.json")

    ml_result = predictor.analyze_cloud_finding(finding)
    iam_result = predictor.predict_iam_profile(iam_profile)
    if ml_result["classification"]["status"] not in {"misconfigured", "compliant"}:
        raise AssertionError("CSPM binary classifier returned an unexpected status.")
    risk_score = float(ml_result["risk_assessment"]["synthetic_risk_score"])
    if not 0 <= risk_score <= 100:
        raise AssertionError("Risk model score is outside the documented 0-100 range.")
    if iam_result["status"] not in {"misconfigured", "compliant"}:
        raise AssertionError("IAM model returned an unexpected status.")
    if ml_result.get("execution_allowed") is not False:
        raise AssertionError("ML predictor did not preserve execution_allowed=False.")
    passed(
        "Part 3 ML model load and prediction",
        f"Four model artifacts loaded; CSPM={ml_result['classification']['status']}; "
        f"synthetic risk score={risk_score}; IAM={iam_result['status']}."
    )

    fake_ml_llm = OfflineValidationLLM()
    prompt_builder = SpidyPromptBuilder()
    ml_llm_bridge = SpidyMLLLMBridge(
        predictor=predictor,
        llm_client=fake_ml_llm,
        prompt_builder=prompt_builder,
    )
    ml_llm_result = ml_llm_bridge.analyze_finding(
        user_message="Explain this finding and recommend cautious next steps. Do not execute anything.",
        finding=finding,
        iam_profile=iam_profile,
        user_constraints={"preserve_availability": True, "approval_required": True},
        make_llm_call=True,
    )
    if ml_llm_result.get("llm_success") is not True:
        raise AssertionError(f"Part 3.3 offline ML-to-LLM test failed: {ml_llm_result}")
    if ml_llm_result.get("execution_status") != "not_executed":
        raise AssertionError("Part 3.3 unexpectedly changed execution status.")
    passed("Part 3.3 ML-to-LLM integration", "Predictor + prompt builder + fake LLM + response validator passed.")

    kb_path = package_dir / "data" / "03_remediation_knowledge_base.jsonl"
    kb_records = load_jsonl(kb_path)
    if len(kb_records) != 360:
        raise AssertionError(f"Expected 360 remediation KB records, got {len(kb_records)}.")
    kb_ids = [str(row["kb_id"]) for row in kb_records]
    if len(set(kb_ids)) != len(kb_ids):
        raise AssertionError("Knowledge base contains duplicate IDs.")

    rag_engine = IntentGuardRAG(
        prefer_semantic=False,
        allow_tfidf_fallback=True,
    ).build(kb_records, show_progress=False)
    if rag_engine.backend != "tfidf-cosine-fallback":
        raise AssertionError(f"Unexpected offline RAG backend: {rag_engine.backend}")

    fake_rag_llm = OfflineValidationLLM()
    rag_llm_bridge = SpidyRAGLLMBridge(
        rag_engine=rag_engine,
        llm_client=fake_rag_llm,
        predictor=predictor,
        prompt_builder=prompt_builder,
        default_top_k=5,
        max_knowledge_records=3,
    )
    rag_result = rag_llm_bridge.analyze_finding(
        user_message="Explain this cloud issue, cite the retrieved knowledge IDs, and suggest safe next steps. Do not execute anything.",
        finding=finding,
        user_constraints={"preserve_availability": True, "approval_required": True},
        make_llm_call=True,
    )
    if rag_result.get("llm_success") is not True:
        raise AssertionError(f"Part 3.4 offline RAG-to-LLM test failed: {rag_result}")
    if rag_result["rag_metadata"]["result_count"] < 1:
        raise AssertionError("RAG returned no knowledge records for the non-compliant sample.")
    if not rag_result["rag_metadata"]["retrieved_kb_ids"]:
        raise AssertionError("RAG result did not contain knowledge IDs.")
    if rag_result.get("cloud_changes_performed") is not False:
        raise AssertionError("RAG bridge did not preserve cloud_changes_performed=False.")
    passed(
        "Part 3.4 RAG-to-LLM integration",
        f"{len(kb_records)} KB records indexed using {rag_engine.backend}; "
        f"{rag_result['rag_metadata']['result_count']} records retrieved."
    )

    compliant_result = rag_engine.retrieve_for_finding(
        {"provider": "AWS", "category": "COMPLIANT", "status": "compliant", "finding_title": "No issue"},
        top_k=3,
    )
    if compliant_result["results"]:
        raise AssertionError("Compliant finding retrieval guard failed.")
    passed("RAG compliant-finding guard", "Compliant findings do not receive remediation templates.")

    # ------------------------------------------------------------------
    # B. Provider connectors: run their existing fake-client test suites.
    # ------------------------------------------------------------------
    if run_provider_fake_tests:
        test_paths = [
            package_dir / "tests" / "test_part5_2_aws.py",
            package_dir / "tests" / "test_part5_3_azure.py",
            package_dir / "tests" / "test_part5_4_gcp.py",
        ]
        for path in test_paths:
            if not path.is_file():
                raise FileNotFoundError(f"Provider offline test is missing: {path}")
            runpy.run_path(str(path), run_name="__main__")
        passed(
            "Part 5.2–5.4 provider connector fake-client suites",
            "AWS, Azure and GCP offline connector tests passed; no provider account was contacted."
        )

    # ------------------------------------------------------------------
    # C. Parts 4.4–4.6 -> 5.1/5.5/5.6 multi-cloud orchestration.
    # ------------------------------------------------------------------
    registry = ConnectorRegistry()
    expected_resources: Dict[str, str] = {}
    for provider in ("AWS", "AZURE", "GCP"):
        resource_id = f"spidy-6-1-{provider.lower()}-iam-role"
        expected_resources[provider] = resource_id
        resource = NormalizedCloudResource(
            provider=provider,
            resource_id=resource_id,
            resource_type="iam_role",
            name=f"spidy-integration-{provider.lower()}-role",
            region="global",
            tags={"environment": "integration-test"},
            properties={
                "policy_version": "v1",
                "secret_token": "TEST-SECRET-MUST-BE-REDACTED",
            },
        )
        registry.register(
            MockCloudConnector(provider, resources=[resource], findings=[])
        )

    architecture = SpidyCloudConnectorArchitecture(
        registry,
        ConnectorPolicy(dry_run=True, allow_write_operations=False, approval_required=True),
    )
    for provider in registry.providers():
        if architecture.health_check(provider)["connected"] is not True:
            raise AssertionError(f"Mock connector health failed for {provider}.")
        if len(architecture.inventory(provider)) != 1:
            raise AssertionError(f"Mock inventory failed for {provider}.")
    if not architecture.verify_audit():
        raise AssertionError("Part 5.1 audit chain failed.")
    passed("Part 5.1 normalized multi-cloud registry", "AWS, Azure and GCP registered through one common interface.")

    # Each provider traverses Part 4.4 -> 4.5 -> 4.6 -> 5.5 -> 5.6.
    approval_store = output_dir / "approval_store.json"
    approval_workflow = SpidyApprovalWorkflow(str(approval_store))
    orchestrator = SpidyExecutionOrchestrator(
        registry=registry,
        policy=ConnectorPolicy(dry_run=True, allow_write_operations=False, approval_required=True),
        require_approval=True,
    )
    recovery_manager = SpidyRecoveryAuditManager(output_dir / "recovery_state")
    end_to_end_jobs = []
    recovery_records = []

    for provider in ("AWS", "AZURE", "GCP"):
        resource_id = expected_resources[provider]
        plan = _new_test_plan(provider, resource_id)

        comparison_context = prepare_comparison_context(
            plan,
            user_message="Preserve availability and create a backup before any change.",
            ml_predictions={"source": "integration-test", "advisory_only": True},
        )
        comparison_constraints = derive_comparison_constraints(comparison_context)
        alternatives = generate_remediation_alternatives(comparison_context)
        part44_result = build_part44_result(
            plan, comparison_context, comparison_constraints, alternatives
        )
        comparison = part44_result["comparison"]
        if part44_result["status"] != "comparison_complete":
            raise AssertionError(f"Part 4.4 comparison failed for {provider}: {part44_result['status']}")

        validation = validate_remediation_plan(
            plan,
            comparison=comparison,
            policy={"approval_required": True, "require_rollback_for_high_impact": True},
            context={"preserve_availability": True},
        )
        if validation["decision"] != "ELIGIBLE_FOR_APPROVAL":
            raise AssertionError(
                f"Part 4.5 rejected integration fixture for {provider}: "
                f"errors={validation['errors']}, warnings={validation['warnings']}"
            )

        approval_request = approval_workflow.create_request(
            validation_result=validation,
            plan=plan,
            comparison_result=comparison,
            requested_by="spidy-part6-1-test",
            ttl_hours=24,
        )
        approved_request = approval_workflow.decide(
            request_id=approval_request["request_id"],
            decision="approve",
            reviewer_id=f"offline-reviewer-{provider.lower()}",
            reviewer_role="security_admin",
            reason="Approved only for the controlled offline integration test.",
        )
        if approved_request["execution_allowed"] is not False:
            raise AssertionError("Part 4.6 approval unexpectedly enabled execution.")

        job = orchestrator.prepare_dry_run(
            plan=plan,
            validation_result=validation,
            approval_request=approved_request,
            comparison_result=comparison,
            requested_by="spidy-part6-1-test",
        )
        if job["status"] != "DRY_RUN_READY":
            raise AssertionError(f"Part 5.5 did not prepare dry-run job for {provider}.")
        if any(job.get(key) is not False for key in (
            "execution_allowed", "execution_performed", "cloud_changes_performed"
        )):
            raise AssertionError(f"Part 5.5 execution safety flags failed for {provider}.")

        connector = registry.get(provider)
        recovery_record = recovery_manager.prepare_recovery_record(
            dry_run_job=job,
            plan=plan,
            connector=connector,
            requested_by="spidy-part6-1-test",
        )
        snapshot = recovery_manager.load_snapshot(recovery_record["snapshot_id"])
        if snapshot["resource"]["properties"]["secret_token"] != "[REDACTED]":
            raise AssertionError(f"Secret redaction failed for {provider}.")
        if recovery_record["execution_status"] != "NOT_EXECUTED":
            raise AssertionError(f"Unexpected execution status in recovery record for {provider}.")

        end_to_end_jobs.append({
            "provider": provider,
            "comparison_status": part44_result["status"],
            "recommended_alternative_id": comparison["recommended_alternative_id"],
            "safety_decision": validation["decision"],
            "approval_status": approved_request["status"],
            "dry_run_job_id": job["job_id"],
            "dry_run_status": job["status"],
            "execution_allowed": job["execution_allowed"],
            "execution_performed": job["execution_performed"],
            "recovery_id": recovery_record["recovery_id"],
            "snapshot_id": snapshot["snapshot_id"],
            "snapshot_secret_redacted": True,
        })
        recovery_records.append(recovery_record)

    if not approval_workflow.verify_audit_chain():
        raise AssertionError("Part 4.6 approval audit chain failed.")
    if not orchestrator.verify_audit_chain():
        raise AssertionError("Part 5.5 orchestration audit chain failed.")
    recovery_report = recovery_manager.export_report()
    if not recovery_report["audit_chain_valid"]:
        raise AssertionError("Part 5.6 recovery audit chain failed.")
    if recovery_report["record_count"] != 3:
        raise AssertionError("Expected three recovery records, one for each provider.")
    passed(
        "Parts 4.4–4.6 and 5.1/5.5/5.6 end-to-end flow",
        "Each of AWS/Azure/GCP completed comparison → safety validation → recorded human "
        "approval → target lookup → dry-run job → pre-change snapshot."
    )

    # ------------------------------------------------------------------
    # D. Safety regression tests: plan tampering, missing target, no execution.
    # ------------------------------------------------------------------
    first_plan = _new_test_plan("AWS", expected_resources["AWS"])
    first_context = prepare_comparison_context(
        first_plan, user_message="Preserve availability and create a backup."
    )
    first_constraints = derive_comparison_constraints(first_context)
    first_options = generate_remediation_alternatives(first_context)
    first_part44 = build_part44_result(first_plan, first_context, first_constraints, first_options)
    first_comparison = first_part44["comparison"]
    first_validation = validate_remediation_plan(
        first_plan, comparison=first_comparison,
        policy={"approval_required": True}, context={"preserve_availability": True}
    )
    first_request = approval_workflow.create_request(
        first_validation, first_plan, first_comparison,
        requested_by="spidy-part6-1-tamper-test"
    )
    first_approval = approval_workflow.decide(
        first_request["request_id"], "approve", "offline-reviewer-tamper",
        "security_admin", "Approved only for the tamper-rejection test."
    )

    tampered_plan = copy.deepcopy(first_plan)
    tampered_plan["steps"][0] = "Delete the production resource."
    _assert_blocked(
        lambda: orchestrator.prepare_dry_run(
            tampered_plan, first_validation, first_approval, first_comparison
        ),
        OrchestrationError,
        "approved-plan fingerprint mismatch",
    )
    _assert_blocked(
        lambda: orchestrator.execute("any-job-id"),
        PermissionError,
        "Part 5.5 live execution guard",
    )
    _assert_blocked(
        lambda: recovery_manager.execute_rollback("any-recovery-id"),
        PermissionError,
        "Part 5.6 rollback execution guard",
    )
    passed(
        "Cross-layer safety regression gates",
        "Changed plan rejected; live cloud execution and rollback remain disabled."
    )

    # Provider connector scans were fake-client unit tests. The orchestration
    # loop above intentionally uses mock inventory for predictable E2E tests.
    report = {
        "assistant": "Spidy",
        "part": "6.1 End-to-End Integration and Readiness Validation",
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "mode": "offline_integration_tests",
        "overall_status": "PASS",
        "checks_passed": len(checks),
        "checks_failed": 0,
        "checks": checks,
        "ml_llm": {
            "models_loaded": sorted(predictor.models.keys()),
            "cspm_status": ml_result["classification"]["status"],
            "synthetic_risk_score": risk_score,
            "iam_status": iam_result["status"],
            "ml_llm_success": ml_llm_result["llm_success"],
        },
        "rag_llm": {
            "knowledge_base_records": len(kb_records),
            "backend": rag_engine.backend,
            "retrieved_count": rag_result["rag_metadata"]["result_count"],
            "retrieved_kb_ids": rag_result["rag_metadata"]["retrieved_kb_ids"],
            "rag_llm_success": rag_result["llm_success"],
        },
        "multi_cloud_flows": end_to_end_jobs,
        "approval_audit_chain_valid": approval_workflow.verify_audit_chain(),
        "orchestration_audit_chain_valid": orchestrator.verify_audit_chain(),
        "recovery_audit_chain_valid": recovery_report["audit_chain_valid"],
        "cloud_changes_performed": False,
        "rollback_executed": False,
        "live_provider_accounts_contacted": False,
        "live_llm_api_called": False,
        "reviewer_identity": "simulated offline test identities; not production authentication",
        "data_notice": (
            "ML models and remediation knowledge base are synthetic/scenario-defined. "
            "RAG and LLM tests use deterministic fake generation responses."
        ),
        "limitations": [
            "Provider SDK connector tests used fake clients; no real AWS, Azure or GCP account was contacted.",
            "Multi-cloud end-to-end orchestration used Part 5.1 mock connectors, not live provider SDK clients.",
            "Offline fake LLM response proves interface wiring and response validation, not answer quality or live provider availability.",
            "The risk model estimates a synthetic benchmark score, not real-world compromise probability.",
            "Part 5.5 prepares dry-run jobs only; Part 5.6 captures normalized connector snapshots, not full backups.",
            "Production reviewer identity, external immutable audit storage, live cloud permissions and operational recovery still require separate verification.",
        ],
    }
    report_path = output_dir / "SPIDY_Part6_1_Integration_Report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report

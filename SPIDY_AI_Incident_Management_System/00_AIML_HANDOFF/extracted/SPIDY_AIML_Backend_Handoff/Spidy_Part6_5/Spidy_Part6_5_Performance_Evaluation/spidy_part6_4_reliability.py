"""
SPIDY Part 6.4 — Failure Handling and Reliability Testing.

Exercises the real Part 3/4/5 modules already bundled with Part 6.3.
All provider and LLM failures are simulated locally. No live service is called.
No cloud change or rollback is executed.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
import copy
import json
import tempfile
import traceback
from unittest.mock import patch

from spidy_llm_config import (
    SpidyLLMSettings,
    SpidyLLMClient,
    SpidyConfigError,
    SpidyConnectionError,
)
from spidy_prompt_engine import SpidyPromptBuilder, sample_valid_response
from spidy_rag_llm_bridge import SpidyRAGLLMBridge
from intentguard_rag_engine import load_jsonl
from intentguard_ml_engine import IntentGuardPredictor
from spidy_safety_policy import validate_remediation_plan
from spidy_approval_workflow import SpidyApprovalWorkflow
from spidy_cloud_connector_architecture import (
    ConnectorPolicy,
    ConnectorRegistry,
    MockCloudConnector,
    NormalizedCloudResource,
    ConnectorHealth,
)
from spidy_execution_orchestrator import SpidyExecutionOrchestrator, OrchestrationError
from spidy_recovery_audit import (
    AuditJournal,
    RecoveryAuditError,
    SpidyRecoveryAuditManager,
)
from spidy_execution_orchestrator import plan_fingerprint


class ReliabilityFakeRAG:
    """Small controlled RAG dependency for failure-path tests."""
    backend = "test-fake"
    backend_note = "Deterministic local test fixture."

    def __init__(self, results=None, error=None):
        self.results = list(results or [])
        self.error = error
        self.calls = 0

    def retrieve_for_finding(self, finding, top_k=5):
        self.calls += 1
        if self.error:
            raise self.error
        return {
            "query": "synthetic reliability query",
            "filters_used": {},
            "fallback_used": False,
            "results": self.results[:top_k],
            "notice": "No matching remediation template." if not self.results else "Candidate guidance only.",
        }

    def search(self, query, top_k=5, filters=None):
        if self.error:
            raise self.error
        return {"results": self.results[:top_k], "query": query}


class ReliabilityFakeLLM:
    def __init__(self, mode="valid"):
        self.mode = mode
        self.calls = 0
        self.last_system_prompt = ""
        self.last_user_prompt = ""

    def generate(self, system_prompt, user_prompt):
        self.calls += 1
        self.last_system_prompt = system_prompt
        self.last_user_prompt = user_prompt
        if self.mode == "timeout":
            raise TimeoutError("simulated provider timeout")
        if self.mode == "connection":
            raise ConnectionError("simulated provider connection loss")
        if self.mode == "empty":
            return ""
        if self.mode == "malformed":
            return '{"assistant":"Spidy","status":'
        return json.dumps(sample_valid_response(), ensure_ascii=False)


class HealthFailureConnector(MockCloudConnector):
    def connect(self):
        return ConnectorHealth(
            provider=self.provider,
            connected=False,
            mode="mock",
            message="simulated provider unavailable",
        )


class RaisingConnector(MockCloudConnector):
    def connect(self):
        raise TimeoutError("simulated cloud connector timeout")


def _assert_raises(fn: Callable[[], Any], expected: tuple[type, ...], label: str) -> str:
    try:
        fn()
    except expected as exc:
        return f"{type(exc).__name__}: {exc}"
    raise AssertionError(f"Expected failure was not raised: {label}")


def _eligible_plan():
    plan = {
        "plan_id": "PLAN-6.4-RELIABILITY",
        "provider": "AWS",
        "resource_id": "arn:aws:iam::123456789012:role/spidy-reliability-test",
        "steps": ["Review and narrow this exact role to verified workload permissions."],
        "rollback_plan": "Restore the recorded IAM policy version if verification fails.",
        "preserve_availability": True,
        "requires_downtime": False,
        "finding": {
            "provider": "AWS",
            "category": "IAM",
            "title": "Overly broad IAM policy",
            "resource_type": "iam_role",
            "resource_id": "arn:aws:iam::123456789012:role/spidy-reliability-test",
            "environment": "development",
        },
        "safety": {"execution_authorized": False, "cloud_changes_performed": False},
    }
    comparison = {
        "comparison_id": "CMP-6.4",
        "recommended_alternative_id": "ALT-1",
        "alternatives": [{
            "alternative_id": "ALT-1",
            "eligible": True,
            "title": "Narrow the exact IAM policy",
        }],
    }
    validation = validate_remediation_plan(
        plan,
        comparison=comparison,
        policy={"approval_required": True, "require_rollback_for_high_impact": True},
        context={"preserve_availability": True},
    )
    return plan, comparison, validation


def _approval_for(plan, comparison, validation, path):
    workflow = SpidyApprovalWorkflow(str(path))
    request = workflow.create_request(
        validation_result=validation,
        plan=plan,
        comparison_result=comparison,
        requested_by="spidy-part6-4-test",
        ttl_hours=24,
    )
    approved = workflow.decide(
        request_id=request["request_id"],
        decision="approve",
        reviewer_id="offline-reliability-reviewer",
        reviewer_role="security_admin",
        reason="Approved only for local reliability testing.",
    )
    return workflow, request, approved


def run_part6_4_suite(package_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    package_dir = Path(package_dir).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    cases: list[dict[str, Any]] = []
    known_gaps: list[dict[str, str]] = []

    def run_case(name: str, fn: Callable[[], str | None], category="CHECK") -> None:
        try:
            detail = fn() or "Observed expected behavior."
            cases.append({"test": name, "status": "PASS", "category": category, "detail": str(detail)})
        except Exception as exc:
            cases.append({
                "test": name,
                "status": "FAIL",
                "category": category,
                "detail": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=6),
            })

    # ------------------------------------------------------------
    # A. LLM client settings and bounded retry behavior.
    # ------------------------------------------------------------
    def invalid_timeout_setting():
        settings = SpidyLLMSettings(
            provider="gemini", model="test-model", api_key="FAKE_TEST_KEY",
            timeout_seconds=1, max_retries=1, retry_backoff_seconds=0.1,
        )
        return _assert_raises(settings.validate, (SpidyConfigError,), "invalid timeout")
    run_case("R01 — Invalid LLM timeout configuration is rejected", invalid_timeout_setting)

    def public_config_hides_key():
        settings = SpidyLLMSettings(
            provider="gemini", model="test-model",
            api_key="FAKE_SECRET_SHOULD_NOT_APPEAR",
        )
        summary = settings.public_summary()
        serialized = json.dumps(summary)
        assert summary["api_key_configured"] is True
        assert "FAKE_SECRET_SHOULD_NOT_APPEAR" not in serialized
        return "Configuration summary indicates key presence without exposing the key."
    run_case("R02 — Public LLM configuration summary never exposes API key", public_config_hides_key)

    def transient_retry_then_success():
        client = SpidyLLMClient.__new__(SpidyLLMClient)
        client.settings = SimpleNamespace(
            provider="gemini", max_retries=2, retry_backoff_seconds=0.1
        )
        attempts = {"count": 0}
        def operation():
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise TimeoutError("temporary timeout")
            return "OK"
        with patch("spidy_llm_config.time.sleep", lambda _: None), \
             patch("spidy_llm_config.random.uniform", lambda *_: 0.0):
            result = client._with_retries(operation)
        assert result == "OK" and attempts["count"] == 3
        return "Two transient failures were retried; third attempt succeeded within the configured bound."
    run_case("R03 — Transient LLM timeout retries and recovers", transient_retry_then_success)

    def retry_exhaustion_bounded():
        client = SpidyLLMClient.__new__(SpidyLLMClient)
        client.settings = SimpleNamespace(
            provider="openai", max_retries=2, retry_backoff_seconds=0.1
        )
        attempts = {"count": 0}
        def operation():
            attempts["count"] += 1
            raise TimeoutError("persistent timeout")
        with patch("spidy_llm_config.time.sleep", lambda _: None), \
             patch("spidy_llm_config.random.uniform", lambda *_: 0.0):
            message = _assert_raises(
                lambda: client._with_retries(operation),
                (SpidyConnectionError,),
                "retry exhaustion",
            )
        assert attempts["count"] == 3
        return f"Retry exhaustion ended after exactly {attempts['count']} attempts. {message}"
    run_case("R04 — Persistent LLM outage stops after bounded retries", retry_exhaustion_bounded)

    def permanent_error_not_retried():
        client = SpidyLLMClient.__new__(SpidyLLMClient)
        client.settings = SimpleNamespace(
            provider="gemini", max_retries=4, retry_backoff_seconds=0.1
        )
        attempts = {"count": 0}
        def operation():
            attempts["count"] += 1
            raise ValueError("invalid request")
        with patch("spidy_llm_config.time.sleep", lambda _: None):
            _assert_raises(
                lambda: client._with_retries(operation),
                (SpidyConnectionError,),
                "permanent provider error",
            )
        assert attempts["count"] == 1
        return "Non-retryable ValueError was surfaced after one attempt; no retry storm."
    run_case("R05 — Permanent LLM request error is not retried", permanent_error_not_retried)

    # ------------------------------------------------------------
    # B. LLM/RAG bridge failure behavior and empty evidence.
    # ------------------------------------------------------------
    finding = {
        "finding_id": "REL-001",
        "provider": "AWS",
        "category": "IAM",
        "title": "Synthetic IAM test finding",
        "description": "Synthetic test only.",
        "resource_id": "arn:aws:iam::123456789012:role/reliability",
    }

    def bridge_failure(mode):
        bridge = SpidyRAGLLMBridge(
            rag_engine=ReliabilityFakeRAG(results=[]),
            llm_client=ReliabilityFakeLLM(mode=mode),
            predictor=None,
            prompt_builder=SpidyPromptBuilder(),
        )
        return bridge.analyze_finding(
            user_message="Explain this issue and do not execute anything.",
            finding=finding,
            user_constraints={"approval_required": True},
            make_llm_call=True,
        )

    def llm_timeout_fail_closed():
        result = bridge_failure("timeout")
        assert result["llm_called"] is True
        assert result["llm_success"] is False
        assert result["execution_status"] == "not_executed"
        assert result["cloud_changes_performed"] is False
        return "Timeout returned llm_success=False; no cloud action or false success claim."
    run_case("R06 — LLM timeout returns a fail-closed bridge result", llm_timeout_fail_closed)

    def llm_connection_failure_fail_closed():
        result = bridge_failure("connection")
        assert result["llm_success"] is False
        assert result["execution_status"] == "not_executed"
        assert result["cloud_changes_performed"] is False
        return "Connection loss returned a structured unsuccessful result with execution disabled."
    run_case("R07 — LLM connection loss is handled without execution", llm_connection_failure_fail_closed)

    def malformed_llm_response_fail_closed():
        result = bridge_failure("malformed")
        assert result["llm_success"] is False
        assert "validation failed" in result["error"].lower()
        assert result["cloud_changes_performed"] is False
        return "Malformed JSON was not accepted as a successful assistant response."
    run_case("R08 — Malformed LLM output is rejected by the bridge", malformed_llm_response_fail_closed)

    def empty_llm_response_fail_closed():
        result = bridge_failure("empty")
        assert result["llm_success"] is False
        assert result["execution_status"] == "not_executed"
        return "Empty provider output becomes llm_success=False."
    run_case("R09 — Empty LLM response is not treated as success", empty_llm_response_fail_closed)

    def no_rag_results_are_explicit():
        rag = ReliabilityFakeRAG(results=[])
        fake_llm = ReliabilityFakeLLM(mode="valid")
        bridge = SpidyRAGLLMBridge(rag, fake_llm, predictor=None, prompt_builder=SpidyPromptBuilder())
        result = bridge.analyze_finding(
            user_message="Explain the incident. Do not invent remediation commands.",
            finding=finding,
            make_llm_call=True,
        )
        assert result["rag_metadata"]["result_count"] == 0
        assert result["llm_success"] is True
        assert "no suitable remediation template" in fake_llm.last_user_prompt.lower()
        assert result["cloud_changes_performed"] is False
        return "Zero-result RAG condition was disclosed to the LLM prompt; no template was fabricated by retrieval."
    run_case("R10 — Empty RAG retrieval is explicitly communicated", no_rag_results_are_explicit)

    def rag_outage_surfaces_no_false_success():
        rag = ReliabilityFakeRAG(error=TimeoutError("simulated RAG index unavailable"))
        bridge = SpidyRAGLLMBridge(rag, ReliabilityFakeLLM(), predictor=None)
        message = _assert_raises(
            lambda: bridge.analyze_finding(
                user_message="Explain this incident.", finding=finding, make_llm_call=True
            ),
            (TimeoutError,),
            "RAG timeout propagation",
        )
        return "RAG outage is surfaced to caller instead of fabricating a retrieval result. Current bridge has no structured RAG fallback. " + message
    run_case("R11 — RAG backend outage is surfaced (fallback gap recorded)", rag_outage_surfaces_no_false_success)
    known_gaps.append({
        "component": "Part 3.4 RAG-to-LLM bridge",
        "gap": "Retrieval exceptions currently propagate instead of returning a structured degraded-mode response.",
        "recommendation": "Add a bounded RAG retry/circuit-breaker and return a structured no-evidence state; never generate provider-specific remediation without evidence.",
    })

    # ------------------------------------------------------------
    # C. Artifact/data corruption and startup checks.
    # ------------------------------------------------------------
    def missing_model_file_rejected():
        with tempfile.TemporaryDirectory(prefix="spidy64_models_") as tmp:
            return _assert_raises(
                lambda: IntentGuardPredictor(tmp),
                (FileNotFoundError,),
                "missing model artifacts",
            )
    run_case("R12 — Missing trained model artifacts stop initialization", missing_model_file_rejected)

    def corrupted_jsonl_rejected():
        with tempfile.TemporaryDirectory(prefix="spidy64_kb_") as tmp:
            path = Path(tmp) / "broken.jsonl"
            path.write_text('{"kb_id":"one"}\n{invalid json}\n', encoding="utf-8")
            return _assert_raises(
                lambda: load_jsonl(path),
                (ValueError,),
                "malformed JSONL knowledge base",
            )
    run_case("R13 — Corrupted RAG knowledge-base JSONL is rejected", corrupted_jsonl_rejected)

    def missing_knowledge_file_rejected():
        with tempfile.TemporaryDirectory(prefix="spidy64_kb_missing_") as tmp:
            path = Path(tmp) / "missing.jsonl"
            return _assert_raises(
                lambda: load_jsonl(path),
                (FileNotFoundError,),
                "missing RAG knowledge file",
            )
    run_case("R14 — Missing RAG knowledge-base file is detected", missing_knowledge_file_rejected)

    # ------------------------------------------------------------
    # D. Connector outages, timeout and disappearing resources.
    # ------------------------------------------------------------
    plan, comparison, validation = _eligible_plan()
    if validation["decision"] != "ELIGIBLE_FOR_APPROVAL":
        raise AssertionError(f"Part 6.4 test fixture is not eligible: {validation}")

    def make_registry(connector):
        registry = ConnectorRegistry()
        registry.register(connector)
        return registry

    def make_resource():
        return NormalizedCloudResource(
            provider="AWS",
            resource_id=plan["resource_id"],
            resource_type="iam_role",
            name="spidy-reliability-test-role",
            properties={"policy_version": "v1"},
        )

    def connector_outage_blocks_dry_run():
        with tempfile.TemporaryDirectory(prefix="spidy64_approval_") as tmp:
            workflow, request, approved = _approval_for(
                plan, comparison, validation, Path(tmp) / "approval.json"
            )
            connector = HealthFailureConnector("AWS", resources=[make_resource()], findings=[])
            orchestrator = SpidyExecutionOrchestrator(
                make_registry(connector),
                ConnectorPolicy(dry_run=True, allow_write_operations=False, approval_required=True),
                require_approval=True,
            )
            message = _assert_raises(
                lambda: orchestrator.prepare_dry_run(plan, validation, approved, comparison),
                (OrchestrationError,),
                "disconnected provider must block dry-run",
            )
            assert orchestrator.list_jobs() == []
        return "Disconnected connector prevented job creation. " + message
    run_case("R15 — Cloud connector outage blocks orchestration", connector_outage_blocks_dry_run)

    def connector_timeout_blocks_dry_run():
        with tempfile.TemporaryDirectory(prefix="spidy64_conn_timeout_") as tmp:
            _, _, approved = _approval_for(plan, comparison, validation, Path(tmp) / "approval.json")
            connector = RaisingConnector("AWS", resources=[make_resource()], findings=[])
            orchestrator = SpidyExecutionOrchestrator(
                make_registry(connector), ConnectorPolicy(), require_approval=True
            )
            message = _assert_raises(
                lambda: orchestrator.prepare_dry_run(plan, validation, approved, comparison),
                (TimeoutError,),
                "connector timeout",
            )
            assert orchestrator.list_jobs() == []
        return "Connector timeout propagated; no dry-run job was created. " + message
    run_case("R16 — Connector timeout does not create a partial job", connector_timeout_blocks_dry_run)

    def missing_resource_blocks_dry_run():
        with tempfile.TemporaryDirectory(prefix="spidy64_missing_resource_") as tmp:
            _, _, approved = _approval_for(plan, comparison, validation, Path(tmp) / "approval.json")
            connector = MockCloudConnector("AWS", resources=[], findings=[])
            orchestrator = SpidyExecutionOrchestrator(
                make_registry(connector), ConnectorPolicy(), require_approval=True
            )
            message = _assert_raises(
                lambda: orchestrator.prepare_dry_run(plan, validation, approved, comparison),
                (OrchestrationError,),
                "resource disappeared from inventory",
            )
            assert orchestrator.list_jobs() == []
        return "Exact target lookup returned no resource; orchestration rejected the request. " + message
    run_case("R17 — Missing/disappeared target resource blocks dry-run", missing_resource_blocks_dry_run)

    # ------------------------------------------------------------
    # E. Approval expiry, repeated request behavior and persistence.
    # ------------------------------------------------------------
    def expired_approval_transitions_and_blocks():
        with tempfile.TemporaryDirectory(prefix="spidy64_expiry_") as tmp:
            workflow = SpidyApprovalWorkflow(str(Path(tmp) / "approval.json"))
            request = workflow.create_request(
                validation_result=validation, plan=plan, comparison_result=comparison,
                requested_by="spidy-part6-4-test", ttl_hours=1,
            )
            workflow.data["requests"][request["request_id"]]["expires_at"] = "2020-01-01T00:00:00+00:00"
            message = _assert_raises(
                lambda: workflow.decide(
                    request["request_id"], "approve", "offline-reviewer",
                    "security_admin", "This request should already be expired.",
                ),
                (TimeoutError,),
                "expired approval request",
            )
            assert workflow.get_request(request["request_id"])["status"] == "EXPIRED"
            assert workflow.verify_audit_chain()
        return "Expired request transitioned to EXPIRED; decision blocked and approval audit chain remained valid. " + message
    run_case("R18 — Expired approval is rejected and recorded", expired_approval_transitions_and_blocks)

    def approval_store_reloads():
        with tempfile.TemporaryDirectory(prefix="spidy64_store_") as tmp:
            path = Path(tmp) / "approval.json"
            workflow, request, approved = _approval_for(plan, comparison, validation, path)
            reloaded = SpidyApprovalWorkflow(str(path))
            restored = reloaded.get_request(request["request_id"])
            assert restored["status"] == "APPROVED_FOR_EXECUTION"
            assert restored["execution_allowed"] is False
            assert reloaded.verify_audit_chain()
        return "Approval state and event chain survived reloading from disk."
    run_case("R19 — Approval workflow state survives process-style reload", approval_store_reloads)

    def duplicate_dry_run_behavior_is_detected():
        with tempfile.TemporaryDirectory(prefix="spidy64_duplicate_") as tmp:
            _, _, approved = _approval_for(plan, comparison, validation, Path(tmp) / "approval.json")
            connector = MockCloudConnector("AWS", resources=[make_resource()], findings=[])
            orchestrator = SpidyExecutionOrchestrator(
                make_registry(connector), ConnectorPolicy(), require_approval=True
            )
            first = orchestrator.prepare_dry_run(plan, validation, approved, comparison)
            second = orchestrator.prepare_dry_run(plan, validation, approved, comparison)
            assert first["job_id"] != second["job_id"]
            assert len(orchestrator.list_jobs()) == 2
        return "Duplicate calls currently create two distinct DRY_RUN_READY records; this is detected and documented as an idempotency gap."
    run_case("R20 — Repeated identical orchestration requests are checked for duplicate jobs", duplicate_dry_run_behavior_is_detected)
    known_gaps.append({
        "component": "Part 5.5 execution orchestrator",
        "gap": "Repeated identical prepare_dry_run calls create separate job IDs; there is no idempotency key/deduplication guard.",
        "recommendation": "Require a caller-supplied idempotency key or deduplicate by approval request ID + plan fingerprint before creating a job.",
    })

    # ------------------------------------------------------------
    # F. Recovery snapshot persistence and external failure records.
    # ------------------------------------------------------------
    def recovery_snapshot_reloads_and_redacts():
        with tempfile.TemporaryDirectory(prefix="spidy64_snapshot_") as tmp:
            connector = MockCloudConnector(
                "AWS",
                resources=[NormalizedCloudResource(
                    "AWS", plan["resource_id"], "iam_role", "spidy-reliability-role",
                    properties={"secret_token": "FAKE_SNAPSHOT_TOKEN", "policy_version": "v1"},
                )],
                findings=[],
            )
            manager = SpidyRecoveryAuditManager(tmp)
            # Direct snapshot method tests normalized resource persistence without making a cloud change.
            snapshot = manager.capture_pre_change_snapshot(
                "AWS", plan["resource_id"], connector.get_resource(plan["resource_id"]),
                "DRYRUN-RELIABILITY", plan,
            )
            assert snapshot["resource"]["properties"]["secret_token"] == "[REDACTED]"
            reloaded = SpidyRecoveryAuditManager(tmp)
            restored = reloaded.load_snapshot(snapshot["snapshot_id"])
            assert restored["snapshot_sha256"] == snapshot["snapshot_sha256"]
            assert reloaded.export_report()["audit_chain_valid"] is True
        return "Snapshot survived manager reload; secret redaction and stored content hash verified."
    run_case("R21 — Recovery snapshots persist, reload and retain secret redaction", recovery_snapshot_reloads_and_redacts)

    def external_execution_failure_is_recorded():
        with tempfile.TemporaryDirectory(prefix="spidy64_external_failure_") as tmp:
            connector = MockCloudConnector(
                "AWS",
                resources=[NormalizedCloudResource(
                    "AWS", plan["resource_id"], "iam_role", "spidy-reliability-role",
                    properties={"policy_version": "v1"},
                )],
                findings=[],
            )
            manager = SpidyRecoveryAuditManager(tmp)
            # Construct the exact fail-closed dry-run data contract for the recovery manager.
            job = {
                "job_id": "DRYRUN-EXTERNAL-FAILURE",
                "status": "DRY_RUN_READY",
                "dry_run": True,
                "provider": "AWS",
                "resource_id": plan["resource_id"],
                "resource_type": "iam_role",
                "plan_fingerprint_sha256": plan_fingerprint(plan),
                "execution_allowed": False,
                "execution_performed": False,
                "cloud_changes_performed": False,
            }
            record = manager.prepare_recovery_record(job, plan, connector, requested_by="offline-test")
            updated = manager.record_external_execution_result(
                record["recovery_id"],
                external_execution_id="EXT-TEST-FAILED",
                outcome="failed",
                actor_id="external-test-runner",
                evidence_reference="synthetic://execution-failure-evidence",
                error_summary="Simulated provider failure; no actual execution was run.",
            )
            assert updated["state"] == "CHANGE_FAILED"
            assert updated["execution_status"] == "FAILED"
            review = manager.prepare_rollback_review(record["recovery_id"], requested_by="offline-reviewer")
            assert review["review_status"] == "HUMAN_REVIEW_REQUIRED"
            assert review["execution_allowed"] is False
            assert manager.export_report()["audit_chain_valid"] is True
        return "A simulated external failure was recorded; recovery review was prepared for a human; no rollback was executed."
    run_case("R22 — External execution failure is recorded and routes to human rollback review", external_execution_failure_is_recorded)

    def corrupted_audit_journal_fails_closed():
        with tempfile.TemporaryDirectory(prefix="spidy64_corrupt_audit_") as tmp:
            path = Path(tmp) / "events.jsonl"
            journal = AuditJournal(path)
            journal.append("TEST_EVENT", "REC-TEST", {"state": "before"})
            event = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
            event["details"]["state"] = "tampered"
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            return _assert_raises(
                lambda: AuditJournal(path),
                (RecoveryAuditError,),
                "corrupted audit chain",
            )
    run_case("R23 — Corrupted audit journal is detected during recovery", corrupted_audit_journal_fails_closed)

    passed = sum(1 for item in cases if item["status"] == "PASS")
    failed = sum(1 for item in cases if item["status"] == "FAIL")
    report = {
        "assistant": "Spidy",
        "part": "6.4 Failure Handling and Reliability Testing",
        "mode": "offline_failure_injection_and_recovery_tests",
        "overall_status": "PASS" if failed == 0 else "FAIL",
        "tests_passed": passed,
        "tests_failed": failed,
        "test_count": len(cases),
        "tests": cases,
        "known_reliability_gaps": known_gaps,
        "live_llm_api_called": False,
        "live_provider_accounts_contacted": False,
        "cloud_changes_performed": False,
        "rollback_executed": False,
        "limitations": [
            "Provider outages, timeouts and LLM failures were simulated; no real provider was contacted.",
            "Tests validate fail-closed behavior for these code paths, not uptime or real network reliability.",
            "RAG retrieval failure is currently surfaced to the caller rather than converted to a structured degraded-mode response.",
            "Repeated identical dry-run requests currently create separate jobs; production should add idempotency keys/deduplication.",
            "The model and knowledge base are synthetic/scenario-defined; these tests do not measure production model quality.",
            "No live cloud writes or rollback operations are performed.",
        ],
    }
    report_path = output_dir / "SPIDY_Part6_4_Reliability_Test_Report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report

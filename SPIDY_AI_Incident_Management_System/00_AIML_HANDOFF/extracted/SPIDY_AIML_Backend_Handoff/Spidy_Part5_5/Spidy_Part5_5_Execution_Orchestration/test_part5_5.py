import copy
from spidy_cloud_connector_architecture import (
    ConnectorRegistry, MockCloudConnector, NormalizedCloudResource, ConnectorPolicy
)
from spidy_execution_orchestrator import SpidyExecutionOrchestrator, OrchestrationError

plan = {
    "plan_id": "PLAN-TEST",
    "provider": "AWS",
    "resource_id": "sg-spidy-test",
    "steps": [{"action": "Restrict SSH ingress"}],
    "rollback_plan": "Restore original rule if post-check fails."
}
validation = {
    "validation_id": "VAL-TEST",
    "decision": "ELIGIBLE_FOR_APPROVAL",
    "provider": "AWS",
    "resource_id": "sg-spidy-test",
    "approved": False,
    "execution_allowed": False,
}
approval = {
    "request_id": "APR-TEST",
    "status": "APPROVED_FOR_EXECUTION",
    "decision": "approve",
    "validation_id": "VAL-TEST",
    "plan": copy.deepcopy(plan),
    "reviewed_by": "reviewer-test",
    "reviewer_role": "security_admin",
    "review_reason": "Reviewed the plan for this offline test.",
    "expires_at": "2027-12-06T00:00:00+00:00",
    "execution_allowed": False,
    "execution_performed": False,
}
comparison = {
    "recommended_alternative_id": "ALT-01",
    "alternatives": [{"alternative_id": "ALT-01", "eligible": True, "score": 85}]
}

resource = NormalizedCloudResource(
    provider="AWS", resource_id="sg-spidy-test",
    resource_type="ec2_security_group", name="spidy-test-sg",
)
connector = MockCloudConnector("AWS", resources=[resource], findings=[])
registry = ConnectorRegistry()
registry.register(connector)
orchestrator = SpidyExecutionOrchestrator(registry, ConnectorPolicy())

# Successful dry-run preparation.
job = orchestrator.prepare_dry_run(plan, validation, approval, comparison)
assert job["status"] == "DRY_RUN_READY"
assert job["provider"] == "AWS"
assert job["execution_allowed"] is False
assert job["execution_performed"] is False
assert job["cloud_changes_performed"] is False
assert job["preflight"]["exact_target_resource_lookup"] == "passed"

# No approval -> reject.
try:
    orchestrator.prepare_dry_run(plan, validation, None, comparison)
except OrchestrationError:
    pass
else:
    raise AssertionError("Missing approval was accepted.")

# Changed plan after approval -> reject.
tampered = copy.deepcopy(plan)
tampered["steps"][0]["action"] = "Delete production resource"
try:
    orchestrator.prepare_dry_run(tampered, validation, approval, comparison)
except OrchestrationError:
    pass
else:
    raise AssertionError("Plan tampering was accepted.")

# Ineligible comparison choice -> reject.
bad_comparison = {
    "recommended_alternative_id": "ALT-BAD",
    "alternatives": [{"alternative_id": "ALT-BAD", "eligible": False}]
}
try:
    orchestrator.prepare_dry_run(plan, validation, approval, bad_comparison)
except OrchestrationError:
    pass
else:
    raise AssertionError("Ineligible comparison alternative was accepted.")

# Validation must be eligible and match scope.
bad_validation = dict(validation, decision="BLOCKED")
try:
    orchestrator.prepare_dry_run(plan, bad_validation, approval, comparison)
except OrchestrationError:
    pass
else:
    raise AssertionError("Blocked validation was accepted.")

# Missing exact target -> reject.
empty_registry = ConnectorRegistry()
empty_registry.register(MockCloudConnector("AWS", resources=[], findings=[]))
missing_target_orchestrator = SpidyExecutionOrchestrator(empty_registry, ConnectorPolicy())
try:
    missing_target_orchestrator.prepare_dry_run(plan, validation, approval, comparison)
except OrchestrationError:
    pass
else:
    raise AssertionError("Missing resource target was accepted.")

# Live execution always blocked.
try:
    orchestrator.execute(job["job_id"])
except PermissionError:
    pass
else:
    raise AssertionError("Live execution was not blocked.")

assert orchestrator.verify_audit_chain()
report = orchestrator.export_report()
assert report["audit_chain_valid"] is True
assert report["live_cloud_changes_performed"] is False

print("PASS: Part 5.5 orchestration offline tests.")
print("Approval gate: PASS")
print("Plan fingerprint/tampering gate: PASS")
print("Part 4.5 validation and Part 4.4 selected alternative gates: PASS")
print("Exact target resource preflight: PASS")
print("Dry-run job and audit chain: PASS")
print("Live execution guard: PASS")
print("Cloud changes performed: False")

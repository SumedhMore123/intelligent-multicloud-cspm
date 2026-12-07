import tempfile
from pathlib import Path
from spidy_cloud_connector_architecture import (
    ConnectorRegistry, MockCloudConnector, NormalizedCloudResource, ConnectorPolicy
)
from spidy_recovery_audit import (
    SpidyRecoveryAuditManager, RecoveryAuditError, plan_fingerprint
)

plan = {
    "plan_id": "PLAN-56-TEST",
    "provider": "AWS",
    "resource_id": "sg-recovery-test",
    "steps": [{"action": "Restrict SSH ingress"}],
    "rollback_plan": "Restore the recorded ingress rule if post-change verification fails."
}
job = {
    "job_id": "DRYRUN-56-TEST",
    "status": "DRY_RUN_READY",
    "provider": "AWS",
    "resource_id": "sg-recovery-test",
    "resource_type": "ec2_security_group",
    "plan_fingerprint_sha256": plan_fingerprint(plan),
    "dry_run": True,
    "execution_allowed": False,
    "execution_performed": False,
    "cloud_changes_performed": False,
}
resource = NormalizedCloudResource(
    provider="AWS", resource_id="sg-recovery-test",
    resource_type="ec2_security_group", name="recovery-test",
    properties={"ingress_rule_count": 1, "secret_token": "DO_NOT_KEEP"}
)
connector = MockCloudConnector("AWS", resources=[resource], findings=[])
registry = ConnectorRegistry()
registry.register(connector)

with tempfile.TemporaryDirectory() as temp_dir:
    manager = SpidyRecoveryAuditManager(temp_dir)
    record = manager.prepare_recovery_record(job, plan, connector)
    assert record["state"] == "PRE_CHANGE_SNAPSHOT_CAPTURED"
    assert record["execution_status"] == "NOT_EXECUTED"
    assert record["rollback_status"] == "DOCUMENTED_REQUIRES_REVIEW"

    snapshot = manager.load_snapshot(record["snapshot_id"])
    assert snapshot["resource"]["properties"]["secret_token"] == "[REDACTED]"
    assert snapshot["snapshot_sha256"]

    # Record external failure. This does not call any cloud SDK.
    failed = manager.record_external_execution_result(
        record["recovery_id"], "external-exec-001", "failed",
        "operator-001", "evidence://change-attempt-001",
        error_summary="Post-change health check did not pass."
    )
    assert failed["state"] == "CHANGE_FAILED"

    rollback_review = manager.prepare_rollback_review(record["recovery_id"], "recovery-reviewer")
    assert rollback_review["review_status"] == "HUMAN_REVIEW_REQUIRED"
    assert rollback_review["execution_allowed"] is False

    rollback_failed = manager.record_external_rollback_result(
        record["recovery_id"], "external-rollback-001", "succeeded",
        "operator-002", "evidence://rollback-001"
    )
    assert rollback_failed["state"] == "ROLLBACK_SUCCEEDED"

    assert manager.audit.verify()
    report = manager.export_report()
    assert report["audit_chain_valid"] is True
    assert report["spidy_executed_rollbacks"] is False

    # Reload from persistent JSON/JSONL and verify persistence.
    manager2 = SpidyRecoveryAuditManager(temp_dir)
    assert manager2.get_record(record["recovery_id"])["state"] == "ROLLBACK_SUCCEEDED"
    assert manager2.audit.verify()

    # Attempt to execute rollback must always be rejected.
    try:
        manager2.execute_rollback(record["recovery_id"])
    except PermissionError:
        pass
    else:
        raise AssertionError("Rollback execution guard failed.")

    # Tampered snapshot must fail hash verification.
    snapshot_path = Path(temp_dir) / "snapshots" / f"{record['snapshot_id']}.json"
    snapshot_obj = __import__("json").loads(snapshot_path.read_text())
    snapshot_obj["resource"]["name"] = "tampered"
    snapshot_path.write_text(__import__("json").dumps(snapshot_obj))
    try:
        manager2.load_snapshot(record["snapshot_id"])
    except RecoveryAuditError:
        pass
    else:
        raise AssertionError("Snapshot tampering was not detected.")

# Reject mismatched dry-run plan fingerprint.
bad_job = dict(job, plan_fingerprint_sha256="wrong")
with tempfile.TemporaryDirectory() as temp_dir:
    manager = SpidyRecoveryAuditManager(temp_dir)
    try:
        manager.prepare_recovery_record(bad_job, plan, connector)
    except RecoveryAuditError:
        pass
    else:
        raise AssertionError("Plan fingerprint mismatch was accepted.")

print("PASS: Part 5.6 rollback/audit offline tests.")
print("Pre-change snapshot + secret redaction: PASS")
print("Plan/job fingerprint binding: PASS")
print("External failure and rollback outcome tracking: PASS")
print("Persistent JSON/JSONL audit state: PASS")
print("Hash-chain and snapshot tamper checks: PASS")
print("Rollback execution guard: PASS")
print("Cloud changes performed by Spidy: False")

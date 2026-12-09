from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import copy

import pytest

from spidy_backend.app.aiml.handoff.spidy_offline_execution_dispatch import (
    ACTION_SPECS,
    FakeProviderClient,
    OfflineDispatchError,
    OfflineExecutionDispatcher,
)
from spidy_backend.app.aiml.handoff.spidy_execution_orchestrator import (
    SpidyExecutionOrchestrator,
)
from spidy_backend.app.aiml.handoff.spidy_cloud_connector_architecture import (
    ConnectorHealth,
    NormalizedCloudResource,
)


class FakeClient(FakeProviderClient):
    def __init__(self, outcome="succeeded", state=None, timeout=False, partial=None):
        self.outcome = outcome
        self.state = state or {}
        self.timeout = timeout
        self.partial = partial or []
        self.execute_count = 0

    def execute(self, action_id, resource_id, parameters):
        self.execute_count += 1
        if self.timeout:
            raise TimeoutError("synthetic provider timeout")
        if self.outcome == "partial":
            return {
                "outcome": "partial",
                "execution_id": "FAKE-PARTIAL-001",
                "safe_reference": "fake://partial/001",
                "partial_steps": self.partial,
            }
        if self.outcome == "failed":
            return {"outcome": "failed", "execution_id": "FAKE-FAIL-001", "error_code": "synthetic_failure"}
        return {"outcome": "succeeded", "execution_id": "FAKE-SUCCESS-001", "safe_reference": "fake://success/001"}

    def read_state(self, resource_id):
        return copy.deepcopy(self.state)


class FakeReadConnector:
    provider = "AWS"

    def connect(self):
        return ConnectorHealth("AWS", True, "fake_read_only", "Synthetic connector only.")

    def get_resource(self, resource_id):
        return NormalizedCloudResource(
            "AWS",
            resource_id,
            "ec2_security_group",
            "synthetic-public-ssh",
            "test-region",
            properties={"public_ingress": True},
        )


def dispatch_context(**overrides):
    finding = {
        "finding_id": "finding-001",
        "provider": "AWS",
        "resource_id": "sg-synthetic-001",
        "resource_type": "ec2_security_group",
        "cloud_account_id": "account-001",
        "owner_user_id": "user-001",
        "owner_key": "user:user-001",
        "classification_status": "misconfigured",
    }
    remediation = {
        "remediation_id": "remediation-001",
        "plan_fingerprint": "fingerprint-001",
    }
    approval = {
        "approval_request_id": "approval-001",
        "remediation_id": "remediation-001",
        "finding_id": "finding-001",
        "status": "APPROVED",
        "approved_action_id": "aws.restrict_security_group_ingress",
        "resource_id": "sg-synthetic-001",
        "plan_fingerprint": "fingerprint-001",
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "revoked": False,
    }
    safety = {"decision": "ELIGIBLE_FOR_APPROVAL"}
    user = {
        "user_id": "user-001",
        "owner_key": "user:user-001",
        "authorized": True,
    }
    finding.update(overrides.pop("finding", {}))
    remediation.update(overrides.pop("remediation", {}))
    approval.update(overrides.pop("approval", {}))
    safety.update(overrides.pop("safety", {}))
    user.update(overrides.pop("user", {}))
    return finding, remediation, approval, safety, user


def dispatch(dispatcher, client, **overrides):
    finding, remediation, approval, safety, user = dispatch_context(**overrides)
    return dispatcher.dispatch(
        finding=finding,
        remediation=remediation,
        approval=approval,
        safety=safety,
        user=user,
        action_id="aws.restrict_security_group_ingress",
        idempotency_key="idem-synthetic-001",
        fake_client=client,
        read_only_connector=FakeReadConnector(),
    )


def test_fake_execution_success_verifies_state_and_audit():
    dispatcher = OfflineExecutionDispatcher()
    client = FakeClient(state={"public_ingress": False})
    record = dispatch(dispatcher, client)
    assert record.status == "VERIFIED"
    assert record.verification_status == "VERIFIED"
    assert record.execution_id == "FAKE-SUCCESS-001"
    assert record.safe_provider_reference == "fake://success/001"
    assert record.cloud_changes_performed is False
    assert dispatcher.get_job(record.idempotency_key).audit_events


@pytest.mark.parametrize(
    ("approval_update", "expected_code"),
    [
        ({"status": "PENDING"}, "approval_not_approved"),
        ({"status": "REJECTED"}, "approval_not_approved"),
        ({"revoked": True}, "approval_revoked"),
        ({"expires_at": "2000-01-01T00:00:00+00:00"}, "approval_expired"),
        ({"approved_action_id": "aws.disable_s3_public_access"}, "approved_action_mismatch"),
        ({"resource_id": "sg-other"}, "approved_resource_mismatch"),
        ({"remediation_id": "other-remediation"}, "remediation_mismatch"),
        ({"finding_id": "other-finding"}, "finding_mismatch"),
        ({"plan_fingerprint": "changed-fingerprint"}, "plan_fingerprint_mismatch"),
    ],
)
def test_approval_enforcement(approval_update, expected_code):
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context(approval=approval_update)
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(
            finding=finding,
            remediation=remediation,
            approval=approval,
            safety=safety,
            user=user,
            action_id="aws.restrict_security_group_ingress",
            fake_client=FakeClient(state={"public_ingress": False}),
        )
    assert exc.value.code == expected_code


def test_missing_approval_and_safety_block():
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context(approval={"status": "PENDING"})
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="aws.restrict_security_group_ingress",
                            fake_client=FakeClient())
    assert exc.value.code == "approval_not_approved"

    finding, remediation, approval, safety, user = dispatch_context(safety={"decision": "BLOCKED"})
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="aws.restrict_security_group_ingress",
                            fake_client=FakeClient())
    assert exc.value.code == "safety_blocked"


def test_unauthorized_user_incorrect_owner_compliant_and_resource_mismatch():
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context(user={"authorized": False})
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="aws.restrict_security_group_ingress",
                            fake_client=FakeClient())
    assert exc.value.code == "unauthorized_user"

    finding, remediation, approval, safety, user = dispatch_context(
        finding={"owner_user_id": "other-user", "owner_key": "user:other-user"},
    )
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="aws.restrict_security_group_ingress",
                            fake_client=FakeClient())
    assert exc.value.code == "incorrect_account_owner"

    finding, remediation, approval, safety, user = dispatch_context(
        finding={"classification_status": "compliant"},
    )
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="aws.restrict_security_group_ingress",
                            fake_client=FakeClient())
    assert exc.value.code == "compliant_finding"


def test_unsupported_action_and_provider_action_mismatch():
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context()
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="azure.disable_storage_public_access",
                            fake_client=FakeClient())
    assert exc.value.code == "provider_action_mismatch"

    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.dispatch(finding=finding, remediation=remediation, approval=approval, safety=safety,
                            user=user, action_id="unsupported.action",
                            fake_client=FakeClient())
    assert exc.value.code == "unsupported_action"


def test_duplicate_and_concurrent_duplicate_execute_once():
    dispatcher = OfflineExecutionDispatcher()
    client = FakeClient(state={"public_ingress": False})

    def run():
        finding, remediation, approval, safety, user = dispatch_context()
        return dispatcher.dispatch(
            finding=finding,
            remediation=remediation,
            approval=approval,
            safety=safety,
            user=user,
            action_id="aws.restrict_security_group_ingress",
            idempotency_key="idem-concurrent",
            fake_client=client,
            read_only_connector=FakeReadConnector(),
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(lambda _: run(), range(8)))
    assert len({record.job_id for record in records}) == 1
    assert client.execute_count == 1


def test_timeout_uncertain_and_safe_retry_rules():
    dispatcher = OfflineExecutionDispatcher()
    timeout_client = FakeClient(timeout=True)
    finding, remediation, approval, safety, user = dispatch_context()
    record = dispatcher.dispatch(
        finding=finding, remediation=remediation, approval=approval, safety=safety, user=user,
        action_id="aws.restrict_security_group_ingress", idempotency_key="idem-timeout",
        fake_client=timeout_client, read_only_connector=FakeReadConnector(),
    )
    assert record.status == "REQUIRES_MANUAL_REVIEW"
    assert record.error_code == "provider_timeout_uncertain"
    with pytest.raises(OfflineDispatchError) as exc:
        dispatcher.retry("idem-timeout")
    assert exc.value.code == "uncertain_outcome_manual_review"

    failed_dispatcher = OfflineExecutionDispatcher()
    failed = failed_dispatcher.dispatch(
        finding=finding, remediation=remediation, approval=approval, safety=safety, user=user,
        action_id="aws.restrict_security_group_ingress", idempotency_key="idem-failed",
        fake_client=FakeClient(outcome="failed"), read_only_connector=FakeReadConnector(),
    )
    assert failed.status == "FAILED"
    retried = failed_dispatcher.retry("idem-failed")
    assert retried.status == "READY"


def test_partial_failure_verification_failure_and_rescan_pending():
    dispatcher = OfflineExecutionDispatcher()
    partial = dispatcher.dispatch(
        finding=dispatch_context()[0],
        remediation=dispatch_context()[1],
        approval=dispatch_context()[2],
        safety=dispatch_context()[3],
        user=dispatch_context()[4],
        action_id="aws.restrict_security_group_ingress",
        idempotency_key="idem-partial",
        fake_client=FakeClient(outcome="partial", partial=["rule-a"]),
        read_only_connector=FakeReadConnector(),
    )
    assert partial.status == "PARTIALLY_SUCCEEDED"
    assert partial.partial_steps == ["rule-a"]

    verification = OfflineExecutionDispatcher().dispatch(
        finding=dispatch_context()[0],
        remediation=dispatch_context()[1],
        approval=dispatch_context()[2],
        safety=dispatch_context()[3],
        user=dispatch_context()[4],
        action_id="aws.restrict_security_group_ingress",
        idempotency_key="idem-verification",
        fake_client=FakeClient(outcome="succeeded", state={"public_ingress": True}),
        read_only_connector=FakeReadConnector(),
    )
    assert verification.status == "REQUIRES_MANUAL_REVIEW"
    assert verification.verification_status == "FAILED"
    assert verification.error_code == "expected_state_not_observed"

    assert "VERIFIED" in __import__(
        "spidy_backend.app.aiml.handoff.spidy_offline_execution_dispatch",
        fromlist=["EXECUTION_LIFECYCLE"],
    ).EXECUTION_LIFECYCLE


def test_live_gate_and_real_connector_execute_remain_disabled():
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context()
    record = dispatcher.dispatch(
        finding=finding,
        remediation=remediation,
        approval=approval,
        safety=safety,
        user=user,
        action_id="aws.restrict_security_group_ingress",
        idempotency_key="idem-gate",
        fake_client=None,
        read_only_connector=FakeReadConnector(),
    )
    assert record.status == "BLOCKED"
    assert record.error_code == "live_execution_disabled"
    assert record.to_dict()["live_execution_disabled"] is True
    assert dispatcher.LIVE_EXECUTION_ENABLED is False
    assert ACTION_SPECS["aws.restrict_security_group_ingress"].rollback_supported is True


@pytest.mark.parametrize(
    ("provider", "resource_type", "resource_id", "action_id", "state_key"),
    [
        ("AZURE", "network_security_group", "/subscriptions/synthetic/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-demo", "azure.restrict_nsg_inbound", "public_inbound"),
        ("GCP", "vpc_firewall", "projects/synthetic/global/firewalls/fw-demo", "gcp.restrict_firewall_ingress", "public_ingress"),
        ("GCP", "cloud_storage_bucket", "gs://synthetic-bucket", "gcp.disable_storage_public_access", "public_access"),
    ],
)
def test_provider_specific_fake_dispatch(provider, resource_type, resource_id, action_id, state_key):
    dispatcher = OfflineExecutionDispatcher()
    finding, remediation, approval, safety, user = dispatch_context(
        finding={
            "provider": provider,
            "resource_type": resource_type,
            "resource_id": resource_id,
        },
        remediation={"plan_fingerprint": "fingerprint-001"},
        approval={
            "status": "APPROVED",
            "approved_action_id": action_id,
            "resource_id": resource_id,
            "plan_fingerprint": "fingerprint-001",
        },
    )
    record = dispatcher.dispatch(
        finding=finding,
        remediation=remediation,
        approval=approval,
        safety=safety,
        user=user,
        action_id=action_id,
        idempotency_key=f"idem-{provider.lower()}",
        fake_client=FakeClient(state={state_key: False}),
    )
    assert record.status == "VERIFIED"
    assert record.provider == provider

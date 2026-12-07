import json
import tempfile
from pathlib import Path
from spidy_safety_policy import validate_remediation_plan
from spidy_approval_workflow import SpidyApprovalWorkflow

plan = json.loads((Path(__file__).parent / "data" / "sample_plan.json").read_text())
comparison = json.loads((Path(__file__).parent / "data" / "sample_comparison.json").read_text())

safe = validate_remediation_plan(
    plan, comparison,
    policy={"approval_required": True, "max_availability_impact": 3},
    context={"preserve_availability": True}
)
assert safe["decision"] == "ELIGIBLE_FOR_APPROVAL"
assert safe["execution_allowed"] is False

unsafe_plan = dict(plan)
unsafe_plan["steps"] = [{"action": "delete and terminate production database"}]
unsafe_plan.pop("rollback_plan", None)
blocked = validate_remediation_plan(
    unsafe_plan, comparison,
    policy={"max_availability_impact": 3},
    context={"preserve_availability": True}
)
assert blocked["decision"] in {"BLOCKED", "NEEDS_REVIEW"}
assert blocked["execution_allowed"] is False

with tempfile.TemporaryDirectory() as td:
    wf = SpidyApprovalWorkflow(str(Path(td) / "approval.json"))
    request = wf.create_request(safe, plan, comparison, requested_by="requester-1")
    assert request["status"] == "PENDING"
    approved = wf.decide(request["request_id"], "approve", "reviewer-1",
                         "security_admin", "Reviewed the evidence and approved for execution.")
    assert approved["status"] == "APPROVED_FOR_EXECUTION"
    assert approved["execution_performed"] is False
    assert approved["execution_allowed"] is False
    assert wf.verify_audit_chain() is True

print("PASS: safety validation, blocking, approval lifecycle, and audit-chain checks.")

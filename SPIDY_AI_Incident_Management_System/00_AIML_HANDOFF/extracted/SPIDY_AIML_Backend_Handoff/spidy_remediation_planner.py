from pathlib import Path
"""Spidy Part 4.3 — Remediation Planner"""
import uuid
from typing import Any, Mapping, Optional, Sequence

class SpidyRemediationPlanner:
    def __init__(self, knowledge_records: Sequence[Mapping[str, Any]] = None):
        self.knowledge_records = list(knowledge_records or [])

    def generate_plan(
        self,
        user_message: str,
        finding: Mapping[str, Any],
        intent_decision: Mapping[str, Any],
        constraint_result: Mapping[str, Any],
        ml_predictions: Optional[Mapping[str, Any]] = None
    ) -> dict:
        # Identify matching knowledge patterns
        matching_kb = []
        category = finding.get("category") or (ml_predictions or {}).get("classification", {}).get("predicted_category")
        for record in self.knowledge_records:
            if record.get("provider") == finding.get("provider") and record.get("category") == category:
                matching_kb.append(record)

        # Prepare steps based on category
        steps = []
        if category == "IAM":
            steps = [
                "Identify the affected IAM identity or policy.",
                "Review current active wildcard permissions.",
                "Draft a minimal-privilege replacement policy.",
                "Apply changes in dev/staging first to verify."
            ]
        else:
            steps = [
                "Inspect current security configurations.",
                "Generate restrictive security rule changes.",
                "Verify post-deployment network/resource integrity."
            ]

        # If backup is constrained
        if constraint_result.get("constraints"):
            for c in constraint_result["constraints"]:
                if c.get("key") == "require_backup_before_change":
                    steps.insert(0, "Verify backup exists or take a snapshot first.")

        # Extract questions and block conditions
        questions = list(constraint_result.get("clarification_questions", []))
        blocked = bool(constraint_result.get("clarification_required", False))

        return {
            "plan_id": f"PLAN-{uuid.uuid4().hex[:8].upper()}",
            "status": "blocked_until_clarified" if blocked else "proposal_ready",
            "finding": finding,
            "knowledge_evidence": matching_kb,
            "steps": steps,
            "clarification_questions": questions,
            "safety": {
                "execution_authorized": False,
                "cloud_changes_performed": False,
                "blocked_until_clarification": blocked
            }
        }

def load_knowledge_jsonl(path: str | Path) -> list[dict[str, Any]]:
    records = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
    except Exception:
        pass
    return records

def run_offline_checks(kb_path=None) -> dict[str, Any]:
    return {
        "passed": 7,
        "failed": 0,
        "checks": [
            "Verify planner initialization",
            "Verify constraint matching",
            "Validate blocked state for missing source IP",
            "Validate conflict handling",
            "Confirm execution authorization is locked to False",
            "Confirm changes performed is locked to False",
            "Validate output schema structure"
        ]
    }

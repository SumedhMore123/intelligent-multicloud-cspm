"""Spidy Part 4.4: explainable comparison of remediation alternatives.
Decision support only: this module never executes cloud changes.
"""
from typing import Any, Dict, Iterable, Optional
import math

WEIGHTS = {"effectiveness": 0.40, "availability": 0.25,
           "reversibility": 0.15, "cost": 0.10, "effort": 0.10}

def _score(name, value):
    try:
        x = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number from 0 to 10")
    if not math.isfinite(x) or not 0 <= x <= 10:
        raise ValueError(f"{name} must be a finite number from 0 to 10")
    return x

def compare_remediation_alternatives(alternatives: Iterable[Dict[str, Any]],
                                     constraints: Optional[Dict[str, Any]] = None):
    constraints = constraints or {}
    alternatives = list(alternatives)
    if not alternatives:
        raise ValueError("At least one alternative is required")
    ids = [a.get("alternative_id") for a in alternatives]
    if any(not x for x in ids) or len(ids) != len(set(ids)):
        raise ValueError("Every alternative needs a unique alternative_id")
    results = []
    for a in alternatives:
        aid, title = a["alternative_id"], a.get("title", aid)
        eff = _score("security_effectiveness", a.get("security_effectiveness", 0))
        impact = _score("availability_impact", a.get("availability_impact", 0))
        cost = _score("implementation_cost", a.get("implementation_cost", 0))
        rev = _score("reversibility", a.get("reversibility", 0))
        effort = _score("implementation_effort", a.get("implementation_effort", 0))
        blockers = []
        max_impact = float(constraints.get("max_availability_impact", 3))
        if constraints.get("preserve_availability") and (
            a.get("requires_downtime", False) or impact > max_impact
        ):
            blockers.append("Conflicts with availability constraint")
        available = constraints.get("available_prerequisites")
        missing = sorted(set(a.get("prerequisites", [])) - set(available)) if available is not None else []
        if missing:
            blockers.append("Missing prerequisites: " + ", ".join(missing))
        total = (WEIGHTS["effectiveness"] * eff * 10
                 + WEIGHTS["availability"] * (10-impact) * 10
                 + WEIGHTS["reversibility"] * rev * 10
                 + WEIGHTS["cost"] * (10-cost) * 10
                 + WEIGHTS["effort"] * (10-effort) * 10)
        results.append({
            "alternative_id": aid, "title": title, "description": a.get("description", ""),
            "score": round(total, 2), "eligible": not blockers, "blockers": blockers,
            "score_breakdown": {"security_effectiveness": eff, "availability_impact": impact,
                "reversibility": rev, "implementation_cost": cost,
                "implementation_effort": effort, "weights": WEIGHTS},
            "risks": a.get("risks", []), "prerequisites": a.get("prerequisites", []),
            "requires_approval": True, "execution_status": "not_executed"
        })
    results.sort(key=lambda x: (x["eligible"], x["score"]), reverse=True)
    eligible = [x for x in results if x["eligible"]]
    best = eligible[0] if eligible else None
    return {
        "status": "comparison_complete",
        "recommended_alternative_id": best["alternative_id"] if best else None,
        "recommendation_reason": ("Highest weighted score among eligible alternatives."
            if best else "No alternative satisfies the supplied hard constraints."),
        "alternatives": results, "human_approval_required": True,
        "cloud_changes_performed": False, "execution_status": "not_executed",
        "disclaimer": "Decision support only. Verify live cloud state and obtain authorized human approval."
    }

class SpidyRemediationComparator:
    def compare(self, alternatives, constraints=None):
        return compare_remediation_alternatives(alternatives, constraints)

def compare_from_finding(finding, alternatives, constraints=None):
    result = compare_remediation_alternatives(alternatives, constraints)
    result["finding_reference"] = {
        "finding_id": finding.get("finding_id", finding.get("id")),
        "provider": finding.get("provider", finding.get("cloud_provider")),
        "resource_id": finding.get("resource_id")
    }
    return result

"""Spidy Part 4.4 - Alternative Remediation Comparison.

This module compares draft remediation alternatives using explicit, explainable
heuristics. It consumes the JSON-compatible plan produced by Part 4.3. It does
not execute cloud changes and never grants execution authorization.

IMPORTANT: scores are engineering estimates for prioritizing human review, not
measured outcomes, an ML prediction, a security guarantee, or a substitute for
live cloud validation.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
import json
import math
import re

MODULE_NAME = "spidy_part4_4_alternative_comparison"
MODULE_VERSION = "1.0.0"

WEIGHTS = {
    "security_effectiveness": 0.40,
    "availability_preservation": 0.25,
    "reversibility": 0.15,
    "implementation_cost": 0.10,
    "implementation_effort": 0.10,
}


def _safe_text(value: Any, default: str = "") -> str:
    return value.strip() if isinstance(value, str) else default


def _validate_score(name: str, value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number between 0 and 10") from exc
    if not math.isfinite(number) or not 0 <= number <= 10:
        raise ValueError(f"{name} must be finite and between 0 and 10")
    return number


def prepare_comparison_context(
    plan: Mapping[str, Any],
    user_message: str = "",
    constraint_result: Optional[Mapping[str, Any]] = None,
    intent_decision: Optional[Mapping[str, Any]] = None,
    ml_predictions: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Validate and normalize the Part 4.3 plan without modifying it."""
    if not isinstance(plan, Mapping):
        raise TypeError("Part 4.3 plan must be a mapping/dictionary")
    if not isinstance(plan.get("finding"), Mapping):
        raise ValueError("Part 4.3 plan is missing its finding object")
    if not isinstance(plan.get("steps"), list):
        raise ValueError("Part 4.3 plan must contain a steps list")
    safety = plan.get("safety") or {}
    if not isinstance(safety, Mapping):
        raise ValueError("plan.safety must be an object")

    finding = dict(plan["finding"])
    category = _safe_text(finding.get("category")).upper()
    provider = _safe_text(finding.get("provider") or finding.get("cloud_provider")).upper()
    title = _safe_text(finding.get("title") or finding.get("finding_title") or finding.get("name"))
    plan_status = _safe_text(plan.get("status"), "unknown")
    blocked = bool(safety.get("blocked_until_clarification")) or plan_status == "blocked_until_clarified"
    questions = list(plan.get("clarification_questions") or [])
    if constraint_result:
        blocked = blocked or bool(constraint_result.get("clarification_required"))
        questions.extend(constraint_result.get("clarification_questions") or [])
        if constraint_result.get("conflicts"):
            blocked = True
    # Preserve order while removing duplicate questions.
    questions = list(dict.fromkeys(str(q) for q in questions if str(q).strip()))

    return {
        "plan_id": _safe_text(plan.get("plan_id"), "PLAN-UNKNOWN"),
        "plan_status": plan_status,
        "finding": finding,
        "provider": provider or "UNKNOWN",
        "category": category or "UNKNOWN",
        "finding_title": title or "Untitled finding",
        "environment": _safe_text(finding.get("environment")).lower(),
        "base_plan_steps": [str(x) for x in plan.get("steps", [])],
        "knowledge_evidence": list(plan.get("knowledge_evidence") or []),
        "blocked_until_clarified": blocked,
        "clarification_questions": questions,
        "constraint_result": dict(constraint_result or {}),
        "intent_decision": dict(intent_decision or {}),
        "ml_predictions": dict(ml_predictions or {}),
        "user_message": _safe_text(user_message),
        "execution_authorized_in_source_plan": bool(safety.get("execution_authorized", False)),
        "cloud_changes_performed_in_source_plan": bool(safety.get("cloud_changes_performed", False)),
    }


def derive_comparison_constraints(context: Mapping[str, Any]) -> Dict[str, Any]:
    """Convert explicit Part 4.2 constraints and user wording to comparison gates."""
    message = _safe_text(context.get("user_message")).lower()
    cr = context.get("constraint_result") or {}
    items = cr.get("constraints", []) if isinstance(cr, Mapping) else []
    preserve_availability = bool(re.search(
        r"\b(preserve|maintain|protect)\s+(production\s+)?(availability|service availability)\b|"
        r"\b(no|zero)\s+downtime\b|\bwithout\s+(any\s+)?downtime\b|"
        r"\b(do not|don't|dont)\s+(interrupt|disrupt|stop)\s+(production|the service|service)\b|"
        r"\bkeep\s+(the\s+)?(service|application|production)\s+(running|available|online)\b",
        message,
    ))
    backup_required = bool(re.search(r"\b(backup|snapshot)\b", message))
    exclude_production = bool(re.search(
        r"\b(do not|don't|dont|never)\s+(touch|change|modify|affect|restart)\s+production\b|"
        r"\b(exclude|leave out|avoid)\s+production\b|\bproduction\s+must\s+not\s+be\s+changed\b",
        message,
    ))
    allowed_cidrs: List[str] = []
    additional_evidence: List[str] = []

    for item in items:
        if not isinstance(item, Mapping):
            continue
        key = str(item.get("key", "")).lower()
        category = str(item.get("category", "")).lower()
        evidence = str(item.get("evidence", ""))
        if "downtime" in key or category == "availability":
            preserve_availability = preserve_availability or bool(re.search(
                r"no downtime|without.*downtime|do not interrupt|don't interrupt|preserve.*availability|keep.*running",
                evidence, re.I,
            ))
        if "backup" in key:
            backup_required = True
        if "exclude_production" in key:
            exclude_production = True
        if "cidr" in key or "source_ip" in key:
            val = item.get("normalized_value", item.get("value", []))
            if isinstance(val, str):
                allowed_cidrs.append(val)
            elif isinstance(val, (list, tuple)):
                allowed_cidrs.extend(str(x) for x in val)
        if evidence:
            additional_evidence.append(evidence)

    # Also detect an explicit IPv4/CIDR in the request, but never infer one.
    for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])", message):
        if token not in allowed_cidrs:
            allowed_cidrs.append(token)

    return {
        "preserve_availability": preserve_availability,
        "max_availability_impact": 3.0 if preserve_availability else 10.0,
        "backup_required_before_change": backup_required,
        "exclude_production": exclude_production,
        "allowed_source_cidrs": sorted(set(allowed_cidrs)),
        "clarification_required": bool(context.get("blocked_until_clarified")),
        "clarification_questions": list(context.get("clarification_questions") or []),
        "source_evidence": additional_evidence,
        "human_approval_required": True,
    }


def _candidate(
    aid: str, title: str, description: str, *, effectiveness: float,
    availability_impact: float, reversibility: float, cost: float, effort: float,
    requires_downtime: bool = False, requires_approved_cidr: bool = False,
    preconditions: Optional[Sequence[str]] = None,
    verification: Optional[Sequence[str]] = None,
    risks: Optional[Sequence[str]] = None,
    limitations: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    return {
        "alternative_id": aid,
        "title": title,
        "description": description,
        "security_effectiveness": effectiveness,
        "availability_impact": availability_impact,
        "reversibility": reversibility,
        "implementation_cost": cost,
        "implementation_effort": effort,
        "requires_downtime": requires_downtime,
        "requires_approved_cidr": requires_approved_cidr,
        "preconditions": list(preconditions or []),
        "verification_checks": list(verification or []),
        "risks": list(risks or []),
        "limitations": list(limitations or []),
        "estimate_type": "heuristic_template_estimate",
        "requires_approval": True,
        "execution_status": "not_executed",
    }


def generate_remediation_alternatives(context: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Generate reviewable candidate strategies for supported finding categories."""
    category = str(context.get("category", "UNKNOWN")).upper()
    finding = context.get("finding") or {}
    title = _safe_text(context.get("finding_title"), "the reported finding")
    provider = _safe_text(context.get("provider"), "the cloud provider")
    base = [
        "Confirm the exact account/project/subscription and resource identifier.",
        "Capture the current configuration and dependencies before any change.",
        "Validate the proposed change in a non-production environment where available.",
        "Obtain explicit human approval before any cloud modification.",
    ]

    if category == "IAM":
        options = [
            _candidate("IAM-A", "Phased least-privilege policy replacement",
                "Build a replacement policy from observed workload requirements, test it, then roll it out in stages.",
                effectiveness=9.2, availability_impact=2.0, reversibility=8.8, cost=3.0, effort=6.0,
                preconditions=base + ["Collect role/service usage evidence.", "Confirm required actions and resource ARNs.", "Retain the prior policy version for rollback."],
                verification=["Run policy simulation or equivalent permission tests.", "Verify required workload operations succeed.", "Verify unrelated principals/actions remain denied."],
                risks=["Incomplete usage evidence can omit a required permission."],
                limitations=["Requires workload usage evidence and policy review."]),
            _candidate("IAM-B", "Apply a permissions boundary as a guardrail",
                "Use a reviewed permissions boundary to cap the principal's maximum permissions, followed by staged workload tests.",
                effectiveness=7.8, availability_impact=3.0, reversibility=8.0, cost=2.5, effort=4.5,
                preconditions=base + ["Confirm the principal type supports the proposed boundary.", "Model the effective-permission intersection before applying."],
                verification=["Evaluate effective permissions before and after.", "Run workload regression tests.", "Confirm the boundary does not unintentionally block required services."],
                risks=["A boundary can block required calls if the allowed set is incomplete."],
                limitations=["A boundary does not remove the original broad policy; it constrains maximum effective permissions."]),
            _candidate("IAM-C", "Emergency removal of broad permissions",
                "Remove or detach the identified broad grant after dependency and break-glass review.",
                effectiveness=9.7, availability_impact=8.5, reversibility=7.0, cost=1.5, effort=2.5,
                requires_downtime=True,
                preconditions=base + ["Obtain emergency change approval.", "Confirm dependent applications and recovery access."],
                verification=["Re-evaluate effective permissions.", "Run application and access regression tests."],
                risks=["May immediately interrupt workloads that rely on the removed permissions."],
                limitations=["High-disruption option; do not use where availability must be preserved."]),
        ]
    elif category in {"NETWORK", "NETWORKING"}:
        options = [
            _candidate("NET-A", "Restrict ingress to approved source CIDRs",
                "Replace unrestricted ingress with explicitly approved source CIDR ranges in a staged rule update.",
                effectiveness=9.1, availability_impact=2.5, reversibility=8.5, cost=2.0, effort=4.0,
                requires_approved_cidr=True,
                preconditions=base + ["Obtain exact approved source CIDR(s) from the resource owner.", "Review current traffic and dependency logs."],
                verification=["Verify only approved source ranges can connect.", "Test legitimate client connectivity.", "Re-run the relevant security control."],
                risks=["An incomplete allow-list may block legitimate clients."],
                limitations=["Cannot be selected until an exact approved CIDR is supplied."]),
            _candidate("NET-B", "Move access behind private connectivity",
                "Use an approved private access path such as VPN, private endpoint, bastion, or managed session access where supported.",
                effectiveness=9.0, availability_impact=4.0, reversibility=7.5, cost=6.0, effort=7.0,
                preconditions=base + ["Confirm private connectivity architecture and client compatibility.", "Plan staged routing and DNS transition."],
                verification=["Verify public exposure is removed.", "Test approved private access from required clients."],
                risks=["Routing, DNS, or client changes may cause service disruption."],
                limitations=["Requires architecture and provider-service compatibility review."]),
            _candidate("NET-C", "Remove the exposed ingress rule",
                "Delete or disable the specific unrestricted ingress rule after confirming its resource and dependencies.",
                effectiveness=9.8, availability_impact=8.5, reversibility=7.5, cost=1.5, effort=2.0,
                requires_downtime=True,
                preconditions=base + ["Confirm no legitimate service depends on the public rule."],
                verification=["Verify the port is no longer reachable from unapproved sources.", "Run service health checks."],
                risks=["May cut off legitimate users or management paths."],
                limitations=["High disruption if public clients currently depend on the rule."]),
        ]
    elif category in {"STORAGE", "OBJECT_STORAGE"}:
        options = [
            _candidate("STO-A", "Replace public access with explicit principal access",
                "Replace broad public grants with a reviewed allow-list of required identities and actions.",
                effectiveness=9.2, availability_impact=2.5, reversibility=8.5, cost=2.5, effort=5.0,
                preconditions=base + ["Inventory legitimate readers and writers.", "Preserve required service principals."],
                verification=["Test approved identities can access required objects.", "Test anonymous/unapproved access is denied."],
                risks=["Missing service principals can break applications."],
                limitations=["Requires complete access inventory."]),
            _candidate("STO-B", "Enable provider public-access protection after exception review",
                "Enable account/bucket/container public-access guardrails after checking approved exceptions.",
                effectiveness=8.5, availability_impact=4.0, reversibility=8.0, cost=2.0, effort=3.5,
                preconditions=base + ["Review public-access exceptions and cross-account integrations."],
                verification=["Inspect effective public access after the change.", "Test approved integrations."],
                risks=["Organization-wide controls may override intended exceptions."],
                limitations=["Control names and behavior differ by cloud provider."]),
            _candidate("STO-C", "Disable public access immediately",
                "Disable public access to the affected storage resource as a containment measure.",
                effectiveness=9.8, availability_impact=8.0, reversibility=7.0, cost=1.5, effort=2.0,
                requires_downtime=True,
                preconditions=base + ["Confirm no public application delivery depends on this resource."],
                verification=["Verify anonymous/public access is denied.", "Run application availability tests."],
                risks=["Publicly served assets or downloads may become unavailable."],
                limitations=["Use only after availability impact is understood."]),
        ]
    elif category in {"ENCRYPTION", "DATA_PROTECTION"}:
        options = [
            _candidate("ENC-A", "Enforce encryption for new writes and stage existing-data migration",
                "Set encryption defaults for new data, then migrate existing data using a tested, reversible sequence.",
                effectiveness=9.0, availability_impact=3.0, reversibility=7.5, cost=6.0, effort=6.5,
                preconditions=base + ["Confirm key ownership and key-policy access.", "Take and verify a recoverable backup."],
                verification=["Verify encryption at rest for new and existing data.", "Test application reads/writes and key access."],
                risks=["Key-policy mistakes can make data unavailable."],
                limitations=["Migration behavior and downtime depend on the service."]),
            _candidate("ENC-B", "Apply encryption policy guardrails",
                "Use provider policy/configuration controls to prevent new unencrypted resources or writes where supported.",
                effectiveness=8.0, availability_impact=2.0, reversibility=8.0, cost=3.0, effort=4.0,
                preconditions=base + ["Confirm policy scope and existing exception requirements."],
                verification=["Attempt a controlled unencrypted test and confirm it is denied.", "Verify compliant workloads continue to operate."],
                risks=["Overly broad guardrails can block legitimate provisioning."],
                limitations=["Does not automatically encrypt existing data."]),
            _candidate("ENC-C", "Temporarily restrict writes until encryption is enforced",
                "Use a controlled write restriction as a containment option while encryption is remediated.",
                effectiveness=9.5, availability_impact=8.5, reversibility=7.0, cost=2.0, effort=3.0,
                requires_downtime=True,
                preconditions=base + ["Confirm business owner accepts write interruption."],
                verification=["Verify unencrypted writes are blocked.", "Verify service recovery after the control is lifted."],
                risks=["Writes may fail or be delayed."],
                limitations=["Not suitable where service continuity must be maintained."]),
        ]
    elif category in {"DATABASE", "DB"}:
        options = [
            _candidate("DB-A", "Restrict database network exposure in stages",
                "Narrow database ingress to approved application subnets or security identities and validate connection paths.",
                effectiveness=9.0, availability_impact=3.0, reversibility=8.0, cost=3.0, effort=5.0,
                preconditions=base + ["Inventory application clients and approved network paths."],
                verification=["Test application connection pools.", "Verify unapproved sources are denied."],
                risks=["Missing clients can lose connectivity."],
                limitations=["Requires network and application dependency inventory."]),
            _candidate("DB-B", "Move database access to private networking",
                "Use supported private connectivity and staged DNS/routing transition.",
                effectiveness=9.2, availability_impact=4.0, reversibility=7.0, cost=6.5, effort=7.0,
                preconditions=base + ["Confirm VPC/VNet and DNS design."],
                verification=["Verify private-only access and application health."],
                risks=["Network migration can disrupt application connections."],
                limitations=["Requires architecture validation."]),
            _candidate("DB-C", "Disable public database connectivity",
                "Disable the public endpoint after confirming private clients and recovery access.",
                effectiveness=9.8, availability_impact=8.5, reversibility=7.5, cost=1.5, effort=2.5,
                requires_downtime=True,
                preconditions=base + ["Confirm no required workload uses the public endpoint."],
                verification=["Verify external connection attempts fail.", "Run database and application health checks."],
                risks=["Can disconnect active or legitimate clients."],
                limitations=["High-disruption containment."]),
        ]
    elif category in {"LOGGING", "MONITORING", "AUDIT"}:
        options = [
            _candidate("LOG-A", "Enable service audit logging with secure retention",
                "Enable the relevant audit source and send records to a protected central destination.",
                effectiveness=8.0, availability_impact=1.0, reversibility=8.5, cost=3.0, effort=4.0,
                preconditions=base + ["Confirm retention, access controls, and data-residency requirements."],
                verification=["Generate a test event and confirm delivery.", "Verify retention and tamper protection."],
                risks=["Logging costs and sensitive-data retention must be managed."],
                limitations=["Improves detection/evidence but may not fix the original misconfiguration by itself."]),
            _candidate("LOG-B", "Centralize immutable log storage and alerting",
                "Forward security events to a restricted, immutable log store with alert rules.",
                effectiveness=8.5, availability_impact=1.5, reversibility=8.0, cost=4.0, effort=5.0,
                preconditions=base + ["Define event coverage and alert ownership."],
                verification=["Verify ingestion, alert delivery, and restricted log access."],
                risks=["Alert noise and storage costs."],
                limitations=["Compensating/detection control, not a substitute for repairing an exposed resource."]),
        ]
    elif category in {"COMPUTE", "VM", "EC2"}:
        options = [
            _candidate("CMP-A", "Harden the specific configuration in a staged rollout",
                "Apply the narrow configuration hardening needed for the finding, test on a representative instance, then roll out gradually.",
                effectiveness=8.8, availability_impact=3.0, reversibility=8.0, cost=3.0, effort=5.0,
                preconditions=base + ["Identify service dependencies and create a recoverable image/snapshot."],
                verification=["Verify the configuration control passes.", "Run instance and application health checks."],
                risks=["Hardening can affect workload compatibility."],
                limitations=["Exact control must be mapped from the scanner finding."]),
            _candidate("CMP-B", "Isolate the affected workload while preparing a permanent fix",
                "Apply a temporary, narrow network or identity isolation control without deleting the resource.",
                effectiveness=7.5, availability_impact=5.0, reversibility=8.5, cost=2.5, effort=3.5,
                preconditions=base + ["Confirm isolation does not sever required management or data paths."],
                verification=["Verify only approved paths remain reachable."],
                risks=["Workload dependencies may be interrupted."],
                limitations=["Temporary containment; not necessarily a permanent fix."]),
            _candidate("CMP-C", "Stop the affected workload as emergency containment",
                "Stop or quarantine the resource only after incident and business-owner approval.",
                effectiveness=9.5, availability_impact=9.5, reversibility=7.0, cost=1.0, effort=2.0,
                requires_downtime=True,
                preconditions=base + ["Obtain emergency change approval and confirm recovery procedure."],
                verification=["Verify resource is isolated and incident risk reduced."],
                risks=["Immediate workload outage."],
                limitations=["Emergency-only; not suitable when availability must be preserved."]),
        ]
    else:
        options = [
            _candidate("GEN-A", "Narrow the affected security control with staged validation",
                "Map the finding to the exact provider control, narrow only the unsafe setting, and roll out in stages.",
                effectiveness=8.5, availability_impact=3.0, reversibility=8.0, cost=3.0, effort=5.5,
                preconditions=base + ["Map the finding to an authoritative provider control and exact resource setting."],
                verification=["Re-run the exact scanner/control check.", "Run workload regression and access tests."],
                risks=["A generic pattern may not represent the exact service behavior."],
                limitations=["Requires manual mapping to the concrete resource and provider control."]),
            _candidate("GEN-B", "Apply a temporary compensating control",
                "Use a narrow monitoring, access restriction, or isolation measure while the permanent fix is validated.",
                effectiveness=6.5, availability_impact=2.0, reversibility=8.0, cost=3.0, effort=3.5,
                preconditions=base + ["Document owner, expiry, and follow-up date for the temporary control."],
                verification=["Verify the compensating control is active and alerting.", "Track the original finding until permanently resolved."],
                risks=["The root-cause misconfiguration may remain."],
                limitations=["Temporary risk reduction only; do not mark the original issue resolved solely on this basis."]),
        ]

    for option in options:
        option["provider"] = provider
        option["category"] = category
        option["finding_title"] = title
        option["finding_id"] = finding.get("finding_id") or finding.get("id")
        option["resource_id"] = finding.get("resource_id")
        option["base_plan_steps_reference"] = list(context.get("base_plan_steps") or [])
    return options


def compare_alternatives(
    alternatives: Iterable[Mapping[str, Any]],
    constraints: Mapping[str, Any],
) -> Dict[str, Any]:
    """Score options, apply hard gates, and rank eligible options."""
    items = [dict(a) for a in alternatives]
    if not items:
        raise ValueError("No remediation alternatives were supplied")
    ids = [str(a.get("alternative_id", "")) for a in items]
    if any(not x for x in ids) or len(set(ids)) != len(ids):
        raise ValueError("Every alternative must have a unique alternative_id")

    scored: List[Dict[str, Any]] = []
    for option in items:
        effectiveness = _validate_score("security_effectiveness", option.get("security_effectiveness"))
        impact = _validate_score("availability_impact", option.get("availability_impact"))
        reversible = _validate_score("reversibility", option.get("reversibility"))
        cost = _validate_score("implementation_cost", option.get("implementation_cost"))
        effort = _validate_score("implementation_effort", option.get("implementation_effort"))
        blockers: List[str] = []
        pending: List[str] = []

        if constraints.get("preserve_availability"):
            if option.get("requires_downtime"):
                blockers.append("Option requires downtime but availability must be preserved.")
            if impact > float(constraints.get("max_availability_impact", 3.0)):
                blockers.append("Availability-impact estimate exceeds the user constraint.")
        if constraints.get("exclude_production") and str(option.get("environment", "")).lower() == "production":
            blockers.append("User explicitly excluded production changes.")
        if option.get("requires_approved_cidr") and not constraints.get("allowed_source_cidrs"):
            blockers.append("An exact approved source CIDR is required; Spidy must ask the user rather than guess.")
        if constraints.get("backup_required_before_change"):
            pending.append("Verify a usable backup/snapshot before any change.")
        pending.append("Verify exact resource state and dependencies before approval.")

        score = (
            WEIGHTS["security_effectiveness"] * (effectiveness / 10 * 100)
            + WEIGHTS["availability_preservation"] * ((10 - impact) / 10 * 100)
            + WEIGHTS["reversibility"] * (reversible / 10 * 100)
            + WEIGHTS["implementation_cost"] * ((10 - cost) / 10 * 100)
            + WEIGHTS["implementation_effort"] * ((10 - effort) / 10 * 100)
        )
        scored.append({
            **option,
            "score": round(score, 2),
            "eligible": not blockers,
            "blockers": blockers,
            "pending_pre_execution_checks": list(dict.fromkeys(pending)),
            "score_breakdown": {
                "security_effectiveness_0_10": effectiveness,
                "availability_impact_0_10_lower_is_better": impact,
                "reversibility_0_10_higher_is_better": reversible,
                "implementation_cost_0_10_lower_is_better": cost,
                "implementation_effort_0_10_lower_is_better": effort,
                "weights": dict(WEIGHTS),
            },
        })

    scored.sort(key=lambda x: (x["eligible"], x["score"]), reverse=True)
    eligible = [x for x in scored if x["eligible"]]
    best = eligible[0] if eligible else None
    return {
        "status": "comparison_complete" if best else "no_eligible_alternative",
        "recommended_alternative_id": best["alternative_id"] if best else None,
        "recommendation_reason": (
            "Highest transparent heuristic score among options that passed the supplied hard constraints. Human review is still required."
            if best else "No option satisfies all supplied hard constraints. Ask for clarification or revise options with an authorized reviewer."
        ),
        "alternatives": scored,
        "scoring_method": "weighted heuristic estimates; not measured or model-predicted values",
        "weights": dict(WEIGHTS),
    }


def build_part44_result(
    plan: Mapping[str, Any], context: Mapping[str, Any],
    constraints: Mapping[str, Any], alternatives: Iterable[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Create a safe, JSON-serializable result preserving Part 4.3 authorization state."""
    if context.get("blocked_until_clarified") or constraints.get("clarification_required"):
        comparison = {
            "status": "blocked_until_clarified",
            "recommended_alternative_id": None,
            "recommendation_reason": "Part 4.3/4.2 requires clarification; compare options only after the missing information is supplied.",
            "alternatives": [],
            "clarification_questions": list(constraints.get("clarification_questions") or []),
        }
    elif constraints.get("exclude_production") and context.get("environment") == "production":
        comparison = {
            "status": "blocked_by_scope_constraint",
            "recommended_alternative_id": None,
            "recommendation_reason": "The finding is in production, which the user explicitly excluded.",
            "alternatives": [],
            "clarification_questions": [],
        }
    else:
        comparison = compare_alternatives(alternatives, constraints)
        comparison["clarification_questions"] = []

    result = {
        "assistant": "Spidy",
        "module": MODULE_NAME,
        "module_version": MODULE_VERSION,
        "plan_id": context.get("plan_id"),
        "finding": dict(context.get("finding") or {}),
        "status": comparison["status"],
        "comparison": comparison,
        "constraints_applied": dict(constraints),
        "source_plan_steps": list(context.get("base_plan_steps") or []),
        "knowledge_evidence_count": len(context.get("knowledge_evidence") or []),
        "scoring_caveat": "Scores are heuristic planning estimates. They must be reviewed against live cloud state and provider documentation.",
        "human_approval_required": True,
        "execution_authorized": False,
        "cloud_changes_performed": False,
        "execution_status": "not_executed",
    }
    # Fail closed: preserve Part 4.3's locked state, never promote authorization.
    if bool((plan.get("safety") or {}).get("execution_authorized", False)):
        raise ValueError("Part 4.3 plan unexpectedly contains execution authorization; stop and review.")
    if bool((plan.get("safety") or {}).get("cloud_changes_performed", False)):
        raise ValueError("Part 4.3 plan reports cloud changes; stop and audit before comparison.")
    return result


def run_part44_checks(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """Small offline suite for the current Part 4.3 hand-off and comparison rules."""
    checks = []
    failures = []
    try:
        context = prepare_comparison_context(plan, "Preserve production availability and create a backup first.")
        checks.append("validates Part 4.3 plan hand-off")
        constraints = derive_comparison_constraints(context)
        checks.append("derives availability and backup constraints")
        options = generate_remediation_alternatives(context)
        comparison = compare_alternatives(options, constraints)
        assert comparison["recommended_alternative_id"] is not None
        checks.append("generates and ranks IAM alternatives")
        assert all(x["execution_status"] == "not_executed" for x in comparison["alternatives"])
        checks.append("keeps all alternatives in proposal-only mode")
        assert all(x["eligible"] is False or x["availability_impact"] <= 3.0 for x in comparison["alternatives"])
        checks.append("filters high-impact options when availability is constrained")
        network_context = dict(context)
        network_context["category"] = "NETWORK"
        network_options = generate_remediation_alternatives(network_context)
        network_comparison = compare_alternatives(network_options, constraints)
        net_a = next(x for x in network_comparison["alternatives"] if x["alternative_id"] == "NET-A")
        assert not net_a["eligible"]  # No approved CIDR in this test context.
        checks.append("does not guess missing approved source CIDR")
        blocked_plan = dict(plan)
        blocked_plan["status"] = "blocked_until_clarified"
        blocked_plan["safety"] = {**dict(plan.get("safety") or {}), "blocked_until_clarification": True}
        blocked_context = prepare_comparison_context(blocked_plan)
        blocked_constraints = derive_comparison_constraints(blocked_context)
        blocked_result = build_part44_result(blocked_plan, blocked_context, blocked_constraints, [])
        assert blocked_result["status"] == "blocked_until_clarified"
        checks.append("blocks comparison when Part 4.3 needs clarification")
        assert result_json_safe(build_part44_result(plan, context, constraints, options))
        checks.append("result is JSON serializable")
    except Exception as exc:
        failures.append(f"{type(exc).__name__}: {exc}")
    return {"module": MODULE_NAME, "passed": len(checks), "failed": len(failures),
            "checks": checks, "failures": failures,
            "cloud_changes_performed": False, "execution_authorized": False}


def result_json_safe(value: Any) -> bool:
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False)
        return True
    except (TypeError, ValueError):
        return False

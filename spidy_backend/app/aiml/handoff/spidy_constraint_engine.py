"""Spidy Part 4.2 — Constraint Extraction Engine.

Extracts explicit user constraints from remediation requests. The module is
offline-first and deterministic. It does not infer approval, execute changes,
or convert ambiguous wording into executable settings.

Supported examples include availability, data preservation, backup,
resource/environment scope, network source IP/CIDR, cloud regions, budgets,
change windows, and security-control preservation.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Mapping, Optional, Sequence

MODULE_VERSION = "1.0.0"
ASSISTANT_NAME = "Spidy"
MAX_MESSAGE_CHARS = 6000

# Pattern definitions intentionally require clear language. Every output item
# retains the user's exact evidence so downstream code can audit the extraction.
PATTERNS: dict[str, tuple[str, ...]] = {
    "avoid_downtime": (
        r"\b(no|zero)\s+downtime\b",
        r"\b(without|avoid(?:ing)?)\s+(any\s+)?downtime\b",
        r"\b(don't|do not|dont)\s+(interrupt|disrupt|stop)\s+(production|the service|service|operations)\b",
        r"\b(keep|maintain)\s+(the\s+)?(service|application|production)\s+(running|available|online)\b",
        r"\bwithout\s+(service\s+)?interruption\b",
    ),
    "avoid_data_loss": (
        r"\b(no|zero|avoid)\s+data\s+loss\b",
        r"\b(do not|don't|dont)\s+(lose|delete|overwrite|corrupt)\s+(any\s+)?data\b",
        r"\b(preserve|retain|keep)\s+(all\s+)?(existing\s+)?data\b",
    ),
    "require_backup_before_change": (
        r"\b(take|create|make|verify)\s+(a\s+)?(backup|snapshot)\s+before\s+(changing|modifying|updating|applying|making)\b",
        r"\b(before\s+(any\s+)?change|before\s+remediation),?\s*(take|create|verify)\s+(a\s+)?(backup|snapshot)\b",
        r"\bbackup\s+first\b",
    ),
    "preserve_existing_resources": (
        r"\b(do not|don't|dont|never)\s+(delete|destroy|terminate|remove)\s+(any\s+)?(existing\s+)?(resource|resources|instance|instances|bucket|database|db|volume|storage)\b",
        r"\bpreserve\s+(all\s+)?(existing\s+)?resources\b",
        r"\bkeep\s+(the\s+)?existing\s+resources\b",
    ),
    "preserve_security_controls": (
        r"\b(do not|don't|dont)\s+(weaken|disable|bypass|remove)\s+(the\s+)?(existing\s+)?security\s+(controls|policies|protections)\b",
        r"\bmaintain\s+(the\s+)?(current|existing)\s+security\s+(controls|policies|protections)\b",
        r"\bdo not\s+expand\s+permissions\b",
        r"\b(least privilege|least-privilege)\b",
    ),
    "exclude_production": (
        r"\b(do not|don't|dont|never)\s+(touch|change|modify|affect|restart)\s+production\b",
        r"\b(exclude|leave out|avoid)\s+production\b",
        r"\bproduction\s+must\s+not\s+be\s+changed\b",
    ),
}

# Explicit environment and scope phrases. Exact text is included in evidence.
ENVIRONMENT_PATTERNS = {
    "dev": (
        r"\b(only\s+)?(the\s+)?dev(?:elopment)?\s+(environment|account|resources?)\b",
        r"\b(?:in|within)\s+(?:the\s+)?dev(?:elopment)?\b",
    ),
    "staging": (
        r"\b(only\s+)?(the\s+)?staging\s+(environment|account|resources?)\b",
        r"\b(?:in|within)\s+(?:the\s+)?staging\b",
    ),
    "production": (
        r"\b(only\s+)?(the\s+)?(production|prod)\s+(environment|account|resources?)\b",
        r"\b(?:in|within)\s+(?:the\s+)?(?:production|prod)\b",
    ),
    "sandbox": (
        r"\b(only\s+)?(the\s+)?sandbox\s+(environment|account|resources?)\b",
        r"\b(?:in|within)\s+(?:the\s+)?sandbox\b",
    ),
}

REGION_RE = re.compile(
    r"\b(?:[a-z]{2}(?:-[a-z0-9]+){1,3}-\d{1,2}|(?:east|west|central|north|south|southeast|northeast|westeurope|northeurope|centralindia|southindia|eastus2?|westus2?|uksouth|ukwest|australiaeast|japaneast))\b",
    re.I,
)
IP_TOKEN_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
BUDGET_RE = re.compile(
    r"\b(?:(?:budget|cost|spend|limit)\s*(?:of|at|to|is|=|:)?\s*(?:up\s+to\s+|under\s+|below\s+|maximum\s+|max\s+)?|(?:under|below|maximum|max)\s+)(?P<currency>\$|USD\s*|INR\s*|₹\s*|EUR\s*|€\s*)?(?P<amount>\d+(?:,\d{3})*(?:\.\d{1,2})?)\s*(?P<unit>USD|INR|EUR|dollars?|rupees?)?\b",
    re.I,
)
TIME_WINDOW_RE = re.compile(
    r"\b(?:only\s+)?(?:during|between|within|after|before)\s+([^.;,]{2,90}(?:UTC|IST|GMT|AM|PM|hours?|hrs?)?)(?=[.;,]|$)",
    re.I,
)

@dataclass
class Constraint:
    constraint_id: str
    category: str
    key: str
    operator: str
    value: Any
    normalized_value: Any
    requirement_type: str
    evidence: str
    source: str = "current_user_message"
    confidence: float = 0.90
    requires_confirmation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_message(message: str) -> str:
    if not isinstance(message, str) or not message.strip():
        raise ValueError("message must be a non-empty string")
    msg = message.strip()
    if len(msg) > MAX_MESSAGE_CHARS:
        raise ValueError(f"message exceeds {MAX_MESSAGE_CHARS} characters")
    return msg


def _evidence_for_pattern(text: str, pattern: str) -> Optional[str]:
    match = re.search(pattern, text, re.I)
    return match.group(0).strip() if match else None


class SpidyConstraintExtractor:
    """Extract explicit constraints; never treats extracted constraints as approval."""

    def __init__(self) -> None:
        self._counter = 0

    def _add(self, out: list[Constraint], *, category: str, key: str,
             operator: str, value: Any, normalized_value: Any,
             requirement_type: str, evidence: str, confidence: float = 0.92,
             requires_confirmation: bool = False) -> None:
        # Deduplicate same key/value while preserving the first evidence phrase.
        if any(c.key == key and c.normalized_value == normalized_value for c in out):
            return
        self._counter += 1
        out.append(Constraint(
            constraint_id=f"C{self._counter:03d}", category=category, key=key,
            operator=operator, value=value, normalized_value=normalized_value,
            requirement_type=requirement_type, evidence=evidence,
            confidence=round(confidence, 3), requires_confirmation=requires_confirmation,
        ))

    def extract(self, message: str, *, intent_decision: Optional[Mapping[str, Any]] = None,
                prior_constraints: Optional[Sequence[Mapping[str, Any]]] = None) -> dict[str, Any]:
        original = _validate_message(message)
        text = original.lower()
        self._counter = 0
        constraints: list[Constraint] = []
        missing: list[dict[str, str]] = []
        conflicts: list[dict[str, Any]] = []
        ambiguous: list[dict[str, str]] = []

        # Fixed boolean constraints.
        boolean_specs = [
            ("availability", "avoid_downtime", "must_not", False, "avoid_downtime"),
            ("data_integrity", "avoid_data_loss", "must_not", False, "avoid_data_loss"),
            ("recovery", "require_backup_before_change", "must", True, "require_backup_before_change"),
            ("resource_scope", "preserve_existing_resources", "must", True, "preserve_existing_resources"),
            ("security_posture", "preserve_security_controls", "must", True, "preserve_security_controls"),
            ("environment_scope", "exclude_production", "must_not", True, "exclude_production"),
        ]
        for category, key, op, value, pattern_key in boolean_specs:
            for pattern in PATTERNS[pattern_key]:
                evidence = _evidence_for_pattern(original, pattern)
                if evidence:
                    self._add(constraints, category=category, key=key, operator=op,
                              value=value, normalized_value=value,
                              requirement_type="must_not" if op == "must_not" else "must",
                              evidence=evidence)
                    break

        # Environment allow-list / scope.
        selected_envs: list[str] = []
        for env, patterns in ENVIRONMENT_PATTERNS.items():
            for pattern in patterns:
                evidence = _evidence_for_pattern(original, pattern)
                if evidence:
                    selected_envs.append(env)
                    self._add(constraints, category="environment_scope", key="allowed_environments",
                              operator="include_only", value=[env], normalized_value=[env],
                              requirement_type="must", evidence=evidence, confidence=0.88)
                    break
        # Capture conjunctions such as "in dev and staging" from one scope phrase.
        env_list_match = re.search(
            r"\b(?:only\s+)?(?:in|within)\s+(?:the\s+)?(?P<envs>"
            r"(?:dev(?:elopment)?|staging|prod(?:uction)?|sandbox)"
            r"(?:\s*(?:,|and|or)\s*(?:dev(?:elopment)?|staging|prod(?:uction)?|sandbox))*)\b",
            text, re.I,
        )
        if env_list_match:
            env_aliases = {"development": "dev", "prod": "production"}
            for token in re.findall(r"dev(?:elopment)?|staging|prod(?:uction)?|sandbox", env_list_match.group("envs"), re.I):
                env = env_aliases.get(token.lower(), token.lower())
                if env not in selected_envs:
                    selected_envs.append(env)
                    self._add(constraints, category="environment_scope", key="allowed_environments",
                              operator="include_only", value=[env], normalized_value=[env],
                              requirement_type="must", evidence=env_list_match.group(0).strip(), confidence=0.88)
        if "exclude_production" in [c.key for c in constraints] and "production" in selected_envs:
            conflicts.append({"key": "environment_scope", "description": "The message both excludes production and selects production as an allowed environment.", "evidence": [c.evidence for c in constraints if c.key in {"exclude_production", "allowed_environments"}]})

        # Approved network source IPs / CIDRs.
        ip_evidence = None
        ip_values: list[str] = []
        network_context = re.search(r"\b(only|restrict|allow|limit|whitelist|white-list|source\s+ip|ip\s+range|cidr|office\s+ip|approved\s+ip)\b", text, re.I)
        for match in IP_TOKEN_RE.finditer(original):
            token = match.group(0)
            try:
                network = ipaddress.ip_network(token, strict=False)
                ip_values.append(str(network))
                ip_evidence = ip_evidence or token
            except ValueError:
                ambiguous.append({"field": "source_ip_or_cidr", "evidence": token, "reason": "The provided IP/CIDR is invalid."})
        if ip_values:
            uniq = sorted(set(ip_values))
            self._add(constraints, category="network_access", key="allowed_source_cidrs",
                      operator="allow_only", value=uniq, normalized_value=uniq,
                      requirement_type="must", evidence=ip_evidence or ", ".join(uniq), confidence=0.97)
        elif network_context and re.search(r"\b(approved|office|my|our|specific|trusted)\s+(source\s+)?ip(s|\s+address(?:es)?)?(\s+range|\s+cidr)?\b|\bip\s+range\b|\bcidr\b", text, re.I):
            missing.append({"field": "allowed_source_cidrs", "reason": "A source IP/CIDR is required to create a precise allow-list.", "question": "Which exact IPv4 address or CIDR range should be allowed? Please provide the approved value."})

        # Regions: keep literal tokens; do not translate cloud-specific region aliases.
        regions = sorted({m.group(0).lower() for m in REGION_RE.finditer(original)})
        region_context = re.search(
            r"\b(only\s+in|in|within|restrict(?:ed)?\s+to|keep.{0,25}in|deploy.{0,25}in|use)\b|\b(region|regions)\b",
            text, re.I,
        )
        if regions and region_context:
            self._add(constraints, category="deployment_scope", key="allowed_regions",
                      operator="include_only", value=regions, normalized_value=regions,
                      requirement_type="must", evidence=region_context.group(0).strip(), confidence=0.87)
        elif re.search(r"\b(only\s+in|in|within|restrict(?:ed)?\s+to|keep.{0,25}in|deploy.{0,25}in|use)\b.{0,30}\b(region|regions)?\b", text, re.I) and re.search(r"\b(region|regions)\b", text, re.I) and not regions:
            missing.append({"field": "allowed_regions", "reason": "The request restricts cloud regions but does not name one.", "question": "Which exact cloud region or regions are allowed?"})

        # Explicit budget/cost limit. Currency is not guessed if omitted.
        budget_match = BUDGET_RE.search(original)
        if budget_match:
            amount = float(budget_match.group("amount").replace(",", ""))
            currency_raw = (budget_match.group("currency") or budget_match.group("unit") or "").strip().upper()
            currency_map = {"$": "USD", "USD": "USD", "DOLLAR": "USD", "DOLLARS": "USD", "₹": "INR", "INR": "INR", "RUPEE": "INR", "RUPEES": "INR", "€": "EUR", "EUR": "EUR"}
            currency = currency_map.get(currency_raw, None)
            val = {"amount": amount, "currency": currency}
            self._add(constraints, category="cost", key="maximum_cost",
                      operator="less_than_or_equal", value=val, normalized_value=val,
                      requirement_type="must", evidence=budget_match.group(0).strip(),
                      confidence=0.94 if currency else 0.70, requires_confirmation=currency is None)
            if currency is None:
                missing.append({"field": "budget_currency", "reason": "A numeric budget was given without an unambiguous currency.", "question": "Which currency applies to the stated budget?"})

        # Change/maintenance window. Preserve exact raw phrase for user confirmation.
        time_match = TIME_WINDOW_RE.search(original)
        if time_match and re.search(r"\b(change|maintenance|deploy|remediation|apply|execute|window)\b", text, re.I):
            raw_window = time_match.group(0).strip()
            self._add(constraints, category="change_management", key="allowed_change_window",
                      operator="only_during", value=raw_window, normalized_value=raw_window.lower(),
                      requirement_type="must", evidence=raw_window, confidence=0.76,
                      requires_confirmation=True)
            missing.append({"field": "change_window_timezone", "reason": "The time window may be ambiguous without a timezone.", "question": "Which timezone should Spidy use for this change window?"})

        # Generic vague phrases must not be translated into executable constraints.
        for phrase, field, question in [
            (r"\b(my office ip|our office ip|approved ip|trusted ip)\b", "allowed_source_cidrs", "Please provide the exact approved source IP/CIDR."),
            (r"\b(asap|as soon as possible|soon)\b", "change_window", "Do you have a specific approved maintenance window?"),
            (r"\b(normal traffic|usual traffic|business hours)\b", "operational_window", "Please specify the exact traffic or operating window and timezone."),
        ]:
            m = re.search(phrase, original, re.I)
            if m and not any(x.get("field") == field for x in missing):
                missing.append({"field": field, "reason": "The wording is not precise enough to create an actionable constraint.", "question": question})

        # Internal consistency checks.
        key_to_values: dict[str, list[Constraint]] = {}
        for item in constraints:
            key_to_values.setdefault(item.key, []).append(item)
        for key, items in key_to_values.items():
            if key == "allowed_source_cidrs" and len(items) > 1:
                merged = sorted({v for item in items for v in (item.normalized_value if isinstance(item.normalized_value, list) else [item.normalized_value])})
                if len(merged) > 1:
                    conflicts.append({"key": key, "description": "Multiple distinct source allow-lists were stated. Confirm whether they should be combined.", "evidence": [x.evidence for x in items]})

        # Contradictions detectable from explicit evidence.
        if re.search(r"\b(no|zero|avoid)\s+downtime\b", text, re.I) and re.search(r"\b(restart|reboot|stop)\s+(the\s+)?(production|service|server|instance)\b", text, re.I):
            conflicts.append({"key": "availability", "description": "The request asks for no downtime but also requests a restart/stop of a live service or resource. Confirm an acceptable maintenance approach.", "evidence": ["no downtime", re.search(r"\b(restart|reboot|stop)\s+(the\s+)?(production|service|server|instance)\b", original, re.I).group(0)]})
        if re.search(r"\b(preserve|keep|retain)\s+(all\s+)?(existing\s+)?resources\b", text, re.I) and re.search(r"\b(delete|destroy|terminate)\s+(the\s+)?(same\s+)?resource\b", text, re.I):
            conflicts.append({"key": "resource_scope", "description": "The request both preserves and deletes the same resource. Clarification is required.", "evidence": ["preserve existing resources", re.search(r"\b(delete|destroy|terminate)\s+(the\s+)?(same\s+)?resource\b", original, re.I).group(0)]})

        # If caller supplies prior constraints, preserve them as context but do not
        # silently merge them into the current request. Caller must resolve updates.
        prior_count = len(prior_constraints or [])
        intent_snapshot: Optional[dict[str, Any]] = None
        if isinstance(intent_decision, Mapping):
            intent_snapshot = {
                "intent": intent_decision.get("intent"),
                "operation_mode": intent_decision.get("operation_mode"),
                "execution_requested": bool(intent_decision.get("execution_requested", False)),
                "execution_authorized": False,
            }

        questions = [x["question"] for x in missing]
        questions.extend(f"Please clarify this conflict: {x['description']}" for x in conflicts)
        requires_clarification = bool(missing or conflicts or ambiguous or any(c.requires_confirmation for c in constraints))

        return {
            "assistant": ASSISTANT_NAME,
            "module": "part_4_2_constraint_extraction",
            "module_version": MODULE_VERSION,
            "status": "needs_clarification" if requires_clarification else "constraints_extracted",
            "constraints": [c.to_dict() for c in constraints],
            "missing_information": missing,
            "conflicts": conflicts,
            "ambiguous_items": ambiguous,
            "clarification_required": requires_clarification,
            "clarification_questions": list(dict.fromkeys(questions)),
            "prior_constraint_count_not_merged": prior_count,
            "intent_context": intent_snapshot,
            "safety": {
                "execution_authorized": False,
                "human_approval_required_for_execution": True,
                "cloud_changes_performed": False,
                "note": "Extracted constraints are planning inputs, not authorization or proof that a change is safe. Validate them against live resource state and policy before planning or execution."
            },
            "summary": {
                "constraint_count": len(constraints),
                "missing_information_count": len(missing),
                "conflict_count": len(conflicts),
                "ambiguous_item_count": len(ambiguous),
            }
        }


def extract_constraints(message: str, *, intent_decision: Optional[Mapping[str, Any]] = None,
                        prior_constraints: Optional[Sequence[Mapping[str, Any]]] = None) -> dict[str, Any]:
    """Convenience API returning a JSON-serializable constraint extraction."""
    return SpidyConstraintExtractor().extract(message, intent_decision=intent_decision,
                                               prior_constraints=prior_constraints)


def run_offline_checks() -> dict[str, Any]:
    checks: list[str] = []
    extractor = SpidyConstraintExtractor()

    result = extractor.extract("Restrict SSH to 203.0.113.10/32 and do not interrupt production")
    keys = {x["key"] for x in result["constraints"]}
    assert "allowed_source_cidrs" in keys and "avoid_downtime" in keys
    assert result["safety"]["execution_authorized"] is False
    checks.append("extracts allowed CIDR and zero-downtime constraint")

    result = extractor.extract("Avoid data loss and take a backup before changing the database")
    keys = {x["key"] for x in result["constraints"]}
    assert {"avoid_data_loss", "require_backup_before_change"}.issubset(keys)
    checks.append("extracts data-preservation and backup constraints")

    result = extractor.extract("Only change resources in dev and staging; do not touch production")
    allowed = [x for x in result["constraints"] if x["key"] == "allowed_environments"]
    assert len(allowed) >= 2 and any(x["key"] == "exclude_production" for x in result["constraints"])
    checks.append("extracts environment scope")

    result = extractor.extract("Keep the change in us-east-1 only")
    assert any(x["key"] == "allowed_regions" and "us-east-1" in x["normalized_value"] for x in result["constraints"])
    checks.append("extracts explicit cloud region")

    result = extractor.extract("Keep the remediation under $500")
    budget = next(x for x in result["constraints"] if x["key"] == "maximum_cost")
    assert budget["normalized_value"] == {"amount": 500.0, "currency": "USD"}
    checks.append("extracts explicit budget and currency")

    result = extractor.extract("Allow access only from my office IP")
    assert result["clarification_required"] is True
    assert any(x["field"] == "allowed_source_cidrs" for x in result["missing_information"])
    checks.append("asks for missing approved IP rather than guessing")

    result = extractor.extract("No downtime, but restart the production server now")
    assert len(result["conflicts"]) >= 1
    checks.append("detects contradictory availability instruction")

    result = extractor.extract("Schedule remediation between 1 AM and 2 AM")
    assert any(x["key"] == "allowed_change_window" for x in result["constraints"])
    assert result["clarification_required"] is True
    checks.append("captures maintenance window and asks timezone")

    result = extractor.extract("Keep existing resources; do not delete any bucket")
    assert any(x["key"] == "preserve_existing_resources" for x in result["constraints"])
    checks.append("extracts resource preservation constraint")

    # Prior constraints are not silently merged into the current turn.
    result = extractor.extract("No downtime", prior_constraints=[{"key": "allowed_regions", "value": ["us-east-1"]}])
    assert result["prior_constraint_count_not_merged"] == 1
    assert not any(x["key"] == "allowed_regions" for x in result["constraints"])
    checks.append("does not silently merge prior-turn constraints")

    result = extractor.extract("Do not weaken existing security controls")
    assert any(x["key"] == "preserve_security_controls" for x in result["constraints"])
    checks.append("extracts security-control preservation")

    # Part 4.1 adapter is observational only.
    result = extractor.extract("Apply the approved fix only in dev", intent_decision={"intent": "request_execution", "execution_requested": True, "operation_mode": "execution_request"})
    assert result["intent_context"]["execution_requested"] is True
    assert result["safety"]["execution_authorized"] is False
    checks.append("accepts Part 4.1 intent context without authorizing execution")

    for bad in ("", "   ", None):
        try:
            extractor.extract(bad)  # type: ignore[arg-type]
        except ValueError:
            pass
        else:
            raise AssertionError("empty/invalid message must be rejected")
    checks.append("validates invalid input")

    payload = json.dumps(result)
    assert '"execution_authorized": false' in payload
    checks.append("output is JSON serializable with authorization disabled")

    return {
        "module": "Spidy Part 4.2 Constraint Extraction",
        "module_version": MODULE_VERSION,
        "passed": len(checks),
        "failed": 0,
        "checks": checks,
        "network_calls": 0,
        "cloud_changes_performed": False,
        "execution_authorization_granted": False,
    }


if __name__ == "__main__":
    print(json.dumps(run_offline_checks(), indent=2))

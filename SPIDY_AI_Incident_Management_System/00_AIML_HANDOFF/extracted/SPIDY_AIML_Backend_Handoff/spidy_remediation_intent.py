"""Spidy Part 4.1 — Remediation Intent Detection.

Classifies what a user wants Spidy to do during the remediation workflow.
This module is deliberately deterministic and offline-first. It can consume
Part 3.5 conversation-turn output, but it never treats conversational intent,
textual approval, or an LLM response as execution authorization.

No cloud SDKs, credentials, or network calls are used here.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping, Optional

MODULE_VERSION = "1.0.0"
MAX_MESSAGE_CHARS = 4000

ALLOWED_INTENTS = {
    "analyze_finding",
    "explain_finding",
    "prepare_remediation_plan",
    "compare_remediation_options",
    "request_execution",
    "verify_remediation",
    "cancel_operation",
    "general_question",
    "follow_up",
    "unknown",
}

# Ordered, explicit phrases. Execution intent must be more explicit than "fix it".
PATTERNS: dict[str, tuple[str, ...]] = {
    "cancel_operation": (
        r"\b(cancel|stop|abort|discard)\s+(the\s+)?(remediation|change|operation|plan|execution)\b",
        r"\b(do not|don't|never)\s+(apply|execute|run)\s+(the\s+)?(fix|change|remediation)\b",
    ),
    "request_execution": (
        r"\b(apply|execute|run|deploy)\s+(the\s+)?(approved\s+)?(fix|change|remediation|plan)\b",
        r"\bmake\s+(the\s+)?(change|fix)\s+(now|immediately)\b",
        r"\bgo ahead\s+and\s+(apply|execute|deploy|change)\b",
        r"\bperform\s+(the\s+)?(remediation|change)\s+now\b",
        r"^(please\s+)?(delete|destroy|terminate|revoke)\b",
        r"\b(delete|destroy|terminate|revoke)\s+(the|this|that|my|our)\s+(resource|bucket|database|instance|key|role|policy)\b",
    ),
    "verify_remediation": (
        r"\b(verify|validate|rescan|re-scan|check)\b.{0,50}\b(resolved|fixed|remediated|secure|finding|resource|change)\b",
        r"\b(is|was|has)\s+(it|this|the issue)\s+(fixed|resolved|remediated)\b",
        r"\b(verification|resolution)\s+status\b",
    ),
    "compare_remediation_options": (
        r"\b(compare|comparison|alternative|alternatives|other options|trade[- ]?offs?)\b.{0,60}\b(fix|remediation|solution|option|approach)?\b",
        r"\bwhich\s+(fix|option|solution|approach)\s+is\s+(better|safer)\b",
    ),
    "prepare_remediation_plan": (
        r"\b(prepare|create|generate|suggest|recommend|propose|plan)\b.{0,60}\b(remediation|fix|solution|steps|action plan)\b",
        r"\b(fix|resolve|remediate|repair|mitigate)\s+(this|it|the|my|our|these|those)\b",
        r"\bhow\s+(can|should|do)\s+(i|we)\s+(fix|resolve|remediate|repair)\b",
        r"\bwhat\s+is\s+the\s+(recommended\s+)?(fix|remediation|solution)\b",
        r"\b(restrict|disable|remove|close|rotate|revoke)\b.{0,60}\b(public|access|ssh|port|key|permission|exposure)\b",
    ),
    "explain_finding": (
        r"\b(explain|describe|what does|what is|meaning of|why is|why does)\b.{0,80}\b(finding|issue|risk|misconfiguration|vulnerability|exposure|this|it)\b",
        r"\b(impact|business impact|security impact|risk explanation)\b",
    ),
    "analyze_finding": (
        r"\b(analy[sz]e|assess|inspect|evaluate|review|classify|investigate)\b.{0,80}\b(finding|resource|configuration|policy|security|this|it)\b",
        r"\b(run|perform)\s+(a\s+)?(security\s+)?(analysis|assessment|inspection)\b",
    ),
}

FOLLOW_UP_PATTERNS = (
    r"\b(it|that|this|them|those|same resource|same finding|same issue)\b",
    r"\b(what about|and then|why is that|tell me more|continue)\b",
    r"^(yes|no|okay|ok|continue|go ahead|do that|show me|why)\W*$",
)

GENERAL_QUESTION_START = re.compile(
    r"^(what|why|how|when|where|who|can|could|should|is|are|do|does|which)\b", re.I
)

CONVERSATION_INTENT_MAP = {
    "analyze_finding": "analyze_finding",
    "explain_finding": "explain_finding",
    "request_remediation": "prepare_remediation_plan",
    "compare_remediations": "compare_remediation_options",
    "verify_remediation": "verify_remediation",
    "general_question": "general_question",
    "follow_up": "follow_up",
    "unknown": "unknown",
}

FINDING_INTENTS = {
    "analyze_finding",
    "explain_finding",
    "prepare_remediation_plan",
    "compare_remediation_options",
    "request_execution",
    "verify_remediation",
}

EXECUTION_WORDS = re.compile(r"\b(apply|execute|deploy|run|perform|make the change)\b", re.I)
NEGATED_EXECUTION = re.compile(
    r"\b(don't|do not|never|without)\s+(apply|execute|deploy|run|perform)\b", re.I
)
DESTRUCTIVE_SIGNALS = {
    "delete": re.compile(r"\b(delete|destroy|terminate|remove permanently)\b", re.I),
    "disable": re.compile(r"\b(disable|turn off|deactivate)\b", re.I),
    "revoke": re.compile(r"\b(revoke|remove permission|remove access)\b", re.I),
    "rotate": re.compile(r"\b(rotate|replace)\b.{0,30}\b(key|credential|secret|certificate)\b", re.I),
}


@dataclass
class RemediationIntentDecision:
    assistant: str
    intent: str
    operation_mode: str
    confidence: float
    method: str
    signals: list[str]
    requires_finding: bool
    finding_available: bool
    clarification_required: bool
    clarification_questions: list[str]
    destructive_or_high_impact_signals: list[str]
    execution_requested: bool
    execution_authorized: bool
    human_approval_required: bool
    execution_gate_reason: str
    conversation_intent: Optional[str]
    module_version: str = MODULE_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SpidyRemediationIntentDetector:
    """Deterministic remediation workflow intent detector.

    Parameters
    ----------
    fallback_to_conversation_intent:
        If True, map a Part 3.5 intent when the current message is a contextual
        follow-up with no explicit action words. This never upgrades a request
        to execution intent.
    """

    def __init__(self, fallback_to_conversation_intent: bool = True):
        self.fallback_to_conversation_intent = bool(fallback_to_conversation_intent)

    @staticmethod
    def _validate_message(message: str) -> str:
        if not isinstance(message, str) or not message.strip():
            raise ValueError("message must be a non-empty string")
        message = message.strip()
        if len(message) > MAX_MESSAGE_CHARS:
            raise ValueError(f"message exceeds {MAX_MESSAGE_CHARS} characters")
        return message

    @staticmethod
    def _matches(intent: str, text: str) -> list[str]:
        return [pattern for pattern in PATTERNS.get(intent, ()) if re.search(pattern, text, re.I)]

    @staticmethod
    def _conversation_intent(conversation_turn: Optional[Mapping[str, Any]]) -> Optional[str]:
        if not isinstance(conversation_turn, Mapping):
            return None
        intent_obj = conversation_turn.get("intent")
        if isinstance(intent_obj, Mapping):
            raw = intent_obj.get("intent")
        else:
            raw = intent_obj
        return str(raw) if raw is not None else None

    def detect(
        self,
        message: str,
        *,
        finding_available: bool = False,
        conversation_turn: Optional[Mapping[str, Any]] = None,
    ) -> RemediationIntentDecision:
        original = self._validate_message(message)
        text = original.lower()
        conv_intent = self._conversation_intent(conversation_turn)
        signals: list[str] = []
        intent = "unknown"
        confidence = 0.40
        method = "rules"

        # A direct prohibition takes precedence over any execution-like phrase.
        if NEGATED_EXECUTION.search(text):
            signals.append("explicit_execution_prohibition")
            if self._matches("prepare_remediation_plan", text):
                intent, confidence = "prepare_remediation_plan", 0.94
                signals.append("planning_requested_without_execution")
            elif re.search(r"\b(cancel|stop|abort)\b", text):
                intent, confidence = "cancel_operation", 0.92
            else:
                intent, confidence = "general_question", 0.80
        else:
            # Highest-risk intent is recognized only with explicit execution verbs
            # applied to a remediation/change/plan.
            matches = self._matches("cancel_operation", text)
            if matches:
                intent, confidence = "cancel_operation", 0.94
                signals.append(matches[0])
            else:
                matches = self._matches("request_execution", text)
                if matches:
                    intent, confidence = "request_execution", 0.95
                    signals.append(matches[0])
                else:
                    for candidate in (
                        "verify_remediation",
                        "compare_remediation_options",
                        "prepare_remediation_plan",
                        "explain_finding",
                        "analyze_finding",
                    ):
                        matches = self._matches(candidate, text)
                        if matches:
                            intent = candidate
                            confidence = 0.90 if candidate in {"verify_remediation", "compare_remediation_options", "prepare_remediation_plan"} else 0.86
                            signals.append(matches[0])
                            break

        # Follow-up context is a fallback only. It cannot authorize execution.
        is_short_follow_up = len(text.split()) <= 7 and any(
            re.search(pattern, text, re.I) for pattern in FOLLOW_UP_PATTERNS
        )
        if intent == "unknown" and self.fallback_to_conversation_intent and is_short_follow_up:
            mapped = CONVERSATION_INTENT_MAP.get(conv_intent)
            if mapped and mapped not in {"request_execution", "cancel_operation"}:
                intent, confidence, method = mapped, 0.78, "part3_5_context_fallback"
                signals.append(f"inherited_part3_5_intent:{conv_intent}")
            elif conv_intent == "request_remediation":
                intent, confidence, method = "prepare_remediation_plan", 0.78, "part3_5_context_fallback"
                signals.append("inherited_remediation_request_as_plan_only")
            elif any(re.search(p, text, re.I) for p in FOLLOW_UP_PATTERNS):
                intent, confidence = "follow_up", 0.70
                signals.append("short_contextual_follow_up")

        if intent == "unknown" and (text.endswith("?") or GENERAL_QUESTION_START.search(text)):
            intent, confidence = "general_question", 0.65
            signals.append("question_form")

        high_impact = [name for name, pattern in DESTRUCTIVE_SIGNALS.items() if pattern.search(text)]
        if high_impact:
            signals.extend(f"high_impact_verb:{name}" for name in high_impact)

        requires_finding = intent in FINDING_INTENTS
        clarification_questions: list[str] = []
        if requires_finding and not finding_available:
            clarification_questions.append(
                "Please provide the cloud security finding or identify the affected provider, resource type and resource."
            )

        if intent == "request_execution":
            operation_mode = "execution_request"
            execution_requested = True
            execution_gate_reason = (
                "Intent detection is not authorization. A validated remediation plan and a separate, explicit "
                "human approval record from the Part 4.6 approval workflow are required."
            )
        elif intent in {"prepare_remediation_plan", "compare_remediation_options"}:
            operation_mode = "planning"
            execution_requested = False
            execution_gate_reason = "Planning only; no cloud changes are permitted in Part 4.1."
        elif intent == "verify_remediation":
            operation_mode = "verification_request"
            execution_requested = False
            execution_gate_reason = "Verification request only; use a read-only verification path."
        elif intent == "cancel_operation":
            operation_mode = "cancel_request"
            execution_requested = False
            execution_gate_reason = "Cancellation request must be resolved by the workflow controller; no cloud action is performed here."
        elif intent in {"analyze_finding", "explain_finding", "general_question", "follow_up"}:
            operation_mode = "read_only"
            execution_requested = False
            execution_gate_reason = "Read-only analysis; no cloud changes are permitted."
        else:
            operation_mode = "unknown"
            execution_requested = False
            execution_gate_reason = "Intent is unclear; ask the user to clarify before planning or execution."

        # Even explicit statements like "I approve" are not trusted approval records.
        return RemediationIntentDecision(
            assistant="Spidy",
            intent=intent,
            operation_mode=operation_mode,
            confidence=round(float(confidence), 3),
            method=method,
            signals=signals,
            requires_finding=requires_finding,
            finding_available=bool(finding_available),
            clarification_required=bool(clarification_questions),
            clarification_questions=clarification_questions,
            destructive_or_high_impact_signals=high_impact,
            execution_requested=execution_requested,
            execution_authorized=False,
            human_approval_required=execution_requested,
            execution_gate_reason=execution_gate_reason,
            conversation_intent=conv_intent,
        )


def detect_remediation_intent(
    message: str,
    *,
    finding_available: bool = False,
    conversation_turn: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Convenience function returning a JSON-serializable decision."""
    return SpidyRemediationIntentDetector().detect(
        message,
        finding_available=finding_available,
        conversation_turn=conversation_turn,
    ).to_dict()


def run_offline_checks() -> dict[str, Any]:
    """Run deterministic tests without network, API keys, or cloud credentials."""
    detector = SpidyRemediationIntentDetector()
    checks: list[str] = []

    cases = [
        ("Analyze this cloud finding", "analyze_finding", True),
        ("Explain why this storage bucket is risky", "explain_finding", True),
        ("Please fix this public bucket", "prepare_remediation_plan", True),
        ("Prepare a remediation plan for this issue", "prepare_remediation_plan", True),
        ("Compare alternative fixes for this issue", "compare_remediation_options", True),
        ("Verify whether this finding is resolved", "verify_remediation", True),
        ("Apply the approved remediation plan", "request_execution", True),
        ("Cancel the remediation operation", "cancel_operation", True),
        ("What is cloud security posture management?", "general_question", False),
    ]
    for message, expected, has_finding in cases:
        got = detector.detect(message, finding_available=has_finding)
        assert got.intent == expected, (message, got.intent, expected)
    checks.append("9 intent classification cases")

    # "Fix this" requests a plan, never execution.
    plan_only = detector.detect("Fix this public bucket", finding_available=True)
    assert plan_only.intent == "prepare_remediation_plan"
    assert plan_only.execution_authorized is False
    checks.append("plan request is not execution authorization")

    explicit_exec = detector.detect("Apply the approved remediation plan", finding_available=True)
    assert explicit_exec.execution_requested is True
    assert explicit_exec.execution_authorized is False
    assert explicit_exec.human_approval_required is True
    checks.append("explicit execution request remains approval-gated")

    negated = detector.detect("Prepare the fix but do not execute it", finding_available=True)
    assert negated.intent == "prepare_remediation_plan"
    assert negated.execution_requested is False
    checks.append("negated execution instruction")

    no_finding = detector.detect("Please fix this public bucket", finding_available=False)
    assert no_finding.clarification_required is True
    assert len(no_finding.clarification_questions) == 1
    checks.append("missing-finding clarification")

    context = {"intent": {"intent": "request_remediation"}}
    followup = detector.detect("do that", finding_available=True, conversation_turn=context)
    assert followup.intent == "prepare_remediation_plan"
    assert followup.execution_authorized is False
    checks.append("Part 3.5 follow-up adapter does not escalate to execution")

    destructive = detector.detect("Delete the exposed test resource", finding_available=True)
    assert destructive.intent == "request_execution"
    assert "delete" in destructive.destructive_or_high_impact_signals
    assert destructive.execution_authorized is False
    checks.append("destructive request is detected and remains approval-gated")

    for invalid in ("", "   ", None):
        try:
            detector.detect(invalid)  # type: ignore[arg-type]
        except ValueError:
            pass
        else:
            raise AssertionError("invalid message was not rejected")
    checks.append("invalid message validation")

    return {
        "module": "Spidy Part 4.1 Remediation Intent Detection",
        "module_version": MODULE_VERSION,
        "passed": len(checks),
        "failed": 0,
        "checks": checks,
        "network_calls": 0,
        "cloud_changes_performed": False,
        "execution_authorization_granted": False,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_offline_checks(), indent=2))

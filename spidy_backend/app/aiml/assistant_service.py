"""Connect the preserved conversation, intent, RAG and LLM bridges."""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from .conversation_store import SQLAlchemyConversationStore
from .handoff.spidy_constraint_engine import SpidyConstraintExtractor
from .handoff.spidy_conversation_engine import SpidyConversationEngine
from .handoff.spidy_prompt_engine import SpidyPromptError
from .handoff.spidy_remediation_intent import SpidyRemediationIntentDetector
from .handoff.spidy_response_engine import SpidyResponseError, validate_spidy_response
from .registry import AIMLRegistry
from .schemas import AssistantChatInput

logger = logging.getLogger("spidy_backend.aiml.assistant")


class AssistantServiceError(RuntimeError):
    def __init__(self, status_code: int, code: str, message: str, session_id: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.session_id = session_id


def _failure(session_id: str, status: str, message: str, intent: dict[str, Any], constraints: dict[str, Any]) -> dict[str, Any]:
    return {
        "assistant": "Spidy",
        "session_id": session_id,
        "status": status,
        "reply": message,
        "intent": intent,
        "constraints": constraints,
        "assistant_response": None,
        "retrieval": None,
        "ml_predictions": None,
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
    }


def chat(
    body: AssistantChatInput,
    registry: AIMLRegistry,
    db: Session,
    owner_key: str,
    user_id: str | None = None,
) -> dict[str, Any]:
    store = SQLAlchemyConversationStore(db, owner_key, user_id)
    conversation = SpidyConversationEngine(
        max_history_messages=12,
        store=store,
    )
    session_id = body.session_id or conversation.new_session()
    finding = body.finding.model_dump(exclude_none=True) if body.finding else None
    try:
        turn = conversation.process_user_turn(
            session_id=session_id,
            user_message=body.message,
            finding=finding,
        )
    except ValueError as exc:
        if str(exc) == "Conversation does not exist.":
            raise AssistantServiceError(
                404,
                "conversation_not_found",
                "Conversation not found.",
                session_id,
            ) from None
        raise
    db.commit()

    intent_decision = SpidyRemediationIntentDetector().detect(
        body.message,
        finding_available=bool(turn.get("finding_available")),
        conversation_turn=turn,
    ).to_dict()
    constraints = SpidyConstraintExtractor().extract(
        body.message,
        intent_decision=intent_decision,
    )

    if intent_decision["execution_requested"]:
        reply = (
            "Live cloud execution is disabled. This request is not authorization; "
            "any remediation remains advisory and requires the existing human approval workflow."
        )
        conversation.add_assistant_turn(session_id, reply)
        return {
            **_failure(session_id, "execution_disabled", reply, intent_decision, constraints),
            "conversation": turn,
        }

    if intent_decision["intent"] == "verify_remediation":
        reply = (
            "I cannot verify resolution because no post-remediation scan result or read-only provider "
            "verification is available in this workflow. No scan or cloud operation was performed."
        )
        conversation.add_assistant_turn(session_id, reply)
        return {
            **_failure(session_id, "verification_unavailable", reply, intent_decision, constraints),
            "conversation": turn,
        }

    questions = list(turn.get("clarification_questions") or [])
    questions.extend(constraints.get("clarification_questions") or [])
    questions = list(dict.fromkeys(question for question in questions if question))
    if questions:
        reply = "I need more information before I can analyze this safely: " + " ".join(questions)
        conversation.add_assistant_turn(session_id, reply)
        return {
            **_failure(session_id, "needs_clarification", reply, intent_decision, constraints),
            "conversation": turn,
        }

    if not registry.rag_available:
        logger.warning("Assistant request could not use RAG evidence.")
        raise AssistantServiceError(
            503,
            "rag_unavailable",
            "The SPIDY knowledge retrieval service is unavailable; no evidence-backed answer was generated.",
            session_id,
        )
    if registry.llm_client is None or registry.rag_bridge is None:
        raise AssistantServiceError(
            503,
            "gemini_not_configured",
            "Gemini is not configured or available. No generated assistant response was produced.",
            session_id,
        )

    try:
        if turn.get("finding_available"):
            result = registry.rag_bridge.analyze_finding(
                user_message=body.message,
                finding=turn["resolved_finding"],
                conversation_history=turn.get("conversation_history", []),
                user_constraints={
                    "part_4_2_constraints": constraints,
                    "conversation_constraints": turn.get("user_constraints", {}),
                },
                top_k=body.top_k,
                make_llm_call=True,
            )
        else:
            result = registry.rag_bridge.answer_question(
                user_message=body.message,
                provider=body.provider,
                category=body.category,
                top_k=body.top_k,
                conversation_history=turn.get("conversation_history", []),
                make_llm_call=True,
            )
    except Exception as exc:
        logger.warning("Assistant retrieval/generation failed (%s).", type(exc).__name__)
        timeout = "timeout" in type(exc).__name__.lower()
        code = (
            "rag_unavailable" if registry.rag is None
            else "gemini_timeout" if timeout
            else "assistant_provider_failed"
        )
        message = (
            "SPIDY retrieval is unavailable; no evidence-backed answer was generated."
            if code == "rag_unavailable"
            else "Gemini could not complete this request. Provider details were not returned."
        )
        status_code = 503 if code == "rag_unavailable" else (504 if timeout else 502)
        raise AssistantServiceError(status_code, code, message, session_id) from None

    if result.get("llm_success") is not True:
        error = str(result.get("error", ""))
        timeout = "timeout" in error.lower()
        provider_status = result.get("provider_status")
        if provider_status == 429:
            raise AssistantServiceError(
                429,
                "gemini_quota_exceeded",
                "Gemini rate limit or quota was reached. Check the project quota and try again later.",
                session_id,
            )
        if provider_status in (401, 403):
            raise AssistantServiceError(
                502,
                "gemini_auth_failed",
                "Gemini rejected the configured API key or model access. Check that the key is valid and Gemini API access is enabled for its project.",
                session_id,
            )
        if provider_status == 404:
            raise AssistantServiceError(
                502,
                "gemini_model_unavailable",
                "The configured Gemini model is unavailable. Check SPIDY_GEMINI_MODEL.",
                session_id,
            )
        if provider_status == 400:
            raise AssistantServiceError(
                502,
                "gemini_request_rejected",
                "Gemini rejected the generation request. Check the model and its structured-output support.",
                session_id,
            )
        raise AssistantServiceError(
            504 if timeout else 502,
            "gemini_timeout" if timeout else "gemini_request_failed",
            "Gemini did not return a validated response. No assistant answer was generated.",
            session_id,
        )

    response = result.get("assistant_response")
    try:
        if not isinstance(response, dict):
            raise SpidyResponseError("Missing structured response.")
        validate_spidy_response(response)
    except SpidyResponseError:
        raise AssistantServiceError(
            502,
            "assistant_response_invalid",
            "Gemini returned a response that did not satisfy SPIDY's safety schema.",
            session_id,
        ) from None

    reply = response["summary"]
    conversation.add_assistant_turn(session_id, reply)
    registry.mark_llm_success()
    return {
        "assistant": "Spidy",
        "session_id": session_id,
        "status": "completed",
        "reply": reply,
        "intent": intent_decision,
        "constraints": constraints,
        "conversation": turn,
        "assistant_response": response,
        "ml_predictions": result.get("ml_predictions"),
        "rag_metadata": result.get("rag_metadata"),
        "execution_status": "not_executed",
        "cloud_changes_performed": False,
    }

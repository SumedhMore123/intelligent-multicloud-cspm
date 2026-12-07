"""SQLAlchemy-backed conversation store that reuses the configured SPIDY database."""
from __future__ import annotations

import re
import uuid
from typing import Any, Mapping

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .handoff.spidy_conversation_engine import _safe_json_value, _scrub_secrets
from ..db.models.domain import AssistantConversation, AssistantMessage

_INITIAL_STATE = {
    "active_finding": None,
    "user_constraints": {},
    "last_intent": None,
    "pending_clarification": None,
}


class SQLAlchemyConversationStore:
    def __init__(self, db: Session, owner_key: str, user_id: str | None = None):
        if not owner_key or len(owner_key) > 128:
            raise ValueError("A valid conversation owner is required.")
        self.db = db
        self.owner_key = owner_key
        self.user_id = user_id

    def create_session(self, session_id: str | None = None) -> str:
        sid = session_id or str(uuid.uuid4())
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", sid):
            raise ValueError("session_id must be 1-128 safe characters")
        existing = self.db.get(AssistantConversation, sid)
        if existing is not None:
            if existing.owner_key != self.owner_key:
                raise ValueError("Conversation does not exist.")
            return sid
        self.db.add(AssistantConversation(
            id=sid,
            owner_key=self.owner_key,
            user_id=self.user_id,
            state_json=dict(_INITIAL_STATE),
        ))
        self.db.flush()
        return sid

    def _conversation(self, session_id: str) -> AssistantConversation | None:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", session_id or ""):
            raise ValueError("session_id must be 1-128 safe characters")
        return self.db.scalar(select(AssistantConversation).where(
            AssistantConversation.id == session_id,
            AssistantConversation.owner_key == self.owner_key,
        ))

    def get_state(self, session_id: str) -> dict[str, Any]:
        conversation = self._conversation(session_id)
        if conversation is None:
            self.create_session(session_id)
            return dict(_INITIAL_STATE)
        return dict(conversation.state_json or _INITIAL_STATE)

    def save_state(self, session_id: str, state: Mapping[str, Any]) -> None:
        conversation = self._conversation(session_id)
        if conversation is None:
            raise ValueError("Conversation does not exist.")
        conversation.state_json = _safe_json_value(state)

    def append_message(self, session_id: str, role: str, content: str) -> None:
        if role not in {"user", "assistant"}:
            raise ValueError("role must be user or assistant")
        sid = self.create_session(session_id)
        conversation = self.db.scalar(
            select(AssistantConversation)
            .where(
                AssistantConversation.id == sid,
                AssistantConversation.owner_key == self.owner_key,
            )
            .with_for_update()
        )
        if conversation is None:
            raise ValueError("Conversation does not exist.")
        current = self.db.scalar(select(func.max(AssistantMessage.sequence)).where(
            AssistantMessage.conversation_id == sid
        )) or 0
        self.db.add(AssistantMessage(
            conversation_id=sid,
            sequence=current + 1,
            role=role,
            content=_scrub_secrets(str(content))[:4000],
        ))

    def get_history(self, session_id: str, limit: int = 12) -> list[dict[str, str]]:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        conversation = self._conversation(session_id)
        if conversation is None:
            return []
        rows = self.db.scalars(
            select(AssistantMessage)
            .where(AssistantMessage.conversation_id == session_id)
            .order_by(AssistantMessage.sequence.desc())
            .limit(limit)
        )
        return [{"role": row.role, "content": row.content} for row in reversed(list(rows))]

    def clear_session(self, session_id: str) -> None:
        conversation = self._conversation(session_id)
        if conversation is not None:
            self.db.delete(conversation)

"""Per-request correlation state."""

from __future__ import annotations

from contextvars import ContextVar

request_id_context: ContextVar[str | None] = ContextVar("spidy_request_id", default=None)

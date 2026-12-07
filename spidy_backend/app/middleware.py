"""Security-conscious cross-cutting middleware for the Phase 3 API."""

from __future__ import annotations

import logging
import re
import time
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

from .core.request_context import request_id_context

REQUEST_ID_HEADER = "X-Request-ID"
VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
logger = logging.getLogger("spidy_backend.request")


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a safe correlation ID, timing, headers, and concise request log."""

    async def dispatch(self, request: Request, call_next):
        supplied_id = request.headers.get(REQUEST_ID_HEADER, "")
        request_id = supplied_id if VALID_REQUEST_ID.fullmatch(supplied_id) else uuid.uuid4().hex
        token = request_id_context.set(request_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            request_id_context.reset(token)

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers[REQUEST_ID_HEADER] = request_id
        response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        logger.info(
            "%s %s -> %s in %.2fms",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            extra={"request_id": request_id, "event": "request.completed"},
        )
        return response

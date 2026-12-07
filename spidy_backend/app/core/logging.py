"""Structured logging helpers that redact obvious sensitive values."""

from __future__ import annotations

import json
import logging
import re
import sys
from typing import Any

SENSITIVE_KEY_PATTERN = re.compile(
    r"(authorization|api[_-]?key|secret|password|token|credential|access[_-]?key)",
    re.IGNORECASE,
)
BEARER_PATTERN = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)


def redact(value: Any) -> Any:
    """Return a log-safe representation without mutating the input."""
    if isinstance(value, dict):
        return {
            str(key): "[REDACTED]" if SENSITIVE_KEY_PATTERN.search(str(key)) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return BEARER_PATTERN.sub("Bearer [REDACTED]", value)
    return value


class JsonFormatter(logging.Formatter):
    """Small dependency-free JSON formatter for API operational logs."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = request_id
        if hasattr(record, "event"):
            payload["event"] = redact(record.event)
        return json.dumps(payload, default=str)


def configure_logging(level: str) -> None:
    """Configure the isolated SPIDY logger without altering legacy loggers."""
    logger = logging.getLogger("spidy_backend")
    logger.setLevel(level)
    logger.propagate = False
    if logger.handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)

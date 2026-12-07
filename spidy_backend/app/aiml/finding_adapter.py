"""Normalize, validate and redact existing SPIDY scanner findings."""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from typing import Any


SECRET_PATTERNS = (
    re.compile(r"(?i)\b(authorization|proxy-authorization)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?key|secret|password|token|client[_-]?secret)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"(?i)\bASIA[A-Z0-9]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+\b", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.I | re.S),
)


class FindingAdapterError(ValueError):
    pass


def _text(value: Any) -> str:
    return str(value).strip() if value is not None else ""


def redact_sensitive(value: Any) -> Any:
    if isinstance(value, Mapping):
        redacted = {}
        for key, item in value.items():
            key_text = _text(key)
            if re.search(
                r"(?i)(authorization|password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)",
                key_text,
            ):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = redact_sensitive(item)
        return redacted
    if isinstance(value, (list, tuple, set)):
        return [redact_sensitive(item) for item in value]
    if not isinstance(value, str):
        return value
    text = value
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def normalize_provider(value: Any) -> str:
    provider = _text(value).upper()
    return {
        "AMAZON WEB SERVICES": "AWS",
        "AWS": "AWS",
        "MICROSOFT AZURE": "AZURE",
        "AZURE": "AZURE",
        "GOOGLE CLOUD PLATFORM": "GCP",
        "GOOGLE CLOUD": "GCP",
        "GCP": "GCP",
        "MULTI": "MULTI",
    }.get(provider, provider or "UNKNOWN")


def normalize_severity(value: Any) -> str:
    severity = _text(value).upper()
    return {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "PASS": "INFO",
        "INFO": "INFO",
        "INFORMATIONAL": "INFO",
    }.get(severity, "UNKNOWN")


def normalize_scanner_finding(record: Mapping[str, Any] | Any) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        if hasattr(record, "to_dict"):
            record = record.to_dict()
        else:
            raise FindingAdapterError("Scanner finding must be a mapping or expose to_dict().")

    original = copy.deepcopy(dict(record))
    provider = normalize_provider(
        record.get("cloud_provider")
        or record.get("cloud")
        or record.get("provider")
        or record.get("cloud_provider")
    )
    finding_id = _text(
        record.get("finding_id")
        or record.get("source_finding_id")
        or record.get("rule_id")
    )
    resource_id = _text(
        record.get("resource_id")
        or record.get("external_resource_id")
    )
    resource_type = _text(
        record.get("resource_type")
        or record.get("type")
    )
    title = _text(
        record.get("title")
        or record.get("finding")
        or record.get("finding_title")
        or record.get("rule_id")
    )
    missing = [
        name
        for name, value in (
            ("finding_id", finding_id),
            ("cloud_provider", provider),
            ("resource_type", resource_type),
            ("title", title),
        )
        if not value or value == "UNKNOWN"
    ]
    if missing:
        raise FindingAdapterError(
            "Scanner finding is missing required normalized fields: " + ", ".join(missing)
        )

    evidence = redact_sensitive(
        record.get("configuration_evidence")
        or record.get("evidence")
        or record.get("evidence_json")
        or {}
    )
    if isinstance(evidence, str):
        evidence = {"summary": evidence}
    if not isinstance(evidence, dict):
        raise FindingAdapterError("Scanner finding evidence must be a structured object or string.")

    description = _text(record.get("description") or record.get("finding_description") or title)
    return {
        "finding_id": finding_id,
        "cloud_provider": provider,
        "account_id": _text(record.get("account_id")),
        "resource_id": resource_id,
        "resource_type": resource_type,
        "finding_type": _text(record.get("finding_type") or record.get("domain") or record.get("category")),
        "title": title,
        "description": description,
        "severity": normalize_severity(record.get("severity")),
        "configuration_evidence": evidence,
        "affected_setting": _text(record.get("affected_setting")),
        "current_value": redact_sensitive(record.get("current_value")) if record.get("current_value") is not None else "",
        "expected_value": redact_sensitive(record.get("expected_value")) if record.get("expected_value") is not None else "",
        "discovered_at": _text(record.get("discovered_at") or record.get("detected_at")),
        "original_finding": redact_sensitive(original),
    }


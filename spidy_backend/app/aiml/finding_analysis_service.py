"""Normalize scanner findings and persist advisory ML analysis."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models.domain import (
    AnalysisRun,
    CloudAccount,
    MLPrediction,
    RiskAssessment,
    SecurityFinding,
)
from .finding_adapter import FindingAdapterError, normalize_scanner_finding, redact_sensitive


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def finding_owner_key(account: CloudAccount | None) -> str | None:
    if account is None:
        return None
    value = account.metadata_json.get("_owner_key") if isinstance(account.metadata_json, dict) else None
    return value if isinstance(value, str) and value else None


def security_finding_to_scanner_record(finding: SecurityFinding) -> dict[str, Any]:
    account = finding.cloud_account
    provider = account.provider.code if account and account.provider else None
    resource = finding.cloud_resource
    return {
        "finding_id": finding.source_finding_id,
        "cloud": provider,
        "provider": provider,
        "account_id": account.external_account_id if account else None,
        "resource_id": resource.external_resource_id if resource else None,
        "resource_type": finding.resource_type or (resource.resource_type if resource else None),
        "finding_type": finding.category,
        "domain": finding.category,
        "category": finding.category,
        "title": finding.rule_id,
        "finding": finding.description,
        "description": finding.description,
        "severity": finding.severity,
        "evidence": finding.evidence_json,
        "evidence_json": finding.evidence_json,
        "recommendation": finding.recommendation,
        "detected_at": finding.detected_at.isoformat() if finding.detected_at else None,
        "source": finding.source_scanner,
        "rule_id": finding.rule_id,
        "service": finding.service or (resource.service if resource else None),
    }


def _service_for(normalized: dict[str, Any]) -> str:
    finding_type = normalized["finding_type"].upper()
    resource_type = normalized["resource_type"].upper()
    if finding_type in {"IAM", "IAM SECURITY"} or "IAM" in resource_type:
        return "IAM"
    if finding_type in {"DATA", "DATA PROTECTION", "STORAGE"} or "S3" in resource_type or "BUCKET" in resource_type:
        return "S3"
    if any(word in resource_type for word in ("SECURITY", "NETWORK", "FIREWALL", "GROUP")):
        return "EC2" if normalized["cloud_provider"] == "AWS" else "NETWORK"
    return finding_type or "CLOUD"


def _contains(text: str, words: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(word.lower() in lowered for word in words)


def model_finding_input(normalized: dict[str, Any]) -> dict[str, Any]:
    evidence = normalized["configuration_evidence"]
    text = " ".join((
        normalized["title"],
        normalized["description"],
        normalized["finding_type"],
        json.dumps(evidence, sort_keys=True, default=str),
    ))
    public = _contains(text, ("public", "0.0.0.0/0", "::/0", "internet", "world"))
    public_access = public
    internet_accessible = public
    internet_facing = public
    encryption_enabled = (
        False if _contains(text, ("without encryption", "no encryption", "unencrypted", "without default encryption"))
        else (True if _contains(text, ("encrypted", "encryption enabled", "sse")) else None)
    )
    mfa_enforced = (
        True if _contains(text, ("mfa is enabled", "mfa configured"))
        else (False if _contains(text, ("no mfa", "mfa is not enabled", "without mfa")) else None)
    )
    least_privilege = (
        False if _contains(text, ("wildcard", "administratoraccess", "full admin", "broad", "overprivileged"))
        else (True if _contains(text, ("least privilege", "least-privilege")) else None)
    )
    sensitive_data = True if _contains(normalized["finding_type"], ("DATA", "STORAGE", "DATABASE", "PII")) else None

    return {
        "finding_id": normalized["finding_id"],
        "resource_id": normalized["resource_id"],
        "provider": normalized["cloud_provider"],
        "service": _service_for(normalized),
        "resource_type": normalized["resource_type"],
        "environment": None,
        "finding_title": normalized["title"],
        "finding_description": normalized["description"],
        "observed_pattern": json.dumps(evidence, sort_keys=True, ensure_ascii=False, default=str),
        "evidence": evidence,
        "public_access": public_access,
        "internet_accessible": internet_accessible,
        "encryption_enabled": encryption_enabled,
        "logging_enabled": None,
        "mfa_enforced": mfa_enforced,
        "least_privilege_enforced": least_privilege,
        "sensitive_data_present": sensitive_data,
        "production_environment": None,
        "exploitability_1_to_5": None,
        "asset_criticality_1_to_5": None,
        "attack_path_reachable": public if public else None,
        "finding_category": normalized["finding_type"] or None,
        "internet_facing": internet_facing,
        "privilege_level": "unknown",
        "data_sensitivity_1_to_5": None,
        "backup_enabled": None,
    }


def finding_fingerprint(normalized: dict[str, Any]) -> str:
    payload = {
        "finding_id": normalized["finding_id"],
        "cloud_provider": normalized["cloud_provider"],
        "account_id": normalized["account_id"],
        "resource_id": normalized["resource_id"],
        "resource_type": normalized["resource_type"],
        "finding_type": normalized["finding_type"],
        "title": normalized["title"],
        "description": normalized["description"],
        "severity": normalized["severity"],
        "configuration_evidence": normalized["configuration_evidence"],
        "affected_setting": normalized["affected_setting"],
        "current_value": normalized["current_value"],
        "expected_value": normalized["expected_value"],
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _row_dict(row: Any) -> dict[str, Any]:
    result = {}
    for column in row.__table__.columns:
        value = getattr(row, column.name)
        result[column.name] = value.isoformat() if isinstance(value, datetime) else value
    return result


class FindingAnalysisError(RuntimeError):
    def __init__(self, code: str, message: str, status_code: int = 503, fields: list[str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.fields = fields or []


def analyze_existing_finding(
    db: Session,
    finding: SecurityFinding,
    registry: Any,
    request_id: str,
    iam_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        normalized = normalize_scanner_finding(security_finding_to_scanner_record(finding))
    except FindingAdapterError as exc:
        raise FindingAnalysisError(
            "finding_features_missing",
            str(exc),
            status_code=422,
        ) from None

    fingerprint = finding_fingerprint(normalized)
    run, predictions, risks = latest_matching_analysis(db, finding, fingerprint)
    if run is not None:
        return build_result(normalized, run, predictions, risks)

    run = AnalysisRun(
        finding_id=finding.id,
        request_id=request_id,
        status="RUNNING",
    )
    db.add(run)
    db.flush()

    if not registry.models_available:
        run.status = "UNAVAILABLE"
        run.completed_at = utc_now()
        run.warnings_json = ["AIML models are unavailable; no prediction was generated."]
        run.error_code = "aiml_unavailable"
        db.flush()
        return build_result(normalized, run, [], [])

    model_input = model_finding_input(normalized)
    warnings: list[str] = []
    try:
        result = registry.predictor.analyze_cloud_finding(model_input)
        classification = result["classification"]
        risk = result["risk_assessment"]
    except ValueError as exc:
        run.status = "FAILED"
        run.completed_at = utc_now()
        run.error_code = "invalid_model_input"
        run.warnings_json = ["The finding could not be validated by the ML feature contract."]
        db.flush()
        raise FindingAnalysisError(
            "invalid_model_input",
            "The finding does not satisfy the ML feature contract.",
            status_code=422,
        ) from exc
    except Exception:
        run.status = "FAILED"
        run.completed_at = utc_now()
        run.error_code = "analysis_failed"
        run.warnings_json = ["Analysis failed without producing a result."]
        db.flush()
        raise FindingAnalysisError(
            "analysis_failed",
            "AIML analysis could not be completed.",
            status_code=503,
        ) from None

    classification_metadata = {
        **classification,
        "finding_fingerprint": fingerprint,
        "inference_timestamp": utc_now().isoformat(),
        "execution_status": "not_executed",
    }
    db.add(MLPrediction(
        finding_id=finding.id,
        analysis_run_id=run.id,
        model_name="cspm_binary_classifier",
        model_version=registry.metadata.get("sklearn_version"),
        predicted_classification=classification.get("status"),
        predicted_category=classification.get("predicted_category"),
        probability=classification.get("misconfiguration_probability"),
        decision_threshold=classification.get("decision_threshold"),
        metadata_json=redact_sensitive(classification_metadata),
    ))
    risk_metadata = {
        **risk,
        "finding_fingerprint": fingerprint,
        "inference_timestamp": utc_now().isoformat(),
        "execution_status": "not_executed",
    }
    db.add(RiskAssessment(
        finding_id=finding.id,
        analysis_run_id=run.id,
        model_name="contextual_risk_regressor",
        model_version=registry.metadata.get("sklearn_version"),
        synthetic_risk_score=risk["synthetic_risk_score"],
        scale=risk["scale"],
        metadata_json=redact_sensitive(risk_metadata),
    ))

    if iam_profile is not None:
        try:
            iam_result = registry.predictor.predict_iam_profile(iam_profile)
            iam_metadata = {
                **iam_result,
                "finding_fingerprint": fingerprint,
                "inference_timestamp": utc_now().isoformat(),
                "execution_status": "not_executed",
            }
            db.add(MLPrediction(
                finding_id=finding.id,
                analysis_run_id=run.id,
                model_name="iam_misconfiguration_classifier",
                model_version=registry.metadata.get("sklearn_version"),
                predicted_classification=iam_result.get("status"),
                probability=iam_result.get("misconfiguration_probability"),
                decision_threshold=iam_result.get("decision_threshold"),
                metadata_json=redact_sensitive(iam_metadata),
            ))
        except ValueError as exc:
            warnings.append(
                "IAM inference skipped: valid engineered IAM features were not available."
            )
        except Exception:
            warnings.append("IAM inference failed; no IAM prediction was fabricated.")
    elif normalized["finding_type"].upper() in {"IAM", "IAM SECURITY"} or "IAM" in normalized["resource_type"].upper():
        warnings.append(
            "IAM inference skipped: no validated engineered IAM feature profile was supplied."
        )

    run.status = "COMPLETED"
    run.completed_at = utc_now()
    run.warnings_json = warnings
    run.error_code = None
    db.flush()

    predictions = list(db.scalars(
        select(MLPrediction).where(MLPrediction.analysis_run_id == run.id)
    ))
    risks = list(db.scalars(
        select(RiskAssessment).where(RiskAssessment.analysis_run_id == run.id)
    ))
    return build_result(normalized, run, predictions, risks)


def latest_matching_analysis(
    db: Session,
    finding: SecurityFinding,
    fingerprint: str,
) -> tuple[AnalysisRun | None, list[MLPrediction], list[RiskAssessment]]:
    run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.finding_id == finding.id, AnalysisRun.status == "COMPLETED")
        .order_by(AnalysisRun.completed_at.desc(), AnalysisRun.created_at.desc())
        .limit(1)
    )
    if run is None:
        return None, [], []
    predictions = list(db.scalars(
        select(MLPrediction)
        .where(MLPrediction.analysis_run_id == run.id)
        .order_by(MLPrediction.created_at.asc())
    ))
    risks = list(db.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.analysis_run_id == run.id)
        .order_by(RiskAssessment.created_at.asc())
    ))
    all_metadata_match = all(
        isinstance(row.metadata_json, dict)
        and row.metadata_json.get("finding_fingerprint") == fingerprint
        for row in [*predictions, *risks]
    )
    if not all_metadata_match:
        return None, [], []
    return run, predictions, risks


def build_result(
    normalized: dict[str, Any],
    run: AnalysisRun,
    predictions: list[MLPrediction],
    risks: list[RiskAssessment],
) -> dict[str, Any]:
    binary = next(
        (row for row in predictions if row.model_name == "cspm_binary_classifier"),
        None,
    )
    iam = next(
        (row for row in predictions if row.model_name == "iam_misconfiguration_classifier"),
        None,
    )
    risk = risks[0] if risks else None
    return {
        "finding_reference": {
            "finding_id": normalized["finding_id"],
            "database_finding_id": run.finding_id,
            "cloud_provider": normalized["cloud_provider"],
            "account_id": normalized["account_id"],
            "resource_id": normalized["resource_id"],
            "resource_type": normalized["resource_type"],
        },
        "classification": (
            {
                "predicted_classification": binary.predicted_classification,
                "predicted_category": binary.predicted_category,
                "probability": binary.probability,
                "decision_threshold": binary.decision_threshold,
                "model_notice": binary.metadata_json.get("model_notice"),
            }
            if binary is not None else None
        ),
        "category": binary.predicted_category if binary is not None else None,
        "risk_assessment": (
            {
                "synthetic_risk_score": risk.synthetic_risk_score,
                "scale": risk.scale,
                "model_notice": "Synthetic target from a scenario-defined benchmark; not real-world compromise risk.",
                "metadata": risk.metadata_json,
            }
            if risk is not None else None
        ),
        "iam_prediction": (
            {
                "predicted_classification": iam.predicted_classification,
                "probability": iam.probability,
                "decision_threshold": iam.decision_threshold,
                "model_notice": iam.metadata_json.get("model_notice"),
                "metadata": iam.metadata_json,
            }
            if iam is not None else None
        ),
        "model_metadata": {
            "sklearn_version": (binary.model_version if binary else None)
            or (risk.model_version if risk else None),
        },
        "inference_timestamp": (
            run.completed_at.isoformat()
            if run.completed_at is not None
            else run.started_at.isoformat()
        ),
        "processing_status": run.status,
        "warnings": list(run.warnings_json or []),
        "execution_status": "not_executed",
        "advisory": True,
        "analysis_run": _row_dict(run),
    }


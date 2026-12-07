import json
import warnings
from pathlib import Path
from typing import Any, Mapping, Optional, Union
import joblib
import numpy as np
import pandas as pd
import sklearn

Record = Union[Mapping[str, Any], pd.Series, pd.DataFrame]

MODEL_FILES = {
    "cspm_binary": "cspm_binary_classifier.joblib",
    "cspm_category": "cspm_category_classifier.joblib",
    "risk_regressor": "contextual_risk_regressor.joblib",
    "iam_classifier": "iam_misconfiguration_classifier.joblib",
}

CSPM_TEXT_FIELDS = ("finding_title", "finding_description", "observed_pattern")
CSPM_REQUIRED_FIELDS = ("provider", "service", "resource_type")
RISK_REQUIRED_FIELDS = ("provider", "service", "resource_type")
IAM_REQUIRED_FIELDS = ("entity_type", "environment")

BOOL_FEATURES = {
    "public_access", "internet_accessible", "encryption_enabled",
    "logging_enabled", "mfa_enforced", "least_privilege_enforced",
    "sensitive_data_present", "production_environment", "attack_path_reachable",
    "internet_facing", "backup_enabled", "has_wildcard_action",
    "has_wildcard_resource", "has_full_admin", "has_public_principal",
    "has_passrole_wildcard", "has_mfa_condition", "has_ip_condition",
    "has_encryption_condition", "uses_notaction", "cross_account_trust",
    "mfa_enabled", "is_prod",
}
NUMERIC_FEATURES = {
    "exploitability_1_to_5", "asset_criticality_1_to_5",
    "data_sensitivity_1_to_5", "num_statements", "num_allow", "num_deny",
    "priv_esc_action_count", "num_conditions", "total_action_count",
    "access_key_age_days",
}

def _as_dict(record: Record) -> dict[str, Any]:
    if isinstance(record, pd.DataFrame):
        if len(record) != 1:
            raise ValueError("Pass exactly one row when using a DataFrame input.")
        return record.iloc[0].to_dict()
    if isinstance(record, pd.Series):
        return record.to_dict()
    if isinstance(record, Mapping):
        return dict(record)
    raise TypeError("Input must be a dictionary, pandas Series, or one-row DataFrame.")

def _clean_provider(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    value = value.strip()
    provider_map = {
        "aws": "AWS", "amazon web services": "AWS",
        "azure": "AZURE", "microsoft azure": "AZURE",
        "gcp": "GCP", "google cloud": "GCP", "google cloud platform": "GCP",
    }
    return provider_map.get(value.lower(), value.upper())

def _clean_bool(value: Any) -> Any:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return np.nan
    if isinstance(value, (bool, np.bool_)):
        return int(value)
    if isinstance(value, (int, np.integer, float, np.floating)):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "yes", "y", "enabled", "1"}:
            return 1
        if normalized in {"false", "no", "n", "disabled", "0"}:
            return 0
    return value

def _clean_value(column: str, value: Any) -> Any:
    if column == "provider":
        return _clean_provider(value)
    if column in BOOL_FEATURES:
        return _clean_bool(value)
    if column in NUMERIC_FEATURES:
        return pd.to_numeric(value, errors="coerce")
    if isinstance(value, str):
        value = value.strip()
        if column in {"environment", "entity_type", "privilege_level"}:
            return value.lower()
    return value

class IntentGuardPredictor:
    def __init__(self, model_dir):
        self.model_dir = Path(model_dir).expanduser().resolve()
        self.metadata_path = self.model_dir / "model_metadata.json"
        self.models = {}
        self.metadata = {}
        self.thresholds = {"cspm_binary": 0.5, "iam_binary": 0.5}
        self.feature_schema = {}
        self.load()

    def load(self):
        for key, filename in MODEL_FILES.items():
            self.models[key] = joblib.load(self.model_dir / filename)
        if self.metadata_path.exists():
            self.metadata = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            self.thresholds.update(self.metadata.get("thresholds", {}))
            self.feature_schema = self.metadata.get("input_features", {})

    @staticmethod
    def _check_minimum(record: dict, required: tuple, context: str):
        missing = [field for field in required if record.get(field) in (None, "")]
        if missing:
            raise ValueError(f"{context} requires these fields: {missing}")

    def _prepare_cspm_row(self, record: Record):
        raw = _as_dict(record)
        self._check_minimum(raw, CSPM_REQUIRED_FIELDS, "CSPM finding")
        model = self.models["cspm_binary"]
        expected = list(model.feature_names_in_)
        text_blob = " ".join(
            str(raw.get(field) or "").strip()
            for field in CSPM_TEXT_FIELDS
            if raw.get(field) is not None
        )
        row = {}
        for field in expected:
            if field == "text_blob":
                row[field] = text_blob
            else:
                row[field] = _clean_value(field, raw.get(field, np.nan))
        return pd.DataFrame([row], columns=expected), []

    def predict_cspm_finding(self, record: Record):
        row, missing = self._prepare_cspm_row(record)
        binary = self.models["cspm_binary"]
        category_model = self.models["cspm_category"]
        probabilities = binary.predict_proba(row)[0]
        misconfiguration_probability = float(probabilities[1])
        threshold = float(self.thresholds.get("cspm_binary", 0.5))
        is_misconfigured = int(misconfiguration_probability >= threshold)
        category_probabilities = category_model.predict_proba(row)[0]
        category_index = int(np.argmax(category_probabilities))
        predicted_category = str(category_model.classes_[category_index])
        return {
            "is_misconfiguration": is_misconfigured,
            "status": "misconfigured" if is_misconfigured else "compliant",
            "misconfiguration_probability": round(misconfiguration_probability, 4),
            "decision_threshold": threshold,
            "predicted_category": predicted_category,
        }

    def predict_contextual_risk(self, record: Record, fallback_category: Optional[str] = None):
        raw = _as_dict(record)
        self._check_minimum(raw, RISK_REQUIRED_FIELDS, "Risk prediction")
        model = self.models["risk_regressor"]
        expected = list(model.feature_names_in_)
        row = pd.DataFrame(
            [{field: _clean_value(field, raw.get(field, np.nan)) for field in expected}],
            columns=expected,
        )
        score = float(np.clip(model.predict(row)[0], 0.0, 100.0))
        return {"synthetic_risk_score": round(score, 2)}

    def predict_iam_profile(self, record: Record):
        raw = _as_dict(record)
        self._check_minimum(raw, IAM_REQUIRED_FIELDS, "IAM profile prediction")
        model = self.models["iam_classifier"]
        expected = list(model.feature_names_in_)
        row = pd.DataFrame(
            [{field: _clean_value(field, raw.get(field, np.nan)) for field in expected}],
            columns=expected,
        )
        probability = float(model.predict_proba(row)[0][1])
        threshold = float(self.thresholds.get("iam_binary", 0.5))
        prediction = int(probability >= threshold)
        return {
            "is_misconfiguration": prediction,
            "status": "misconfigured" if prediction else "compliant",
            "misconfiguration_probability": round(probability, 4),
        }

    def analyze_cloud_finding(self, record: Record):
        raw = _as_dict(record)
        cspm_result = self.predict_cspm_finding(raw)
        risk_result = self.predict_contextual_risk(raw, fallback_category=cspm_result["predicted_category"])
        return {
            "project": "IntentGuard AI",
            "finding_id": raw.get("finding_id"),
            "provider": _clean_provider(raw.get("provider")),
            "resource_type": raw.get("resource_type"),
            "classification": cspm_result,
            "risk_assessment": risk_result,
        }

"""Strict request models matching the handoff model and retrieval contracts."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class FindingInput(StrictModel):
    provider: str = Field(min_length=1, max_length=80)
    service: str = Field(min_length=1, max_length=160)
    resource_type: str = Field(min_length=1, max_length=160)
    finding_id: str | None = Field(default=None, max_length=128)
    resource_id: str | None = Field(default=None, max_length=1024)
    environment: str | None = Field(default=None, max_length=80)
    finding_title: str | None = Field(default=None, max_length=1000)
    finding_description: str | None = Field(default=None, max_length=10000)
    observed_pattern: str | None = Field(default=None, max_length=4000)
    evidence: dict[str, Any] = Field(default_factory=dict, max_length=100)
    public_access: bool | None = None
    internet_accessible: bool | None = None
    encryption_enabled: bool | None = None
    logging_enabled: bool | None = None
    mfa_enforced: bool | None = None
    least_privilege_enforced: bool | None = None
    sensitive_data_present: bool | None = None
    production_environment: bool | None = None
    exploitability_1_to_5: int | None = Field(default=None, ge=1, le=5)
    asset_criticality_1_to_5: int | None = Field(default=None, ge=1, le=5)
    attack_path_reachable: bool | None = None
    finding_category: str | None = Field(default=None, max_length=160)
    internet_facing: bool | None = None
    privilege_level: str | None = Field(default=None, max_length=80)
    data_sensitivity_1_to_5: int | None = Field(default=None, ge=1, le=5)
    backup_enabled: bool | None = None


class IAMProfileInput(StrictModel):
    num_statements: int | None = Field(default=None, ge=0, le=10000)
    num_allow: int | None = Field(default=None, ge=0, le=10000)
    num_deny: int | None = Field(default=None, ge=0, le=10000)
    has_wildcard_action: bool | None = None
    has_wildcard_resource: bool | None = None
    has_full_admin: bool | None = None
    has_public_principal: bool | None = None
    has_passrole_wildcard: bool | None = None
    priv_esc_action_count: int | None = Field(default=None, ge=0, le=10000)
    has_mfa_condition: bool | None = None
    has_ip_condition: bool | None = None
    has_encryption_condition: bool | None = None
    num_conditions: int | None = Field(default=None, ge=0, le=10000)
    uses_notaction: bool | None = None
    total_action_count: int | None = Field(default=None, ge=0, le=10000)
    cross_account_trust: bool | None = None
    mfa_enabled: bool | None = None
    access_key_age_days: int | None = Field(default=None, ge=0, le=36500)
    is_prod: bool | None = None


class IAMInput(StrictModel):
    entity_type: str = Field(min_length=1, max_length=80)
    environment: str = Field(min_length=1, max_length=80)
    profile: IAMProfileInput = Field(default_factory=IAMProfileInput)


class RetrievalInput(FindingInput):
    top_k: int = Field(default=5, ge=1, le=20)


class RemediationProposalInput(FindingInput):
    user_message: str = Field(default="", max_length=4000)
    top_k: int = Field(default=5, ge=1, le=20)


class FindingAnalysisInput(StrictModel):
    iam_profile: IAMInput | None = None


class FindingExplanationInput(StrictModel):
    question: str = Field(default="Explain this finding and recommend safe next steps.", min_length=1, max_length=4000)
    top_k: int = Field(default=5, ge=1, le=20)


class AssistantChatInput(StrictModel):
    session_id: str | None = Field(default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    message: str = Field(min_length=1, max_length=4000)
    finding: FindingInput | None = None
    provider: str | None = Field(default=None, max_length=80)
    category: str | None = Field(default=None, max_length=160)
    top_k: int = Field(default=5, ge=1, le=20)


class AssistantClearInput(StrictModel):
    session_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")



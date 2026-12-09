"""Normalized MySQL-compatible domain model for the approved Phase 2 ER design."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..base import Base, TimestampMixin, UUIDPrimaryKeyMixin, utc_now


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"
    issuer: Mapped[str] = mapped_column(String(255), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(254))
    display_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str | None] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    roles: Mapped[list["Role"]] = relationship(secondary="user_roles", back_populates="users")
    assigned_incidents: Mapped[list["Incident"]] = relationship(back_populates="assigned_user")
    __table_args__ = (UniqueConstraint("issuer", "subject", name="uq_users_issuer_subject"),)


class Role(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "roles"
    name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255))
    users: Mapped[list[User]] = relationship(secondary="user_roles", back_populates="roles")
    permissions: Mapped[list["Permission"]] = relationship(secondary="role_permissions", back_populates="roles")


class Permission(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "permissions"
    code: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255))
    roles: Mapped[list[Role]] = relationship(secondary="role_permissions", back_populates="permissions")


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"), primary_key=True)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"), primary_key=True)
    permission_id: Mapped[str] = mapped_column(ForeignKey("permissions.id", ondelete="RESTRICT"), primary_key=True)


class CloudProvider(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "cloud_providers"
    code: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False)
    accounts: Mapped[list["CloudAccount"]] = relationship(back_populates="provider")


class CloudAccount(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "cloud_accounts"
    provider_id: Mapped[str] = mapped_column(ForeignKey("cloud_providers.id", ondelete="RESTRICT"), nullable=False, index=True)
    external_account_id: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    environment: Mapped[str | None] = mapped_column(String(80))
    credential_reference: Mapped[str | None] = mapped_column(String(512))
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    provider: Mapped[CloudProvider] = relationship(back_populates="accounts")
    resources: Mapped[list["CloudResource"]] = relationship(back_populates="cloud_account")
    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="cloud_account")
    __table_args__ = (UniqueConstraint("provider_id", "external_account_id", name="uq_cloud_account_provider_external"),)


class CloudResource(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "cloud_resources"
    cloud_account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="RESTRICT"), nullable=False, index=True)
    external_resource_id: Mapped[str] = mapped_column(String(1024), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(160), nullable=False)
    service: Mapped[str | None] = mapped_column(String(160))
    region: Mapped[str | None] = mapped_column(String(120))
    resource_name: Mapped[str | None] = mapped_column(String(512))
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    cloud_account: Mapped[CloudAccount] = relationship(back_populates="resources")
    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="cloud_resource")
    __table_args__ = (UniqueConstraint("cloud_account_id", "external_resource_id", name="uq_resource_account_external"),)


class ScannerRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "scanner_runs"
    cloud_account_id: Mapped[str | None] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="SET NULL"), index=True)
    scanner_type: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    coverage_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_summary: Mapped[str | None] = mapped_column(String(500))
    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="scanner_run")


class SecurityFinding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "security_findings"
    cloud_account_id: Mapped[str] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="RESTRICT"), nullable=False, index=True)
    cloud_resource_id: Mapped[str | None] = mapped_column(ForeignKey("cloud_resources.id", ondelete="SET NULL"), index=True)
    scanner_run_id: Mapped[str | None] = mapped_column(ForeignKey("scanner_runs.id", ondelete="SET NULL"), index=True)
    source_scanner: Mapped[str] = mapped_column(String(80), nullable=False)
    source_finding_id: Mapped[str] = mapped_column(String(512), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    service: Mapped[str | None] = mapped_column(String(160))
    resource_type: Mapped[str | None] = mapped_column(String(160))
    category: Mapped[str] = mapped_column(String(160), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, default="OPEN", index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    evidence_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    recommendation: Mapped[str | None] = mapped_column(Text)
    cloud_account: Mapped[CloudAccount] = relationship(back_populates="findings")
    cloud_resource: Mapped[CloudResource | None] = relationship(back_populates="findings")
    scanner_run: Mapped[ScannerRun | None] = relationship(back_populates="findings")
    history: Mapped[list["FindingHistory"]] = relationship(back_populates="finding")
    recommendations: Mapped[list["RemediationRecommendation"]] = relationship(back_populates="finding")
    __table_args__ = (UniqueConstraint("cloud_account_id", "source_scanner", "source_finding_id", name="uq_finding_source"), Index("ix_finding_account_status_severity", "cloud_account_id", "status", "severity"))


class FindingHistory(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "finding_history"
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), nullable=False, index=True)
    scanner_run_id: Mapped[str | None] = mapped_column(ForeignKey("scanner_runs.id", ondelete="SET NULL"), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(40), nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    finding: Mapped[SecurityFinding] = relationship(back_populates="history")


class AnalysisRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "analysis_runs"
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), nullable=False, index=True)
    request_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(40), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    warnings_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(80))


class MLPrediction(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "ml_predictions"
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), nullable=False, index=True)
    analysis_run_id: Mapped[str | None] = mapped_column(ForeignKey("analysis_runs.id", ondelete="SET NULL"), index=True)
    model_name: Mapped[str] = mapped_column(String(160), nullable=False)
    model_version: Mapped[str | None] = mapped_column(String(80))
    predicted_classification: Mapped[str | None] = mapped_column(String(80))
    predicted_category: Mapped[str | None] = mapped_column(String(160))
    probability: Mapped[float | None] = mapped_column(nullable=True)
    decision_threshold: Mapped[float | None] = mapped_column(nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class RiskAssessment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "risk_assessments"
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), nullable=False, index=True)
    analysis_run_id: Mapped[str | None] = mapped_column(ForeignKey("analysis_runs.id", ondelete="SET NULL"), index=True)
    model_name: Mapped[str] = mapped_column(String(160), nullable=False)
    model_version: Mapped[str | None] = mapped_column(String(80))
    synthetic_risk_score: Mapped[float] = mapped_column(nullable=False)
    scale: Mapped[str] = mapped_column(String(120), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class AssistantConversation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "assistant_conversations"
    owner_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    state_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    messages: Mapped[list["AssistantMessage"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="AssistantMessage.sequence",
        passive_deletes=True,
    )


class AssistantMessage(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "assistant_messages"
    conversation_id: Mapped[str] = mapped_column(
        ForeignKey("assistant_conversations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    conversation: Mapped[AssistantConversation] = relationship(back_populates="messages")
    __table_args__ = (
        UniqueConstraint("conversation_id", "sequence", name="uq_assistant_message_sequence"),
    )


class Incident(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incidents"
    incident_number: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    priority: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    assigned_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    resolution_notes: Mapped[str | None] = mapped_column(Text)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    assigned_user: Mapped[User | None] = relationship(back_populates="assigned_incidents")
    findings: Mapped[list[SecurityFinding]] = relationship(secondary="incident_findings")
    comments: Mapped[list["IncidentComment"]] = relationship(back_populates="incident")
    events: Mapped[list["IncidentEvent"]] = relationship(back_populates="incident")


class IncidentFinding(Base):
    __tablename__ = "incident_findings"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), primary_key=True)


class IncidentComment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incident_comments"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False, index=True)
    author_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    incident: Mapped[Incident] = relationship(back_populates="comments")


class IncidentEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incident_events"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    incident: Mapped[Incident] = relationship(back_populates="events")


class RemediationRecommendation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "remediation_recommendations"
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="RESTRICT"), nullable=False, index=True)
    knowledge_base_id: Mapped[str | None] = mapped_column(String(120), index=True)
    recommendation_text: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(40), nullable=False, default="PROPOSED", index=True)
    retrieval_metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    finding: Mapped[SecurityFinding] = relationship(back_populates="recommendations")
    alternatives: Mapped[list["RemediationAlternative"]] = relationship(back_populates="recommendation")


class RemediationAlternative(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "remediation_alternatives"
    recommendation_id: Mapped[str] = mapped_column(ForeignKey("remediation_recommendations.id", ondelete="RESTRICT"), nullable=False, index=True)
    alternative_key: Mapped[str] = mapped_column(String(120), nullable=False)
    plan_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    comparison_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    rank: Mapped[int | None] = mapped_column(Integer)
    recommendation: Mapped[RemediationRecommendation] = relationship(back_populates="alternatives")
    approvals: Mapped[list["ApprovalRequest"]] = relationship(back_populates="alternative")
    __table_args__ = (UniqueConstraint("recommendation_id", "alternative_key", name="uq_recommendation_alternative"),)


class RemediationValidation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "remediation_validations"
    alternative_id: Mapped[str] = mapped_column(ForeignKey("remediation_alternatives.id", ondelete="RESTRICT"), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    reasons_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    plan_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class ApprovalRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "approval_requests"
    alternative_id: Mapped[str] = mapped_column(ForeignKey("remediation_alternatives.id", ondelete="RESTRICT"), nullable=False, index=True)
    requester_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    status: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    plan_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    alternative: Mapped[RemediationAlternative] = relationship(back_populates="approvals")
    decisions: Mapped[list["ApprovalDecision"]] = relationship(back_populates="approval_request")
    execution_jobs: Mapped[list["ExecutionJob"]] = relationship(back_populates="approval_request")


class ApprovalDecision(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "approval_decisions"
    approval_request_id: Mapped[str] = mapped_column(ForeignKey("approval_requests.id", ondelete="RESTRICT"), nullable=False, index=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    decision: Mapped[str] = mapped_column(String(40), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    approval_request: Mapped[ApprovalRequest] = relationship(back_populates="decisions")


class ExecutionJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "execution_jobs"
    approval_request_id: Mapped[str] = mapped_column(ForeignKey("approval_requests.id", ondelete="RESTRICT"), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    job_payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A claim is durable and intentionally separate from the idempotency key.  It
    # lets a later process distinguish a safely retryable failure from an
    # interrupted/uncertain provider attempt.
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    claim_token: Mapped[str | None] = mapped_column(String(64), index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    approval_request: Mapped[ApprovalRequest] = relationship(back_populates="execution_jobs")
    recovery_snapshots: Mapped[list["RecoverySnapshot"]] = relationship(back_populates="execution_job")


class RecoverySnapshot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "recovery_snapshots"
    execution_job_id: Mapped[str] = mapped_column(ForeignKey("execution_jobs.id", ondelete="RESTRICT"), nullable=False, index=True)
    snapshot_reference: Mapped[str | None] = mapped_column(String(512))
    integrity_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    redacted_payload_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    execution_job: Mapped[ExecutionJob] = relationship(back_populates="recovery_snapshots")


class AuditEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "audit_events"
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action: Mapped[str] = mapped_column(String(160), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(120), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    previous_hash: Mapped[str | None] = mapped_column(String(128))
    event_hash: Mapped[str | None] = mapped_column(String(128), index=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    __table_args__ = (Index("ix_audit_entity_time", "entity_type", "entity_id", "event_at"),)

"""Focused repositories; route handlers never contain SQL."""
from sqlalchemy import select
from sqlalchemy.orm import Session
from .models.domain import ApprovalRequest, AuditEvent, CloudAccount, CloudResource, Incident, MLPrediction, RemediationRecommendation, RiskAssessment, SecurityFinding, User
class UserRepository:
    def __init__(self, session: Session): self.session = session
    def by_identity(self, issuer: str, subject: str) -> User | None: return self.session.scalar(select(User).where(User.issuer == issuer, User.subject == subject))
class CloudRepository:
    def __init__(self, session: Session): self.session = session
    def account(self, value: str) -> CloudAccount | None: return self.session.get(CloudAccount, value)
    def resource(self, value: str) -> CloudResource | None: return self.session.get(CloudResource, value)
class FindingRepository:
    def __init__(self, session: Session): self.session = session
    def create(self, value: SecurityFinding) -> SecurityFinding: self.session.add(value); self.session.flush(); return value
    def get(self, value: str) -> SecurityFinding | None: return self.session.get(SecurityFinding, value)
    def set_status(self, value: SecurityFinding, status: str) -> SecurityFinding: value.status = status; self.session.flush(); return value
    def page(self, status: str | None = None, severity: str | None = None, offset: int = 0, limit: int = 50) -> list[SecurityFinding]:
        statement = select(SecurityFinding)
        if status: statement = statement.where(SecurityFinding.status == status)
        if severity: statement = statement.where(SecurityFinding.severity == severity)
        return list(self.session.scalars(statement.order_by(SecurityFinding.detected_at.desc()).offset(offset).limit(limit)))
class AnalysisRepository:
    def __init__(self, session: Session): self.session = session
    def add_prediction(self, value: MLPrediction) -> MLPrediction: self.session.add(value); self.session.flush(); return value
    def add_risk(self, value: RiskAssessment) -> RiskAssessment: self.session.add(value); self.session.flush(); return value
class IncidentRepository:
    def __init__(self, session: Session): self.session = session
    def create(self, value: Incident) -> Incident: self.session.add(value); self.session.flush(); return value
    def update_status(self, value: Incident, status: str, notes: str | None = None) -> Incident:
        value.status = status
        if notes is not None: value.resolution_notes = notes
        self.session.flush(); return value
class RemediationRepository:
    def __init__(self, session: Session): self.session = session
    def add(self, value: RemediationRecommendation) -> RemediationRecommendation: self.session.add(value); self.session.flush(); return value
class ApprovalRepository:
    def __init__(self, session: Session): self.session = session
    def add(self, value: ApprovalRequest) -> ApprovalRequest: self.session.add(value); self.session.flush(); return value
class AuditRepository:
    def __init__(self, session: Session): self.session = session
    def add(self, value: AuditEvent) -> AuditEvent: self.session.add(value); self.session.flush(); return value

"""Transaction-aware persistence coordination; business APIs arrive in later phases."""
from sqlalchemy.orm import Session
from .repositories import ApprovalRepository, AuditRepository, FindingRepository, IncidentRepository
class DatabaseService:
    def __init__(self, session: Session):
        self.session = session; self.findings = FindingRepository(session); self.incidents = IncidentRepository(session); self.approvals = ApprovalRepository(session); self.audit = AuditRepository(session)
    def commit(self) -> None: self.session.commit()
    def rollback(self) -> None: self.session.rollback()

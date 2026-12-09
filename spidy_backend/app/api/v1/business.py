"""Database-backed Phase 6 business APIs; no cloud mutations or fabricated scans."""
from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from ..deps import get_db
from ..auth_deps import current_user, require_roles
from ...core.security import hash_password, issue_token, verify_password
from ...db.models.domain import *
from ...aiml.handoff.spidy_safety_policy import validate_remediation_plan
from ...aiml.finding_analysis_service import (
    FindingAnalysisError,
    analyze_existing_finding as run_finding_analysis,
    finding_owner_key,
)

router=APIRouter(tags=["business"])
class Register(BaseModel): model_config=ConfigDict(extra="forbid"); email:str=Field(max_length=254); password:str=Field(min_length=12,max_length=256); display_name:str|None=Field(None,max_length=200)
class Login(BaseModel): model_config=ConfigDict(extra="forbid"); email:str; password:str
class AccountIn(BaseModel): model_config=ConfigDict(extra="forbid"); provider:str=Field(pattern="^(AWS|AZURE|GCP)$"); external_account_id:str=Field(min_length=1,max_length=255); display_name:str=Field(min_length=1,max_length=255); environment:str|None=None; credential_reference:str|None=None; metadata:dict=Field(default_factory=dict)
class FindingStatus(BaseModel): model_config=ConfigDict(extra="forbid"); status:str=Field(pattern="^(OPEN|ACKNOWLEDGED|RESOLVED|SUPPRESSED)$")
class IncidentIn(BaseModel): model_config=ConfigDict(extra="forbid"); title:str=Field(min_length=1,max_length=500); priority:str=Field(pattern="^P[1-4]$"); severity:str=Field(pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$"); finding_ids:list[str]=Field(min_length=1)
class IncidentUpdate(BaseModel): model_config=ConfigDict(extra="forbid"); status:str|None=None; title:str|None=Field(None,max_length=500); priority:str|None=None; resolution_notes:str|None=Field(None,max_length=10000)
class CommentIn(BaseModel): model_config=ConfigDict(extra="forbid"); body:str=Field(min_length=1,max_length=10000)
class ScanIn(BaseModel): model_config=ConfigDict(extra="forbid"); cloud_account_id:str; scanner_type:str=Field(pattern="^(iam|data|network)$")
class AccountPatch(BaseModel): model_config=ConfigDict(extra="forbid"); display_name:str|None=None; environment:str|None=None; metadata:dict|None=None
class RemediationIn(BaseModel): model_config=ConfigDict(extra="forbid"); finding_id:str; recommendation_text:str|None=Field(None,max_length=10000); plan:dict=Field(default_factory=dict)
class ApprovalIn(BaseModel): model_config=ConfigDict(extra="forbid"); remediation_id:str; expires_in_hours:int=Field(default=24,ge=1,le=168)
class DecisionIn(BaseModel): model_config=ConfigDict(extra="forbid"); reason:str|None=Field(None,max_length=4000)
def out(obj):
    return {c.name:getattr(obj,c.name) for c in obj.__table__.columns if c.name not in {"password_hash","credential_reference"}}
def _audit_digest(record):
    payload = {
        "previous_hash": record.previous_hash,
        "actor_user_id": record.actor_user_id,
        "action": record.action,
        "entity_type": record.entity_type,
        "entity_id": record.entity_id,
        "correlation_id": record.correlation_id,
        "event_at": record.event_at.isoformat(),
        "metadata_json": record.metadata_json,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def _verify_audit_chain(db):
    previous_hash = "GENESIS"
    records = db.scalars(select(AuditEvent).order_by(AuditEvent.event_at, AuditEvent.id))
    for record in records:
        if record.previous_hash != previous_hash or record.event_hash != _audit_digest(record):
            return False
        previous_hash = record.event_hash
    return True

def event(db, actor, action, entity, *, metadata=None, correlation_id="api"):
    db.flush()
    previous = db.scalar(
        select(AuditEvent)
        .order_by(AuditEvent.event_at.desc(), AuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    record = AuditEvent(
        actor_user_id=actor.id if actor else None,
        action=action,
        entity_type=entity.__tablename__,
        entity_id=entity.id,
        correlation_id=correlation_id,
        event_at=datetime.now(timezone.utc).replace(tzinfo=None),
        previous_hash=previous.event_hash if previous else "GENESIS",
        metadata_json=dict(metadata or {}),
    )
    record.event_hash = _audit_digest(record)
    db.add(record)
    db.flush()
def _plan_fingerprint(plan):
    try:
        canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        raise HTTPException(422, "Remediation plan must contain finite JSON values.") from None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def _latest_validation(db, alternative):
    return db.scalar(
        select(RemediationValidation)
        .where(RemediationValidation.alternative_id == alternative.id)
        .order_by(RemediationValidation.created_at.desc())
        .limit(1)
    )

def _require_current_eligible_validation(db, alternative):
    validation = _latest_validation(db, alternative)
    fingerprint = _plan_fingerprint(alternative.plan_json)
    if (
        validation is None
        or validation.decision != "ELIGIBLE_FOR_APPROVAL"
        or validation.plan_fingerprint != fingerprint
    ):
        raise HTTPException(409, "The current remediation plan has no matching approval-eligible validation.")
    return validation
@router.post("/auth/register",status_code=201)
def register(body:Register,request:Request,db:Session=Depends(get_db)):
    if not request.app.state.settings.registration_enabled:
        raise HTTPException(403,"Public registration is disabled.")
    if db.scalar(select(User).where(User.email==body.email.lower())): raise HTTPException(409,"Registration could not be completed.")
    user=User(issuer="local",subject="local:"+body.email.lower(),email=body.email.lower(),display_name=body.display_name,password_hash=hash_password(body.password)); db.add(user); db.commit(); return out(user)
@router.post("/auth/login")
def login(body:Login,request:Request,db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==body.email.lower()))
    if not user or not user.is_active or not verify_password(body.password,user.password_hash): raise HTTPException(401,"Invalid credentials.")
    try: token=issue_token(user.id,request.app.state.settings)
    except RuntimeError: raise HTTPException(503,"Token signing is not configured.")
    return {"access_token":token,"token_type":"bearer"}
@router.get("/auth/me")
def me(user:User=Depends(current_user)): return {**out(user),"roles":[r.name for r in user.roles]}
@router.get("/roles")
def roles(db:Session=Depends(get_db),_:User=Depends(require_roles("Admin"))): return [out(x) for x in db.scalars(select(Role).order_by(Role.name))]
@router.get("/cloud-accounts")
def accounts(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(CloudAccount))]
@router.post("/cloud-accounts",status_code=201)
def add_account(body:AccountIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst"))):
    provider=db.scalar(select(CloudProvider).where(CloudProvider.code==body.provider))
    if not provider: provider=CloudProvider(code=body.provider,display_name=body.provider); db.add(provider); db.flush()
    account_metadata={**body.metadata,"_owner_key":f"user:{user.id}"}
    account=CloudAccount(provider_id=provider.id,external_account_id=body.external_account_id,display_name=body.display_name,environment=body.environment,credential_reference=body.credential_reference,metadata_json=account_metadata); db.add(account); event(db,user,"cloud_account.created",account); db.commit(); return out(account)
@router.get("/cloud-accounts/{account_id}")
def account(account_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(CloudAccount,account_id)
    if not x: raise HTTPException(404,"Cloud account not found.")
    return out(x)
@router.patch("/cloud-accounts/{account_id}")
def patch_account(account_id:str,body:AccountPatch,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst"))):
    x=db.get(CloudAccount,account_id)
    if not x: raise HTTPException(404,"Cloud account not found.")
    values=body.model_dump(exclude_none=True)
    if "metadata" in values:
        existing=dict(x.metadata_json or {})
        owner_key=existing.get("_owner_key")
        existing.update(values["metadata"])
        if owner_key:
            existing["_owner_key"]=owner_key
        x.metadata_json=existing
        values.pop("metadata")
    for k,v in values.items(): setattr(x,k,v)
    event(db,user,"cloud_account.updated",x); db.commit(); return out(x)
@router.delete("/cloud-accounts/{account_id}",status_code=204)
def disconnect_account(account_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin"))):
    x=db.get(CloudAccount,account_id)
    if not x: raise HTTPException(404,"Cloud account not found.")
    x.credential_reference=None; x.metadata_json={**x.metadata_json,"connection_status":"DISCONNECTED"}; event(db,user,"cloud_account.disconnected",x); db.commit()
@router.post("/cloud-accounts/{account_id}/validate")
def validate_account(account_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst"))):
    x=db.get(CloudAccount,account_id)
    if not x: raise HTTPException(404,"Cloud account not found.")
    # Credential references are deliberately not dereferenced from the API layer.
    x.metadata_json={**x.metadata_json,"connection_status":"UNVERIFIED","last_validation":"not_run"}; event(db,user,"cloud_account.validation_recorded",x); db.commit(); return {"account_id":x.id,"status":"UNVERIFIED","detail":"Live provider validation requires a configured read-only connector."}
@router.get("/cloud-accounts/{account_id}/status")
def account_status(account_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(CloudAccount,account_id)
    if not x: raise HTTPException(404,"Cloud account not found.")
    return {"account_id":x.id,"status":x.metadata_json.get("connection_status","UNVERIFIED")}
@router.get("/resources")
def resources(cloud_account_id:str|None=None,region:str|None=None,resource_type:str|None=None,search:str|None=None,offset:int=0,limit:int=50,db:Session=Depends(get_db),_:User=Depends(current_user)):
    if offset<0 or not 1<=limit<=100: raise HTTPException(422,"Invalid pagination.")
    q=select(CloudResource)
    if cloud_account_id:q=q.where(CloudResource.cloud_account_id==cloud_account_id)
    if region:q=q.where(CloudResource.region==region)
    if resource_type:q=q.where(CloudResource.resource_type==resource_type)
    if search:q=q.where((CloudResource.resource_name.ilike(f"%{search}%"))|(CloudResource.external_resource_id.ilike(f"%{search}%")))
    return {"items":[out(x) for x in db.scalars(q.offset(offset).limit(limit))],"offset":offset,"limit":limit}
@router.get("/resources/{resource_id}")
def resource(resource_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(CloudResource,resource_id)
    if not x: raise HTTPException(404,"Resource not found.")
    return {**out(x),"finding_ids":[f.id for f in x.findings]}
@router.get("/findings")
def findings(status:str|None=None,severity:str|None=None,offset:int=0,limit:int=50,db:Session=Depends(get_db),_:User=Depends(current_user)):
    if offset<0 or not 1<=limit<=100: raise HTTPException(422,"Invalid pagination.")
    q=select(SecurityFinding)
    if status:q=q.where(SecurityFinding.status==status)
    if severity:q=q.where(SecurityFinding.severity==severity)
    return {"items":[out(x) for x in db.scalars(q.order_by(SecurityFinding.detected_at.desc()).offset(offset).limit(limit))],"offset":offset,"limit":limit}
@router.get("/findings/{finding_id}")
def finding(finding_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(SecurityFinding,finding_id)
    if not x: raise HTTPException(404,"Finding not found.")
    return out(x)
@router.patch("/findings/{finding_id}/status")
def finding_status(finding_id:str,body:FindingStatus,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    x=db.get(SecurityFinding,finding_id)
    if not x: raise HTTPException(404,"Finding not found.")
    x.status=body.status; event(db,user,"finding.status_changed",x); db.commit(); return out(x)
@router.post("/incidents",status_code=201)
def create_incident(body:IncidentIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    linked=list(db.scalars(select(SecurityFinding).where(SecurityFinding.id.in_(body.finding_ids))))
    if len(linked)!=len(set(body.finding_ids)): raise HTTPException(404,"One or more findings were not found.")
    incident=Incident(incident_number="INC-"+datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f"),title=body.title,priority=body.priority,severity=body.severity,status="OPEN",findings=linked); db.add(incident); event(db,user,"incident.created",incident); db.commit(); return out(incident)
@router.get("/incidents")
def incidents(status:str|None=None,db:Session=Depends(get_db),_:User=Depends(current_user)):
    q=select(Incident); q=q.where(Incident.status==status) if status else q; return [out(x) for x in db.scalars(q.order_by(Incident.created_at.desc()))]
@router.get("/incidents/{incident_id}")
def incident(incident_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(Incident,incident_id)
    if not x: raise HTTPException(404,"Incident not found.")
    return {**out(x),"finding_ids":[f.id for f in x.findings]}
@router.patch("/incidents/{incident_id}")
def update_incident(incident_id:str,body:IncidentUpdate,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    x=db.get(Incident,incident_id)
    if not x: raise HTTPException(404,"Incident not found.")
    if body.status and body.status not in {"OPEN","IN_PROGRESS","RESOLVED","CLOSED"}: raise HTTPException(422,"Invalid incident status.")
    for key,value in body.model_dump(exclude_none=True).items(): setattr(x,key,value)
    event(db,user,"incident.updated",x); db.commit(); return out(x)
@router.post("/incidents/{incident_id}/comments",status_code=201)
def comment(incident_id:str,body:CommentIn,db:Session=Depends(get_db),user:User=Depends(current_user)):
    if not db.get(Incident,incident_id): raise HTTPException(404,"Incident not found.")
    x=IncidentComment(incident_id=incident_id,author_user_id=user.id,body=body.body); db.add(x); db.commit(); return out(x)
@router.post("/scans",status_code=202)
def queue_scan(body:ScanIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst"))):
    if not db.get(CloudAccount,body.cloud_account_id): raise HTTPException(404,"Cloud account not found.")
    active=db.scalar(select(ScannerRun).where(ScannerRun.cloud_account_id==body.cloud_account_id,ScannerRun.scanner_type==body.scanner_type,ScannerRun.status.in_(["QUEUED","RUNNING"])))
    if active: raise HTTPException(409,"A matching scan is already active.")
    run=ScannerRun(cloud_account_id=body.cloud_account_id,scanner_type=body.scanner_type,status="QUEUED"); db.add(run); event(db,user,"scan.queued",run); db.commit(); return out(run)
@router.get("/scans")
def scans(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(ScannerRun).order_by(ScannerRun.started_at.desc()))]
@router.get("/scans/{scan_id}")
def scan(scan_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(ScannerRun,scan_id)
    if not x: raise HTTPException(404,"Scan not found.")
    return out(x)
@router.get("/scans/{scan_id}/results")
def scan_results(scan_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(ScannerRun,scan_id)
    if not x: raise HTTPException(404,"Scan not found.")
    return {"scan":out(x),"findings":[out(f) for f in x.findings]}
@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst"))):
    x=db.get(ScannerRun,scan_id)
    if not x: raise HTTPException(404,"Scan not found.")
    if x.status!="QUEUED": raise HTTPException(409,"Only queued scans can be cancelled.")
    x.status="CANCELLED"; x.completed_at=datetime.now(timezone.utc); event(db,user,"scan.cancelled",x); db.commit(); return out(x)
@router.get("/dashboard/overview")
def overview(db:Session=Depends(get_db),_:User=Depends(current_user)):
    return {"findings_total":db.scalar(select(func.count()).select_from(SecurityFinding)) or 0,"open_incidents":db.scalar(select(func.count()).select_from(Incident).where(Incident.status!="CLOSED")) or 0,"severity_distribution":dict(db.execute(select(SecurityFinding.severity,func.count()).group_by(SecurityFinding.severity)).all())}
@router.get("/dashboard/findings-trend")
def findings_trend(start:datetime|None=None,end:datetime|None=None,db:Session=Depends(get_db),_:User=Depends(current_user)):
    q=select(func.date(SecurityFinding.detected_at),func.count()).group_by(func.date(SecurityFinding.detected_at)).order_by(func.date(SecurityFinding.detected_at))
    if start:q=q.where(SecurityFinding.detected_at>=start)
    if end:q=q.where(SecurityFinding.detected_at<=end)
    return [{"date":str(day),"count":count} for day,count in db.execute(q).all()]
@router.get("/dashboard/provider-summary")
def provider_summary(db:Session=Depends(get_db),_:User=Depends(current_user)):
    q=select(CloudProvider.code,func.count(CloudAccount.id),func.count(SecurityFinding.id)).join(CloudAccount,CloudAccount.provider_id==CloudProvider.id,isouter=True).join(SecurityFinding,SecurityFinding.cloud_account_id==CloudAccount.id,isouter=True).group_by(CloudProvider.code)
    return [{"provider":p,"accounts":a,"findings":f} for p,a,f in db.execute(q).all()]
@router.get("/audit-logs")
def audit(action:str|None=None,entity_type:str|None=None,offset:int=0,limit:int=100,db:Session=Depends(get_db),_:User=Depends(require_roles("Admin"))):
    q=select(AuditEvent)
    if action:q=q.where(AuditEvent.action==action)
    if entity_type:q=q.where(AuditEvent.entity_type==entity_type)
    return {"items":[out(x) for x in db.scalars(q.order_by(AuditEvent.event_at.desc()).offset(offset).limit(min(limit,100)))],"offset":offset,"limit":min(limit,100)}
@router.get("/audit-logs/{event_id}")
def audit_detail(event_id:str,db:Session=Depends(get_db),_:User=Depends(require_roles("Admin"))):
    x=db.get(AuditEvent,event_id)
    if not x: raise HTTPException(404,"Audit event not found.")
    return out(x)
@router.post("/remediations",status_code=201)
def remediation(body:RemediationIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    if not db.get(SecurityFinding,body.finding_id): raise HTTPException(404,"Finding not found.")
    r=RemediationRecommendation(finding_id=body.finding_id,recommendation_text=body.recommendation_text,status="PROPOSED",retrieval_metadata_json={"source":"manual_or_future_aiml"}); db.add(r); db.flush()
    alt=RemediationAlternative(recommendation_id=r.id,alternative_key="PRIMARY",plan_json=body.plan,comparison_json={}); db.add(alt); event(db,user,"remediation.created",r); db.commit(); return {**out(r),"alternative_id":alt.id}
@router.get("/remediations")
def remediations(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(RemediationRecommendation).order_by(RemediationRecommendation.created_at.desc()))]
@router.get("/remediations/{remediation_id}")
def remediation_detail(remediation_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    r=db.get(RemediationRecommendation,remediation_id)
    if not r: raise HTTPException(404,"Remediation not found.")
    return {**out(r),"alternatives":[out(a) for a in r.alternatives]}
@router.post("/remediations/{remediation_id}/validate")
def validate_remediation(remediation_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    r=db.get(RemediationRecommendation,remediation_id)
    if not r or not r.alternatives: raise HTTPException(404,"Remediation not found.")
    a=r.alternatives[0]
    account = r.finding.cloud_account
    resource = r.finding.cloud_resource
    try:
        policy_result = validate_remediation_plan(
            a.plan_json,
            comparison=a.plan_json.get("comparison"),
            context={
                "provider": account.provider.code if account and account.provider else None,
                "resource_id": resource.external_resource_id if resource else None,
                "environment": account.environment if account else None,
            },
        )
    except (TypeError, ValueError):
        raise HTTPException(422, "Remediation plan could not be validated.") from None
    decision = policy_result["decision"]
    reasons = [*policy_result["errors"], *policy_result["warnings"]]
    v=RemediationValidation(
        alternative_id=a.id,
        decision=decision,
        reasons_json=reasons,
        plan_fingerprint=_plan_fingerprint(a.plan_json),
    )
    db.add(v)
    r.status = "VALIDATED" if decision == "ELIGIBLE_FOR_APPROVAL" else decision
    event(db,user,"remediation.validated",r)
    db.commit()
    return {**out(v),"checks":policy_result["checks"],"approval_required":True,"execution_allowed":False,"execution_status":"not_executed"}
@router.post("/remediations/{remediation_id}/dry-run",status_code=202)
def dry_run(remediation_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Incident Responder"))):
    r=db.get(RemediationRecommendation,remediation_id)
    if not r: raise HTTPException(404,"Remediation not found.")
    return {"remediation_id":r.id,"status":"DISABLED","detail":"The offline handoff is dry-run-only. No execution job was created and cloud execution remains disabled.","execution_allowed":False,"cloud_changes_performed":False}
@router.post("/approval-requests",status_code=201)
def approval(body:ApprovalIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    r=db.get(RemediationRecommendation,body.remediation_id)
    if not r or not r.alternatives: raise HTTPException(404,"Remediation not found.")
    a=r.alternatives[0]
    validation = _require_current_eligible_validation(db, a)
    x=ApprovalRequest(alternative_id=a.id,requester_user_id=user.id,status="PENDING",plan_fingerprint=validation.plan_fingerprint,expires_at=datetime.now(timezone.utc)+timedelta(hours=body.expires_in_hours)); db.add(x); event(db,user,"approval.requested",x); db.commit(); return out(x)
@router.get("/approval-requests")
def approvals(status:str|None=None,db:Session=Depends(get_db),_:User=Depends(current_user)):
    q=select(ApprovalRequest); q=q.where(ApprovalRequest.status==status) if status else q; return [out(x) for x in db.scalars(q.order_by(ApprovalRequest.created_at.desc()))]
@router.get("/approval-requests/{request_id}")
def approval_detail(request_id:str,db:Session=Depends(get_db),_:User=Depends(current_user)):
    x=db.get(ApprovalRequest,request_id)
    if not x: raise HTTPException(404,"Approval request not found.")
    return {**out(x),"decisions":[out(d) for d in x.decisions]}
@router.post("/approval-requests/{request_id}/{decision}")
def decide(request_id:str,decision:str,body:DecisionIn,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin"))):
    if decision not in {"approve","reject"}: raise HTTPException(404,"Not found.")
    x=db.get(ApprovalRequest,request_id)
    if not x: raise HTTPException(404,"Approval request not found.")
    expires_at = x.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if x.status!="PENDING" or expires_at<datetime.now(timezone.utc): raise HTTPException(409,"Approval request is no longer pending.")
    if x.requester_user_id==user.id: raise HTTPException(403,"Requesters cannot approve their own request.")
    if not x.alternative or x.plan_fingerprint != _plan_fingerprint(x.alternative.plan_json):
        raise HTTPException(409,"The approved plan has changed since this request was created.")
    _require_current_eligible_validation(db, x.alternative)
    x.status="APPROVED" if decision=="approve" else "REJECTED"; d=ApprovalDecision(approval_request_id=x.id,reviewer_user_id=user.id,decision=x.status,reason=body.reason); db.add(d); event(db,user,"approval."+decision,x); db.commit(); return {**out(x),"decision":out(d)}
@router.get("/dashboard/severity-distribution")
def severity_distribution(db:Session=Depends(get_db),_:User=Depends(current_user)): return dict(db.execute(select(SecurityFinding.severity,func.count()).group_by(SecurityFinding.severity)).all())
@router.get("/dashboard/recent-scans")
def recent_scans(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(ScannerRun).order_by(ScannerRun.started_at.desc()).limit(10))]
@router.get("/dashboard/recent-incidents")
def recent_incidents(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(10))]
@router.get("/dashboard/pending-approvals")
def pending_approvals(db:Session=Depends(get_db),_:User=Depends(current_user)): return [out(x) for x in db.scalars(select(ApprovalRequest).where(ApprovalRequest.status=="PENDING"))]
@router.post("/incidents/{incident_id}/analyze",status_code=202)
def analyze_incident(incident_id:str,request:Request,db:Session=Depends(get_db),user:User=Depends(require_roles("Admin","Security Analyst","Incident Responder"))):
    incident=db.get(Incident,incident_id)
    if not incident: raise HTTPException(404,"Incident not found.")
    if not incident.findings: raise HTTPException(409,"Incident has no finding available for analysis.")
    finding=incident.findings[0]
    owner_key=finding_owner_key(finding.cloud_account)
    if not owner_key or owner_key != f"user:{user.id}":
        raise HTTPException(404,"Incident finding not found.")
    try:
        result=run_finding_analysis(
            db,
            finding,
            request.app.state.aiml,
            request.headers.get("X-Request-ID","api"),
        )
        db.commit()
        return {"analysis_run":result["analysis_run"],"available":result["processing_status"]!="UNAVAILABLE","result":result}
    except FindingAnalysisError as exc:
        db.rollback()
        raise HTTPException(exc.status_code,{"code":exc.code,"message":exc.message}) from None
    except Exception:
        db.rollback()
        raise HTTPException(503,"AIML analysis could not be completed.") from None
@router.get("/incidents/{incident_id}/analysis")
def incident_analysis(incident_id:str,db:Session=Depends(get_db),user:User=Depends(current_user)):
    incident=db.get(Incident,incident_id)
    if not incident: raise HTTPException(404,"Incident not found.")
    ids=[
        f.id for f in incident.findings
        if finding_owner_key(f.cloud_account)==f"user:{user.id}"
    ]
    if not ids: raise HTTPException(404,"Incident analysis not found.")
    runs=list(db.scalars(select(AnalysisRun).where(AnalysisRun.finding_id.in_(ids)).order_by(AnalysisRun.started_at.desc()))) if ids else []
    return {"items":[out(x) for x in runs]}

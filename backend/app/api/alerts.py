from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.api.deps import require_api_key
from app.models import Alert, AuditLog, Rule
from app.schemas.alert import AlertDetail, AlertOut, AlertPage, AlertPatch, RuleOut, RulePatch
from app.services import alerts as alert_service
from app.services import triage

router = APIRouter(tags=["alerts"])


@router.get("/alerts", response_model=AlertPage)
def list_alerts(
    severity: list[str] | None = Query(default=None),
    status: list[str] | None = Query(default=None),
    category: list[str] | None = Query(default=None),
    rule_id: list[str] | None = Query(default=None),
    agent_id: str | None = None,
    repository: str | None = None,
    session_id: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    start: datetime | None = Query(default=None, alias="from"),
    end: datetime | None = Query(default=None, alias="to"),
    sort: str = "-risk_score,-created_at",
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
    db: Session = Depends(get_db),
) -> AlertPage:
    try:
        rows, total, next_cursor = alert_service.search(db, alert_service.AlertQuery(
            severity=severity, status=status, category=category, rule_id=rule_id, agent_id=agent_id,
            repository=repository, session_id=session_id, q=q, start=start, end=end, sort=sort,
            limit=limit, cursor=cursor,
        ))
    except alert_service.BadQuery as exc:
        raise HTTPException(400, str(exc)) from None
    return AlertPage(items=[AlertOut.from_row(a) for a in rows], total=total, next_cursor=next_cursor)


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: str, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, f"alert {alert_id} not found")
    return alert_service.detail(db, alert, settings.correlation_window_seconds)


@router.patch("/alerts/{alert_id}", response_model=AlertOut, dependencies=[Depends(require_api_key)])
def patch_alert(alert_id: str, body: AlertPatch, db: Session = Depends(get_db)) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, f"alert {alert_id} not found")
    try:
        triage.update_alert(
            db, alert, actor=f"analyst:{body.actor or 'console'}", status=body.status, disposition=body.disposition,
            assignee=(body.assignee or "").strip(), assignee_set="assignee" in body.model_fields_set,
            reason=body.reason,
        )
    except triage.Conflict as exc:
        db.rollback()
        raise HTTPException(409, str(exc)) from None
    except triage.Invalid as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from None
    db.commit()
    return AlertOut.from_row(alert)


@router.get("/rules", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> list[RuleOut]:
    return alert_service.rule_stats(db, settings.correlation_window_seconds)


@router.get("/rules/{rule_id}", response_model=RuleOut)
def get_rule(rule_id: str, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> RuleOut:
    for rule in alert_service.rule_stats(db, settings.correlation_window_seconds):
        if rule.rule_id == rule_id:
            return rule
    raise HTTPException(404, f"rule {rule_id} not found")


@router.patch("/rules/{rule_id}", response_model=RuleOut, dependencies=[Depends(require_api_key)])
def patch_rule(rule_id: str, body: RulePatch, db: Session = Depends(get_db),
               settings: Settings = Depends(get_settings)) -> RuleOut:
    rule = db.get(Rule, rule_id)
    if rule is None:
        raise HTTPException(404, f"rule {rule_id} not found")
    try:
        triage.toggle_rule(db, rule, enabled=body.enabled, actor=f"analyst:{body.actor or 'console'}",
                           reason=body.reason)
    except triage.Invalid as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from None
    db.commit()
    return get_rule(rule_id, db, settings)


@router.get("/audit")
def list_audit(
    target_type: str | None = None,
    target_id: str | None = None,
    action: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    """Audit trail, newest first, with a chain-integrity check."""
    from app.services.audit import verify_chain

    stmt = select(AuditLog)
    if target_type:
        stmt = stmt.where(AuditLog.target_type == target_type)
    if target_id:
        stmt = stmt.where(AuditLog.target_id == target_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    rows = db.scalars(stmt.order_by(AuditLog.audit_id.desc()).limit(limit)).all()
    ok, bad = verify_chain(db)
    return {
        "items": [{"audit_id": r.audit_id, "timestamp": r.timestamp, "actor": r.actor, "actor_type": r.actor_type,
                   "action": r.action, "target_type": r.target_type, "target_id": r.target_id,
                   "details": r.details, "hash": r.hash} for r in rows],
        "chain_valid": ok,
        "first_invalid": bad,
    }

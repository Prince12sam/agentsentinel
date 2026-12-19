"""Investigations (cases): group related alerts, track tasks and notes (docs/dashboard-design-system.md §4e).

Every change is audited. Case statuses: open → investigating → contained → closed (closed can reopen).
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Alert, AuditLog, Investigation, InvestigationAlert
from app.schemas.alert import AlertOut
from app.services import audit
from app.services.triage import Conflict, Invalid

FP = re.compile(r"\bfp ([0-9a-f]{8})\b")
STATUSES = ("open", "investigating", "contained", "closed")
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_NOTES = 200
MAX_TASKS = 50

# First actions per rule (docs/soc-operating-model.md §6), turned into a checklist.
PLAYBOOK: dict[str, list[str]] = {
    "AS-001": ["Identify the poisoned content (file, issue, URL)", "Remove or neutralise the injected instructions",
               "Check the session for follow-on actions", "Warn other users of the repository"],
    "AS-002": ["Rotate the exposed credential", "Purge it from Git history if committed",
               "Hunt for the fingerprint in other sessions"],
    "AS-003": ["Remove the package", "Check lockfiles and CI caches", "Claim the internal namespace on the public registry",
               "Report the malicious package"],
    "AS-004": ["Isolate the developer host if a reverse shell or persistence is seen",
               "Collect process and network evidence", "Review the agent's shell permissions"],
    "AS-005": ["Block the destination", "Rotate any data that matches a fingerprint",
               "Assess legal / privacy impact if customer data is involved"],
    "AS-006": ["Revert the change", "Restore branch protection and hooks",
               "Require human review for agent PRs touching CI"],
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _linked(db: Session, case_id: str) -> list[Alert]:
    return list(db.scalars(select(Alert).join(InvestigationAlert, InvestigationAlert.alert_id == Alert.alert_id)
                           .where(InvestigationAlert.case_id == case_id)
                           .order_by(Alert.risk_score.desc(), Alert.alert_id)))


def _scope(alerts: list[Alert]) -> dict:
    def uniq(values):
        return sorted({v for v in values if v})
    fps = uniq(m for a in alerts for e in a.evidence or [] for m in FP.findall(e.get("summary", "")))
    return {"agents": uniq(a.agent_id for a in alerts), "sessions": uniq(a.session_id for a in alerts),
            "repositories": uniq(a.repository for a in alerts), "fingerprints": fps}


def _severity(alerts: list[Alert], fallback: str = "low") -> str:
    return max((a.severity for a in alerts), key=lambda s: SEV_RANK.get(s, 0), default=fallback)


def _next_id(db: Session) -> str:
    n = db.scalar(select(func.count()).select_from(Investigation)) or 0
    return f"CASE-{n + 1:04d}"


def summary_row(db: Session, case: Investigation, alerts: list[Alert] | None = None) -> dict:
    alerts = alerts if alerts is not None else _linked(db, case.case_id)
    done = sum(1 for t in case.tasks or [] if t.get("done"))
    return {
        "case_id": case.case_id, "title": case.title, "severity": case.severity, "status": case.status,
        "owner": case.owner, "scope": case.scope or {}, "alert_count": len(alerts),
        "open_alerts": sum(a.status != "resolved" for a in alerts),
        "tasks_done": done, "tasks_total": len(case.tasks or []),
        "created_at": case.created_at, "updated_at": case.updated_at, "closed_at": case.closed_at,
    }


def detail(db: Session, case: Investigation) -> dict:
    alerts = _linked(db, case.case_id)
    history = [{"timestamp": a.timestamp, "actor": a.actor, "action": a.action, "details": a.details}
               for a in db.scalars(select(AuditLog).where(AuditLog.target_type == "investigation",
                                                          AuditLog.target_id == case.case_id)
                                   .order_by(AuditLog.audit_id))]
    return {**summary_row(db, case, alerts), "tasks": case.tasks or [], "notes": case.notes or [],
            "alerts": [AlertOut.from_row(a).model_dump() for a in alerts], "history": history}


def search(db: Session, *, status: list[str] | None = None, owner: str | None = None,
           severity: list[str] | None = None) -> dict:
    stmt = select(Investigation)
    if status:
        stmt = stmt.where(Investigation.status.in_(status))
    if owner:
        stmt = stmt.where(Investigation.owner == owner)
    if severity:
        stmt = stmt.where(Investigation.severity.in_(severity))
    cases = list(db.scalars(stmt.order_by(Investigation.updated_at.desc(), Investigation.case_id.desc())))
    items = [summary_row(db, c) for c in cases]

    every = list(db.scalars(select(Investigation)))
    month_ago = _now() - timedelta(days=30)
    contain_times = []
    for c in every:
        created = _utc(c.created_at)
        for row in db.scalars(select(AuditLog).where(AuditLog.target_type == "investigation",
                                                     AuditLog.target_id == c.case_id,
                                                     AuditLog.action == "case.status_changed")
                              .order_by(AuditLog.audit_id)):
            if row.details.get("to") == "contained":
                contain_times.append((_utc(row.timestamp) - created).total_seconds())
                break
    linked = db.scalar(select(func.count(func.distinct(InvestigationAlert.alert_id)))) or 0
    kpis = {
        "open": sum(c.status == "open" for c in every),
        "investigating": sum(c.status == "investigating" for c in every),
        "contained": sum(c.status == "contained" for c in every),
        "closed_30d": sum(c.status == "closed" and c.closed_at and _utc(c.closed_at) >= month_ago for c in every),
        "avg_time_to_contain_seconds": round(sum(contain_times) / len(contain_times), 1) if contain_times else None,
        "alerts_linked": linked,
    }
    return {"items": items, "kpis": kpis}


def _alerts_by_id(db: Session, alert_ids: list[str]) -> list[Alert]:
    ids = list(dict.fromkeys(alert_ids))
    found = list(db.scalars(select(Alert).where(Alert.alert_id.in_(ids))))
    missing = set(ids) - {a.alert_id for a in found}
    if missing:
        raise Invalid(f"unknown alert(s): {', '.join(sorted(missing))}")
    return found


def create(db: Session, *, title: str | None, alert_ids: list[str], owner: str | None, actor: str) -> Investigation:
    alerts = _alerts_by_id(db, alert_ids) if alert_ids else []
    if not alerts and not title:
        raise Invalid("a case needs a title or at least one alert")
    if not title:
        top = max(alerts, key=lambda a: (SEV_RANK.get(a.severity, 0), a.risk_score))
        title = f"{top.title} · {top.session_id or top.repository or top.agent_id}"
    tasks = []
    for rule_id in dict.fromkeys(a.rule_id for a in sorted(alerts, key=lambda a: -a.risk_score)):
        for text in PLAYBOOK.get(rule_id, []):
            tasks.append({"id": secrets.token_hex(4), "text": text, "rule_id": rule_id, "done": False})
    case = Investigation(case_id=_next_id(db), title=title[:256], severity=_severity(alerts), status="open",
                         owner=owner or None, scope=_scope(alerts), tasks=tasks[:MAX_TASKS], notes=[])
    db.add(case)
    db.flush()
    for a in alerts:
        db.add(InvestigationAlert(case_id=case.case_id, alert_id=a.alert_id))
    audit.record(db, action="case.created", target_type="investigation", target_id=case.case_id, actor=actor,
                 details={"alerts": [a.alert_id for a in alerts], "owner": case.owner})
    db.flush()
    return case


def update(db: Session, case: Investigation, *, actor: str, author: str, status: str | None = None,
           owner: str | None = None, owner_set: bool = False, title: str | None = None,
           add_alert_ids: list[str] | None = None, remove_alert_ids: list[str] | None = None,
           note: str | None = None, add_task: str | None = None, toggle_task: str | None = None,
           reason: str | None = None) -> Investigation:
    now = _now()
    if status and status != case.status:
        if status not in STATUSES:
            raise Invalid(f"status must be one of {', '.join(STATUSES)}")
        if case.status == "closed" and status != "open":
            raise Conflict("a closed case can only be reopened")
        audit.record(db, action="case.status_changed", target_type="investigation", target_id=case.case_id,
                     actor=actor, details={"from": case.status, "to": status, "reason": reason})
        case.status = status
        case.closed_at = now if status == "closed" else None
    if owner_set and (owner or None) != case.owner:
        audit.record(db, action="case.assigned", target_type="investigation", target_id=case.case_id, actor=actor,
                     details={"from": case.owner, "to": owner or None})
        case.owner = owner or None
    if title and title != case.title:
        case.title = title[:256]
    if add_alert_ids or remove_alert_ids:
        existing = {r.alert_id for r in db.scalars(select(InvestigationAlert)
                                                   .where(InvestigationAlert.case_id == case.case_id))}
        added = [a.alert_id for a in _alerts_by_id(db, add_alert_ids or []) if a.alert_id not in existing]
        for alert_id in added:
            db.add(InvestigationAlert(case_id=case.case_id, alert_id=alert_id))
        removed = [i for i in remove_alert_ids or [] if i in existing]
        for alert_id in removed:
            db.delete(db.get(InvestigationAlert, (case.case_id, alert_id)))
        db.flush()
        if added or removed:
            alerts = _linked(db, case.case_id)
            case.scope = _scope(alerts)
            case.severity = _severity(alerts, case.severity)
            audit.record(db, action="case.alerts_changed", target_type="investigation", target_id=case.case_id,
                         actor=actor, details={"added": added, "removed": removed})
    if note and note.strip():
        if len(case.notes or []) >= MAX_NOTES:
            raise Invalid("this case has reached the note limit")
        case.notes = [*(case.notes or []), {"id": secrets.token_hex(4), "author": author, "text": note.strip(),
                                            "at": now.isoformat()}]
        audit.record(db, action="case.note_added", target_type="investigation", target_id=case.case_id, actor=actor,
                     details={"length": len(note.strip())})
    if add_task and add_task.strip():
        if len(case.tasks or []) >= MAX_TASKS:
            raise Invalid("this case has reached the task limit")
        case.tasks = [*(case.tasks or []), {"id": secrets.token_hex(4), "text": add_task.strip()[:300],
                                            "rule_id": None, "done": False}]
    if toggle_task:
        tasks = [dict(t) for t in case.tasks or []]
        task = next((t for t in tasks if t["id"] == toggle_task), None)
        if task is None:
            raise Invalid(f"unknown task {toggle_task}")
        task["done"] = not task["done"]
        task["done_by"] = author if task["done"] else None
        case.tasks = tasks
        audit.record(db, action="case.task_toggled", target_type="investigation", target_id=case.case_id,
                     actor=actor, details={"task": task["text"], "done": task["done"]})
    case.updated_at = now
    db.flush()
    return case

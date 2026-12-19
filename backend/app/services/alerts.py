"""Alert queries for the feed and investigation view."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from app.detection import catalogue
from app.detection import mitre as mitre_catalogue
from app.detection.rules import RULES
from app.models import Alert, AlertEvent, AuditLog, Event, Finding, Response, Rule
from app.schemas.alert import AlertDetail, AlertOut, RuleOut, TimelineItem

SORTABLE = {"risk_score": Alert.risk_score, "created_at": Alert.created_at, "confidence": Alert.confidence,
            "severity": None}
SEVERITY_RANK = case(
    {"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Alert.severity, else_=0
)
DEFAULT_WINDOW = timedelta(days=30)


class BadQuery(ValueError):
    pass


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


@dataclass
class AlertQuery:
    severity: list[str] | None = None
    status: list[str] | None = None
    category: list[str] | None = None
    rule_id: list[str] | None = None
    agent_id: str | None = None
    repository: str | None = None
    session_id: str | None = None
    q: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    sort: str = "-risk_score,-created_at"
    limit: int = 50
    cursor: str | None = None


def _order_by(sort: str):
    cols = []
    for part in sort.split(","):
        part = part.strip()
        if not part:
            continue
        desc = part.startswith("-")
        name = part.lstrip("-+")
        if name not in SORTABLE:
            raise BadQuery(f"cannot sort by {name}; use one of {', '.join(SORTABLE)}")
        col = SEVERITY_RANK if name == "severity" else SORTABLE[name]
        cols.append(col.desc() if desc else col.asc())
    cols.append(Alert.alert_id.desc())
    return cols


def search(db: Session, q: AlertQuery) -> tuple[list[Alert], int, str | None]:
    end = q.end or datetime.now(timezone.utc)
    start = q.start or end - DEFAULT_WINDOW
    conds = [Alert.created_at >= _naive(start), Alert.created_at <= _naive(end)]
    for col, values in ((Alert.severity, q.severity), (Alert.status, q.status), (Alert.category, q.category),
                        (Alert.rule_id, q.rule_id)):
        if values:
            conds.append(col.in_(values))
    if q.agent_id:
        conds.append(Alert.agent_id == q.agent_id)
    if q.repository:
        conds.append(Alert.repository == q.repository)
    if q.session_id:
        conds.append(Alert.session_id == q.session_id)
    if q.q:
        escaped = q.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        conds.append(or_(Alert.title.ilike(like, escape="\\"), Alert.alert_id.ilike(like, escape="\\"),
                         cast(Alert.evidence, String).ilike(like, escape="\\")))

    try:
        offset = int(base64.urlsafe_b64decode(q.cursor + "==").decode()) if q.cursor else 0
    except Exception as exc:  # noqa: BLE001
        raise BadQuery("cursor is invalid") from exc

    total = db.scalar(select(func.count()).select_from(Alert).where(*conds)) or 0
    rows = list(db.scalars(select(Alert).where(*conds).order_by(*_order_by(q.sort)).offset(offset).limit(q.limit)))
    nxt = offset + len(rows)
    next_cursor = base64.urlsafe_b64encode(str(nxt).encode()).decode().rstrip("=") if nxt < total else None
    return rows, total, next_cursor


def _event_summary(e: Event) -> str:
    d = (e.normalized or {}).get("details", {})
    match e.event_type:
        case "shell_execution":
            return f"Ran: {d.get('command') or e.resource_path}"
        case "file_read":
            return f"Read {e.resource_path}"
        case "file_write":
            return f"Wrote {e.resource_path}"
        case "api_request":
            return f"{d.get('method', 'Request')} {d.get('url') or e.resource_path}"
        case "network_connection":
            return f"Connected to {d.get('destination_host') or e.resource_path}:{d.get('port', '')}"
        case "git_operation":
            flags = " ".join(d.get("flags") or [])
            return f"git {d.get('operation', e.action)} {d.get('ref') or ''} {flags}".strip()
        case "dependency_operation":
            return f"{e.action} {d.get('package')}@{d.get('version')} from {d.get('registry')}"
        case "prompt_submitted":
            return f"Prompt ({d.get('role', 'user')}): {(d.get('text') or '')[:120]}"
        case "secret_detected":
            return f"Scanner: {d.get('secret_type')} at {d.get('location')}"
    return f"{e.event_type} {e.resource_path or ''}".strip()


def detail(db: Session, alert: Alert, window_seconds: int) -> AlertDetail:
    evidence_ids = set(db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == alert.alert_id)))
    # Timeline: the whole session around the alert, not just evidence (docs/api.md).
    window = timedelta(seconds=window_seconds)
    first = alert.first_event_at or alert.created_at
    last = alert.last_event_at or alert.created_at
    events = db.scalars(
        select(Event)
        .where(Event.session_id == alert.session_id,
               Event.timestamp >= _naive(first) - window, Event.timestamp <= _naive(last) + window)
        .order_by(Event.timestamp, Event.event_id)
    ).all()
    timeline = [
        TimelineItem(event_id=e.event_id, timestamp=e.timestamp, received_at=e.received_at, event_type=e.event_type, action=e.action,
                     resource_path=e.resource_path, summary=_event_summary(e), is_evidence=e.event_id in evidence_ids)
        for e in events
    ]
    findings = [
        {"finding_id": f.finding_id, "rule_id": f.rule_id, "event_id": f.event_id, "confidence": f.confidence,
         "signals": f.signals, "created_at": f.created_at}
        for f in db.scalars(select(Finding).where(Finding.alert_id == alert.alert_id).order_by(Finding.finding_id))
    ]
    responses = [
        {"response_id": r.response_id, "action": r.action, "status": r.status, "outcome": r.outcome,
         "executed_at": r.executed_at, "attempts": r.attempts, "severity": (r.details or {}).get("severity"),
         "trigger": (r.details or {}).get("trigger"), "actor": (r.details or {}).get("actor"),
         "details": {k: v for k, v in (r.details or {}).items() if k not in ("severity", "trigger", "actor")}}
        for r in db.scalars(select(Response).where(Response.alert_id == alert.alert_id)
                            .order_by(Response.response_id))
    ]
    audit = [
        {"timestamp": a.timestamp, "actor": a.actor, "action": a.action, "details": a.details}
        for a in db.scalars(select(AuditLog).where(AuditLog.target_type == "alert",
                                                   AuditLog.target_id == alert.alert_id).order_by(AuditLog.timestamp))
    ]
    related = [
        {"alert_id": r.alert_id, "rule_id": r.rule_id, "title": r.title, "severity": r.severity, "status": r.status}
        for r in db.scalars(select(Alert).where(Alert.alert_id.in_(alert.related_alert_ids or [])))
    ]
    base = AlertOut.from_row(alert).model_dump()
    return AlertDetail(**base, timeline=timeline, findings=findings, responses=responses, audit=audit,
                       related_alerts=related)


def rule_stats(db: Session, window_seconds: int = 900) -> list[RuleOut]:
    def counts(stmt):
        return dict(db.execute(stmt).all())

    findings = counts(select(Finding.rule_id, func.count()).group_by(Finding.rule_id))
    alerts = counts(select(Alert.rule_id, func.count()).group_by(Alert.rule_id))
    open_ = counts(select(Alert.rule_id, func.count()).where(Alert.status != "resolved").group_by(Alert.rule_id))
    resolved = counts(select(Alert.rule_id, func.count()).where(Alert.status == "resolved",
                                                                Alert.disposition.is_not(None))
                      .group_by(Alert.rule_id))
    fps = counts(select(Alert.rule_id, func.count()).where(Alert.disposition == "false_positive")
                 .group_by(Alert.rule_id))
    last_hit = counts(select(Alert.rule_id, func.max(Alert.created_at)).group_by(Alert.rule_id))
    rows = {r.rule_id: r for r in db.scalars(select(Rule))}
    out = []
    for rule in RULES:
        row = rows.get(rule.rule_id)
        n_resolved = resolved.get(rule.rule_id, 0)
        n_fp = fps.get(rule.rule_id, 0)
        out.append(RuleOut(
            rule_id=rule.rule_id, name=rule.name, category=rule.category, default_severity=rule.default_severity,
            enabled=row.enabled if row else True, version=rule.version, event_types=sorted(rule.event_types),
            mitre_mapping=mitre_catalogue.refs(_rule_mitre(rule)),
            description=catalogue.DESCRIPTIONS.get(rule.rule_id, ""),
            correlation_window_seconds=window_seconds, signals=catalogue.signals_for(rule.rule_id),
            findings=findings.get(rule.rule_id, 0), alerts=alerts.get(rule.rule_id, 0),
            open_alerts=open_.get(rule.rule_id, 0), resolved_alerts=n_resolved, false_positives=n_fp,
            false_positive_rate=round(n_fp / n_resolved, 3) if n_resolved else None,
            last_hit=last_hit.get(rule.rule_id),
        ))
    return out


def _rule_mitre(rule) -> list[str]:
    """Rule-level techniques plus those its signals attach (AS-004 and AS-006 map per signal)."""
    ids = [*rule.mitre, *mitre_catalogue.RULE_TECHNIQUES.get(rule.rule_id, [])]
    if rule.rule_id == "AS-004":
        from app.detection import policy
        shell = policy.load("shell_policy")
        ids += [m for s in [*shell.get("deny", []), *shell.get("behaviours", [])] for m in s.get("mitre") or []]
    return list(dict.fromkeys(i for i in ids if i in mitre_catalogue.CATALOGUE))


def mitre_frequency(db: Session, start: datetime, end: datetime) -> list[dict]:
    counts: dict[str, int] = {}
    for mapping in db.scalars(select(Alert.mitre).where(Alert.created_at >= _naive(start),
                                                        Alert.created_at <= _naive(end))):
        for m in mapping or []:
            counts[m["technique_id"]] = counts.get(m["technique_id"], 0) + 1
    items = [{**mitre_catalogue.ref(t), "alerts": n} for t, n in counts.items() if t in mitre_catalogue.CATALOGUE]
    return sorted(items, key=lambda x: (-x["alerts"], x["technique_id"]))

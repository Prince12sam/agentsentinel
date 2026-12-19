"""Agent inventory and profiles (docs/api.md GET /agents, docs/dashboard-design-system.md §4f).

Agent risk = the highest risk score among the agent's unresolved alerts (0 when it has none). It is a
plain, explainable definition: an agent is as risky as the worst open thing it did.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.models import Agent, Alert, AlertStatus, Event
from app.schemas.alert import AlertOut

ACTIVE_WINDOW = timedelta(hours=1)
HIGH_RISK = 70


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def inventory(db: Session, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    day_ago = _naive(now - timedelta(days=1))
    unresolved = Alert.status != AlertStatus.RESOLVED

    last_seen = dict(db.execute(select(Event.agent_id, func.max(Event.timestamp)).group_by(Event.agent_id)).all())
    events_24h = dict(db.execute(select(Event.agent_id, func.count()).where(Event.timestamp >= day_ago)
                                 .group_by(Event.agent_id)).all())
    events_total = dict(db.execute(select(Event.agent_id, func.count()).group_by(Event.agent_id)).all())
    sessions = dict(db.execute(select(Event.agent_id, func.count(distinct(Event.session_id)))
                               .group_by(Event.agent_id)).all())
    repos: dict[str, list[str]] = {}
    for agent_id, repo in db.execute(select(Event.agent_id, Event.repository).distinct()
                                     .where(Event.repository.is_not(None)).order_by(Event.repository)):
        repos.setdefault(agent_id, []).append(repo)
    open_alerts = dict(db.execute(select(Alert.agent_id, func.count()).where(unresolved).group_by(Alert.agent_id)).all())
    critical_open = dict(db.execute(select(Alert.agent_id, func.count())
                                    .where(unresolved, Alert.severity == "critical").group_by(Alert.agent_id)).all())
    risk = dict(db.execute(select(Alert.agent_id, func.max(Alert.risk_score)).where(unresolved)
                           .group_by(Alert.agent_id)).all())
    top_category: dict[str, str] = {}
    for agent_id, category, _n in db.execute(
        select(Alert.agent_id, Alert.category, func.count()).where(unresolved)
        .group_by(Alert.agent_id, Alert.category).order_by(Alert.agent_id, func.count().desc(), Alert.category)
    ):
        top_category.setdefault(agent_id, category)

    out = []
    for agent in db.scalars(select(Agent).order_by(Agent.agent_id)):
        seen = _utc(last_seen.get(agent.agent_id))
        out.append({
            "agent_id": agent.agent_id,
            "name": agent.name,
            "vendor": agent.vendor,
            "version": agent.version,
            "status": agent.status,
            "active": bool(seen and now - seen <= ACTIVE_WINDOW),
            "first_seen": agent.first_seen,
            "last_seen": seen,
            "repositories": repos.get(agent.agent_id, []),
            "sessions": sessions.get(agent.agent_id, 0),
            "events_24h": events_24h.get(agent.agent_id, 0),
            "events_total": events_total.get(agent.agent_id, 0),
            "open_alerts": open_alerts.get(agent.agent_id, 0),
            "critical_open": critical_open.get(agent.agent_id, 0),
            "risk_score": risk.get(agent.agent_id) or 0,
            "top_category": top_category.get(agent.agent_id),
        })
    return sorted(out, key=lambda a: (-a["risk_score"], -a["open_alerts"], a["agent_id"]))


def profile(db: Session, agent_id: str, now: datetime | None = None) -> dict | None:
    now = now or datetime.now(timezone.utc)
    row = next((a for a in inventory(db, now) if a["agent_id"] == agent_id), None)
    if row is None:
        return None

    # 7-day risk trend: the highest risk score of alerts raised each day.
    today = now.astimezone(timezone.utc).date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    start = datetime.combine(days[0], datetime.min.time())
    per_day: dict[str, int] = {}
    for created, score in db.execute(select(Alert.created_at, Alert.risk_score)
                                     .where(Alert.agent_id == agent_id, Alert.created_at >= start)):
        key = _utc(created).date().isoformat()
        per_day[key] = max(per_day.get(key, 0), score)
    trend = [{"date": d.isoformat(), "risk": per_day.get(d.isoformat(), 0)} for d in days]

    activity = [{"event_type": t, "count": n} for t, n in db.execute(
        select(Event.event_type, func.count()).where(Event.agent_id == agent_id)
        .group_by(Event.event_type).order_by(func.count().desc(), Event.event_type)).all()]
    alerts = db.scalars(select(Alert).where(Alert.agent_id == agent_id, Alert.status != AlertStatus.RESOLVED)
                        .order_by(Alert.risk_score.desc(), Alert.created_at.desc())).all()
    users = sorted(u for (u,) in db.execute(select(Event.user_id).distinct()
                                            .where(Event.agent_id == agent_id, Event.user_id.is_not(None))))
    return {
        **row,
        "users": users,
        "risk_definition": "Highest risk score among the agent's unresolved alerts (0 when none).",
        "risk_trend": trend,
        "activity": activity,
        "alerts": [AlertOut.from_row(a).model_dump() for a in alerts],
    }

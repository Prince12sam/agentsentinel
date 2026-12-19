"""Dashboard aggregations. Metric definitions follow docs/soc-operating-model.md."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.models import Agent, Alert, AlertEvent, AlertStatus, Disposition, Event, Finding, Rule, Severity
from app.schemas.dashboard import AgentCounts, DashboardSummary, RuleCounts, SeverityCounts

DEFAULT_WINDOW = timedelta(days=30)
HIGH_RISK_THRESHOLD = 70


def _as_utc(dt: datetime) -> datetime:
    # SQLite drops tzinfo on read; values are always written as UTC.
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _mean_seconds(pairs: list[tuple[datetime | None, datetime | None]]) -> float | None:
    deltas = [
        (_as_utc(end) - _as_utc(start)).total_seconds()
        for start, end in pairs
        if start is not None and end is not None
    ]
    return round(sum(deltas) / len(deltas), 1) if deltas else None


def build_summary(
    db: Session, start: datetime | None = None, end: datetime | None = None
) -> DashboardSummary:
    end = end or datetime.now(timezone.utc)
    start = start or end - DEFAULT_WINDOW
    in_window = (Alert.created_at >= start) & (Alert.created_at <= end)

    severity_rows = db.execute(
        select(Alert.severity, func.count()).where(in_window).group_by(Alert.severity)
    ).all()
    by_severity = {sev: n for sev, n in severity_rows}
    alerts = SeverityCounts(
        total=sum(by_severity.values()),
        critical=by_severity.get(Severity.CRITICAL, 0),
        high=by_severity.get(Severity.HIGH, 0),
        medium=by_severity.get(Severity.MEDIUM, 0),
        low=by_severity.get(Severity.LOW, 0),
    )

    by_category = dict(
        db.execute(
            select(Alert.category, func.count()).where(in_window).group_by(Alert.category)
        ).all()
    )
    by_status = {s.value: 0 for s in AlertStatus}
    by_status.update(
        dict(
            db.execute(
                select(Alert.status, func.count()).where(in_window).group_by(Alert.status)
            ).all()
        )
    )

    monitored = db.scalar(select(func.count()).select_from(Agent)) or 0
    high_risk = (
        db.scalar(
            select(func.count(distinct(Alert.agent_id))).where(
                Alert.status != AlertStatus.RESOLVED,
                Alert.risk_score >= HIGH_RISK_THRESHOLD,
                Alert.agent_id.is_not(None),
            )
        )
        or 0
    )

    repositories = db.scalar(select(func.count(distinct(Event.repository)))) or 0
    events_ingested = (
        db.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.received_at >= start, Event.received_at <= end)
        )
        or 0
    )

    findings = (
        db.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.created_at >= start, Finding.created_at <= end)
        )
        or 0
    )

    rules_enabled = db.scalar(select(func.count()).select_from(Rule).where(Rule.enabled)) or 0
    rules_triggered = db.scalar(select(func.count(distinct(Alert.rule_id))).where(in_window)) or 0

    dispositions = dict(
        db.execute(
            select(Alert.disposition, func.count())
            .where(in_window, Alert.disposition.is_not(None))
            .group_by(Alert.disposition)
        ).all()
    )
    dispositioned = sum(dispositions.values())
    fp_rate = (
        round(dispositions.get(Disposition.FALSE_POSITIVE, 0) / dispositioned, 3)
        if dispositioned
        else None
    )

    # MTTD = alert creation minus ingestion of its first evidence event: the platform's detection
    # latency. Using received_at (not the event's own timestamp) keeps replayed history honest.
    first_seen = (
        select(AlertEvent.alert_id, func.min(Event.received_at).label("first_received"))
        .join(Event, Event.event_id == AlertEvent.event_id)
        .group_by(AlertEvent.alert_id)
        .subquery()
    )
    mttd = _mean_seconds(
        db.execute(
            select(first_seen.c.first_received, Alert.created_at)
            .join(first_seen, first_seen.c.alert_id == Alert.alert_id)
            .where(in_window)
        ).all()
    )
    mttr = _mean_seconds(
        db.execute(
            select(Alert.created_at, Alert.resolved_at).where(
                in_window, Alert.resolved_at.is_not(None)
            )
        ).all()
    )

    return DashboardSummary(
        alerts=alerts,
        by_category=by_category,
        by_status=by_status,
        agents=AgentCounts(monitored=monitored, high_risk=high_risk),
        repositories=repositories,
        events_ingested=events_ingested,
        findings=findings,
        rules=RuleCounts(enabled=rules_enabled, triggered=rules_triggered),
        false_positive_rate=fp_rate,
        mttd_seconds=mttd,
        mttr_seconds=mttr,
    )

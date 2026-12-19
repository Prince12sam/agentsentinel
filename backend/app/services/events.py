"""Event search for threat hunting (GET /events)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import String, and_, cast, exists, func, or_, select
from sqlalchemy.orm import Session

from app.models import AlertEvent, Event
from app.services.hunt_query import compile_query

DEFAULT_WINDOW = timedelta(days=30)
MAX_LIMIT = 200


class InvalidCursor(ValueError):
    pass


def encode_cursor(ts: datetime, event_id: str) -> str:
    raw = json.dumps([ts.replace(tzinfo=None).isoformat(), event_id]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        ts, event_id = json.loads(base64.urlsafe_b64decode(padded))
        return datetime.fromisoformat(ts), str(event_id)
    except Exception as exc:  # noqa: BLE001 - any decode failure is a client error
        raise InvalidCursor("cursor is invalid") from exc


@dataclass
class EventQuery:
    agent_id: str | None = None
    user: str | None = None
    session_id: str | None = None
    repository: str | None = None
    event_type: list[str] | None = None
    sensitivity: str | None = None
    q: str | None = None
    has_alert: bool | None = None
    hq: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    limit: int = 50
    cursor: str | None = None


def _naive_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def window(query: EventQuery) -> tuple[datetime, datetime]:
    end = query.end or datetime.now(timezone.utc)
    return query.start or end - DEFAULT_WINDOW, end


def conditions(query: EventQuery) -> list:
    """Filter conditions shared by the event search and its facets. Raises HuntQueryError."""
    start, end = window(query)
    conds = [Event.timestamp >= _naive_utc(start), Event.timestamp <= _naive_utc(end)]
    if query.agent_id:
        conds.append(Event.agent_id == query.agent_id)
    if query.user:
        conds.append(Event.user_id == query.user)
    if query.session_id:
        conds.append(Event.session_id == query.session_id)
    if query.repository:
        conds.append(Event.repository == query.repository)
    if query.event_type:
        conds.append(Event.event_type.in_(query.event_type))
    if query.sensitivity:
        conds.append(Event.sensitivity == query.sensitivity)
    if query.q:
        escaped = query.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        conds.append(
            or_(
                Event.resource_path.ilike(like, escape="\\"),
                cast(Event.normalized["details"], String).ilike(like, escape="\\"),
            )
        )
    if query.has_alert is not None:
        linked = exists().where(AlertEvent.event_id == Event.event_id)
        conds.append(linked if query.has_alert else ~linked)
    if query.hq:
        conds.append(compile_query(query.hq))
    return conds


def search(db: Session, query: EventQuery) -> tuple[list[Event], str | None]:
    limit = max(1, min(query.limit, MAX_LIMIT))
    conds = conditions(query)
    if query.cursor:
        c_ts, c_id = decode_cursor(query.cursor)
        conds.append(or_(Event.timestamp < c_ts, and_(Event.timestamp == c_ts, Event.event_id < c_id)))

    rows = list(
        db.scalars(
            select(Event).where(*conds).order_by(Event.timestamp.desc(), Event.event_id.desc()).limit(limit + 1)
        )
    )
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        next_cursor = encode_cursor(last.timestamp, last.event_id)
    return rows, next_cursor


FACET_COLUMNS = {"event_type": Event.event_type, "agent_id": Event.agent_id, "sensitivity": Event.sensitivity,
                 "result": Event.result, "repository": Event.repository}


def stats(db: Session, query: EventQuery, bucket_seconds: int = 3600) -> dict:
    """Facet counts over the whole match set, plus an hourly histogram of all events vs matches."""
    conds = conditions(query)
    total = db.scalar(select(func.count()).select_from(Event).where(*conds)) or 0
    facets = {
        name: [{"value": v, "count": n} for v, n in db.execute(
            select(col, func.count()).where(*conds).group_by(col).order_by(func.count().desc(), col)
        ).all() if v is not None]
        for name, col in FACET_COLUMNS.items()
    }
    alerted = db.scalar(select(func.count()).select_from(Event).where(
        *conds, exists().where(AlertEvent.event_id == Event.event_id))) or 0

    start, end = window(query)
    start_n, end_n = _naive_utc(start), _naive_utc(end)
    span = (end_n - start_n).total_seconds()
    bucket = max(bucket_seconds, int(span // 200) or bucket_seconds)  # at most ~200 bars
    base = start_n.replace(minute=0, second=0, microsecond=0)
    n_buckets = int((end_n - base).total_seconds() // bucket) + 1
    all_counts = [0] * n_buckets
    match_counts = [0] * n_buckets
    window_conds = [Event.timestamp >= start_n, Event.timestamp <= end_n]
    for (ts,) in db.execute(select(Event.timestamp).where(*window_conds)):
        all_counts[min(n_buckets - 1, int((ts.replace(tzinfo=None) - base).total_seconds() // bucket))] += 1
    for (ts,) in db.execute(select(Event.timestamp).where(*conds)):
        match_counts[min(n_buckets - 1, int((ts.replace(tzinfo=None) - base).total_seconds() // bucket))] += 1
    histogram = [
        {"bucket": (base + timedelta(seconds=i * bucket)).isoformat() + "Z", "all": a, "matched": m}
        for i, (a, m) in enumerate(zip(all_counts, match_counts))
    ]
    return {"total": total, "with_alert": alerted, "facets": facets, "bucket_seconds": bucket,
            "histogram": histogram}

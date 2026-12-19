"""Time series for charts: GET /dashboard/trends (docs/api.md).

Buckets are UTC-aligned (hour, day, or ISO week starting Monday) and every bucket in the range is
returned, zeros included, so charts never interpolate across missing data.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Event

INTERVALS = {"hour": timedelta(hours=1), "day": timedelta(days=1), "week": timedelta(weeks=1)}
METRICS = ("alerts", "resolved", "events", "mttr")
GROUPS = ("none", "severity", "category", "status")
MAX_BUCKETS = 1000


class BadTrend(ValueError):
    pass


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def floor(dt: datetime, interval: str) -> datetime:
    dt = _naive(dt)
    if interval == "hour":
        return dt.replace(minute=0, second=0, microsecond=0)
    day = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    return day - timedelta(days=day.weekday()) if interval == "week" else day


def buckets(start: datetime, end: datetime, interval: str) -> list[datetime]:
    step = INTERVALS[interval]
    out, cur, last = [], floor(start, interval), floor(end, interval)
    while cur <= last:
        out.append(cur)
        cur += step
        if len(out) > MAX_BUCKETS:
            raise BadTrend(f"too many buckets; use a larger interval than {interval}")
    return out


def series(db: Session, *, metric: str, interval: str, group_by: str, start: datetime, end: datetime) -> dict:
    if metric not in METRICS:
        raise BadTrend(f"metric must be one of {', '.join(METRICS)}")
    if interval not in INTERVALS:
        raise BadTrend(f"interval must be one of {', '.join(INTERVALS)}")
    if group_by not in GROUPS:
        raise BadTrend(f"group_by must be one of {', '.join(GROUPS)}")
    keys = buckets(start, end, interval)
    s, e = _naive(start), _naive(end)

    values: dict[str, dict[datetime, list[float]]] = defaultdict(lambda: defaultdict(list))
    if metric == "events":
        if group_by not in ("none",):
            raise BadTrend("events can only be grouped by none")
        for (ts,) in db.execute(select(Event.timestamp).where(Event.timestamp >= s, Event.timestamp <= e)):
            values["events"][floor(ts, interval)].append(1)
    else:
        time_col = Alert.resolved_at if metric in ("resolved", "mttr") else Alert.created_at
        group_col = {"severity": Alert.severity, "category": Alert.category, "status": Alert.status}.get(group_by)
        cols = [time_col, Alert.created_at, Alert.resolved_at] + ([group_col] if group_col is not None else [])
        for row in db.execute(select(*cols).where(time_col.is_not(None), time_col >= s, time_col <= e)):
            key = row[3] if group_col is not None else metric
            if metric == "mttr":
                values[key][floor(row[0], interval)].append((_naive(row[2]) - _naive(row[1])).total_seconds())
            else:
                values[key][floor(row[0], interval)].append(1)

    def agg(v: list[float]) -> float | int | None:
        if metric == "mttr":
            return round(sum(v) / len(v), 1) if v else None
        return len(v)

    out = [{"key": key, "points": [[k.isoformat() + "Z", agg(per.get(k, []))] for k in keys]}
           for key, per in sorted(values.items())]
    if not out:
        out = [{"key": metric, "points": [[k.isoformat() + "Z", None if metric == "mttr" else 0] for k in keys]}]
    return {"metric": metric, "interval": interval, "group_by": group_by,
            "buckets": [k.isoformat() + "Z" for k in keys], "series": out}
